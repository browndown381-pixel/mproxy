package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---------- UDP 缓冲池与会话管理 ----------

const (
	maxUDPSessions                 = 4096
	udpSocketBufferBytes           = 256 * 1024
	udpDNSConcurrency              = 128
	maxUDPPendingPerKey            = 32
	udpSlowDNSTimeout              = dnsLookupTimeout
	udpReaperInterval              = 3 * time.Second
	udpDNSMaxTTL                   = 5 * time.Second
	udpDNSMinTTL                   = 2 * time.Second
	udpMaxReadPoll                 = 15 * time.Second
	removedTombstoneCap            = 256
	maxConsecutiveUDPHandlerErrors = 16
)

var errQUICBlockedOnTCP = errors.New("udp port 443 (quic) blocked over tcp tunnel for fast http/2 fallback")

func isTCPTunnelUDPKey(clientKey string) bool {
	return strings.HasPrefix(clientKey, "vless:") ||
		strings.HasPrefix(clientKey, "xudp:") ||
		strings.HasPrefix(clientKey, "trojan:") ||
		strings.HasPrefix(clientKey, "anytls:") ||
		strings.HasPrefix(clientKey, "socks5:")
}

var (
	udpSeq     atomic.Uint64
	udpBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 65535)
			return &b
		},
	}
)

type UDPSession struct {
	clientAddr string
	outConn    *net.UDPConn
	lastActive atomic.Int64 // unix timestamp in nanoseconds
	isDNS      atomic.Bool
	seq        uint64
	cancel     context.CancelFunc
	handlerMu  sync.RWMutex
	handler    UDPResponseHandler
}

// UDPResponseHandler 将出站目标回包重新组装为特定协议格式并送回客户端
type UDPResponseHandler func(targetHost string, targetPort int, payload []byte) error

type removedTombstone struct {
	pattern  string
	isPrefix bool
	atNano   int64
}

type udpPendingPkt struct {
	targetPort   int
	payload      []byte
	respHandler  UDPResponseHandler
	enqueuedNano int64
}

type udpPendingQueue struct {
	clientKey  string
	targetHost string
	pkts       []udpPendingPkt
}

type UDPManager struct {
	mu           sync.RWMutex
	sessions     map[string]*UDPSession
	timeout      time.Duration
	outbound     *Outbound
	activeSess   atomic.Int64
	sessSeq      atomic.Uint64
	dnsSem       chan struct{}
	pendingMu    sync.Mutex
	pendingCount atomic.Int32
	pendingDNS   map[string]*udpPendingQueue
	ctx          context.Context
	cancel       context.CancelFunc
	stop         chan struct{}
	closed       atomic.Bool
	removedRing  [removedTombstoneCap]removedTombstone
	removedIdx   int
}

func NewUDPManager(outbound *Outbound, timeout time.Duration) *UDPManager {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &UDPManager{
		sessions:   make(map[string]*UDPSession),
		timeout:    timeout,
		outbound:   outbound,
		dnsSem:     make(chan struct{}, udpDNSConcurrency),
		pendingDNS: make(map[string]*udpPendingQueue),
		ctx:        ctx,
		cancel:     cancel,
		stop:       make(chan struct{}),
	}
	go m.reaperLoop()
	return m
}

func (m *UDPManager) sessionTTL(sess *UDPSession) time.Duration {
	if sess != nil && sess.isDNS.Load() {
		ttl := min(m.timeout, udpDNSMaxTTL)
		if ttl < udpDNSMinTTL {
			ttl = udpDNSMinTTL
		}
		return ttl
	}
	return m.timeout
}

func (m *UDPManager) recordRemovedLocked(pattern string, isPrefix bool) {
	m.removedRing[m.removedIdx] = removedTombstone{
		pattern:  pattern,
		isPrefix: isPrefix,
		atNano:   time.Now().UnixNano(),
	}
	m.removedIdx = (m.removedIdx + 1) % removedTombstoneCap
}

func (m *UDPManager) wasRemovedSinceLocked(key string, sinceNano int64) bool {
	for i := range m.removedRing {
		t := m.removedRing[i]
		if t.atNano == 0 || t.atNano < sinceNano {
			continue
		}
		if t.isPrefix {
			if strings.HasPrefix(key, t.pattern) {
				return true
			}
		} else if key == t.pattern {
			return true
		}
	}
	return false
}

// reaperLoop 定期回收超时空闲的 UDP 会话，快速释放一次性 DNS 套接字与内存
func (m *UDPManager) reaperLoop() {
	ticker := time.NewTicker(udpReaperInterval)
	defer ticker.Stop()
	for {
		select {
		case <-m.stop:
			return
		case <-ticker.C:
			nowNano := time.Now().UnixNano()
			var expired []*UDPSession
			m.mu.Lock()
			for key, sess := range m.sessions {
				if time.Duration(nowNano-sess.lastActive.Load()) > m.sessionTTL(sess) {
					delete(m.sessions, key)
					m.activeSess.Add(-1)
					expired = append(expired, sess)
				}
			}
			m.mu.Unlock()
			for _, sess := range expired {
				sess.cancel()
				_ = sess.outConn.Close()
			}
		}
	}
}

// RemoveSession 手动释放特定客户端或流关联的 UDP 会话
func (m *UDPManager) RemoveSession(clientKey string) {
	if m == nil || clientKey == "" {
		return
	}
	var sess *UDPSession
	m.mu.Lock()
	m.recordRemovedLocked(clientKey, false)
	if s, ok := m.sessions[clientKey]; ok {
		delete(m.sessions, clientKey)
		m.activeSess.Add(-1)
		sess = s
	}
	m.mu.Unlock()
	if m.pendingCount.Load() > 0 {
		m.pendingMu.Lock()
		for _, q := range m.pendingDNS {
			if q.clientKey == clientKey {
				q.pkts = nil
			}
		}
		m.pendingMu.Unlock()
	}
	if sess != nil {
		sess.cancel()
		_ = sess.outConn.Close()
	}
}

// RemoveByPrefix 释放多路复用连接（如 Hysteria 2 QUIC 连接）名下所有匹配的 UDP 会话
func (m *UDPManager) RemoveByPrefix(prefix string) {
	if m == nil || prefix == "" {
		return
	}
	var toClose []*UDPSession
	m.mu.Lock()
	m.recordRemovedLocked(prefix, true)
	for key, sess := range m.sessions {
		if strings.HasPrefix(key, prefix) {
			delete(m.sessions, key)
			m.activeSess.Add(-1)
			toClose = append(toClose, sess)
		}
	}
	m.mu.Unlock()
	if m.pendingCount.Load() > 0 {
		m.pendingMu.Lock()
		for _, q := range m.pendingDNS {
			if strings.HasPrefix(q.clientKey, prefix) {
				q.pkts = nil
			}
		}
		m.pendingMu.Unlock()
	}
	for _, sess := range toClose {
		sess.cancel()
		_ = sess.outConn.Close()
	}
}

// SendPacket 转发客户端的一个 UDP 数据包到目标地址（自动按协议前缀识别 TCP 隧道并应用 QUIC 阻断与零等待异步保序解析）
func (m *UDPManager) SendPacket(clientKey string, targetHost string, targetPort int, payload []byte, respHandler UDPResponseHandler) error {
	return m.SendPacketWithPolicy(clientKey, targetHost, targetPort, payload, isTCPTunnelUDPKey(clientKey), respHandler)
}

// SendPacketWithPolicy 按显式隧道策略转发 UDP 数据包（零 5ms 阻塞等待 + 单 (clientKey, targetHost) 严格 FIFO 保序异步 DNS）
func (m *UDPManager) SendPacketWithPolicy(clientKey, targetHost string, targetPort int, payload []byte, overTCP bool, respHandler UDPResponseHandler) error {
	if m.closed.Load() {
		return net.ErrClosed
	}
	if overTCP && targetPort == 443 && m.outbound != nil && m.outbound.BlockQUICOnTCP() {
		return errQUICBlockedOnTCP
	}

	// 快路径 1: IP 字面量（零网络等待，同步完成 SSRF 策略校验与发送）
	if net.ParseIP(targetHost) != nil {
		ips, err := m.outbound.ResolveTarget(m.ctx, targetHost)
		if err != nil {
			return fmt.Errorf("resolve udp dst %s: %w", targetHost, err)
		}
		return m.sendResolved(clientKey, ips, targetPort, payload, respHandler, 0)
	}

	// 快路径 2: 域名命中内存缓存（含 SWR 宽限窗口），纳秒级零等待同步发送；
	// 若同一 (clientKey, targetHost) 仍有在途队列正在冲刷，则入队尾严格保持 FIFO 顺序
	if ips, ok := m.outbound.LookupCachedIPs(targetHost); ok {
		if m.pendingCount.Load() == 0 {
			return m.sendResolved(clientKey, ips, targetPort, payload, respHandler, 0)
		}
		qKey := clientKey + "\x00" + targetHost
		m.pendingMu.Lock()
		if q, exists := m.pendingDNS[qKey]; exists {
			if len(q.pkts) >= maxUDPPendingPerKey {
				m.pendingMu.Unlock()
				return errors.New("udp pending dns queue full for target")
			}
			pktCopy := append([]byte(nil), payload...)
			q.pkts = append(q.pkts, udpPendingPkt{
				targetPort:   targetPort,
				payload:      pktCopy,
				respHandler:  respHandler,
				enqueuedNano: time.Now().UnixNano(),
			})
			m.pendingMu.Unlock()
			return nil
		}
		m.pendingMu.Unlock()
		return m.sendResolved(clientKey, ips, targetPort, payload, respHandler, 0)
	}

	// 慢路径: 缓存未命中，零阻塞排入按 (clientKey, targetHost) 聚合的有界 FIFO 队列
	return m.enqueuePendingDNS(clientKey, targetHost, targetPort, payload, respHandler)
}

func (m *UDPManager) enqueuePendingDNS(clientKey, targetHost string, targetPort int, payload []byte, respHandler UDPResponseHandler) error {
	qKey := clientKey + "\x00" + targetHost
	pktCopy := append([]byte(nil), payload...)
	enqueuedNano := time.Now().UnixNano()

	m.pendingMu.Lock()
	if m.closed.Load() {
		m.pendingMu.Unlock()
		return net.ErrClosed
	}
	if q, exists := m.pendingDNS[qKey]; exists {
		if len(q.pkts) >= maxUDPPendingPerKey {
			m.pendingMu.Unlock()
			return errors.New("udp pending dns queue full for target")
		}
		q.pkts = append(q.pkts, udpPendingPkt{
			targetPort:   targetPort,
			payload:      pktCopy,
			respHandler:  respHandler,
			enqueuedNano: enqueuedNano,
		})
		m.pendingMu.Unlock()
		return nil
	}

	select {
	case m.dnsSem <- struct{}{}:
	default:
		m.pendingMu.Unlock()
		return errors.New("udp dns queue full")
	}

	q := &udpPendingQueue{
		clientKey:  clientKey,
		targetHost: targetHost,
		pkts:       make([]udpPendingPkt, 0, 4),
	}
	q.pkts = append(q.pkts, udpPendingPkt{
		targetPort:   targetPort,
		payload:      pktCopy,
		respHandler:  respHandler,
		enqueuedNano: enqueuedNano,
	})
	m.pendingDNS[qKey] = q
	m.pendingCount.Add(1)
	m.pendingMu.Unlock()

	go m.runPendingDNSWorker(qKey, q)
	return nil
}

func (m *UDPManager) runPendingDNSWorker(qKey string, q *udpPendingQueue) {
	defer func() { <-m.dnsSem }()

	if m.closed.Load() {
		m.pendingMu.Lock()
		if m.pendingDNS[qKey] == q {
			delete(m.pendingDNS, qKey)
			m.pendingCount.Add(-1)
		}
		m.pendingMu.Unlock()
		return
	}

	rctx, rcancel := context.WithTimeout(m.ctx, udpSlowDNSTimeout)
	resolvedIPs, rerr := m.outbound.ResolveTarget(rctx, q.targetHost)
	rcancel()
	if rerr != nil || m.closed.Load() {
		// Re-check DNS cache under pendingMu before deleting q so fast-path packets
		// that saw a concurrent cache hit and appended to q.pkts are flushed instead of dropped.
		m.pendingMu.Lock()
		if !m.closed.Load() && m.pendingDNS[qKey] == q && len(q.pkts) > 0 && m.outbound != nil {
			if ips, ok := m.outbound.LookupCachedIPs(q.targetHost); ok && len(ips) > 0 {
				resolvedIPs = ips
				rerr = nil
			}
		}
		if rerr != nil || m.closed.Load() {
			if m.pendingDNS[qKey] == q {
				delete(m.pendingDNS, qKey)
				m.pendingCount.Add(-1)
			}
			m.pendingMu.Unlock()
			return
		}
		m.pendingMu.Unlock()
	}

	for {
		m.pendingMu.Lock()
		if len(q.pkts) == 0 || m.closed.Load() {
			if m.pendingDNS[qKey] == q {
				delete(m.pendingDNS, qKey)
				m.pendingCount.Add(-1)
			}
			m.pendingMu.Unlock()
			return
		}
		batch := q.pkts
		q.pkts = nil
		m.pendingMu.Unlock()

		for _, pkt := range batch {
			if m.closed.Load() {
				break
			}
			_ = m.sendResolved(q.clientKey, resolvedIPs, pkt.targetPort, pkt.payload, pkt.respHandler, pkt.enqueuedNano)
		}
	}
}

func (m *UDPManager) sendResolved(clientKey string, ips []net.IP, targetPort int, payload []byte, respHandler UDPResponseHandler, asyncEnqueuedNano int64) error {
	if len(ips) == 0 {
		return errors.New("empty resolved ip list")
	}
	allowV4 := m.outbound == nil || m.outbound.hasIPv4
	allowV6 := m.outbound == nil || m.outbound.hasIPv6
	var dstIP net.IP
	if allowV4 {
		for _, candidate := range ips {
			if ip4 := candidate.To4(); ip4 != nil {
				dstIP = ip4
				break
			}
		}
	}
	if dstIP == nil && allowV6 {
		for _, candidate := range ips {
			if candidate.To4() == nil && candidate.To16() != nil {
				dstIP = candidate
				break
			}
		}
	}
	if dstIP == nil {
		if m.outbound != nil && m.outbound.bindIP != nil {
			return errors.New("no resolved destination ip matching outbound.bind address family")
		}
		dstIP = ips[0]
	}
	dstAddr := &net.UDPAddr{IP: dstIP, Port: targetPort}

	m.mu.RLock()
	sess, ok := m.sessions[clientKey]
	m.mu.RUnlock()

	if !ok {
		m.mu.Lock()
		sess, ok = m.sessions[clientKey]
		if !ok {
			if m.closed.Load() {
				m.mu.Unlock()
				return net.ErrClosed
			}
			if asyncEnqueuedNano > 0 && m.wasRemovedSinceLocked(clientKey, asyncEnqueuedNano) {
				m.mu.Unlock()
				return nil
			}

			// 达到会话上限时，按最旧 lastActive 淘汰僵尸/陈旧会话，严防低内存 VPS OOM
			for len(m.sessions) >= maxUDPSessions {
				var oldestKey string
				var oldestSess *UDPSession
				var oldestActive int64
				for k, s := range m.sessions {
					la := s.lastActive.Load()
					if oldestSess == nil || la < oldestActive || (la == oldestActive && s.seq < oldestSess.seq) {
						oldestKey = k
						oldestSess = s
						oldestActive = la
					}
				}
				if oldestSess == nil {
					break
				}
				oldestSess.cancel()
				_ = oldestSess.outConn.Close()
				delete(m.sessions, oldestKey)
				m.activeSess.Add(-1)
			}

			var laddr *net.UDPAddr
			if m.outbound != nil && m.outbound.bindIP != nil {
				laddr = &net.UDPAddr{IP: m.outbound.bindIP}
			} else if m.outbound != nil && m.outbound.bind != "" {
				if ip := net.ParseIP(m.outbound.bind); ip != nil {
					laddr = &net.UDPAddr{IP: ip}
				}
			}
			udpNet := "udp4"
			if laddr != nil {
				if laddr.IP.To4() == nil {
					udpNet = "udp6"
				}
			} else if dstIP.To4() == nil {
				udpNet = "udp6"
				if m.outbound == nil || m.outbound.hasIPv4 {
					udpNet = "udp"
				}
			} else if m.outbound != nil && m.outbound.hasIPv6 {
				udpNet = "udp"
			}
			outConn, err := net.ListenUDP(udpNet, laddr)
			if err != nil {
				m.mu.Unlock()
				return fmt.Errorf("listen outbound udp: %w", err)
			}
			if targetPort != 53 {
				_ = outConn.SetReadBuffer(udpSocketBufferBytes)
				_ = outConn.SetWriteBuffer(udpSocketBufferBytes)
			}

			ctx, cancel := context.WithCancel(m.ctx)
			sess = &UDPSession{
				clientAddr: clientKey,
				outConn:    outConn,
				seq:        m.sessSeq.Add(1),
				cancel:     cancel,
				handler:    respHandler,
			}
			sess.isDNS.Store(targetPort == 53)
			sess.lastActive.Store(time.Now().UnixNano())
			m.sessions[clientKey] = sess
			m.activeSess.Add(1)

			go m.handleResponseLoop(ctx, sess)
		}
		m.mu.Unlock()
	}

	if targetPort != 53 && sess.isDNS.CompareAndSwap(true, false) {
		_ = sess.outConn.SetReadBuffer(udpSocketBufferBytes)
		_ = sess.outConn.SetWriteBuffer(udpSocketBufferBytes)
	}
	if respHandler != nil {
		sess.handlerMu.Lock()
		sess.handler = respHandler
		sess.handlerMu.Unlock()
	}

	sess.lastActive.Store(time.Now().UnixNano())
	stats.BytesUp.Add(int64(len(payload)))

	_, err := sess.outConn.WriteToUDP(payload, dstAddr)
	return err
}

func isPermanentUDPHandlerError(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, net.ErrClosed) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded)
}

func (m *UDPManager) handleResponseLoop(ctx context.Context, sess *UDPSession) {
	defer func() {
		sess.cancel()
		_ = sess.outConn.Close()
		m.mu.Lock()
		if cur, ok := m.sessions[sess.clientAddr]; ok && cur == sess {
			delete(m.sessions, sess.clientAddr)
			m.activeSess.Add(-1)
		}
		m.mu.Unlock()
	}()

	bp := udpBufPool.Get().(*[]byte)
	defer udpBufPool.Put(bp)
	buf := *bp

	consecutiveHandlerErrs := 0
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		poll := min(m.timeout, udpMaxReadPoll)
		if sessTTL := m.sessionTTL(sess); sessTTL < poll {
			poll = sessTTL
		}
		if poll <= 0 {
			poll = time.Second
		}
		_ = sess.outConn.SetReadDeadline(time.Now().Add(poll))
		n, remoteAddr, err := sess.outConn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
				return
			}
			if time.Duration(time.Now().UnixNano()-sess.lastActive.Load()) > m.sessionTTL(sess) {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			// 容忍共享 Full-Cone NAT 套接字上单目标不可达触发的瞬态 ICMP 错误 (ECONNREFUSED / WSAECONNRESET)
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Millisecond):
			}
			continue
		}

		if n > 0 {
			sess.lastActive.Store(time.Now().UnixNano())
			stats.BytesDown.Add(int64(n))
			rHost := remoteAddr.IP.String()
			if nip, ok := netip.AddrFromSlice(remoteAddr.IP); ok {
				rHost = nip.Unmap().String()
			}
			rPort := remoteAddr.Port

			sess.handlerMu.RLock()
			handler := sess.handler
			sess.handlerMu.RUnlock()

			if handler != nil {
				if err := handler(rHost, rPort, buf[:n]); err != nil {
					if isPermanentUDPHandlerError(err) {
						slog.Debug("udp response send failed permanently", "client", sess.clientAddr, "err", err)
						return
					}
					consecutiveHandlerErrs++
					slog.Debug("udp response transient send error", "client", sess.clientAddr, "consecutive", consecutiveHandlerErrs, "err", err)
					if consecutiveHandlerErrs >= maxConsecutiveUDPHandlerErrors {
						slog.Debug("udp response handler reached max consecutive failures", "client", sess.clientAddr, "consecutive", consecutiveHandlerErrs)
						return
					}
					continue
				}
				consecutiveHandlerErrs = 0
			}
		}
	}
}

func (m *UDPManager) Close() {
	if m.closed.CompareAndSwap(false, true) {
		m.cancel()
		close(m.stop)
	}
	m.pendingMu.Lock()
	for _, q := range m.pendingDNS {
		q.pkts = nil
	}
	m.pendingMu.Unlock()
	m.mu.Lock()
	toClose := make([]*UDPSession, 0, len(m.sessions))
	for _, sess := range m.sessions {
		toClose = append(toClose, sess)
	}
	m.sessions = make(map[string]*UDPSession)
	m.activeSess.Store(0)
	m.mu.Unlock()
	for _, sess := range toClose {
		sess.cancel()
		_ = sess.outConn.Close()
	}
}
