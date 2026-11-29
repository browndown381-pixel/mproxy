package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"time"
)

var ssMethods = map[string]int{"aes-128-gcm": 16, "aes-256-gcm": 32}

const (
	ssTag                = 16
	ssMaxChunk           = 0x3FFF
	ssReadBufSize        = ssMaxChunk + ssTag
	ssWriteBufSize       = 32 + 2 + ssTag + ssMaxChunk + ssTag
	ssAuthFailDrainLimit = 64 * 1024
	ssUDPSocketBufBytes  = 4 * 1024 * 1024
	ssUDPQueueSize       = 512
)

var (
	errSSAuth = errors.New("shadowsocks: auth failed")

	ssReadBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, ssReadBufSize)
			return &b
		},
	}

	ssWriteBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, ssWriteBufSize)
			return &b
		},
	}

	ssUDPPacketPool = sync.Pool{
		New: func() any {
			return &ssUDPPacket{}
		},
	}
)

type ssUDPPacket struct {
	buf        *[]byte
	n          int
	clientAddr net.UDPAddr
}

// ssMasterKey 使用 EVP_BytesToKey (MD5) 派生主密钥，兼容标准 SS 客户端
func ssMasterKey(password string, n int) []byte {
	var out, prev []byte
	for len(out) < n {
		h := md5.New()
		h.Write(prev)
		h.Write([]byte(password))
		prev = h.Sum(nil)
		out = append(out, prev...)
	}
	return out[:n]
}

func hkdfSHA1(secret, salt, info []byte, n int) []byte {
	ext := hmac.New(sha1.New, salt)
	ext.Write(secret)
	prk := ext.Sum(nil)
	var out, prev []byte
	for i := byte(1); len(out) < n; i++ {
		m := hmac.New(sha1.New, prk)
		m.Write(prev)
		m.Write(info)
		m.Write([]byte{i})
		prev = m.Sum(nil)
		out = append(out, prev...)
	}
	return out[:n]
}

func newGCM(key, salt []byte) cipher.AEAD {
	sub := hkdfSHA1(key, salt, []byte("ss-subkey"), len(key))
	b, _ := aes.NewCipher(sub)
	g, _ := cipher.NewGCM(b)
	return g
}

func incNonce(n []byte) {
	for i := range n {
		n[i]++
		if n[i] != 0 {
			return
		}
	}
}

// replayFilter 双代内存哈希表轮转，防止重放探测攻击
type replayFilter struct {
	mu        sync.Mutex
	cur, prev map[string]struct{}
	max       int
}

func newReplayFilter(max int) *replayFilter {
	return &replayFilter{
		cur:  make(map[string]struct{}),
		prev: make(map[string]struct{}),
		max:  max,
	}
}

func (f *replayFilter) contains(salt []byte) bool {
	if f == nil {
		return false
	}
	k := string(salt)
	f.mu.Lock()
	_, ok := f.cur[k]
	if !ok {
		_, ok = f.prev[k]
	}
	f.mu.Unlock()
	return ok
}

// addIfAbsent 原子检查并记录已通过 AEAD 认证的盐值；仅在首次插入成功时返回 true，并发重放返回 false
func (f *replayFilter) addIfAbsent(salt []byte) bool {
	if f == nil {
		return true
	}
	k := string(salt)
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.cur[k]; ok {
		return false
	}
	if _, ok := f.prev[k]; ok {
		return false
	}
	if len(f.cur) >= f.max {
		f.prev, f.cur = f.cur, make(map[string]struct{}, f.max)
	}
	f.cur[k] = struct{}{}
	return true
}

// ssConn 服务端 Shadowsocks TCP AEAD 连接包装（读写缓冲由 sync.Pool 复用，Close 安全归还）
type ssConn struct {
	net.Conn
	key    []byte
	replay *replayFilter

	rmu    sync.Mutex
	dec    cipher.AEAD
	dnonce [12]byte
	rbuf   *[]byte
	left   []byte

	wmu    sync.Mutex
	enc    cipher.AEAD
	enonce [12]byte
	wbuf   *[]byte

	closeOnce sync.Once
	closeErr  error
}

func newSSConn(c net.Conn, key []byte, rf *replayFilter) *ssConn {
	return &ssConn{
		Conn:   c,
		key:    key,
		replay: rf,
		rbuf:   ssReadBufPool.Get().(*[]byte),
		wbuf:   ssWriteBufPool.Get().(*[]byte),
	}
}

func (c *ssConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()

	if c.rbuf == nil {
		return 0, net.ErrClosed
	}
	if len(c.left) > 0 {
		n := copy(p, c.left)
		c.left = c.left[n:]
		if len(c.left) == 0 {
			c.left = nil
		}
		return n, nil
	}
	rb := *c.rbuf
	dec := c.dec
	nonce := c.dnonce
	var pendingSalt [32]byte
	firstChunk := dec == nil
	if firstChunk {
		salt := rb[:len(c.key)]
		if _, err := io.ReadFull(c.Conn, salt); err != nil {
			return 0, err
		}
		if c.replay != nil && c.replay.contains(salt) {
			return 0, errSSAuth
		}
		copy(pendingSalt[:len(c.key)], salt)
		dec = newGCM(c.key, salt)
	}
	lb := rb[:2+ssTag]
	if _, err := io.ReadFull(c.Conn, lb); err != nil {
		return 0, err
	}
	l, err := dec.Open(lb[:0], nonce[:], lb, nil)
	if err != nil {
		return 0, errSSAuth
	}
	incNonce(nonce[:])
	n := int(binary.BigEndian.Uint16(l)) & ssMaxChunk
	if n == 0 {
		return 0, errSSAuth
	}
	pb := rb[:n+ssTag]
	if _, err := io.ReadFull(c.Conn, pb); err != nil {
		return 0, err
	}
	plain, err := dec.Open(pb[:0], nonce[:], pb, nil)
	if err != nil {
		return 0, errSSAuth
	}
	incNonce(nonce[:])
	if firstChunk {
		if c.replay != nil && !c.replay.addIfAbsent(pendingSalt[:len(c.key)]) {
			return 0, errSSAuth
		}
		c.dec = dec
	}
	c.dnonce = nonce
	m := copy(p, plain)
	c.left = plain[m:]
	return m, nil
}

func (c *ssConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()

	if c.wbuf == nil {
		return 0, net.ErrClosed
	}
	wb := *c.wbuf
	total := 0
	for len(p) > 0 {
		out := wb[:0]
		if c.enc == nil {
			var saltArr [32]byte
			salt := saltArr[:len(c.key)]
			if _, err := rand.Read(salt); err != nil {
				return total, err
			}
			out = append(out, salt...)
			c.enc = newGCM(c.key, salt)
		}
		n := len(p)
		if n > ssMaxChunk {
			n = ssMaxChunk
		}
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(n))
		out = c.enc.Seal(out, c.enonce[:], lb[:], nil)
		incNonce(c.enonce[:])
		out = c.enc.Seal(out, c.enonce[:], p[:n], nil)
		incNonce(c.enonce[:])
		if _, err := c.Conn.Write(out); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (c *ssConn) releaseBuffers() {
	c.rmu.Lock()
	if c.rbuf != nil {
		c.left = nil
		ssReadBufPool.Put(c.rbuf)
		c.rbuf = nil
	}
	c.rmu.Unlock()

	c.wmu.Lock()
	if c.wbuf != nil {
		ssWriteBufPool.Put(c.wbuf)
		c.wbuf = nil
	}
	c.wmu.Unlock()
}

func (c *ssConn) Close() error {
	c.closeOnce.Do(func() {
		// 先关闭底层连接以立即唤醒阻塞中的 Read/Write，再加锁安全归还缓冲池，杜绝并发竞态与二次归还
		if c.Conn != nil {
			c.closeErr = c.Conn.Close()
		}
		c.releaseBuffers()
	})
	return c.closeErr
}

func (c *ssConn) CloseWrite() error {
	closeWrite(c.Conn)
	return nil
}

// ssIsBanned 轻量级 UDP 黑名单检查：仅检测 Guard 信任白名单与封禁记录，不修改连接计数或全局并发信号量
func ssIsBanned(g *Guard, ip netip.Addr) bool {
	if g == nil || !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if isTrustedProxyPeer(ip) {
		return false
	}
	now := time.Now()
	g.mu.Lock()
	if until, ok := g.trusted[ip]; ok && now.Before(until) {
		g.mu.Unlock()
		return false
	}
	f := g.fails[ip]
	banned := f != nil && now.Before(f.until)
	g.mu.Unlock()
	if banned {
		stats.Banned.Add(1)
	}
	return banned
}

type ssHandler struct {
	key    []byte
	replay *replayFilter
	out    *Outbound
	guard  *Guard
	lim    Limits
	udpMgr *UDPManager
}

func newSSHandler(lc ListenerConfig, out *Outbound, g *Guard, lim Limits, udpMgr *UDPManager) *ssHandler {
	return &ssHandler{
		key:    ssMasterKey(lc.Password, ssMethods[lc.Method]),
		replay: newReplayFilter(65536),
		out:    out,
		guard:  g,
		lim:    lim,
		udpMgr: udpMgr,
	}
}

func (h *ssHandler) handle(ctx context.Context, raw net.Conn) {
	ip := addrOf(raw)
	hsTimeout := h.lim.HandshakeTimeout.Duration
	if hsTimeout <= 0 {
		hsTimeout = 10 * time.Second
	}
	_ = raw.SetDeadline(time.Now().Add(hsTimeout))
	sc := newSSConn(raw, h.key, h.replay)
	defer sc.Close()
	host, port, err := readAddr(sc)
	if err != nil {
		if errors.Is(err, errSSAuth) || errors.Is(err, errBadAddr) {
			// 认证失败时立即归还读写缓冲池，仅在短时窗口（<=2s）内有界吸收最多 64KB 数据，杜绝探测连接长占缓冲与槽位
			sc.releaseBuffers()
			if h.guard != nil {
				h.guard.Fail(ip)
			}
			drainTimeout := 2 * time.Second
			if idle := h.lim.IdleTimeout.Duration; idle > 0 && idle < drainTimeout {
				drainTimeout = idle
			}
			_ = raw.SetDeadline(time.Time{})
			_ = raw.SetReadDeadline(time.Now().Add(drainTimeout))
			_, _ = io.Copy(io.Discard, io.LimitReader(raw, ssAuthFailDrainLimit))
		}
		return
	}
	if h.guard != nil {
		h.guard.AuthSuccess(ip)
	}
	dctx, cancel := context.WithTimeout(ctx, hsTimeout)
	up, err := h.out.Dial(dctx, host, port)
	cancel()
	if err != nil {
		return
	}
	_ = raw.SetDeadline(time.Time{})
	relay(sc, up, h.lim.IdleTimeout.Duration)
}

func (h *ssHandler) handleUDPPacket(ctx context.Context, ln *net.UDPConn, pkt *ssUDPPacket) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("panic in ss udp handler", "panic", r)
		}
		if pkt.buf != nil {
			udpBufPool.Put(pkt.buf)
			pkt.buf = nil
		}
		ssUDPPacketPool.Put(pkt)
	}()

	if ctx.Err() != nil || pkt.buf == nil {
		return
	}

	keyLen := len(h.key)
	buf := (*pkt.buf)[:pkt.n]
	if len(buf) <= keyLen+ssTag {
		return
	}

	clientIP := netIPToAddr(pkt.clientAddr.IP)
	salt := buf[:keyLen]
	if h.replay != nil && h.replay.contains(salt) {
		return // 重放攻击防范（解密前只读预检，防止伪造包刷爆驱逐合法盐值）
	}

	aead := newGCM(h.key, salt)
	var nonce [12]byte
	// 严格使用 buf[keyLen:keyLen] (即 ciphertext[:0]) 原地解密，避免与前置 salt 产生非对齐内存重叠导致 Go cipher.AEAD panic
	plain, err := aead.Open(buf[keyLen:keyLen], nonce[:], buf[keyLen:], nil)
	if err != nil {
		if h.guard != nil {
			h.guard.Fail(clientIP)
		}
		return
	}
	if h.replay != nil && !h.replay.addIfAbsent(salt) {
		return // AEAD 校验通过后原子记录盐值，拦截并发重放
	}
	if h.guard != nil {
		h.guard.AuthSuccess(clientIP)
	}

	tHost, tPort, offset, err := parseAddrBytes(plain)
	if err != nil {
		return
	}
	payload := make([]byte, len(plain[offset:]))
	copy(payload, plain[offset:])
	cAddr := pkt.clientAddr

	clientKey := fmt.Sprintf("ss:%s", cAddr.String())
	_ = h.udpMgr.SendPacket(clientKey, tHost, tPort, payload, func(respHost string, respPort int, respPayload []byte) error {
		respAddrHeader, err := writeAddr(nil, respHost, respPort)
		if err != nil {
			return err
		}
		respPlain := append(respAddrHeader, respPayload...)

		respSalt := make([]byte, keyLen)
		if _, err := rand.Read(respSalt); err != nil {
			return err
		}
		respAead := newGCM(h.key, respSalt)
		var respNonce [12]byte

		ciphertext := respAead.Seal(respSalt, respNonce[:], respPlain, nil)
		_, err = ln.WriteToUDP(ciphertext, &cAddr)
		return err
	})
}

// ServeUDP 开启 Shadowsocks 原生 AEAD UDP 服务监听（有界多协程并行加解密与转发）
// 数据包结构: [Salt (key_len bytes)] [Encrypted Payload (SOCKS5 Addr + Data)]
func (h *ssHandler) ServeUDP(ctx context.Context, ln *net.UDPConn) {
	_ = ln.SetReadBuffer(ssUDPSocketBufBytes)
	_ = ln.SetWriteBuffer(ssUDPSocketBufBytes)

	workers := max(2, min(runtime.GOMAXPROCS(0)*2, 16))
	jobs := make(chan *ssUDPPacket, ssUDPQueueSize)

	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for pkt := range jobs {
				h.handleUDPPacket(ctx, ln, pkt)
			}
		}()
	}

	stopWatch := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.SetReadDeadline(time.Now())
		case <-stopWatch:
		}
	}()

	defer func() {
		close(stopWatch)
		close(jobs)
		wg.Wait()
	}()

	keyLen := len(h.key)
	var backoff time.Duration

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		bp := udpBufPool.Get().(*[]byte)
		n, clientAddr, err := ln.ReadFromUDP(*bp)
		if err != nil {
			udpBufPool.Put(bp)
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if backoff == 0 {
				backoff = 5 * time.Millisecond
			} else if backoff *= 2; backoff > 200*time.Millisecond {
				backoff = 200 * time.Millisecond
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			continue
		}
		backoff = 0

		if n <= keyLen+ssTag {
			udpBufPool.Put(bp)
			continue
		}

		clientIP := netIPToAddr(clientAddr.IP)
		if ssIsBanned(h.guard, clientIP) {
			udpBufPool.Put(bp)
			continue
		}

		pkt := ssUDPPacketPool.Get().(*ssUDPPacket)
		pkt.buf = bp
		pkt.n = n
		pkt.clientAddr = *clientAddr

		select {
		case jobs <- pkt:
		default:
			// 队列满时优雅丢包并回收缓冲，避免阻塞 ReadFromUDP
			pkt.buf = nil
			udpBufPool.Put(bp)
			ssUDPPacketPool.Put(pkt)
		}
	}
}
