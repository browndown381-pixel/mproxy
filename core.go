package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ---------- 统计监控 ----------

type Stats struct {
	Active, Total, AuthFail, Banned, Rejected atomic.Int64
	BytesUp, BytesDown                        atomic.Int64
	UDPSessions                               atomic.Int64
}

var stats Stats

// ---------- 连接守卫：并发控制、限流与防主动探测封禁（含已认证白名单与可信 CDN 保护） ----------

var coreCloudflarePrefixes = func() []netip.Prefix {
	cidrs := []string{
		// Official Cloudflare IPv4 ranges
		"173.245.48.0/20",
		"103.21.244.0/22",
		"103.22.200.0/22",
		"103.31.4.0/22",
		"141.101.64.0/18",
		"108.162.192.0/18",
		"190.93.240.0/20",
		"188.114.96.0/20",
		"197.234.240.0/22",
		"198.41.128.0/17",
		"162.158.0.0/15",
		"104.16.0.0/13",
		"104.24.0.0/14",
		"172.64.0.0/13",
		"131.0.72.0/22",
		// Official Cloudflare IPv6 ranges
		"2400:cb00::/32",
		"2606:4700::/32",
		"2803:f800::/32",
		"2405:b500::/32",
		"2405:8100::/32",
		"2a06:98c0::/29",
		"2c0f:f248::/32",
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, s := range cidrs {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func isCloudflareIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	for _, p := range coreCloudflarePrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func isTrustedProxyPeer(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate() || isCloudflareIP(ip)
}

type failRec struct {
	count int
	until time.Time
	last  time.Time
}

type Guard struct {
	lim     Limits
	sem     chan struct{}
	mu      sync.Mutex
	conns   map[netip.Addr]int
	fails   map[netip.Addr]*failRec
	trusted map[netip.Addr]time.Time
	stop    chan struct{}
}

func NewGuard(l Limits) *Guard {
	g := &Guard{
		lim:     l,
		sem:     make(chan struct{}, l.MaxConns),
		conns:   make(map[netip.Addr]int),
		fails:   make(map[netip.Addr]*failRec),
		trusted: make(map[netip.Addr]time.Time),
		stop:    make(chan struct{}),
	}
	// 定期清理过期封禁记录与信任白名单
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-g.stop:
				return
			case <-ticker.C:
				g.mu.Lock()
				now := time.Now()
				for ip, f := range g.fails {
					if now.After(f.until) && now.Sub(f.last) > 15*time.Minute {
						delete(g.fails, ip)
					}
				}
				for ip, until := range g.trusted {
					if now.After(until) {
						delete(g.trusted, ip)
					}
				}
				g.mu.Unlock()
			}
		}
	}()
	return g
}

func (g *Guard) Close() {
	select {
	case <-g.stop:
	default:
		close(g.stop)
	}
}

func addrOf(c net.Conn) netip.Addr {
	if c == nil || c.RemoteAddr() == nil {
		return netip.Addr{}
	}
	if ta, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		return ta.AddrPort().Addr().Unmap()
	}
	if ua, ok := c.RemoteAddr().(*net.UDPAddr); ok {
		return netIPToAddr(ua.IP)
	}
	return netip.Addr{}
}

// Acquire 检查全局并发上限、单 IP 限制及黑名单状态
func (g *Guard) Acquire(ip netip.Addr) bool {
	if ip.IsValid() {
		ip = ip.Unmap()
	}
	proxyPeer := isTrustedProxyPeer(ip)

	g.mu.Lock()
	now := time.Now()
	until, isTrusted := g.trusted[ip]
	isTrusted = isTrusted && now.Before(until)
	if !isTrusted && !proxyPeer {
		if f := g.fails[ip]; f != nil && now.Before(f.until) {
			g.mu.Unlock()
			stats.Banned.Add(1)
			return false
		}
	}
	maxPerIP := g.lim.MaxConnsPerIP
	if isTrusted && maxPerIP < 2048 {
		maxPerIP = 2048
	}
	if proxyPeer {
		maxPerIP = max(maxPerIP, min(g.lim.MaxConns, 4096))
	}
	if g.conns[ip] >= maxPerIP {
		g.mu.Unlock()
		stats.Rejected.Add(1)
		return false
	}
	select {
	case g.sem <- struct{}{}:
	default:
		g.mu.Unlock()
		stats.Rejected.Add(1)
		return false
	}
	g.conns[ip]++
	g.mu.Unlock()
	return true
}

func (g *Guard) Release(ip netip.Addr) {
	if ip.IsValid() {
		ip = ip.Unmap()
	}
	g.mu.Lock()
	if g.conns[ip]--; g.conns[ip] <= 0 {
		delete(g.conns, ip)
	}
	g.mu.Unlock()
	<-g.sem
}

// AuthSuccess 标记某客户端 IP 已成功通过代理认证，2 小时内免于误封并清除历史失败记录
func (g *Guard) AuthSuccess(ip netip.Addr) {
	if !ip.IsValid() {
		return
	}
	ip = ip.Unmap()
	if ip.IsLoopback() {
		return
	}
	g.mu.Lock()
	g.trusted[ip] = time.Now().Add(2 * time.Hour)
	delete(g.fails, ip)
	g.mu.Unlock()
}

// Fail 记录一次明确的认证口令错误，达到阈值后自动拉黑（已认证用户与可信反向代理/CDN IP 免疫误封）
func (g *Guard) Fail(ip netip.Addr) {
	stats.AuthFail.Add(1)
	if !ip.IsValid() {
		return
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || isTrustedProxyPeer(ip) {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	if until, ok := g.trusted[ip]; ok && now.Before(until) {
		return
	}
	f := g.fails[ip]
	if f == nil {
		f = &failRec{}
		g.fails[ip] = f
	}
	f.last = now
	f.count++
	if f.count >= g.lim.BanAfterFailures {
		banDur := g.lim.BanDuration.Duration
		if f.count > g.lim.BanAfterFailures {
			mult := f.count - g.lim.BanAfterFailures + 1
			if mult > 6 {
				mult = 6
			}
			banDur = banDur * time.Duration(mult)
		}
		f.until = now.Add(banDur)
		slog.Warn("probing/auth ban applied", "ip", ip, "duration", banDur)
	}
}

// ---------- 智能出站拨号（IPv6 路由自检 + Stale-While-Revalidate DNS 缓存 + SSRF 防护） ----------

const (
	maxDNSCacheEntries = 4096
	dnsCacheTTL        = 2 * time.Minute
	dnsCacheSWRWindow  = 2 * time.Minute
	dnsLookupTimeout   = 4 * time.Second
)

type dnsEntry struct {
	ips        []net.IP
	expiresAt  time.Time
	refreshing bool
}

type dnsFlightCall struct {
	done chan struct{}
	ips  []net.IP
	err  error
}

type Outbound struct {
	d            net.Dialer
	blockPrivate bool
	bind         string
	hasIPv6      bool
	dnsMu        sync.RWMutex
	dnsCache     map[string]dnsEntry
	flightMu     sync.Mutex
	inFlight     map[string]*dnsFlightCall
	lookupIP     func(ctx context.Context, network, host string) ([]net.IP, error)
}

func (o *Outbound) InvalidateDNS(host string) {
	if host == "" {
		return
	}
	o.dnsMu.Lock()
	delete(o.dnsCache, host)
	o.dnsMu.Unlock()
}

func NewOutbound(c OutboundConfig) (*Outbound, error) {
	o := &Outbound{
		blockPrivate: c.BlockPrivate,
		bind:         c.Bind,
		dnsCache:     make(map[string]dnsEntry),
		inFlight:     make(map[string]*dnsFlightCall),
	}
	o.d = net.Dialer{
		Timeout:       c.DialTimeout.Duration,
		KeepAlive:     30 * time.Second,
		FallbackDelay: 250 * time.Millisecond,
	}
	if c.Bind != "" {
		ip, err := netip.ParseAddr(c.Bind)
		if err != nil {
			return nil, fmt.Errorf("outbound.bind: %w", err)
		}
		o.d.LocalAddr = &net.TCPAddr{IP: ip.AsSlice()}
		o.hasIPv6 = ip.Is6()
	} else if probe6, err := net.DialUDP("udp6", nil, &net.UDPAddr{IP: net.ParseIP("2001:4860:4860::8888"), Port: 53}); err == nil {
		// 零流量内核路由表探测：仅当本机真正具备公网全局 IPv6 路由时才启用 AAAA 解析，彻底消灭 AWS EC2 单栈主机 7s IPv6 黑洞卡顿
		localIP := probe6.LocalAddr().(*net.UDPAddr).IP
		_ = probe6.Close()
		if localIP != nil && !localIP.IsLoopback() && !localIP.IsLinkLocalUnicast() && !localIP.IsUnspecified() {
			o.hasIPv6 = true
		}
	}

	if c.BlockPrivate {
		// connect 前深度校验目标地址，杜绝 DNS Rebinding / SSRF
		o.d.Control = func(_, address string, _ syscall.RawConn) error {
			h, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip, err := netip.ParseAddr(h)
			if err != nil {
				return err
			}
			ip = ip.Unmap()
			if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
				ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
				return errors.New("destination blocked by ssrf policy")
			}
			return nil
		}
	}
	return o, nil
}

func isBlockedIP(ip net.IP) bool {
	if nip, err := netip.ParseAddr(ip.String()); err == nil {
		nip = nip.Unmap()
		return nip.IsLoopback() || nip.IsPrivate() || nip.IsLinkLocalUnicast() ||
			nip.IsLinkLocalMulticast() || nip.IsMulticast() || nip.IsUnspecified() ||
			nip.IsInterfaceLocalMulticast()
	}
	return true
}

func (o *Outbound) lookupAndCache(ctx context.Context, host string) ([]net.IP, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	o.flightMu.Lock()
	if o.inFlight == nil {
		o.inFlight = make(map[string]*dnsFlightCall)
	}
	call, running := o.inFlight[host]
	if !running {
		call = &dnsFlightCall{done: make(chan struct{})}
		o.inFlight[host] = call
		go func(c *dnsFlightCall, h string) {
			defer func() {
				o.flightMu.Lock()
				if o.inFlight[h] == c {
					delete(o.inFlight, h)
				}
				o.flightMu.Unlock()
				close(c.done)
			}()
			lookupCtx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
			defer cancel()
			c.ips, c.err = o.doLookupAndCache(lookupCtx, h)
		}(call, host)
	}
	o.flightMu.Unlock()

	select {
	case <-call.done:
		return call.ips, call.err
	default:
	}
	select {
	case <-call.done:
		return call.ips, call.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (o *Outbound) doLookupAndCache(ctx context.Context, host string) ([]net.IP, error) {
	netProto := "ip4"
	if o.hasIPv6 {
		netProto = "ip"
	}
	lookupFn := o.lookupIP
	if lookupFn == nil {
		lookupFn = net.DefaultResolver.LookupIP
	}
	ips, err := lookupFn(ctx, netProto, host)
	if err != nil {
		o.dnsMu.Lock()
		if cur, exists := o.dnsCache[host]; exists {
			cur.refreshing = false
			o.dnsCache[host] = cur
		}
		o.dnsMu.Unlock()
		return nil, err
	}

	var v4, v6 []net.IP
	for _, ip := range ips {
		if o.blockPrivate && isBlockedIP(ip) {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			v4 = append(v4, ip4)
		} else if o.hasIPv6 {
			v6 = append(v6, ip)
		}
	}
	valid := append(v4, v6...)
	if len(valid) == 0 {
		o.dnsMu.Lock()
		if cur, exists := o.dnsCache[host]; exists {
			cur.refreshing = false
			o.dnsCache[host] = cur
		}
		o.dnsMu.Unlock()
		return nil, errors.New("no routable destination ip available")
	}

	now := time.Now()
	o.dnsMu.Lock()
	if o.dnsCache == nil {
		o.dnsCache = make(map[string]dnsEntry)
	}
	o.evictDNSCacheLocked(now, host)
	o.dnsCache[host] = dnsEntry{
		ips:        valid,
		expiresAt:  now.Add(dnsCacheTTL),
		refreshing: false,
	}
	o.dnsMu.Unlock()
	return valid, nil
}

func (o *Outbound) promoteCachedIP(host string, winner net.IP) {
	if host == "" || winner == nil {
		return
	}
	o.dnsMu.Lock()
	defer o.dnsMu.Unlock()
	cur, ok := o.dnsCache[host]
	if !ok || len(cur.ips) <= 1 || cur.ips[0].Equal(winner) {
		return
	}
	idx := -1
	for j := 1; j < len(cur.ips); j++ {
		if cur.ips[j].Equal(winner) {
			idx = j
			break
		}
	}
	if idx < 0 {
		return
	}
	promoted := make([]net.IP, len(cur.ips))
	promoted[0] = cur.ips[idx]
	copy(promoted[1:idx+1], cur.ips[:idx])
	copy(promoted[idx+1:], cur.ips[idx+1:])
	cur.ips = promoted
	o.dnsCache[host] = cur
}

func (o *Outbound) evictDNSCacheLocked(now time.Time, incomingHost string) {
	if _, exists := o.dnsCache[incomingHost]; exists && len(o.dnsCache) <= maxDNSCacheEntries {
		return
	}
	if len(o.dnsCache) < maxDNSCacheEntries {
		return
	}
	for k, v := range o.dnsCache {
		if now.After(v.expiresAt) {
			delete(o.dnsCache, k)
		}
	}
	for k := range o.dnsCache {
		if len(o.dnsCache) < maxDNSCacheEntries {
			break
		}
		if k == incomingHost {
			continue
		}
		delete(o.dnsCache, k)
	}
}

func (o *Outbound) ResolveTarget(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if o.blockPrivate && isBlockedIP(ip) {
			return nil, errors.New("destination blocked by ssrf policy")
		}
		if ip4 := ip.To4(); ip4 != nil {
			return []net.IP{ip4}, nil
		}
		return []net.IP{ip}, nil
	}

	now := time.Now()
	o.dnsMu.RLock()
	e, ok := o.dnsCache[host]
	o.dnsMu.RUnlock()
	if ok {
		if now.Before(e.expiresAt) {
			return e.ips, nil
		}
		// Stale-While-Revalidate: 过期 2 分钟内零等待返回缓存 IP，后台异步刷新
		if now.Sub(e.expiresAt) < dnsCacheSWRWindow {
			o.dnsMu.Lock()
			cur, stillOK := o.dnsCache[host]
			needRefresh := stillOK && !cur.refreshing && now.After(cur.expiresAt)
			if needRefresh {
				cur.refreshing = true
				o.dnsCache[host] = cur
			}
			o.dnsMu.Unlock()
			if needRefresh {
				go func(h string) {
					rctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
					defer cancel()
					_, _ = o.lookupAndCache(rctx, h)
				}(host)
			}
			return e.ips, nil
		}
	}

	return o.lookupAndCache(ctx, host)
}

func (o *Outbound) Dial(ctx context.Context, host string, port int) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rctx, rcancel := context.WithTimeout(ctx, 3*time.Second)
	ips, err := o.ResolveTarget(rctx, host)
	rcancel()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		network := "tcp4"
		if o.hasIPv6 {
			network = "tcp"
		}
		c, dialErr := o.d.DialContext(ctx, network, hostPort(host, port))
		if dialErr == nil {
			enableTCPNoDelay(c)
		}
		return c, dialErr
	}

	var lastErr error
	for i, ip := range ips {
		attemptCtx := ctx
		var cancel context.CancelFunc
		// 多候选 IP 时对前序节点设置 2s 快速故障切换，避免单个黑洞 IP 拖慢首屏
		if i < len(ips)-1 {
			attemptCtx, cancel = context.WithTimeout(ctx, 2*time.Second)
		}
		c, err := o.d.DialContext(attemptCtx, "tcp", hostPort(ip.String(), port))
		if cancel != nil {
			cancel()
		}
		if err == nil {
			if i > 0 && net.ParseIP(host) == nil {
				o.promoteCachedIP(host, ip)
			}
			enableTCPNoDelay(c)
			return c, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	if lastErr != nil && ctx.Err() == nil && net.ParseIP(host) == nil {
		o.InvalidateDNS(host)
	}
	return nil, lastErr
}

// ---------- 高性能双向转发管道与缓冲池 ----------

var brPool = sync.Pool{
	New: func() any {
		return bufio.NewReaderSize(nil, 8192)
	},
}

func acquireReader(r io.Reader) *bufio.Reader {
	br := brPool.Get().(*bufio.Reader)
	br.Reset(r)
	return br
}

func releaseReader(br *bufio.Reader) {
	if br != nil {
		br.Reset(nil)
		brPool.Put(br)
	}
}

var bufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32<<10) // 32KB 优化单流吞吐与 cache line
		return &b
	},
}

type closeWriter interface {
	CloseWrite() error
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

// bufConn 缓冲连接，支持未读缓冲与直接透传
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func (c *bufConn) CloseWrite() error {
	closeWrite(c.Conn)
	return nil
}

type lastActiveProvider interface {
	LastActiveNano() int64
}

func connLastActive(c net.Conn) int64 {
	for depth := 0; c != nil && depth < 8; depth++ {
		if p, ok := c.(lastActiveProvider); ok {
			return p.LastActiveNano()
		}
		switch v := c.(type) {
		case *bufConn:
			c = v.Conn
		case *tls.Conn:
			c = v.NetConn()
		case *ssConn:
			c = v.Conn
		default:
			return 0
		}
	}
	return 0
}

// enableTCPNoDelay 穿透外层协议包装，为底层 TCP 套接字开启 TCP_NODELAY 降低首包交互延迟
func enableTCPNoDelay(c net.Conn) {
	for c != nil {
		switch v := c.(type) {
		case *net.TCPConn:
			_ = v.SetNoDelay(true)
			return
		case *tls.Conn:
			c = v.NetConn()
		case *bufConn:
			c = v.Conn
		case *wsConn:
			c = v.Conn
		case *ssConn:
			c = v.Conn
		default:
			return
		}
	}
}

// relay 在 a 与 b 两个连接之间安全、高性能双向转发
// 严格等待双侧读写协程完全退出后才返回，确保外层 defer releaseReader(br) 绝不发生并发数据竞争
func relay(a, b net.Conn, idle time.Duration) {
	defer a.Close()
	defer b.Close()

	enableTCPNoDelay(a)
	enableTCPNoDelay(b)
	_ = a.SetWriteDeadline(time.Time{})
	_ = b.SetWriteDeadline(time.Time{})

	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	var halfClosed atomic.Bool
	var halfCloseNano atomic.Int64
	var aborted atomic.Bool

	poll := idle
	if poll > 15*time.Second {
		poll = 15 * time.Second
	}
	if poll <= 0 {
		poll = 30 * time.Second
	}

	closeGrace := 20 * time.Second
	if idle > 0 && idle < closeGrace {
		closeGrace = idle
	}

	effectiveLatest := func() int64 {
		return max(lastActive.Load(), connLastActive(a), connLastActive(b))
	}

	done := make(chan error, 2)

	cp := func(dst, src net.Conn, ctr *atomic.Int64) {
		bp := bufPool.Get().(*[]byte)
		defer bufPool.Put(bp)
		buf := *bp

		var (
			err            error
			readDeadline   time.Time
			readHalfClosed bool
			writeDeadline  time.Time
			writeArmed     bool
		)
		clearWriteDeadline := func() {
			if writeArmed && !aborted.Load() {
				_ = dst.SetWriteDeadline(time.Time{})
			}
			writeArmed = false
			writeDeadline = time.Time{}
		}

		for {
			if aborted.Load() {
				err = net.ErrClosed
				break
			}
			wait := poll
			now := time.Now()
			hc := halfClosed.Load()
			if hc {
				ref := max(effectiveLatest(), halfCloseNano.Load())
				rem := closeGrace - now.Sub(time.Unix(0, ref))
				if rem <= 0 {
					rem = time.Millisecond
				}
				if rem < wait {
					wait = rem
				}
			} else if idle > 0 {
				rem := idle - now.Sub(time.Unix(0, effectiveLatest()))
				if rem <= 0 {
					rem = time.Millisecond
				}
				if rem < wait {
					wait = rem
				}
			}

			if readDeadline.IsZero() || (hc && !readHalfClosed) || readDeadline.Sub(now) <= wait/2 {
				newReadDeadline := now.Add(wait)
				if writeArmed && writeDeadline.Before(newReadDeadline) {
					clearWriteDeadline()
				}
				if !aborted.Load() {
					readDeadline = newReadDeadline
					readHalfClosed = hc
					_ = src.SetReadDeadline(readDeadline)
				}
			}

			n, rerr := src.Read(buf)
			if n > 0 {
				writeNow := time.Now()
				lastActive.Store(writeNow.UnixNano())
				if idle > 0 && !aborted.Load() && (!writeArmed || writeDeadline.Sub(writeNow) <= idle/2 || writeDeadline.Before(readDeadline)) {
					writeDeadline = writeNow.Add(idle)
					writeArmed = true
					_ = dst.SetWriteDeadline(writeDeadline)
				}
				nw, werr := dst.Write(buf[:n])
				if nw > 0 {
					lastActive.Store(time.Now().UnixNano())
					ctr.Add(int64(nw))
				}
				if werr != nil {
					err = werr
					break
				}
				if nw != n {
					err = io.ErrShortWrite
					break
				}
			}
			if rerr != nil {
				if aborted.Load() {
					err = rerr
					break
				}
				if errors.Is(rerr, io.EOF) {
					halfCloseNano.CompareAndSwap(0, time.Now().UnixNano())
					halfClosed.Store(true)
					break
				}
				var ne net.Error
				if errors.As(rerr, &ne) && ne.Timeout() {
					readDeadline = time.Time{}
					clearWriteDeadline()
					latest := effectiveLatest()
					if halfClosed.Load() {
						ref := max(latest, halfCloseNano.Load())
						if time.Since(time.Unix(0, ref)) < closeGrace {
							continue
						}
						rerr = nil
						break
					}
					if idle <= 0 || time.Since(time.Unix(0, latest)) < idle {
						continue
					}
				}
				err = rerr
				break
			}
		}
		if err == nil {
			if !aborted.Load() {
				_ = dst.SetWriteDeadline(time.Now().Add(closeGrace))
			}
			closeWrite(dst)
		}
		done <- err
	}

	go cp(b, a, &stats.BytesUp)
	go cp(a, b, &stats.BytesDown)

	if err := <-done; err != nil {
		// 任一侧异常中断时立即唤醒并终止另一侧阻塞的读写，等待双协程全部安全退出后再释放调用栈资源
		aborted.Store(true)
		_ = a.SetDeadline(time.Now())
		_ = b.SetDeadline(time.Now())
		_ = a.Close()
		_ = b.Close()
	}
	<-done
}

// ---------- 通用 Listener 服务循环 ----------

type Handler func(ctx context.Context, c net.Conn)

type Server struct {
	name  string
	ln    net.Listener
	guard *Guard
	h     Handler
	wg    *sync.WaitGroup
}

func (s *Server) Serve(ctx context.Context) {
	var delay time.Duration
	for {
		c, err := s.ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if delay == 0 {
				delay = 5 * time.Millisecond
			} else if delay *= 2; delay > time.Second {
				delay = time.Second
			}
			slog.Warn("accept error", "listener", s.name, "err", err, "retry_in", delay)
			time.Sleep(delay)
			continue
		}
		delay = 0
		ip := addrOf(c)
		if !s.guard.Acquire(ip) {
			_ = c.Close()
			continue
		}
		stats.Active.Add(1)
		stats.Total.Add(1)
		s.wg.Add(1)
		go func() {
			defer func() {
				if r := recover(); r != nil {
					slog.Error("panic in handler", "listener", s.name, "panic", r)
				}
				_ = c.Close()
				stats.Active.Add(-1)
				s.guard.Release(ip)
				s.wg.Done()
			}()
			s.h(ctx, c)
		}()
	}
}
