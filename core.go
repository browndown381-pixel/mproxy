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
	"strings"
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
	if l.MaxConns < 0 {
		l.MaxConns = 0
	}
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

// ---------- 智能出站拨号（多源并发快速 DNS + RFC 8305 Happy Eyeballs v2 + SWR 缓存 + SSRF 防护） ----------

var bootDefaultResolver = net.DefaultResolver

const (
	maxDNSCacheEntries       = 4096
	dnsCacheTTL              = 10 * time.Minute
	dnsCacheSWRWindow        = 30 * time.Minute
	dnsExternalHedgeDelay    = 35 * time.Millisecond
	dnsLookupTimeout         = 4 * time.Second
	defaultHappyEyeballsWait = 150 * time.Millisecond
	maxHappyEyeballsIPs      = 4
)

func clampFallbackIdleTimeout(idle time.Duration) time.Duration {
	if idle <= 0 || idle > 30*time.Second {
		return 30 * time.Second
	}
	return idle
}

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
	d                   net.Dialer
	blockPrivate        bool
	bind                string
	bindIP              net.IP
	hasIPv4             bool
	hasIPv6             bool
	dnsServers          []string
	dnsResolvers        []*net.Resolver
	initExtResolver0    *net.Resolver
	sysResolver         *net.Resolver
	customDNSConfigured bool
	happyDelay          time.Duration
	blockQUICOnTCP      bool
	dnsMu               sync.RWMutex
	dnsCache            map[string]dnsEntry
	flightMu            sync.Mutex
	inFlight            map[string]*dnsFlightCall
	lookupIP            func(ctx context.Context, network, host string) ([]net.IP, error)
}

func (o *Outbound) BlockQUICOnTCP() bool {
	if o == nil {
		return true
	}
	return o.blockQUICOnTCP
}

func (o *Outbound) InvalidateDNS(host string) {
	if host == "" {
		return
	}
	o.dnsMu.Lock()
	delete(o.dnsCache, host)
	o.dnsMu.Unlock()
}

func normalizeDNSServers(raw []string) ([]string, bool) {
	var out []string
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(s); err == nil {
			out = append(out, s)
			continue
		}
		bare := strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
		out = append(out, net.JoinHostPort(bare, "53"))
	}
	if len(out) > 0 {
		return out, true
	}
	return []string{"1.1.1.1:53", "8.8.8.8:53"}, false
}

func udpDialTo(serverAddr string, localIP net.IP) func(ctx context.Context, network, address string) (net.Conn, error) {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		d := net.Dialer{Resolver: bootDefaultResolver}
		if localIP != nil {
			if host, _, err := net.SplitHostPort(serverAddr); err == nil {
				if srvIP := net.ParseIP(host); srvIP != nil && (srvIP.To4() != nil) == (localIP.To4() != nil) {
					if strings.HasPrefix(network, "tcp") {
						d.LocalAddr = &net.TCPAddr{IP: localIP}
					} else {
						d.LocalAddr = &net.UDPAddr{IP: localIP}
					}
				}
			}
		}
		if strings.HasPrefix(network, "tcp") {
			return d.DialContext(ctx, network, serverAddr)
		}
		return d.DialContext(ctx, "udp", serverAddr)
	}
}

func NewOutbound(c OutboundConfig) (*Outbound, error) {
	dnsServers, customDNS := normalizeDNSServers(c.DNSServers)
	happyDelay := c.HappyEyeballsDelay.Duration
	if happyDelay <= 0 {
		happyDelay = defaultHappyEyeballsWait
	}
	o := &Outbound{
		blockPrivate:        c.BlockPrivate,
		bind:                c.Bind,
		hasIPv4:             true,
		dnsServers:          dnsServers,
		sysResolver:         net.DefaultResolver,
		customDNSConfigured: customDNS,
		happyDelay:          happyDelay,
		blockQUICOnTCP:      c.IsBlockQUICOnTCP(),
		dnsCache:            make(map[string]dnsEntry),
		inFlight:            make(map[string]*dnsFlightCall),
	}
	o.d = net.Dialer{
		Timeout:       c.DialTimeout.Duration,
		KeepAlive:     30 * time.Second,
		FallbackDelay: happyDelay,
		Resolver:      bootDefaultResolver,
	}
	if c.Bind != "" {
		ip, err := netip.ParseAddr(c.Bind)
		if err != nil {
			return nil, fmt.Errorf("outbound.bind: %w", err)
		}
		ip = ip.Unmap()
		o.bindIP = ip.AsSlice()
		o.d.LocalAddr = &net.TCPAddr{IP: o.bindIP}
		o.hasIPv4 = ip.Is4()
		o.hasIPv6 = ip.Is6()
	} else if probe6, err := net.DialUDP("udp6", nil, &net.UDPAddr{IP: net.ParseIP("2001:4860:4860::8888"), Port: 53}); err == nil {
		// 零流量内核路由表探测：仅当本机真正具备公网全局 IPv6 路由时才启用 AAAA 解析，彻底消灭 AWS EC2 单栈主机 7s IPv6 黑洞卡顿
		localIP := probe6.LocalAddr().(*net.UDPAddr).IP
		_ = probe6.Close()
		if localIP != nil && !localIP.IsLoopback() && !localIP.IsLinkLocalUnicast() && !localIP.IsUnspecified() {
			o.hasIPv6 = true
		}
	}

	o.dnsResolvers = make([]*net.Resolver, 0, len(dnsServers))
	for _, srv := range dnsServers {
		srvAddr := srv
		o.dnsResolvers = append(o.dnsResolvers, &net.Resolver{
			PreferGo: true,
			Dial:     udpDialTo(srvAddr, o.bindIP),
		})
	}
	if !customDNS && len(o.dnsResolvers) > 0 {
		o.initExtResolver0 = o.dnsResolvers[0]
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
			if isNonPublicAddr(ip) {
				return errSSRFBlocked
			}
			return nil
		}
	}
	return o, nil
}

var errSSRFBlocked = errors.New("destination blocked by ssrf policy")

var nonPublicPrefixes = func() []netip.Prefix {
	cidrs := []string{
		"0.0.0.0/8",       // RFC 1122 "this" network
		"100.64.0.0/10",   // RFC 6598 CGNAT / Alibaba IMDS (100.100.100.200) / Tailscale
		"192.0.0.0/24",    // RFC 6890 IETF protocol assignments
		"192.0.2.0/24",    // RFC 5737 TEST-NET-1
		"198.18.0.0/15",   // RFC 2544 benchmarking / Fake-IP
		"198.51.100.0/24", // RFC 5737 TEST-NET-2
		"203.0.113.0/24",  // RFC 5737 TEST-NET-3
		"240.0.0.0/4",     // RFC 1112 reserved / broadcast
		"64:ff9b::/96",    // RFC 6052 well-known NAT64
		"64:ff9b:1::/48",  // RFC 8215 local-use NAT64
		"2001::/32",       // RFC 4380 Teredo tunneling
		"2002::/16",       // RFC 3056 6to4 transition
		"::/96",           // RFC 4291 deprecated IPv4-compatible IPv6
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, s := range cidrs {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func isNonPublicAddr(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return true
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() ||
		ip.IsPrivate() ||
		ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() ||
		ip.IsInterfaceLocalMulticast() {
		return true
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func isBlockedIP(ip net.IP) bool {
	if len(ip) == 0 {
		return true
	}
	if nip, ok := netip.AddrFromSlice(ip); ok {
		return isNonPublicAddr(nip)
	}
	if nip, err := netip.ParseAddr(ip.String()); err == nil {
		return isNonPublicAddr(nip)
	}
	return true
}

func (o *Outbound) filterRoutableIPs(ips []net.IP) []net.IP {
	var v4, v6 []net.IP
	for _, ip := range ips {
		if o.blockPrivate && isBlockedIP(ip) {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			if o.hasIPv4 {
				v4 = append(v4, ip4)
			}
		} else if o.hasIPv6 {
			v6 = append(v6, ip)
		}
	}
	return append(v4, v6...)
}

func (o *Outbound) clearDNSRefreshing(host string) {
	o.dnsMu.Lock()
	if cur, exists := o.dnsCache[host]; exists {
		cur.refreshing = false
		o.dnsCache[host] = cur
	}
	o.dnsMu.Unlock()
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

func (o *Outbound) lookupSingleProto(ctx context.Context, lookupFn func(context.Context, string, string) ([]net.IP, error), netProto, host string) ([]net.IP, error) {
	ips, err := lookupFn(ctx, netProto, host)
	if err != nil {
		return nil, err
	}
	valid := o.filterRoutableIPs(ips)
	if len(valid) == 0 {
		return nil, errors.New("no routable destination ip available")
	}
	return valid, nil
}

func isDefinitiveDNSMiss(err error) bool {
	if err == nil {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return dnsErr.IsNotFound && !dnsErr.IsTimeout && !dnsErr.IsTemporary
	}
	return false
}

// fqdnForExternalDNS 为外部公共/自定义 DNS 解析器将多级域名规范化为带尾部点号的根域名 (FQDN)，
// 避免 Linux /etc/resolv.conf 的 search 搜索域或高 ndots 在查询外部 DNS 时引发多余往返及内网后缀泄漏。
func fqdnForExternalDNS(host string) string {
	if host == "" || strings.HasSuffix(host, ".") || !strings.Contains(host, ".") || len(host) > 253 {
		return host
	}
	if net.ParseIP(host) != nil {
		return host
	}
	return host + "."
}

func (o *Outbound) hasUnmockedDefaultExternalDNS() bool {
	if len(o.dnsServers) != 2 || o.dnsServers[0] != "1.1.1.1:53" || o.dnsServers[1] != "8.8.8.8:53" {
		return false
	}
	if len(o.dnsResolvers) == 0 {
		return true
	}
	return o.dnsResolvers[0] == o.initExtResolver0
}

func (o *Outbound) raceLookupProto(ctx context.Context, netProto, host string) ([]net.IP, error) {
	servers := o.dnsServers
	if len(servers) == 0 {
		servers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	total := 1 + len(servers)
	extHost := fqdnForExternalDNS(host)

	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	type raceResult struct {
		ips        []net.IP
		err        error
		fromSys    bool
		allBlocked bool
	}
	ch := make(chan raceResult, total)

	defResolver := o.sysResolver
	if defResolver == nil {
		defResolver = bootDefaultResolver
	}
	go func() {
		ips, err := defResolver.LookupIP(raceCtx, netProto, host)
		if err != nil {
			ch <- raceResult{err: err, fromSys: true}
			return
		}
		valid := o.filterRoutableIPs(ips)
		allBlocked := false
		if len(valid) == 0 && len(ips) > 0 && o.blockPrivate {
			blockedCnt := 0
			for _, ip := range ips {
				if isBlockedIP(ip) {
					blockedCnt++
				}
			}
			allBlocked = blockedCnt == len(ips)
		}
		ch <- raceResult{ips: valid, fromSys: true, allBlocked: allBlocked}
	}()

	extLaunched := false
	launchExternals := func() {
		if extLaunched {
			return
		}
		extLaunched = true
		for i, srv := range servers {
			var r *net.Resolver
			if i < len(o.dnsResolvers) && o.dnsResolvers[i] != nil && len(o.dnsResolvers) == len(servers) {
				r = o.dnsResolvers[i]
			} else {
				r = &net.Resolver{
					PreferGo: true,
					Dial:     udpDialTo(srv, o.bindIP),
				}
			}
			go func(res *net.Resolver) {
				ips, err := res.LookupIP(raceCtx, netProto, extHost)
				if err != nil {
					ch <- raceResult{err: err}
					return
				}
				ch <- raceResult{ips: o.filterRoutableIPs(ips)}
			}(r)
		}
	}

	var (
		hedgeTimer   *time.Timer
		hedgeTimerCh <-chan time.Time
		lastErr      error
		missTimer    *time.Timer
		missTimerCh  <-chan time.Time
	)
	if o.customDNSConfigured {
		launchExternals()
	} else {
		hedgeTimer = time.NewTimer(dnsExternalHedgeDelay)
		hedgeTimerCh = hedgeTimer.C
	}
	defer func() {
		if hedgeTimer != nil {
			hedgeTimer.Stop()
		}
		if missTimer != nil {
			missTimer.Stop()
		}
	}()

	for received := 0; received < total; {
		select {
		case res := <-ch:
			received++
			if len(res.ips) > 0 {
				raceCancel()
				return res.ips, nil
			}
			if res.fromSys && res.allBlocked && !o.customDNSConfigured {
				raceCancel()
				return nil, errSSRFBlocked
			}
			if res.err != nil {
				lastErr = res.err
			}
			if !extLaunched {
				if hedgeTimer != nil {
					if !hedgeTimer.Stop() {
						select {
						case <-hedgeTimer.C:
						default:
						}
					}
				}
				hedgeTimerCh = nil
				launchExternals()
			}
			// 一旦任一存活上游明确返回 NODATA/NXDOMAIN，仅留 30ms 宽限窗口给其余上游，杜绝黑洞 DNS 拖慢纯 IPv6 回退
			if missTimer == nil && received < total && isDefinitiveDNSMiss(res.err) {
				missTimer = time.NewTimer(30 * time.Millisecond)
				missTimerCh = missTimer.C
			}
		case <-hedgeTimerCh:
			hedgeTimerCh = nil
			launchExternals()
		case <-missTimerCh:
			raceCancel()
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, errors.New("no routable destination ip available")
		case <-ctx.Done():
			raceCancel()
			return nil, ctx.Err()
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("no routable destination ip available")
}

func (o *Outbound) doLookupAndCache(ctx context.Context, host string) ([]net.IP, error) {
	var (
		valid []net.IP
		err   error
	)

	sysRes := o.sysResolver
	if sysRes == nil {
		sysRes = bootDefaultResolver
	}
	// 单元测试安全守卫：若测试显式挂载了 o.lookupIP 或仅注入了自定义 o.sysResolver（未配置或mock外部 DNS），严格走单解析器路径
	if o.lookupIP != nil || (sysRes != bootDefaultResolver && !o.customDNSConfigured && o.hasUnmockedDefaultExternalDNS()) {
		lookupFn := o.lookupIP
		if lookupFn == nil {
			lookupFn = sysRes.LookupIP
		}
		if o.hasIPv4 {
			valid, err = o.lookupSingleProto(ctx, lookupFn, "ip4", host)
		}
		if len(valid) == 0 && o.hasIPv6 && ctx.Err() == nil {
			if v6, err6 := o.lookupSingleProto(ctx, lookupFn, "ip6", host); len(v6) > 0 {
				valid = v6
				err = nil
			} else if err == nil {
				err = err6
			}
		}
	} else {
		// 生产态极速多源并发解析：并发竞速查询 IPv4 A 记录，任意上游返回即刻取消其余请求并秒级返回，彻底无视慢速/黑洞 AAAA
		if o.hasIPv4 {
			valid, err = o.raceLookupProto(ctx, "ip4", host)
		}
		if len(valid) == 0 && o.hasIPv6 && ctx.Err() == nil && !errors.Is(err, errSSRFBlocked) {
			if v6, err6 := o.raceLookupProto(ctx, "ip6", host); len(v6) > 0 {
				valid = v6
				err = nil
			} else if err == nil {
				err = err6
			}
		}
	}

	if len(valid) == 0 {
		o.clearDNSRefreshing(host)
		if err != nil {
			return nil, err
		}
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

func (o *Outbound) demoteCachedIP(host string, failed net.IP) {
	if host == "" || failed == nil {
		return
	}
	o.dnsMu.Lock()
	defer o.dnsMu.Unlock()
	cur, ok := o.dnsCache[host]
	if !ok || len(cur.ips) <= 1 || cur.ips[len(cur.ips)-1].Equal(failed) {
		return
	}
	idx := -1
	for j := 0; j < len(cur.ips)-1; j++ {
		if cur.ips[j].Equal(failed) {
			idx = j
			break
		}
	}
	if idx < 0 {
		return
	}
	demoted := make([]net.IP, len(cur.ips))
	copy(demoted[:idx], cur.ips[:idx])
	copy(demoted[idx:len(cur.ips)-1], cur.ips[idx+1:])
	demoted[len(cur.ips)-1] = cur.ips[idx]
	cur.ips = demoted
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

// LookupCachedIPs 纳秒级无网络阻塞查询 IP 字面量或本地 DNS 缓存（含 SWR 宽限窗口及后台静默刷新）
func (o *Outbound) LookupCachedIPs(host string) ([]net.IP, bool) {
	if o == nil || host == "" {
		return nil, false
	}
	if ip := net.ParseIP(host); ip != nil {
		if o.blockPrivate && isBlockedIP(ip) {
			return nil, false
		}
		if ip4 := ip.To4(); ip4 != nil {
			return []net.IP{ip4}, true
		}
		return []net.IP{ip}, true
	}

	now := time.Now()
	o.dnsMu.RLock()
	e, ok := o.dnsCache[host]
	o.dnsMu.RUnlock()
	if !ok {
		return nil, false
	}
	if now.Before(e.expiresAt) {
		return e.ips, true
	}
	// Stale-While-Revalidate: 过期 30 分钟内零等待返回缓存 IP，后台异步刷新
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
				rctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
				defer cancel()
				ips, err := o.lookupAndCache(rctx, h)
				if err != nil || len(ips) == 0 {
					o.clearDNSRefreshing(h)
				}
			}(host)
		}
		return e.ips, true
	}
	return nil, false
}

func (o *Outbound) ResolveTarget(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if o.blockPrivate && isBlockedIP(ip) {
			return nil, errSSRFBlocked
		}
		if ip4 := ip.To4(); ip4 != nil {
			return []net.IP{ip4}, nil
		}
		return []net.IP{ip}, nil
	}

	if ips, ok := o.LookupCachedIPs(host); ok {
		return ips, nil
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
		return nil, err
	}
	if len(ips) == 0 {
		return nil, errors.New("no routable destination ip available")
	}

	isDomain := net.ParseIP(host) == nil

	// 单候选 IP 快路径：直接拨号，零额外协程与定时器开销
	if len(ips) == 1 {
		c, dialErr := o.d.DialContext(ctx, "tcp", hostPort(ips[0].String(), port))
		if dialErr == nil {
			enableTCPNoDelay(c)
			return c, nil
		}
		if ctx.Err() == nil && isDomain {
			o.InvalidateDNS(host)
		}
		return nil, dialErr
	}

	// RFC 8305 Happy Eyeballs v2 阶梯并发竞速拨号（最多取前 4 个候选 IP，间隔 150ms 并发推进）
	maxCandidates := min(len(ips), maxHappyEyeballsIPs)
	perAttemptTimeout := 4 * time.Second
	if o.d.Timeout > 0 && o.d.Timeout < perAttemptTimeout {
		perAttemptTimeout = o.d.Timeout
	}
	staggerDelay := o.happyDelay
	if staggerDelay <= 0 {
		staggerDelay = defaultHappyEyeballsWait
	}

	type dialResult struct {
		idx  int
		ip   net.IP
		conn net.Conn
		err  error
	}

	raceCtx, raceCancel := context.WithCancel(ctx)
	resCh := make(chan dialResult, maxCandidates)
	var claimed atomic.Bool

	launch := func(idx int) {
		ip := ips[idx]
		go func() {
			attemptCtx, attemptCancel := context.WithTimeout(raceCtx, perAttemptTimeout)
			c, dErr := o.d.DialContext(attemptCtx, "tcp", hostPort(ip.String(), port))
			attemptCancel()
			if dErr == nil {
				if !claimed.CompareAndSwap(false, true) {
					_ = c.Close()
					return
				}
			}
			resCh <- dialResult{idx: idx, ip: ip, conn: c, err: dErr}
		}()
	}

	launch(0)
	nextIdx := 1
	inFlight := 1

	staggerTimer := time.NewTimer(staggerDelay)
	defer staggerTimer.Stop()
	var timerCh <-chan time.Time = staggerTimer.C

	var lastErr error
	for inFlight > 0 || nextIdx < maxCandidates {
		select {
		case res := <-resCh:
			if res.err == nil {
				raceCancel()
				if res.idx > 0 && isDomain {
					o.promoteCachedIP(host, res.ip)
				}
				enableTCPNoDelay(res.conn)
				return res.conn, nil
			}
			inFlight--
			lastErr = res.err
			if ctx.Err() == nil && isDomain {
				o.demoteCachedIP(host, res.ip)
			}
			// 若当前最新发起的候选节点在 150ms 内提前失败（如 ECONNREFUSED），立即启动下一候选无需傻等剩余延迟
			if nextIdx < maxCandidates && (inFlight == 0 || res.idx == nextIdx-1) {
				if timerCh != nil {
					if !staggerTimer.Stop() {
						select {
						case <-staggerTimer.C:
						default:
						}
					}
					timerCh = nil
				}
				launch(nextIdx)
				nextIdx++
				inFlight++
				if nextIdx < maxCandidates {
					staggerTimer.Reset(staggerDelay)
					timerCh = staggerTimer.C
				}
			}

		case <-timerCh:
			timerCh = nil
			if nextIdx < maxCandidates {
				launch(nextIdx)
				nextIdx++
				inFlight++
				if nextIdx < maxCandidates {
					staggerTimer.Reset(staggerDelay)
					timerCh = staggerTimer.C
				}
			}

		case <-ctx.Done():
			raceCancel()
			if !claimed.CompareAndSwap(false, true) {
				go func() {
					for {
						r := <-resCh
						if r.conn != nil {
							_ = r.conn.Close()
							return
						}
					}
				}()
			}
			return nil, ctx.Err()
		}
	}

	raceCancel()
	if lastErr != nil && ctx.Err() == nil && isDomain {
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
		case *wsConn:
			c = v.Conn
		case *ssConn:
			c = v.Conn
		default:
			return 0
		}
	}
	return 0
}

type halfCloseGraceProvider interface {
	HalfCloseGrace() time.Duration
}

func connHalfCloseGrace(c net.Conn) time.Duration {
	for depth := 0; c != nil && depth < 8; depth++ {
		if p, ok := c.(halfCloseGraceProvider); ok {
			if g := p.HalfCloseGrace(); g > 0 {
				return g
			}
		}
		switch v := c.(type) {
		case *bufConn:
			c = v.Conn
		case *tls.Conn:
			c = v.NetConn()
		case *visionConn:
			c = v.Conn
		case *wsConn:
			c = v.Conn
		case *ssConn:
			c = v.Conn
		default:
			return 0
		}
	}
	return 0
}

// enableTCPNoDelay 穿透外层协议包装，为底层 TCP 套接字开启 TCP_NODELAY 及平台反缓冲膨胀参数（如 Linux TCP_NOTSENT_LOWAT）
func enableTCPNoDelay(c net.Conn) {
	for depth := 0; c != nil && depth < 8; depth++ {
		switch v := c.(type) {
		case *net.TCPConn:
			_ = v.SetNoDelay(true)
			applyPlatformTCPSockopts(v)
			return
		case *tls.Conn:
			c = v.NetConn()
		case *bufConn:
			c = v.Conn
		case *visionConn:
			if v.rawNetConn != nil && v.rawNetConn != v.Conn {
				enableTCPNoDelay(v.rawNetConn)
			}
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
	if ga := connHalfCloseGrace(a); ga > 0 && ga < closeGrace {
		closeGrace = ga
	}
	if gb := connHalfCloseGrace(b); gb > 0 && gb < closeGrace {
		closeGrace = gb
	}
	if closeGrace > 0 && closeGrace < poll {
		poll = closeGrace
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
			enableTCPNoDelay(c)
			s.h(ctx, c)
		}()
	}
}
