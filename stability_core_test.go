package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// tcpPair creates a real loopback *net.TCPConn pair so relay is tested over real OS TCP sockets
// (verifying both bidirectional idle logic and removal of the infinite TCP splice shortcut).
func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	type accepted struct {
		c   net.Conn
		err error
	}
	ch := make(chan accepted, 1)
	go func() {
		c, err := ln.Accept()
		ch <- accepted{c: c, err: err}
	}()

	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	acc := <-ch
	if acc.err != nil {
		_ = c1.Close()
		t.Fatal(acc.err)
	}
	t.Cleanup(func() {
		_ = c1.Close()
		_ = acc.c.Close()
	})
	return c1.(*net.TCPConn), acc.c.(*net.TCPConn)
}

type mockHeartbeatConn struct {
	net.Conn
	lastNano atomic.Int64
}

func (m *mockHeartbeatConn) LastActiveNano() int64 {
	return m.lastNano.Load()
}

// 1. Unidirectional active stream in relay stays alive well past idle (and honors LastActiveNano()).
func TestRelayUnidirectionalActiveStreamSurvivesIdle(t *testing.T) {
	clientSide, proxyClientSide := tcpPair(t)
	proxyUpSide, serverSide := tcpPair(t)

	idle := 200 * time.Millisecond
	relayDone := make(chan struct{})
	go func() {
		relay(proxyClientSide, proxyUpSide, idle)
		close(relayDone)
	}()

	// Server streams continuously for ~650ms (> 3x idle) while client sends 0 bytes.
	const ticks = 16
	chunk := bytes.Repeat([]byte("S"), 1024)
	errCh := make(chan error, 1)
	go func() {
		defer serverSide.Close()
		for i := 0; i < ticks; i++ {
			if _, err := serverSide.Write(chunk); err != nil {
				errCh <- fmt.Errorf("server write %d failed: %w", i, err)
				return
			}
			time.Sleep(40 * time.Millisecond)
		}
		errCh <- nil
	}()

	got, err := io.ReadAll(clientSide)
	if err != nil {
		t.Fatalf("client ReadAll failed during unidirectional stream: %v", err)
	}
	if serr := <-errCh; serr != nil {
		t.Fatal(serr)
	}
	if len(got) != ticks*len(chunk) {
		t.Fatalf("stream byte count mismatch: got %d, want %d", len(got), ticks*len(chunk))
	}
	_ = clientSide.Close()

	select {
	case <-relayDone:
	case <-time.After(2 * time.Second):
		t.Fatal("relay did not exit cleanly after stream completion")
	}

	// Verify LastActiveNano() hook (wrapped inside *bufConn) also keeps an application-idle connection alive.
	cA, pA := tcpPair(t)
	pB, sB := tcpPair(t)
	hb := &mockHeartbeatConn{Conn: pA}
	hb.lastNano.Store(time.Now().UnixNano())
	wrappedClient := &bufConn{Conn: hb, r: bufio.NewReaderSize(hb, 4096)}

	hbStop := make(chan struct{})
	go func() {
		tk := time.NewTicker(40 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-hbStop:
				return
			case <-tk.C:
				hb.lastNano.Store(time.Now().UnixNano())
			}
		}
	}()

	hbRelayDone := make(chan struct{})
	go func() {
		relay(wrappedClient, pB, 180*time.Millisecond)
		close(hbRelayDone)
	}()

	time.Sleep(480 * time.Millisecond) // > 2.5x idle with 0 application bytes, kept alive by LastActiveNano()
	close(hbStop)

	msg := []byte("post-heartbeat-payload")
	if _, err := cA.Write(msg); err != nil {
		t.Fatalf("write after heartbeat idle failed: %v", err)
	}
	recv := make([]byte, len(msg))
	_ = sB.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(sB, recv); err != nil || !bytes.Equal(recv, msg) {
		t.Fatalf("read after heartbeat idle failed: got %q, err=%v", recv, err)
	}
	_ = cA.Close()
	_ = sB.Close()
	<-hbRelayDone
}

// 2. Bidirectional true idle in relay closes cleanly around idle (including plaintext TCP sockets and half-close grace).
func TestRelayBidirectionalTrueIdleTimeout(t *testing.T) {
	cSide, pClient := tcpPair(t)
	pUp, sSide := tcpPair(t)
	defer cSide.Close()
	defer sSide.Close()

	idle := 200 * time.Millisecond
	start := time.Now()
	done := make(chan struct{})
	go func() {
		relay(pClient, pUp, idle)
		close(done)
	}()

	select {
	case <-done:
		elapsed := time.Since(start)
		if elapsed < 140*time.Millisecond || elapsed > 1200*time.Millisecond {
			t.Fatalf("unexpected relay idle duration: got %v, want ~%v", elapsed, idle)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("relay leaked plaintext TCP connections past idle timeout")
	}

	// Half-close orphan check: client sends EOF, upstream never sends or closes -> finishes around closeGrace.
	c2, pC2 := tcpPair(t)
	pU2, s2 := tcpPair(t)
	defer s2.Close()

	startHalf := time.Now()
	doneHalf := make(chan struct{})
	go func() {
		relay(pC2, pU2, 220*time.Millisecond)
		close(doneHalf)
	}()
	_ = c2.CloseWrite()

	select {
	case <-doneHalf:
		if elapsed := time.Since(startHalf); elapsed > 1200*time.Millisecond {
			t.Fatalf("half-closed relay took too long: %v", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("half-closed relay hung instead of expiring after closeGrace")
	}
	_ = c2.Close()
}

type slowWriteConn struct {
	net.Conn
	writeDelay time.Duration
}

func (s *slowWriteConn) Write(p []byte) (int, error) {
	time.Sleep(s.writeDelay)
	return s.Conn.Write(p)
}

// 3. Delayed burst after near-idle read does NOT fail with stale WriteDeadline.
func TestRelayPostReadWriteDeadlineNoStaleTimeout(t *testing.T) {
	cSide, pClient := tcpPair(t)
	pUp, sSide := tcpPair(t)

	idle := 220 * time.Millisecond
	// Wrap dst with a 110ms write delay: after a 150ms read wait, total elapsed since Read started is 260ms > idle (220ms),
	// which would fail if WriteDeadline had been set before Read blocked, but succeeds when set AFTER Read returns n > 0.
	slowUp := &slowWriteConn{Conn: pUp, writeDelay: 110 * time.Millisecond}

	relayDone := make(chan struct{})
	go func() {
		relay(pClient, slowUp, idle)
		close(relayDone)
	}()

	time.Sleep(150 * time.Millisecond) // near-idle wait before sending burst
	burst := bytes.Repeat([]byte("B"), 8192)
	if _, err := cSide.Write(burst); err != nil {
		t.Fatalf("client burst write failed: %v", err)
	}
	_ = cSide.CloseWrite()

	got := make([]byte, len(burst))
	_ = sSide.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(sSide, got); err != nil {
		t.Fatalf("server failed to receive delayed burst (stale WriteDeadline bug): %v", err)
	}
	if !bytes.Equal(got, burst) {
		t.Fatal("burst payload mismatch")
	}
	_ = sSide.Close()
	_ = cSide.Close()

	select {
	case <-relayDone:
	case <-time.After(2 * time.Second):
		t.Fatal("relay did not finish cleanly")
	}
}

type spoofAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c *spoofAddrConn) RemoteAddr() net.Addr {
	return c.remote
}

// 4. Guard never bans Cloudflare IPs, and httpHandler does NOT self-ban on preconnects or initial 407 challenges,
// while still banning after wrong Proxy-Authorization credentials.
func TestGuardCloudflareAndHTTPProxyNoSelfBan(t *testing.T) {
	// 4a. Cloudflare CIDR & trusted proxy peer checks + high per-IP limit.
	cfIPs := []string{
		"173.245.49.10",
		"104.16.88.1",
		"172.68.12.34",
		"131.0.73.5",
		"2606:4700::6810:1",
		"2a06:98c0::1",
	}
	for _, s := range cfIPs {
		ip := netip.MustParseAddr(s)
		if !isCloudflareIP(ip) || !isTrustedProxyPeer(ip) {
			t.Fatalf("expected %s to be recognized as Cloudflare / trusted proxy peer", s)
		}
	}
	untrusted := []string{"203.0.113.10", "198.51.100.99", "8.8.8.8", "2001:4860:4860::8888"}
	for _, s := range untrusted {
		ip := netip.MustParseAddr(s)
		if isCloudflareIP(ip) || isTrustedProxyPeer(ip) {
			t.Fatalf("expected public IP %s NOT to be trusted proxy peer", s)
		}
	}

	lim := testLimits()
	lim.MaxConns = 5000
	lim.MaxConnsPerIP = 512
	lim.BanAfterFailures = 3
	g := NewGuard(lim)
	defer g.Close()

	cfPeer := netip.MustParseAddr("172.68.1.99")
	for i := 0; i < 20; i++ {
		g.Fail(cfPeer)
	}
	// Acquire 600 concurrent slots (> 512 default MaxConnsPerIP) for Cloudflare PoP IP.
	for i := 0; i < 600; i++ {
		if !g.Acquire(cfPeer) {
			t.Fatalf("Guard rejected Cloudflare IP at conn %d (should never ban and allow up to 4096)", i)
		}
	}
	for i := 0; i < 600; i++ {
		g.Release(cfPeer)
	}

	// 4b. httpHandler preconnects, unauthenticated 407s, wrong passwords, and valid auth.
	echoAddr := startEchoTCP(t)
	out := newOut(t)
	hg := NewGuard(lim)
	defer hg.Close()

	hh := &httpHandler{
		users: map[string]string{"alice": "s3cr3t"},
		out:   out,
		guard: hg,
		lim:   lim,
	}

	var currentRemoteIP atomic.Value
	currentRemoteIP.Store("203.0.113.55")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		wg.Wait()
	})
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			ipStr := currentRemoteIP.Load().(string)
			wrapped := &spoofAddrConn{
				Conn:   raw,
				remote: &net.TCPAddr{IP: net.ParseIP(ipStr), Port: 51000},
			}
			ip := addrOf(wrapped)
			if !hg.Acquire(ip) {
				_ = wrapped.Close()
				continue
			}
			wg.Add(1)
			go func() {
				defer func() {
					_ = wrapped.Close()
					hg.Release(ip)
					wg.Done()
				}()
				hh.handle(ctx, wrapped)
			}()
		}
	}()

	proxyAddr := ln.Addr().String()
	browserIP := netip.MustParseAddr("203.0.113.55")

	// 10 empty browser preconnects (immediate EOF without HTTP request).
	for i := 0; i < 10; i++ {
		c, err := net.Dial("tcp", proxyAddr)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
	}
	time.Sleep(30 * time.Millisecond)
	if !hg.Acquire(browserIP) {
		t.Fatal("browser IP was self-banned after 10 empty preconnects")
	}
	hg.Release(browserIP)

	// 10 initial unauthenticated CONNECT requests (no Proxy-Authorization header -> 407 challenge).
	for i := 0; i < 10; i++ {
		c, err := net.Dial("tcp", proxyAddr)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoAddr, echoAddr)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		_ = c.Close()
		if err != nil || resp.StatusCode != 407 {
			t.Fatalf("iter %d: expected 407 challenge, got err=%v resp=%v", i, err, resp)
		}
	}
	if !hg.Acquire(browserIP) {
		t.Fatal("browser IP was self-banned after 10 unauthenticated 407 challenges")
	}
	hg.Release(browserIP)

	// Valid credentials succeed and mark browserIP trusted via AuthSuccess.
	validCred := base64.StdEncoding.EncodeToString([]byte("alice:s3cr3t"))
	cOK, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(cOK, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", echoAddr, echoAddr, validCred)
	brOK := bufio.NewReader(cOK)
	respOK, err := http.ReadResponse(brOK, nil)
	if err != nil || respOK.StatusCode != 200 {
		_ = cOK.Close()
		t.Fatalf("authenticated CONNECT failed: err=%v resp=%v", err, respOK)
	}
	expectEcho(t, &bufConn{Conn: cOK, r: brOK}, "http-proxy-authenticated-echo")
	_ = cOK.Close()

	// Wrong Proxy-Authorization password from an unauthenticated public IP DOES trigger ban after BanAfterFailures (3).
	attackerStr := "198.51.100.77"
	attackerIP := netip.MustParseAddr(attackerStr)
	currentRemoteIP.Store(attackerStr)
	badCred := base64.StdEncoding.EncodeToString([]byte("alice:wrongpass"))
	for i := 0; i < 3; i++ {
		cBad, err := net.Dial("tcp", proxyAddr)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fmt.Fprintf(cBad, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", echoAddr, echoAddr, badCred)
		respBad, err := http.ReadResponse(bufio.NewReader(cBad), nil)
		_ = cBad.Close()
		if err != nil || respBad.StatusCode != 407 {
			t.Fatalf("bad auth iter %d: expected 407, got err=%v resp=%v", i, err, respBad)
		}
	}
	time.Sleep(30 * time.Millisecond)
	if hg.Acquire(attackerIP) {
		hg.Release(attackerIP)
		t.Fatal("expected attacker IP to be banned after 3 wrong Proxy-Authorization attempts")
	}
}

// 5. Outbound invalidates cached DNS entry when dial fails, and caps dnsCache at 4096 entries.
func TestOutboundInvalidateDNSOnDialFailureAndCacheCap(t *testing.T) {
	out := newOut(t)

	// Allocate and immediately close a local TCP listener to obtain a guaranteed-refused port.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()

	const host = "dead-edge.example.invalid"
	out.dnsMu.Lock()
	out.dnsCache[host] = dnsEntry{
		ips:       []net.IP{net.ParseIP("127.0.0.1").To4()},
		expiresAt: time.Now().Add(dnsCacheTTL),
	}
	out.dnsMu.Unlock()

	// Verify ResolveTarget hits the cache prior to Dial.
	ips, err := out.ResolveTarget(context.Background(), host)
	if err != nil || len(ips) != 1 || !ips[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("expected cached IP before dial, got ips=%v err=%v", ips, err)
	}

	// Dial fails against the dead port -> must immediately purge host from dnsCache.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := out.Dial(ctx, host, closedPort)
	if err == nil {
		_ = conn.Close()
		t.Fatal("expected Dial to closed port to fail")
	}

	out.dnsMu.RLock()
	_, stillCached := out.dnsCache[host]
	out.dnsMu.RUnlock()
	if stillCached {
		t.Fatal("expected dead host DNS cache entry to be invalidated after failed Dial")
	}

	// Verify dnsCache cap (4096) sweeps expired entries first and never exceeds 4096 entries.
	now := time.Now()
	out.dnsMu.Lock()
	for i := 0; i < maxDNSCacheEntries; i++ {
		exp := now.Add(dnsCacheTTL)
		if i < 100 {
			exp = now.Add(-time.Second) // 100 expired entries
		}
		h := fmt.Sprintf("host-%d.example.com", i)
		out.dnsCache[h] = dnsEntry{
			ips:       []net.IP{net.IPv4(1, 1, 1, 1)},
			expiresAt: exp,
		}
	}
	out.evictDNSCacheLocked(now, "new-after-expired.example.com")
	out.dnsCache["new-after-expired.example.com"] = dnsEntry{
		ips:       []net.IP{net.IPv4(1, 1, 1, 2)},
		expiresAt: now.Add(dnsCacheTTL),
	}
	afterSweepLen := len(out.dnsCache)

	// Fill completely with fresh entries and verify hard cap <= 4096 even when none are expired.
	for i := 0; len(out.dnsCache) < maxDNSCacheEntries; i++ {
		h := fmt.Sprintf("fill-%d.example.com", i)
		out.dnsCache[h] = dnsEntry{
			ips:       []net.IP{net.IPv4(1, 1, 1, 3)},
			expiresAt: now.Add(dnsCacheTTL),
		}
	}
	for i := 0; i < 50; i++ {
		nh := fmt.Sprintf("overflow-%d.example.com", i)
		out.evictDNSCacheLocked(now, nh)
		out.dnsCache[nh] = dnsEntry{
			ips:       []net.IP{net.IPv4(1, 1, 1, 4)},
			expiresAt: now.Add(dnsCacheTTL),
		}
	}
	finalLen := len(out.dnsCache)
	_, hasExpired := out.dnsCache["host-0.example.com"]
	out.dnsMu.Unlock()

	if hasExpired {
		t.Fatal("expected expired entry host-0.example.com to be swept first")
	}
	if afterSweepLen != maxDNSCacheEntries-100+1 {
		t.Fatalf("unexpected cache size after sweeping 100 expired entries: got %d, want %d", afterSweepLen, maxDNSCacheEntries-100+1)
	}
	if finalLen > maxDNSCacheEntries {
		t.Fatalf("dnsCache exceeded cap %d: got %d", maxDNSCacheEntries, finalLen)
	}
}

type closeWriteProbeConn struct {
	*net.TCPConn
	wmu           sync.Mutex
	closeWriteErr error
}

func (c *closeWriteProbeConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.TCPConn.Write(p)
}

func (c *closeWriteProbeConn) SidebandWrite(p []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err := c.TCPConn.Write(p)
	return err
}

func (c *closeWriteProbeConn) CloseWrite() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if _, err := c.TCPConn.Write([]byte("CLOSE_NOTIFY")); err != nil {
		c.closeWriteErr = err
		return err
	}
	err := c.TCPConn.CloseWrite()
	if err != nil {
		c.closeWriteErr = err
	}
	return err
}

func (c *closeWriteProbeConn) CloseWriteErr() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.closeWriteErr
}

// 6. Regression test: after one dst write with short idle (150ms), keeping the opposite direction
// active for >400ms clears dst's WriteDeadline so sideband writes (e.g. WS Ping/Pong) and final
// CloseWrite (e.g. TLS close_notify / WS Close) do NOT fail with stale i/o timeout.
func TestRelayClearsWriteDeadlineAfterWrite(t *testing.T) {
	clientSide, proxyClientRaw := tcpPair(t)
	proxyUpSide, serverSide := tcpPair(t)

	probeDst := &closeWriteProbeConn{TCPConn: proxyClientRaw}
	idle := 150 * time.Millisecond

	relayDone := make(chan struct{})
	go func() {
		relay(probeDst, proxyUpSide, idle)
		close(relayDone)
	}()

	// Drain upstream bytes sent by clientSide to keep client->server direction flowing.
	upDrainDone := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, serverSide)
		upDrainDone <- err
	}()

	// 1) Trigger a single write onto probeDst (server -> client), arming and then clearing WriteDeadline.
	initMsg := []byte("initial-down")
	if _, err := serverSide.Write(initMsg); err != nil {
		t.Fatalf("server initial write failed: %v", err)
	}
	gotInit := make([]byte, len(initMsg))
	_ = clientSide.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(clientSide, gotInit); err != nil || !bytes.Equal(gotInit, initMsg) {
		t.Fatalf("client initial read failed: got %q, err=%v", gotInit, err)
	}

	// 2) Keep opposite direction (client -> server) active for ~420ms (> 2.5x idle) while server sends 0 bytes.
	// Around 330ms (> 2x idle since probeDst's only relay write), verify a direct write on probeDst does NOT hit i/o timeout.
	upChunk := []byte("keepalive-up")
	sidebandChecked := false
	start := time.Now()
	for time.Since(start) < 420*time.Millisecond {
		if _, err := clientSide.Write(upChunk); err != nil {
			t.Fatalf("client upstream write failed at %v: %v", time.Since(start), err)
		}
		if !sidebandChecked && time.Since(start) >= 320*time.Millisecond {
			if err := probeDst.SidebandWrite([]byte("PING")); err != nil {
				t.Fatalf("dst sideband write failed with stale WriteDeadline after %v: %v", time.Since(start), err)
			}
			sidebandChecked = true
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !sidebandChecked {
		t.Fatal("sideband write check did not run")
	}

	// 3) Server half-closes cleanly -> relay calls closeWrite(probeDst) with fresh closeGrace WriteDeadline.
	if err := serverSide.CloseWrite(); err != nil {
		t.Fatalf("server CloseWrite failed: %v", err)
	}

	_ = clientSide.SetReadDeadline(time.Now().Add(2 * time.Second))
	rest, err := io.ReadAll(clientSide)
	if err != nil {
		t.Fatalf("client ReadAll for PING + CLOSE_NOTIFY failed: %v", err)
	}
	if string(rest) != "PINGCLOSE_NOTIFY" {
		t.Fatalf("unexpected downstream bytes: got %q, want %q", string(rest), "PINGCLOSE_NOTIFY")
	}
	if cwErr := probeDst.CloseWriteErr(); cwErr != nil {
		t.Fatalf("dst CloseWrite failed with error: %v", cwErr)
	}

	_ = clientSide.CloseWrite()
	if derr := <-upDrainDone; derr != nil {
		t.Fatalf("server upstream drain error: %v", derr)
	}
	_ = clientSide.Close()
	_ = serverSide.Close()

	select {
	case <-relayDone:
	case <-time.After(2 * time.Second):
		t.Fatal("relay did not exit cleanly")
	}
}

// 7. Outbound singleflight coalesces concurrent DNS lookups for the same host and isolates per-caller ctx cancellation.
func TestOutboundDNSSingleflightCoalescing(t *testing.T) {
	out := newOut(t)

	var calls atomic.Int32
	var sharedCtxCanceled atomic.Bool
	started := make(chan struct{}, 1)
	release := make(chan struct{})

	out.lookupIP = func(ctx context.Context, network, host string) ([]net.IP, error) {
		calls.Add(1)
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
			if ctx.Err() != nil {
				sharedCtxCanceled.Store(true)
				return nil, ctx.Err()
			}
			return []net.IP{net.ParseIP("127.0.0.1").To4()}, nil
		case <-ctx.Done():
			sharedCtxCanceled.Store(true)
			return nil, ctx.Err()
		}
	}

	const host = "singleflight.example.test"
	const waiters = 29

	// Launch caller 0 whose context will be canceled mid-flight.
	cancelCtx, cancel0 := context.WithCancel(context.Background())
	err0Ch := make(chan error, 1)
	go func() {
		_, err := out.ResolveTarget(cancelCtx, host)
		err0Ch <- err
	}()

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("shared DNS lookup did not start")
	}

	// Launch 29 more concurrent callers for the same domain.
	type res struct {
		ips []net.IP
		err error
	}
	resCh := make(chan res, waiters)
	var joinWG sync.WaitGroup
	joinWG.Add(waiters)
	for i := 0; i < waiters; i++ {
		go func() {
			joinWG.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			ips, err := out.ResolveTarget(ctx, host)
			resCh <- res{ips: ips, err: err}
		}()
	}
	joinWG.Wait()
	time.Sleep(20 * time.Millisecond)

	// Canceling caller 0 must return context.Canceled immediately without aborting the shared lookup.
	cancel0()
	select {
	case err0 := <-err0Ch:
		if !errors.Is(err0, context.Canceled) {
			t.Fatalf("caller 0: expected context.Canceled, got %v", err0)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("caller 0 did not return promptly after context cancel")
	}

	// Allow the shared lookup to finish; all 29 other callers must succeed from the single upstream query.
	close(release)
	for i := 0; i < waiters; i++ {
		r := <-resCh
		if r.err != nil || len(r.ips) != 1 || !r.ips[0].Equal(net.ParseIP("127.0.0.1")) {
			t.Fatalf("waiter %d failed: ips=%v err=%v", i, r.ips, r.err)
		}
	}

	if got := calls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 upstream lookup for 30 concurrent callers, got %d", got)
	}
	if sharedCtxCanceled.Load() {
		t.Fatal("shared lookup context was canceled when a single caller canceled")
	}

	// Subsequent call hits dnsCache with 0 additional upstream queries.
	ips, err := out.ResolveTarget(context.Background(), host)
	if err != nil || len(ips) != 1 || !ips[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("cached ResolveTarget failed: ips=%v err=%v", ips, err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected cache hit without new lookup, got %d lookups", got)
	}

	// Pre-canceled Dial must return early without issuing DNS lookup or fallback DialContext.
	preCanceled, preCancel := context.WithCancel(context.Background())
	preCancel()
	if c, err := out.Dial(preCanceled, "never-lookup.example.test", 80); !errors.Is(err, context.Canceled) {
		if c != nil {
			_ = c.Close()
		}
		t.Fatalf("expected context.Canceled on pre-canceled Dial, got %v", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("pre-canceled Dial triggered unexpected lookup: got %d", got)
	}

	// Mid-ResolveTarget ctx cancellation in Dial must return early without retrying uncached DialContext.
	midRelease := make(chan struct{})
	defer close(midRelease)
	out.lookupIP = func(ctx context.Context, network, host string) ([]net.IP, error) {
		select {
		case <-midRelease:
			return []net.IP{net.ParseIP("127.0.0.1").To4()}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	midCtx, midCancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer midCancel()
	startMid := time.Now()
	c, err := out.Dial(midCtx, "mid-cancel.example.test", 80)
	if c != nil {
		_ = c.Close()
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded on canceled Dial, got %v", err)
	}
	if elapsed := time.Since(startMid); elapsed > 500*time.Millisecond {
		t.Fatalf("canceled Dial did not return early (took %v)", elapsed)
	}
}

// 8. Outbound.Dial promotes a working secondary IP to index 0 in dnsCache (without mutating prior slices)
// so subsequent dials connect immediately without hitting the dead primary IP again.
func TestOutboundDialPromotesSecondaryIP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()
	livePort := ln.Addr().(*net.TCPAddr).Port

	out := newOut(t)
	deadIP := net.ParseIP("127.0.0.2").To4()
	liveIP := net.ParseIP("127.0.0.1").To4()
	const host = "failover.example.test"

	var deadAttempts, liveAttempts atomic.Int32
	out.d.Control = func(_, address string, _ syscall.RawConn) error {
		h, _, sErr := net.SplitHostPort(address)
		if sErr != nil {
			return sErr
		}
		if h == deadIP.String() {
			deadAttempts.Add(1)
			time.Sleep(150 * time.Millisecond)
			return errors.New("simulated dead primary IP")
		}
		if h == liveIP.String() {
			liveAttempts.Add(1)
		}
		return nil
	}

	origSlice := []net.IP{deadIP, liveIP}
	out.dnsMu.Lock()
	out.dnsCache[host] = dnsEntry{
		ips:       origSlice,
		expiresAt: time.Now().Add(dnsCacheTTL),
	}
	out.dnsMu.Unlock()

	// First dial fails on deadIP (index 0) and succeeds on liveIP (index 1) -> must promote liveIP to index 0.
	ctx1, cancel1 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel1()
	c1, err := out.Dial(ctx1, host, livePort)
	if err != nil {
		t.Fatalf("first Dial failover failed: %v", err)
	}
	_ = c1.Close()

	if deadAttempts.Load() != 1 || liveAttempts.Load() != 1 {
		t.Fatalf("expected 1 dead attempt + 1 live attempt on first Dial, got dead=%d live=%d", deadAttempts.Load(), liveAttempts.Load())
	}

	// Original slice seen by concurrent readers must NOT have been mutated in place.
	if !origSlice[0].Equal(deadIP) || !origSlice[1].Equal(liveIP) {
		t.Fatalf("promoteCachedIP mutated original slice in place: got %v", origSlice)
	}

	out.dnsMu.RLock()
	cached := out.dnsCache[host]
	out.dnsMu.RUnlock()
	if len(cached.ips) != 2 || !cached.ips[0].Equal(liveIP) || !cached.ips[1].Equal(deadIP) {
		t.Fatalf("expected promoted order [%v, %v], got %v", liveIP, deadIP, cached.ips)
	}

	// Second dial must immediately connect via promoted index 0 without touching deadIP or stalling.
	startSecond := time.Now()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	c2, err := out.Dial(ctx2, host, livePort)
	if err != nil {
		t.Fatalf("second Dial after promotion failed: %v", err)
	}
	_ = c2.Close()
	if deadAttempts.Load() != 1 || liveAttempts.Load() != 2 {
		t.Fatalf("second Dial should skip deadIP and dial liveIP directly: dead=%d live=%d", deadAttempts.Load(), liveAttempts.Load())
	}
	if elapsed := time.Since(startSecond); elapsed >= 300*time.Millisecond {
		t.Fatalf("second Dial stalled for %v despite secondary IP promotion (want <300ms)", elapsed)
	}
}

type countingDeadlineConn struct {
	*net.TCPConn
	readDeadlines  atomic.Int64
	writeDeadlines atomic.Int64
}

func (c *countingDeadlineConn) SetReadDeadline(t time.Time) error {
	c.readDeadlines.Add(1)
	return c.TCPConn.SetReadDeadline(t)
}

func (c *countingDeadlineConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadlines.Add(1)
	return c.TCPConn.SetWriteDeadline(t)
}

// 9. relay throttles SetReadDeadline and SetWriteDeadline instead of calling them on every chunk.
func TestRelayThrottlesDeadlineCalls(t *testing.T) {
	clientSide, proxyClientRaw := tcpPair(t)
	proxyUpRaw, serverSide := tcpPair(t)

	cntClient := &countingDeadlineConn{TCPConn: proxyClientRaw}
	cntUp := &countingDeadlineConn{TCPConn: proxyUpRaw}

	relayDone := make(chan struct{})
	go func() {
		relay(cntClient, cntUp, 5*time.Second)
		close(relayDone)
	}()

	const chunks = 200
	const chunkSize = 16 * 1024
	payload := bytes.Repeat([]byte("R"), chunkSize)

	writeErr := make(chan error, 1)
	go func() {
		for i := 0; i < chunks; i++ {
			if _, err := clientSide.Write(payload); err != nil {
				writeErr <- err
				return
			}
		}
		_ = clientSide.CloseWrite()
		writeErr <- nil
	}()

	nRead, err := io.Copy(io.Discard, serverSide)
	if err != nil {
		t.Fatalf("server drain failed: %v", err)
	}
	if werr := <-writeErr; werr != nil {
		t.Fatalf("client write failed: %v", werr)
	}
	if nRead != chunks*chunkSize {
		t.Fatalf("byte count mismatch: got %d, want %d", nRead, chunks*chunkSize)
	}
	_ = serverSide.CloseWrite()
	_ = clientSide.Close()
	_ = serverSide.Close()

	select {
	case <-relayDone:
	case <-time.After(2 * time.Second):
		t.Fatal("relay did not exit cleanly")
	}

	rdCalls := cntClient.readDeadlines.Load()
	wdCalls := cntUp.writeDeadlines.Load()
	if rdCalls > 15 {
		t.Fatalf("expected throttled SetReadDeadline calls (<=15 for 200 chunks), got %d", rdCalls)
	}
	if wdCalls > 15 {
		t.Fatalf("expected throttled SetWriteDeadline calls (<=15 for 200 chunks), got %d", wdCalls)
	}
}

// 10. run() fails fast on TCP listener bind conflict and cleans up previously opened listeners.
func TestRunFailsFastOnTCPBindConflict(t *testing.T) {
	busyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busyLn.Close()

	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	freeAddr := probeLn.Addr().String()
	_ = probeLn.Close()

	cfg := &Config{
		LogLevel: "error",
		Limits:   testLimits(),
		Outbound: OutboundConfig{DialTimeout: Duration{2 * time.Second}},
		Listeners: []ListenerConfig{
			{Type: "socks5", Listen: freeAddr},
			{Type: "socks5", Listen: busyLn.Addr().String()},
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	err = run(ctx, cfg)
	if err == nil || !strings.Contains(err.Error(), "listen tcp") {
		t.Fatalf("expected run() to fail fast with listen tcp error, got %v", err)
	}

	// Previously opened first listener must have been closed on error.
	rebindLn, err := net.Listen("tcp", freeAddr)
	if err != nil {
		t.Fatalf("first listener %s was leaked after bind failure on second listener: %v", freeAddr, err)
	}
	_ = rebindLn.Close()
}

// 11. Comprehensive SSRF blocking matrix across isNonPublicAddr, isBlockedIP, ResolveTarget, and Outbound.d.Control.
func TestSSRFComprehensiveMatrix(t *testing.T) {
	out, err := NewOutbound(OutboundConfig{
		DialTimeout:  Duration{2 * time.Second},
		BlockPrivate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.d.Control == nil {
		t.Fatal("expected Outbound.d.Control to be installed when BlockPrivate is true")
	}

	if !isNonPublicAddr(netip.Addr{}) {
		t.Fatal("expected invalid netip.Addr{} to be blocked")
	}
	if !isBlockedIP(nil) {
		t.Fatal("expected nil net.IP to be blocked")
	}

	blocked := []string{
		// RFC 1122 0.0.0.0/8 ("this" network)
		"0.0.0.0",
		"0.0.0.1",
		"0.255.255.255",
		// RFC 1918 & IPv6 ULA
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"fc00::1",
		"fd12:3456::1",
		// RFC 6598 CGNAT / Alibaba IMDS / Tailscale + IPv4-mapped IPv6
		"100.64.0.1",
		"100.100.100.100",
		"100.100.100.200",
		"100.127.255.254",
		"::ffff:100.100.100.200",
		// Loopback
		"127.0.0.1",
		"::1",
		"::ffff:127.0.0.1",
		// Link-local / AWS IMDS
		"169.254.169.254",
		"fe80::1",
		"::ffff:169.254.169.254",
		// Special-purpose / TEST-NET / Benchmarking / Reserved / Broadcast
		"192.0.0.1",
		"192.0.2.1",
		"198.18.0.1",
		"198.19.255.254",
		"198.51.100.1",
		"203.0.113.1",
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",
		// IPv6 multicast & transition prefixes (NAT64, Teredo, 6to4, deprecated ::/96)
		"ff01::1",
		"ff02::1",
		"64:ff9b::a9fe:a9fe",
		"64:ff9b:1::1",
		"2001::1",
		"2002:a9fe:a9fe::1",
		"::127.0.0.1",
		"::0.0.0.1",
	}
	for _, s := range blocked {
		addr := netip.MustParseAddr(s)
		if !isNonPublicAddr(addr) {
			t.Errorf("isNonPublicAddr(%s) = false, want true", s)
		}
		if ip := net.ParseIP(s); ip != nil && !isBlockedIP(ip) {
			t.Errorf("isBlockedIP(%s) = false, want true", s)
		}
		if err := out.d.Control("tcp", net.JoinHostPort(s, "80"), nil); err == nil {
			t.Errorf("Outbound.d.Control(%s:80) = nil, want SSRF block error", s)
		}
		if _, err := out.ResolveTarget(context.Background(), s); err == nil {
			t.Errorf("ResolveTarget(%s) = nil error, want SSRF block error", s)
		}
	}

	// Zone-scoped IPv6 must also be rejected.
	if !isNonPublicAddr(netip.MustParseAddr("fe80::1%eth0")) {
		t.Errorf("expected zoned %s to be blocked", "fe80::1%eth0")
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"100.63.255.255",
		"100.128.0.0",
		"2606:4700:4700::1111",
		"2001:4860:4860::8888",
		"2606:2800:220:1:248:1893:25c8:1946",
	}
	for _, s := range allowed {
		addr := netip.MustParseAddr(s)
		if isNonPublicAddr(addr) {
			t.Errorf("isNonPublicAddr(%s) = true, want false for public IP", s)
		}
		if ip := net.ParseIP(s); ip == nil || isBlockedIP(ip) {
			t.Errorf("isBlockedIP(%s) = true, want false for public IP", s)
		}
		if err := out.d.Control("tcp", net.JoinHostPort(s, "443"), nil); err != nil {
			t.Errorf("Outbound.d.Control(%s:443) unexpectedly blocked: %v", s, err)
		}
	}
}

// 12. SWR dnsEntry.refreshing must never stay wedged true when a refresh goroutine joins a dying inFlight failure.
func TestOutboundSWRRefreshingNeverWedgesOnInFlightFailure(t *testing.T) {
	out := newOut(t)
	const host = "swr-nonwedge.example.test"
	oldIP := net.IPv4(93, 184, 216, 10)
	newIP := net.IPv4(93, 184, 216, 34)

	// Seed a stale entry inside the 30-minute SWR window with refreshing=false.
	out.dnsMu.Lock()
	out.dnsCache[host] = dnsEntry{
		ips:        []net.IP{oldIP},
		expiresAt:  time.Now().Add(-time.Minute),
		refreshing: false,
	}
	out.dnsMu.Unlock()

	// Simulate the exact race: prior inFlight call c1 already cleared refreshing in doLookupAndCache
	// and is about to finish failing before deleting itself from out.inFlight.
	dying := &dnsFlightCall{
		done: make(chan struct{}),
		err:  errors.New("transient upstream dns failure"),
	}
	out.flightMu.Lock()
	out.inFlight[host] = dying
	out.flightMu.Unlock()

	// LookupCachedIPs returns stale IP immediately, sets refreshing=true, and spawns SWR goroutine
	// that joins the dying inFlight call.
	got, ok := out.LookupCachedIPs(host)
	if !ok || len(got) != 1 || !got[0].Equal(oldIP) {
		t.Fatalf("expected stale SWR hit %v, got ok=%v ips=%v", oldIP, ok, got)
	}

	// Finish the dying inFlight call (without calling clearDNSRefreshing again, matching c1's exact race!).
	time.Sleep(15 * time.Millisecond)
	out.flightMu.Lock()
	delete(out.inFlight, host)
	out.flightMu.Unlock()
	close(dying.done)

	// SWR goroutine MUST clear cur.refreshing instead of leaving it wedged true for 30 minutes!
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		out.dnsMu.RLock()
		cur := out.dnsCache[host]
		out.dnsMu.RUnlock()
		if !cur.refreshing {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	out.dnsMu.RLock()
	stillWedged := out.dnsCache[host].refreshing
	out.dnsMu.RUnlock()
	if stillWedged {
		t.Fatal("dnsEntry.refreshing stayed wedged true after SWR goroutine joined failing inFlight call")
	}

	// Next LookupCachedIPs must successfully trigger a fresh SWR refresh and update dnsCache to newIP!
	refreshed := make(chan struct{}, 1)
	out.lookupIP = func(ctx context.Context, network, h string) ([]net.IP, error) {
		select {
		case refreshed <- struct{}{}:
		default:
		}
		return []net.IP{newIP}, nil
	}
	_, ok = out.LookupCachedIPs(host)
	if !ok {
		t.Fatal("expected SWR hit on retry")
	}
	select {
	case <-refreshed:
	case <-time.After(2 * time.Second):
		t.Fatal("SWR did not trigger a new refresh after previous failure")
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		out.dnsMu.RLock()
		cur := out.dnsCache[host]
		out.dnsMu.RUnlock()
		if len(cur.ips) == 1 && cur.ips[0].Equal(newIP) && !cur.refreshing {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("dnsCache was not updated to newIP after SWR recovery")
}

// 13. IPv6 outbound.bind sets hasIPv4=false/hasIPv6=true, skips IPv4 A queries, filters v4 IPs, and routes UDP over udp6.
func TestOutboundIPv6BindRoutingAndUDP(t *testing.T) {
	out, err := NewOutbound(OutboundConfig{
		Bind:        "::1",
		DialTimeout: Duration{2 * time.Second},
	})
	if err != nil {
		t.Fatalf("NewOutbound with IPv6 bind ::1 failed: %v", err)
	}
	if out.hasIPv4 {
		t.Fatal("expected hasIPv4 == false when outbound.bind is IPv6")
	}
	if !out.hasIPv6 {
		t.Fatal("expected hasIPv6 == true when outbound.bind is IPv6")
	}

	v4IP := net.IPv4(93, 184, 216, 34)
	v6IP := net.ParseIP("2606:2800:220:1:248:1893:25c8:1946")
	filtered := out.filterRoutableIPs([]net.IP{v4IP, v6IP})
	if len(filtered) != 1 || !filtered[0].Equal(v6IP) {
		t.Fatalf("filterRoutableIPs for IPv6 bind returned %v, want [%v]", filtered, v6IP)
	}

	var mu sync.Mutex
	var queriedProtos []string
	out.lookupIP = func(ctx context.Context, network, host string) ([]net.IP, error) {
		mu.Lock()
		queriedProtos = append(queriedProtos, network)
		mu.Unlock()
		if network == "ip6" {
			return []net.IP{v6IP}, nil
		}
		return []net.IP{v4IP}, nil
	}

	ips, err := out.ResolveTarget(context.Background(), "dualstack-v6bind.example.test")
	if err != nil {
		t.Fatalf("ResolveTarget with IPv6 bind failed: %v", err)
	}
	if len(ips) != 1 || !ips[0].Equal(v6IP) {
		t.Fatalf("expected IPv6 target %v, got %v", v6IP, ips)
	}
	mu.Lock()
	for _, p := range queriedProtos {
		if p == "ip4" {
			mu.Unlock()
			t.Fatalf("IPv6-bound Outbound unexpectedly queried ip4 (protos=%v)", queriedProtos)
		}
	}
	mu.Unlock()

	// Verify UDPManager.sendResolved respects hasIPv4=false/hasIPv6=true.
	udpMgr := NewUDPManager(out, 10*time.Second)
	t.Cleanup(func() { udpMgr.Close() })

	// IPv4-only destination with IPv6 bind must return an address-family mismatch error cleanly.
	if err := udpMgr.sendResolved("v6bind:v4only", []net.IP{net.IPv4(127, 0, 0, 1)}, 9999, []byte("x"), nil, 0); err == nil {
		t.Fatal("expected IPv4-only dst with IPv6 outbound.bind to fail cleanly")
	}

	// If host supports IPv6 loopback UDP, verify mixed [v4, v6] resolves to ::1 over udp6 and echoes cleanly!
	echo6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if err != nil {
		return
	}
	t.Cleanup(func() { _ = echo6.Close() })
	go func() {
		buf := make([]byte, 1024)
		for {
			n, raddr, rerr := echo6.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			_, _ = echo6.WriteToUDP(buf[:n], raddr)
		}
	}()
	echoPort := echo6.LocalAddr().(*net.UDPAddr).Port
	echoCh := make(chan string, 1)
	err = udpMgr.sendResolved(
		"v6bind:mixed",
		[]net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		echoPort,
		[]byte("ipv6-bind-udp-ok"),
		func(_ string, _ int, resp []byte) error {
			echoCh <- string(resp)
			return nil
		},
		0,
	)
	if err != nil {
		t.Fatalf("UDP sendResolved with IPv6 bind failed: %v", err)
	}
	select {
	case got := <-echoCh:
		if got != "ipv6-bind-udp-ok" {
			t.Fatalf("unexpected IPv6 UDP echo: got %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for IPv6-bound UDP echo")
	}
}

// 14. Config.validate rejects negative Limits and negative Outbound.DialTimeout.
func TestConfigLimitsRejectNegativeValues(t *testing.T) {
	base := func() *Config {
		return &Config{
			Listeners: []ListenerConfig{{Type: "socks5", Listen: "127.0.0.1:1080"}},
		}
	}
	if err := base().validate(); err != nil {
		t.Fatalf("expected valid zero-default Limits to pass validate(), got %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"negative max_conns", func(c *Config) { c.Limits.MaxConns = -1 }},
		{"negative max_conns_per_ip", func(c *Config) { c.Limits.MaxConnsPerIP = -5 }},
		{"negative ban_after_failures", func(c *Config) { c.Limits.BanAfterFailures = -2 }},
		{"negative idle_timeout", func(c *Config) { c.Limits.IdleTimeout = Duration{-time.Second} }},
		{"negative handshake_timeout", func(c *Config) { c.Limits.HandshakeTimeout = Duration{-time.Second} }},
		{"negative ban_duration", func(c *Config) { c.Limits.BanDuration = Duration{-time.Second} }},
		{"negative shutdown_grace", func(c *Config) { c.Limits.ShutdownGrace = Duration{-time.Second} }},
		{"negative dial_timeout", func(c *Config) { c.Outbound.DialTimeout = Duration{-time.Second} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base()
			tc.mutate(c)
			if err := c.validate(); err == nil {
				t.Fatalf("expected validate() error for %s, got nil", tc.name)
			}
		})
	}
}
