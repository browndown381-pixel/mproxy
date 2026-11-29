package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// buildTestDNSReplyWithRCode parses a standard DNS query (A=1 or AAAA=28) and builds a valid DNS response with the given RCODE.
func buildTestDNSReplyWithRCode(query []byte, rcode uint16, aIP net.IP, aaaaIP net.IP) (qname string, qtype uint16, resp []byte) {
	if len(query) < 12 {
		return "", 0, nil
	}
	pos := 12
	var labels []string
	for pos < len(query) && query[pos] != 0 {
		l := int(query[pos])
		if l&0xC0 != 0 || pos+1+l > len(query) {
			return "", 0, nil
		}
		labels = append(labels, string(query[pos+1:pos+1+l]))
		pos += 1 + l
	}
	if pos+5 > len(query) {
		return "", 0, nil
	}
	qname = strings.ToLower(strings.Join(labels, "."))
	qtype = binary.BigEndian.Uint16(query[pos+1 : pos+3])
	endQuestion := pos + 5

	resp = make([]byte, 12, endQuestion+32)
	copy(resp[0:2], query[0:2])
	binary.BigEndian.PutUint16(resp[2:4], 0x8180|(rcode&0x000F)) // QR=1, RD=1, RA=1, RCODE=rcode
	binary.BigEndian.PutUint16(resp[4:6], 1)                     // QDCOUNT=1

	var rdata []byte
	if rcode == 0 {
		if qtype == 1 && aIP != nil {
			if ip4 := aIP.To4(); ip4 != nil {
				rdata = ip4
			}
		} else if qtype == 28 && aaaaIP != nil {
			if ip16 := aaaaIP.To16(); ip16 != nil && aaaaIP.To4() == nil {
				rdata = ip16
			}
		}
	}

	if len(rdata) > 0 {
		binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
	}
	resp = append(resp, query[12:endQuestion]...)
	if len(rdata) > 0 {
		ans := make([]byte, 12+len(rdata))
		binary.BigEndian.PutUint16(ans[0:2], 0xC00C) // pointer to QNAME
		binary.BigEndian.PutUint16(ans[2:4], qtype)
		binary.BigEndian.PutUint16(ans[4:6], 1) // IN
		binary.BigEndian.PutUint32(ans[6:10], 60)
		binary.BigEndian.PutUint16(ans[10:12], uint16(len(rdata)))
		copy(ans[12:], rdata)
		resp = append(resp, ans...)
	}
	return qname, qtype, resp
}

// buildTestDNSReply parses a standard DNS query (A=1 or AAAA=28) and builds a valid NOERROR DNS response.
func buildTestDNSReply(query []byte, aIP net.IP, aaaaIP net.IP) (qname string, qtype uint16, resp []byte) {
	return buildTestDNSReplyWithRCode(query, 0, aIP, aaaaIP)
}

func TestFastDNSImmediateIPv4IgnoresSlowAAAA(t *testing.T) {
	// 1. Verify bare IP & IPv6 normalization in normalizeDNSServers and external FQDN rooting.
	norm, custom := normalizeDNSServers([]string{" 1.1.1.1 ", "2606:4700:4700::1111", "8.8.8.8:5353", ""})
	if !custom || len(norm) != 3 || norm[0] != "1.1.1.1:53" || norm[1] != "[2606:4700:4700::1111]:53" || norm[2] != "8.8.8.8:5353" {
		t.Fatalf("unexpected normalizeDNSServers result: custom=%v norm=%v", custom, norm)
	}
	for _, tc := range []struct {
		in, want string
	}{
		{"dual.fastnet.test", "dual.fastnet.test."},
		{"dual.fastnet.test.", "dual.fastnet.test."},
		{"localhost", "localhost"},
		{"1.1.1.1", "1.1.1.1"},
		{"2001:4860:4860::8888", "2001:4860:4860::8888"},
		{"", ""},
	} {
		if got := fqdnForExternalDNS(tc.in); got != tc.want {
			t.Fatalf("fqdnForExternalDNS(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// 2. Start a dead DNS server (drops everything) and a dual-stack DNS server:
	//    - "dual.fastnet.test": A replies in 2ms (93.184.216.34), AAAA stalls for 2.2s!
	//    - "v6only.fastnet.test": A replies immediately with NODATA (0 records), AAAA replies in 2ms with 2606:2800:220:1:248:1893:25c8:1946!
	//    - Any unrecognized qname (e.g., Linux /etc/resolv.conf search-domain suffixes): replies immediately with NXDOMAIN (RCODE=3)!
	deadDNS, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = deadDNS.Close() })

	dualDNS, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	stopDNS := make(chan struct{})
	t.Cleanup(func() {
		close(stopDNS)
		_ = dualDNS.Close()
	})

	wantV4 := net.IPv4(93, 184, 216, 34)
	wantV6 := net.ParseIP("2606:2800:220:1:248:1893:25c8:1946")
	var nxdomainQueries atomic.Int32

	go func() {
		buf := make([]byte, 1500)
		for {
			n, raddr, rerr := dualDNS.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			go func(q []byte, dst *net.UDPAddr) {
				if len(q) < 12 {
					return
				}
				// Peek QNAME and QTYPE via helper
				qname, qtype, _ := buildTestDNSReply(q, nil, nil)
				switch qname {
				case "dual.fastnet.test":
					if qtype == 28 {
						// Slow AAAA (>2s) MUST never block IPv4 resolution!
						select {
						case <-stopDNS:
							return
						case <-time.After(2200 * time.Millisecond):
						}
						_, _, reply := buildTestDNSReply(q, wantV4, wantV6)
						if reply != nil {
							_, _ = dualDNS.WriteToUDP(reply, dst)
						}
						return
					}
					select {
					case <-stopDNS:
						return
					case <-time.After(2 * time.Millisecond):
					}
					_, _, reply := buildTestDNSReply(q, wantV4, nil)
					if reply != nil {
						_, _ = dualDNS.WriteToUDP(reply, dst)
					}
				case "v6only.fastnet.test":
					select {
					case <-stopDNS:
						return
					case <-time.After(2 * time.Millisecond):
					}
					_, _, reply := buildTestDNSReply(q, nil, wantV6)
					if reply != nil {
						_, _ = dualDNS.WriteToUDP(reply, dst)
					}
				default:
					nxdomainQueries.Add(1)
					_, _, reply := buildTestDNSReplyWithRCode(q, 3, nil, nil) // RCODE=3 (NXDOMAIN), flags=0x8183
					if reply != nil {
						_, _ = dualDNS.WriteToUDP(reply, dst)
					}
				}
			}(pkt, raddr)
		}
	}()

	out, err := NewOutbound(OutboundConfig{
		DialTimeout:  Duration{3 * time.Second},
		BlockPrivate: true,
		DNSServers:   []string{deadDNS.LocalAddr().String(), dualDNS.LocalAddr().String()},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Inject a per-Outbound sysResolver pointing to deadDNS (without mutating global net.DefaultResolver)
	// while passing explicit DNSServers so Outbound exercises the full parallel multi-DNS racer.
	out.sysResolver = &net.Resolver{
		PreferGo: true,
		Dial:     udpDialTo(deadDNS.LocalAddr().String(), nil),
	}
	out.hasIPv6 = true // Enable dual-stack IPv6 fallback

	// 2a. Dual-stack domain with dead first DNS + 2.2s slow AAAA MUST return IPv4 promptly without stalling on AAAA!
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	start := time.Now()
	ips, err := out.ResolveTarget(ctx, "dual.fastnet.test")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ResolveTarget(dual.fastnet.test) failed: %v", err)
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("ResolveTarget waited too long (%v >= 500ms); should return IPv4 immediately without waiting for 2.2s slow AAAA", elapsed)
	}
	if len(ips) != 1 || !ips[0].Equal(wantV4) {
		t.Fatalf("unexpected resolved IPs for dual.fastnet.test: got %v, want [%v]", ips, wantV4)
	}

	// Verify LookupCachedIPs hits in ~nanoseconds and supports SWR background refresh.
	cachedIPs, hit := out.LookupCachedIPs("dual.fastnet.test")
	if !hit || len(cachedIPs) != 1 || !cachedIPs[0].Equal(wantV4) {
		t.Fatalf("LookupCachedIPs miss or mismatch: hit=%v ips=%v", hit, cachedIPs)
	}
	out.dnsMu.Lock()
	out.dnsCache["dual.fastnet.test"] = dnsEntry{
		ips:       cachedIPs,
		expiresAt: time.Now().Add(-10 * time.Second), // inside 2m SWR window
	}
	out.dnsMu.Unlock()
	startSWR := time.Now()
	swrIPs, swrHit := out.LookupCachedIPs("dual.fastnet.test")
	if !swrHit || len(swrIPs) != 1 || !swrIPs[0].Equal(wantV4) || time.Since(startSWR) >= 100*time.Millisecond {
		t.Fatalf("LookupCachedIPs SWR failed: hit=%v ips=%v elapsed=%v", swrHit, swrIPs, time.Since(startSWR))
	}

	// 2b. IPv6-only domain (empty A record) MUST fall back cleanly to AAAA when hasIPv6 == true,
	//     without leaking Linux /etc/resolv.conf search-domain suffixes to external resolvers!
	ctxV6, cancelV6 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelV6()
	startV6 := time.Now()
	ipsV6, err := out.ResolveTarget(ctxV6, "v6only.fastnet.test")
	elapsedV6 := time.Since(startV6)
	if err != nil {
		t.Fatalf("ResolveTarget(v6only.fastnet.test) failed: %v", err)
	}
	if elapsedV6 >= 500*time.Millisecond {
		t.Fatalf("IPv6 fallback took too long: %v", elapsedV6)
	}
	if len(ipsV6) != 1 || !ipsV6[0].Equal(wantV6) {
		t.Fatalf("unexpected IPv6 fallback result: got %v, want [%v]", ipsV6, wantV6)
	}
	if cachedV6, okV6 := out.LookupCachedIPs("v6only.fastnet.test"); !okV6 || len(cachedV6) != 1 || !cachedV6[0].Equal(wantV6) {
		t.Fatalf("expected v6only.fastnet.test cached under unrooted host key, got hit=%v ips=%v", okV6, cachedV6)
	}
	if leaked := nxdomainQueries.Load(); leaked != 0 {
		t.Fatalf("external DNS resolver sent %d unexpected/search-suffixed queries (want 0 due to trailing-dot FQDN rooting)", leaked)
	}

	// 2c. Regression check: unrecognized / search-domain suffixed query to dualDNS MUST return NXDOMAIN immediately (never hang).
	directRes := &net.Resolver{
		PreferGo: true,
		Dial:     udpDialTo(dualDNS.LocalAddr().String(), nil),
	}
	ctxNX, cancelNX := context.WithTimeout(context.Background(), time.Second)
	defer cancelNX()
	startNX := time.Now()
	_, nxErr := directRes.LookupIP(ctxNX, "ip4", "v6only.fastnet.test.bx.internal.cloudapp.net")
	elapsedNX := time.Since(startNX)
	var dnsErr *net.DNSError
	if !errors.As(nxErr, &dnsErr) || !dnsErr.IsNotFound {
		t.Fatalf("expected immediate NXDOMAIN (IsNotFound) for search-suffixed qname, got err=%v (elapsed=%v)", nxErr, elapsedNX)
	}
	if elapsedNX >= 300*time.Millisecond {
		t.Fatalf("search-suffixed qname NXDOMAIN reply took too long (%v >= 300ms)", elapsedNX)
	}
	if gotNX := nxdomainQueries.Load(); gotNX == 0 {
		t.Fatal("expected dualDNS default branch to serve at least 1 NXDOMAIN reply")
	}

	// Verify buildTestDNSReplyWithRCode emits exact NXDOMAIN flags (0x8183) and ANCOUNT=0.
	sampleQuery := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x06, 'v', '6', 'o', 'n', 'l', 'y', 0x04, 't', 'e', 's', 't', 0x00,
		0x00, 0x01, 0x00, 0x01,
	}
	qn, qt, nxWire := buildTestDNSReplyWithRCode(sampleQuery, 3, wantV4, wantV6)
	if qn != "v6only.test" || qt != 1 || len(nxWire) < 12 {
		t.Fatalf("unexpected NXDOMAIN wire helper result: qname=%q qtype=%d len=%d", qn, qt, len(nxWire))
	}
	if flags := binary.BigEndian.Uint16(nxWire[2:4]); flags != 0x8183 {
		t.Fatalf("expected NXDOMAIN flags 0x8183, got 0x%04x", flags)
	}
	if ancount := binary.BigEndian.Uint16(nxWire[6:8]); ancount != 0 {
		t.Fatalf("expected NXDOMAIN ANCOUNT=0, got %d", ancount)
	}
}

func TestOutboundHappyEyeballsStaggeredRace(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var openServerConns atomic.Int32
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			openServerConns.Add(1)
			go func(conn net.Conn) {
				defer func() {
					_ = conn.Close()
					openServerConns.Add(-1)
				}()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	livePort := ln.Addr().(*net.TCPAddr).Port

	out, err := NewOutbound(OutboundConfig{
		DialTimeout:        Duration{3 * time.Second},
		HappyEyeballsDelay: Duration{150 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}

	stopBlackhole := make(chan struct{})
	t.Cleanup(func() { close(stopBlackhole) })

	blackholeIP := net.IPv4(127, 0, 0, 2)
	fastIP := net.IPv4(127, 0, 0, 1)

	var blackholeDials, fastDials atomic.Int32
	out.d.Control = func(_, address string, _ syscall.RawConn) error {
		h, _, sErr := net.SplitHostPort(address)
		if sErr != nil {
			return sErr
		}
		if h == blackholeIP.String() {
			blackholeDials.Add(1)
			select {
			case <-stopBlackhole:
			case <-time.After(2500 * time.Millisecond):
			}
			return errors.New("blackhole timeout")
		}
		if h == fastIP.String() {
			fastDials.Add(1)
			time.Sleep(10 * time.Millisecond)
		}
		return nil
	}

	const host = "happy-eyeballs.fastnet.test"
	out.dnsMu.Lock()
	out.dnsCache[host] = dnsEntry{
		ips:       []net.IP{blackholeIP, fastIP},
		expiresAt: time.Now().Add(dnsCacheTTL),
	}
	out.dnsMu.Unlock()

	// 1. First Dial: ips[0] blackholes forever, ips[1] launches at 150ms and responds in 10ms -> ~160ms total!
	ctx1, cancel1 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel1()
	start1 := time.Now()
	c1, err := out.Dial(ctx1, host, livePort)
	elapsed1 := time.Since(start1)
	if err != nil {
		t.Fatalf("first Happy Eyeballs Dial failed: %v", err)
	}
	if elapsed1 < 130*time.Millisecond || elapsed1 > 900*time.Millisecond {
		_ = c1.Close()
		t.Fatalf("expected Happy Eyeballs race to succeed in ~150-800ms (not 2500ms), got %v", elapsed1)
	}
	expectEcho(t, c1, "happy-eyeballs-echo-1")
	_ = c1.Close()

	// Verify ips[1] was promoted to index 0 in dnsCache.
	cached, ok := out.LookupCachedIPs(host)
	if !ok || len(cached) != 2 || !cached[0].Equal(fastIP) {
		t.Fatalf("expected %v promoted to index 0, got %v", fastIP, cached)
	}

	// 2. Second Dial: promoted ips[0] == fastIP connects directly (~10ms) without touching blackholeIP!
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	start2 := time.Now()
	c2, err := out.Dial(ctx2, host, livePort)
	elapsed2 := time.Since(start2)
	if err != nil {
		t.Fatalf("second Dial after promotion failed: %v", err)
	}
	if elapsed2 >= 250*time.Millisecond {
		_ = c2.Close()
		t.Fatalf("expected promoted second Dial to complete promptly (<250ms), got %v", elapsed2)
	}
	if gotBH := blackholeDials.Load(); gotBH != 1 {
		_ = c2.Close()
		t.Fatalf("expected blackholeIP not to be dialed again after promotion, got %d dials", gotBH)
	}
	expectEcho(t, c2, "happy-eyeballs-echo-2")
	_ = c2.Close()

	// 3. Simultaneous two-winner race: use an isolated Outbound so we never mutate out.d.Control while
	//    candidate 0's blackhole goroutine from step 1 is still winding down.
	outSim, err := NewOutbound(OutboundConfig{
		DialTimeout:        Duration{3 * time.Second},
		HappyEyeballsDelay: Duration{150 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	var simAttempt atomic.Int32
	outSim.d.Control = func(_, _ string, _ syscall.RawConn) error {
		n := simAttempt.Add(1)
		if n == 1 {
			// Candidate 0 completes around 175ms (just after candidate 1 is launched at 150ms and completes at ~160ms).
			time.Sleep(175 * time.Millisecond)
		} else {
			time.Sleep(10 * time.Millisecond)
		}
		return nil
	}
	const simHost = "simultaneous-race.fastnet.test"
	outSim.dnsMu.Lock()
	outSim.dnsCache[simHost] = dnsEntry{
		ips:       []net.IP{fastIP, fastIP},
		expiresAt: time.Now().Add(dnsCacheTTL),
	}
	outSim.dnsMu.Unlock()

	cSim, err := outSim.Dial(context.Background(), simHost, livePort)
	if err != nil {
		t.Fatalf("simultaneous race Dial failed: %v", err)
	}
	expectEcho(t, cSim, "winner-socket-active")
	// Allow candidate 0's 175ms delayed dial to finish and auto-close its losing connection.
	time.Sleep(60 * time.Millisecond)
	_ = cSim.Close()

	deadline := time.Now().Add(time.Second)
	for openServerConns.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if leaked := openServerConns.Load(); leaked != 0 {
		t.Fatalf("leaked %d server TCP socket(s) after Happy Eyeballs parallel race", leaked)
	}
}

func TestUDPOrderedAsyncDNSAndBlockQUICOnTCP(t *testing.T) {
	// Start an order-recording echo UDP server.
	uaddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvConn, err := net.ListenUDP("udp", uaddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srvConn.Close() })
	srvPort := srvConn.LocalAddr().(*net.UDPAddr).Port

	const packetCount = 10
	recvCh := make(chan string, packetCount+8)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, raddr, rErr := srvConn.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			msg := string(buf[:n])
			recvCh <- msg
			_, _ = srvConn.WriteToUDP(buf[:n], raddr)
		}
	}()

	out, err := NewOutbound(OutboundConfig{
		DialTimeout: Duration{3 * time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}

	var dnsCalls atomic.Int32
	out.lookupIP = func(ctx context.Context, _, _ string) ([]net.IP, error) {
		dnsCalls.Add(1)
		time.Sleep(200 * time.Millisecond)
		return []net.IP{net.IPv4(127, 0, 0, 1)}, nil
	}

	udpMgr := NewUDPManager(out, 10*time.Second)
	t.Cleanup(func() { udpMgr.Close() })

	// 1. Send 10 numbered UDP packets [0..9] back-to-back to a 200ms slow-DNS domain:
	//    - All 10 SendPacket calls MUST return non-blocking (<150ms total, before the 200ms lookup completes!)
	//    - Echo UDP server MUST receive all 10 packets in strict FIFO order 0..9!
	echoCh := make(chan string, packetCount)
	respCb := func(_ string, _ int, resp []byte) error {
		echoCh <- string(resp)
		return nil
	}

	scratch := make([]byte, 16)
	startSend := time.Now()
	for i := 0; i < packetCount; i++ {
		s := fmt.Sprintf("pkt-%d", i)
		n := copy(scratch, s)
		if err := udpMgr.SendPacket("hy2:fifo:1", "ordered80ms.fastnet.test", srvPort, scratch[:n], respCb); err != nil {
			t.Fatalf("SendPacket %d failed: %v", i, err)
		}
		// Mutate caller buffer immediately to ensure async queue copies each packet safely.
		scratch[0] = 'Z'
	}
	sendElapsed := time.Since(startSend)
	if sendElapsed >= 150*time.Millisecond {
		t.Fatalf("10 async SendPacket calls took %v (want <150ms non-blocking while DNS takes 200ms)", sendElapsed)
	}

	for i := 0; i < packetCount; i++ {
		want := fmt.Sprintf("pkt-%d", i)
		select {
		case got := <-recvCh:
			if got != want {
				t.Fatalf("UDP packet arrived out of FIFO order at index %d: got %q, want %q", i, got, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for packet %d at UDP server", i)
		}
	}
	for i := 0; i < packetCount; i++ {
		select {
		case <-echoCh:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for echo %d", i)
		}
	}
	if gotCalls := dnsCalls.Load(); gotCalls != 1 {
		t.Fatalf("expected exactly 1 coalesced DNS lookup for 10 queued packets, got %d", gotCalls)
	}
	udpMgr.RemoveSession("hy2:fifo:1")

	// 2. Verify TCP-tunneled UDP keys block port 443 immediately with errQUICBlockedOnTCP and zero DNS/socket allocation,
	//    while port 53 succeeds and native UDP ("hy2:1:1", "ss:...") to port 443 succeeds!
	dnsCalls.Store(0)
	for _, tcpKey := range []string{"xudp:1:1", "anytls:1:1", "trojan:1", "vless:1", "socks5:127.0.0.1:5000"} {
		err := udpMgr.SendPacket(tcpKey, "unraced-quic.fastnet.test", 443, []byte("quic-chlo"), nil)
		if !errors.Is(err, errQUICBlockedOnTCP) {
			t.Fatalf("key %q to port 443: expected errQUICBlockedOnTCP, got %v", tcpKey, err)
		}
	}
	if dnsCalls.Load() != 0 {
		t.Fatalf("blocked QUIC triggered %d DNS lookups (want 0)", dnsCalls.Load())
	}
	if udpMgr.activeSess.Load() != 0 {
		t.Fatalf("blocked QUIC allocated %d UDP sessions (want 0)", udpMgr.activeSess.Load())
	}

	// Port 53 over TCP-tunneled keys MUST succeed.
	for _, tcpKey := range []string{"xudp:1:1", "anytls:1:1", "trojan:1"} {
		if err := udpMgr.SendPacket(tcpKey, "127.0.0.1", 53, []byte("dns-query"), nil); err != nil {
			t.Fatalf("key %q to port 53 failed: %v", tcpKey, err)
		}
		udpMgr.RemoveSession(tcpKey)
	}

	// "hy2:1:1" and "ss:1" to port 443 MUST succeed (UDP over QUIC/native UDP is never blocked).
	for _, udpKey := range []string{"hy2:1:1", "ss:127.0.0.1:9000"} {
		if err := udpMgr.SendPacket(udpKey, "127.0.0.1", 443, []byte("quic-ok"), nil); err != nil {
			t.Fatalf("native UDP key %q to port 443 should succeed, got %v", udpKey, err)
		}
		udpMgr.RemoveSession(udpKey)
	}

	// 3. Verify Trojan UDP associate loop survives a blocked UDP:443 packet and echoes the next UDP packet!
	lim := testLimits()
	tg := NewGuard(lim)
	t.Cleanup(tg.Close)
	th, err := newTrojanHandler(ListenerConfig{
		Type:      "trojan",
		Passwords: []string{"trojan-pw"},
	}, out, tg, lim, udpMgr)
	if err != nil {
		t.Fatal(err)
	}
	trojanSrv := startServer(t, th.handle, lim)
	tc, err := net.Dial("tcp", trojanSrv)
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()

	sum224 := sha256.Sum224([]byte("trojan-pw"))
	hexHash := hex.EncodeToString(sum224[:])
	// Trojan UDP Associate handshake header (cmd = 0x03)
	var trojanReq bytes.Buffer
	trojanReq.WriteString(hexHash + "\r\n")
	trojanReq.WriteByte(0x03)
	hdrInit, _ := writeAddr(nil, "127.0.0.1", srvPort)
	trojanReq.Write(hdrInit)
	trojanReq.WriteString("\r\n")

	// Frame 1 -> 127.0.0.1:443 (blocked QUIC over TCP; must NOT close Trojan UDP associate connection)
	f1Addr, _ := writeAddr(nil, "127.0.0.1", 443)
	trojanReq.Write(f1Addr)
	_ = binary.Write(&trojanReq, binary.BigEndian, uint16(4))
	trojanReq.WriteString("\r\nquic")

	// Frame 2 -> 127.0.0.1:srvPort (must echo cleanly!)
	wantTrojanEcho := "trojan-after-443"
	f2Addr, _ := writeAddr(nil, "127.0.0.1", srvPort)
	trojanReq.Write(f2Addr)
	_ = binary.Write(&trojanReq, binary.BigEndian, uint16(len(wantTrojanEcho)))
	trojanReq.WriteString("\r\n" + wantTrojanEcho)

	if _, err := tc.Write(trojanReq.Bytes()); err != nil {
		t.Fatalf("write trojan udp frames: %v", err)
	}
	_ = tc.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _, err = readAddr(tc)
	if err != nil {
		t.Fatalf("trojan UDP associate died after blocked UDP:443 frame: %v", err)
	}
	var tLen uint16
	if err := binary.Read(tc, binary.BigEndian, &tLen); err != nil {
		t.Fatal(err)
	}
	var crlf [2]byte
	_, _ = io.ReadFull(tc, crlf[:])
	tPay := make([]byte, tLen)
	if _, err := io.ReadFull(tc, tPay); err != nil || string(tPay) != wantTrojanEcho {
		t.Fatalf("trojan UDP echo mismatch: got %q, err=%v", tPay, err)
	}
	<-recvCh // drain server record for Frame 2

	// 4. Verify SOCKS5 UDP associate loop survives a blocked UDP:443 datagram and echoes the next datagram!
	sg := NewGuard(lim)
	t.Cleanup(sg.Close)
	sh := &socks5Handler{
		out:    out,
		guard:  sg,
		lim:    lim,
		udpMgr: udpMgr,
	}
	socksSrv := startServer(t, sh.handle, lim)
	sc, err := net.Dial("tcp", socksSrv)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	_, _ = sc.Write([]byte{5, 1, 0})
	sRep := make([]byte, 2)
	_, _ = io.ReadFull(sc, sRep)
	_, _ = sc.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	uRep := make([]byte, 10)
	if _, err := io.ReadFull(sc, uRep); err != nil || uRep[1] != 0 {
		t.Fatalf("socks5 udp associate failed: %v, err=%v", uRep, err)
	}
	bndIP := net.IP(uRep[4:8]).String()
	bndPort := int(binary.BigEndian.Uint16(uRep[8:10]))
	socksUDPAddr, _ := net.ResolveUDPAddr("udp", hostPort(bndIP, bndPort))

	cUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer cUDP.Close()

	// Datagram 1 -> 127.0.0.1:443 (blocked QUIC; must NOT terminate SOCKS5 UDP associate loop)
	s5Hdr443, _ := writeAddr([]byte{0, 0, 0}, "127.0.0.1", 443)
	_, _ = cUDP.WriteToUDP(append(s5Hdr443, []byte("quic")...), socksUDPAddr)

	// Datagram 2 -> 127.0.0.1:srvPort (must echo cleanly!)
	wantSocksEcho := "socks5-after-443"
	s5HdrEcho, _ := writeAddr([]byte{0, 0, 0}, "127.0.0.1", srvPort)
	_, _ = cUDP.WriteToUDP(append(s5HdrEcho, []byte(wantSocksEcho)...), socksUDPAddr)

	s5Buf := make([]byte, 512)
	_ = cUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	sn, _, err := cUDP.ReadFromUDP(s5Buf)
	if err != nil || sn < 10 || string(s5Buf[10:sn]) != wantSocksEcho {
		t.Fatalf("socks5 UDP echo after blocked 443 failed: n=%d got=%q err=%v", sn, s5Buf[:max(0, sn)], err)
	}
	<-recvCh
}

func TestConfigPhase2SchemaAndAnyTLSValidation(t *testing.T) {
	certFile, keyFile := selfSigned(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	rawJSON := fmt.Sprintf(`{
  "outbound": {
    "dial_timeout": "6s",
    "dns_servers": ["1.1.1.1", "8.8.8.8:53"]
  },
  "listeners": [
    {
      "type": "anytls",
      "listen": "127.0.0.1:8443",
      "tls": {"cert": %s, "key": %s},
      "anytls": {"password": "s3cr3t-anytls", "padding_scheme": ["stop=8"]}
    },
    {
      "type": "vless",
      "listen": "127.0.0.1:443",
      "flow": "xtls-rprx-vision",
      "passwords": ["a5e18239-6523-446f-b258-2e06180632a7"],
      "reality": {
        "dest": "www.microsoft.com:443",
        "server_names": ["www.microsoft.com"],
        "private_key": "priv",
        "short_ids": ["abcd"]
      }
    }
  ]
}`, strconv.Quote(certFile), strconv.Quote(keyFile))

	if err := os.WriteFile(cfgPath, []byte(rawJSON), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		t.Fatalf("loadConfig failed on valid anytls + vision config: %v", err)
	}
	if cfg.Outbound.HappyEyeballsDelay.Duration != 150*time.Millisecond {
		t.Fatalf("expected default HappyEyeballsDelay 150ms, got %v", cfg.Outbound.HappyEyeballsDelay.Duration)
	}
	if !cfg.Outbound.IsBlockQUICOnTCP() {
		t.Fatal("expected default IsBlockQUICOnTCP() == true")
	}
	if cfg.Listeners[1].Flow != "xtls-rprx-vision" {
		t.Fatalf("expected flow xtls-rprx-vision, got %q", cfg.Listeners[1].Flow)
	}

	// Reject anytls without TLS/Reality/WS, and reject anytls without password.
	badNoTLS := &Config{Listeners: []ListenerConfig{{Type: "anytls", Listen: ":8443", Password: "pw"}}}
	if err := badNoTLS.validate(); err == nil {
		t.Fatal("expected anytls without tls/reality/ws to fail validate()")
	}
	badNoPW := &Config{Listeners: []ListenerConfig{{Type: "anytls", Listen: ":8443", TLS: &TLSConfig{Cert: certFile, Key: keyFile}}}}
	if err := badNoPW.validate(); err == nil {
		t.Fatal("expected anytls without password to fail validate()")
	}
}

func TestHedgedDNSDefaultModePreservesLocalityAndDemotesFailedIP(t *testing.T) {
	if dnsCacheTTL != 10*time.Minute {
		t.Fatalf("expected dnsCacheTTL=10m, got %v", dnsCacheTTL)
	}
	if dnsCacheSWRWindow != 30*time.Minute {
		t.Fatalf("expected dnsCacheSWRWindow=30m, got %v", dnsCacheSWRWindow)
	}

	sysDNS, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	extDNS, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = sysDNS.Close()
		t.Fatal(err)
	}
	stopDNS := make(chan struct{})
	t.Cleanup(func() {
		close(stopDNS)
		_ = sysDNS.Close()
		_ = extDNS.Close()
	})

	localEdgeIP := net.IPv4(93, 184, 216, 10)
	slowSysIP := net.IPv4(93, 184, 216, 11)
	extFallbackIP := net.IPv4(93, 184, 216, 99)

	var sysQueries, extQueries atomic.Int32

	go func() {
		buf := make([]byte, 1500)
		for {
			n, raddr, rerr := sysDNS.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			sysQueries.Add(1)
			go func(q []byte, dst *net.UDPAddr) {
				qname, _, _ := buildTestDNSReply(q, nil, nil)
				switch strings.TrimSuffix(qname, ".") {
				case "fast-local.hedged.test":
					select {
					case <-stopDNS:
						return
					case <-time.After(2 * time.Millisecond):
					}
					_, _, reply := buildTestDNSReply(q, localEdgeIP, nil)
					if reply != nil {
						_, _ = sysDNS.WriteToUDP(reply, dst)
					}
				case "slow-local.hedged.test":
					select {
					case <-stopDNS:
						return
					case <-time.After(350 * time.Millisecond):
					}
					_, _, reply := buildTestDNSReply(q, slowSysIP, nil)
					if reply != nil {
						_, _ = sysDNS.WriteToUDP(reply, dst)
					}
				case "fail-local.hedged.test":
					select {
					case <-stopDNS:
						return
					case <-time.After(2 * time.Millisecond):
					}
					// RCODE=2 (SERVFAIL) -> non-definitive failure, triggers immediate external hedge!
					_, _, reply := buildTestDNSReplyWithRCode(q, 2, nil, nil)
					if reply != nil {
						_, _ = sysDNS.WriteToUDP(reply, dst)
					}
				default:
					_, _, reply := buildTestDNSReplyWithRCode(q, 3, nil, nil)
					if reply != nil {
						_, _ = sysDNS.WriteToUDP(reply, dst)
					}
				}
			}(pkt, raddr)
		}
	}()

	go func() {
		buf := make([]byte, 1500)
		for {
			n, raddr, rerr := extDNS.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			extQueries.Add(1)
			go func(q []byte, dst *net.UDPAddr) {
				select {
				case <-stopDNS:
					return
				case <-time.After(3 * time.Millisecond):
				}
				_, _, reply := buildTestDNSReply(q, extFallbackIP, nil)
				if reply != nil {
					_, _ = extDNS.WriteToUDP(reply, dst)
				}
			}(pkt, raddr)
		}
	}()

	// Default production mode: DNSServers omitted -> customDNSConfigured == false.
	out, err := NewOutbound(OutboundConfig{
		DialTimeout:  Duration{3 * time.Second},
		BlockPrivate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.customDNSConfigured {
		t.Fatal("expected customDNSConfigured == false when DNSServers is empty")
	}
	extAddr := extDNS.LocalAddr().String()
	extRes := &net.Resolver{
		PreferGo: true,
		Dial:     udpDialTo(extAddr, nil),
	}
	out.sysResolver = &net.Resolver{
		PreferGo: true,
		Dial:     udpDialTo(sysDNS.LocalAddr().String(), nil),
	}
	out.dnsServers = []string{extAddr, extAddr}
	out.dnsResolvers = []*net.Resolver{extRes, extRes}
	out.hasIPv6 = false

	// 1) Fast (<5ms) sysResolver resolves immediately with ZERO queries sent to external resolvers!
	ctx1, cancel1 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel1()
	start1 := time.Now()
	ips1, err := out.ResolveTarget(ctx1, "fast-local.hedged.test")
	elapsed1 := time.Since(start1)
	if err != nil {
		t.Fatalf("fast hedged ResolveTarget failed: %v", err)
	}
	if len(ips1) != 1 || !ips1[0].Equal(localEdgeIP) {
		t.Fatalf("expected local edge IP %v, got %v", localEdgeIP, ips1)
	}
	if elapsed1 >= 250*time.Millisecond {
		t.Fatalf("expected fast sysResolver (<5ms) to return promptly (<250ms), got %v", elapsed1)
	}
	// Sleep past 35ms hedge window to confirm hedgeTimer was cleanly stopped without firing externals.
	time.Sleep(50 * time.Millisecond)
	if gotExt := extQueries.Load(); gotExt != 0 {
		t.Fatalf("expected 0 external DNS queries when sysResolver responds in <5ms, got %d", gotExt)
	}

	// 2) Slow (350ms) sysResolver triggers external resolvers after ~35ms hedge delay and resolves promptly!
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	start2 := time.Now()
	ips2, err := out.ResolveTarget(ctx2, "slow-local.hedged.test")
	elapsed2 := time.Since(start2)
	if err != nil {
		t.Fatalf("slow hedged ResolveTarget failed: %v", err)
	}
	if len(ips2) != 1 || !ips2[0].Equal(extFallbackIP) {
		t.Fatalf("expected external hedged IP %v when sysResolver stalls 350ms, got %v", extFallbackIP, ips2)
	}
	if elapsed2 < 25*time.Millisecond || elapsed2 >= 250*time.Millisecond {
		t.Fatalf("expected ~35-250ms hedged failover (faster than 350ms sysResolver), got %v", elapsed2)
	}
	if extQueries.Load() == 0 {
		t.Fatal("expected external DNS queries to fire after 35ms hedge timer")
	}

	// 3) Failing sysResolver (SERVFAIL in 2ms) launches external resolvers immediately without waiting 35ms!
	extQueries.Store(0)
	ctx3, cancel3 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel3()
	start3 := time.Now()
	ips3, err := out.ResolveTarget(ctx3, "fail-local.hedged.test")
	elapsed3 := time.Since(start3)
	if err != nil {
		t.Fatalf("failing sysResolver failover failed: %v", err)
	}
	if len(ips3) != 1 || !ips3[0].Equal(extFallbackIP) {
		t.Fatalf("expected external fallback IP %v on sysResolver SERVFAIL, got %v", extFallbackIP, ips3)
	}
	if elapsed3 >= 250*time.Millisecond {
		t.Fatalf("expected immediate external failover (<250ms) on sysResolver error, got %v", elapsed3)
	}
	if extQueries.Load() == 0 {
		t.Fatal("expected external DNS queries on sysResolver error")
	}

	// 4) Verify demoteCachedIP moves failed IP to tail immutably while keeping surviving candidates cached.
	ipA := net.IPv4(127, 0, 0, 2)
	ipB := net.IPv4(127, 0, 0, 1)
	ipC := net.IPv4(127, 0, 0, 3)
	orig := []net.IP{ipA, ipB, ipC}
	const demoteHost = "demote.hedged.test"
	outDial, err := NewOutbound(OutboundConfig{DialTimeout: Duration{2 * time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	outDial.dnsMu.Lock()
	outDial.dnsCache[demoteHost] = dnsEntry{
		ips:       orig,
		expiresAt: time.Now().Add(dnsCacheTTL),
	}
	outDial.dnsMu.Unlock()

	outDial.demoteCachedIP(demoteHost, ipA)
	if !orig[0].Equal(ipA) || !orig[1].Equal(ipB) || !orig[2].Equal(ipC) {
		t.Fatalf("demoteCachedIP mutated original slice in place: %v", orig)
	}
	afterDemote, ok := outDial.LookupCachedIPs(demoteHost)
	if !ok || len(afterDemote) != 3 || !afterDemote[0].Equal(ipB) || !afterDemote[1].Equal(ipC) || !afterDemote[2].Equal(ipA) {
		t.Fatalf("unexpected order after demoteCachedIP: got %v, want [%v %v %v]", afterDemote, ipB, ipC, ipA)
	}
}

type halfCloseGraceTestConn struct {
	*net.TCPConn
	grace time.Duration
}

func (c *halfCloseGraceTestConn) HalfCloseGrace() time.Duration {
	return c.grace
}

func TestRelayHonorsHalfCloseGraceAndVisionUnwrap(t *testing.T) {
	// 1) Verify clampFallbackIdleTimeout caps long/zero timeouts to 30s while keeping shorter timeouts intact.
	if got := clampFallbackIdleTimeout(5 * time.Minute); got != 30*time.Second {
		t.Fatalf("expected 5m fallback idle clamped to 30s, got %v", got)
	}
	if got := clampFallbackIdleTimeout(0); got != 30*time.Second {
		t.Fatalf("expected 0 fallback idle clamped to 30s, got %v", got)
	}
	if got := clampFallbackIdleTimeout(250 * time.Millisecond); got != 250*time.Millisecond {
		t.Fatalf("expected 250ms fallback idle preserved, got %v", got)
	}

	// 2) Verify connHalfCloseGrace & enableTCPNoDelay unwrap *bufConn -> *visionConn -> *wsConn -> *ssConn -> *net.TCPConn.
	clientSide, proxyClientRaw := tcpPair(t)
	proxyUpRaw, serverSide := tcpPair(t)
	defer clientSide.Close()
	defer serverSide.Close()

	hcConn := &halfCloseGraceTestConn{
		TCPConn: proxyClientRaw,
		grace:   80 * time.Millisecond,
	}
	nested := &bufConn{
		Conn: &visionConn{
			Conn:       &wsConn{Conn: &ssConn{Conn: hcConn}},
			rawNetConn: proxyClientRaw,
		},
		r: acquireReader(hcConn),
	}
	defer releaseReader(nested.r)

	if gotGrace := connHalfCloseGrace(nested); gotGrace != 80*time.Millisecond {
		t.Fatalf("connHalfCloseGrace failed to unwrap nested wrappers: got %v, want 80ms", gotGrace)
	}
	// Verify enableTCPNoDelay traverses *visionConn (including rawNetConn) without panicking or skipping *net.TCPConn.
	vcWrap := &visionConn{
		Conn:       &bufConn{Conn: proxyClientRaw, r: acquireReader(proxyClientRaw)},
		rawNetConn: proxyUpRaw,
	}
	enableTCPNoDelay(vcWrap)

	// 3) Verify relay() honors HalfCloseGrace (80ms) even when idle is 30s (where default closeGrace=20s, poll=15s)!
	hcStream := &halfCloseGraceTestConn{
		TCPConn: proxyClientRaw,
		grace:   80 * time.Millisecond,
	}
	relayDone := make(chan struct{})
	startRelay := time.Now()
	go func() {
		relay(&bufConn{Conn: hcStream, r: acquireReader(hcStream)}, proxyUpRaw, 30*time.Second)
		close(relayDone)
	}()

	const msg = "mux-halfclose-fast-release"
	if _, err := clientSide.Write([]byte(msg)); err != nil {
		t.Fatalf("clientSide write failed: %v", err)
	}
	if err := clientSide.CloseWrite(); err != nil {
		t.Fatalf("clientSide CloseWrite failed: %v", err)
	}

	gotBuf := make([]byte, len(msg))
	_ = serverSide.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(serverSide, gotBuf); err != nil || string(gotBuf) != msg {
		t.Fatalf("serverSide ReadFull mismatch: got %q, err=%v", gotBuf, err)
	}
	// Intentionally keep serverSide open (never CloseWrite / never send bytes) to simulate a half-open upstream!
	select {
	case <-relayDone:
		elapsed := time.Since(startRelay)
		if elapsed >= 800*time.Millisecond {
			t.Fatalf("relay took %v after client EOF; expected ~80ms HalfCloseGrace (<800ms)", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("relay ignored HalfCloseGrace() and hung waiting for 15s/20s default grace")
	}
}

func TestRaceLookupSplitHorizonSSRFDoesNotLeakExternal(t *testing.T) {
	sysDNS, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	extDNS, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = sysDNS.Close()
		t.Fatal(err)
	}
	stopDNS := make(chan struct{})
	t.Cleanup(func() {
		close(stopDNS)
		_ = sysDNS.Close()
		_ = extDNS.Close()
	})

	wantV6 := net.ParseIP("2606:2800:220:1:248:1893:25c8:1946")
	var extQueries atomic.Int32

	go func() {
		buf := make([]byte, 1500)
		for {
			n, raddr, rerr := sysDNS.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			go func(q []byte, dst *net.UDPAddr) {
				qname, _, _ := buildTestDNSReply(q, nil, nil)
				switch strings.TrimSuffix(qname, ".") {
				case "internal.corp.local":
					_, _, reply := buildTestDNSReply(q, net.IPv4(10, 0, 0, 1), nil)
					if reply != nil {
						_, _ = sysDNS.WriteToUDP(reply, dst)
					}
				case "loopback.corp.local":
					_, _, reply := buildTestDNSReply(q, net.IPv4(127, 0, 0, 1), nil)
					if reply != nil {
						_, _ = sysDNS.WriteToUDP(reply, dst)
					}
				case "v6only.split.test":
					_, _, reply := buildTestDNSReply(q, nil, wantV6)
					if reply != nil {
						_, _ = sysDNS.WriteToUDP(reply, dst)
					}
				default:
					_, _, reply := buildTestDNSReplyWithRCode(q, 3, nil, nil)
					if reply != nil {
						_, _ = sysDNS.WriteToUDP(reply, dst)
					}
				}
			}(pkt, raddr)
		}
	}()

	go func() {
		buf := make([]byte, 1500)
		for {
			n, raddr, rerr := extDNS.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			extQueries.Add(1)
			go func(q []byte, dst *net.UDPAddr) {
				qname, _, _ := buildTestDNSReply(q, nil, nil)
				if strings.TrimSuffix(qname, ".") == "v6only.split.test" {
					_, _, reply := buildTestDNSReply(q, nil, wantV6)
					if reply != nil {
						_, _ = extDNS.WriteToUDP(reply, dst)
					}
					return
				}
				_, _, reply := buildTestDNSReply(q, net.IPv4(93, 184, 216, 34), nil)
				if reply != nil {
					_, _ = extDNS.WriteToUDP(reply, dst)
				}
			}(pkt, raddr)
		}
	}()

	out, err := NewOutbound(OutboundConfig{
		DialTimeout:  Duration{3 * time.Second},
		BlockPrivate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	extAddr := extDNS.LocalAddr().String()
	extRes := &net.Resolver{
		PreferGo: true,
		Dial:     udpDialTo(extAddr, nil),
	}
	out.sysResolver = &net.Resolver{
		PreferGo: true,
		Dial:     udpDialTo(sysDNS.LocalAddr().String(), nil),
	}
	out.dnsServers = []string{extAddr, extAddr}
	out.dnsResolvers = []*net.Resolver{extRes, extRes}
	out.hasIPv6 = true

	// 1. Split-horizon private/loopback hostnames MUST fail immediately with SSRF error and send ZERO queries to external DNS!
	for _, host := range []string{"internal.corp.local", "loopback.corp.local"} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, rerr := out.ResolveTarget(ctx, host)
		cancel()
		if !errors.Is(rerr, errSSRFBlocked) {
			t.Fatalf("ResolveTarget(%s): expected errSSRFBlocked, got %v", host, rerr)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if leaked := extQueries.Load(); leaked != 0 {
		t.Fatalf("split-horizon SSRF hostnames leaked %d query(ies) to external DNS resolvers (want 0)", leaked)
	}

	// 2. IPv6-only domain (A=NODATA, AAAA=public) MUST still fall back cleanly to ip6!
	ctx6, cancel6 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel6()
	ips6, err := out.ResolveTarget(ctx6, "v6only.split.test")
	if err != nil {
		t.Fatalf("ResolveTarget(v6only.split.test) failed: %v", err)
	}
	if len(ips6) != 1 || !ips6[0].Equal(wantV6) {
		t.Fatalf("expected IPv6 fallback %v, got %v", wantV6, ips6)
	}
}
