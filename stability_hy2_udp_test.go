package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"mproxy/internal/hy2cc/bbr"

	"github.com/apernet/quic-go/congestion"
)

type mockRTTStats struct {
	minRTT      time.Duration
	smoothedRTT time.Duration
}

func (m mockRTTStats) MinRTT() time.Duration      { return m.minRTT }
func (m mockRTTStats) LatestRTT() time.Duration   { return m.smoothedRTT }
func (m mockRTTStats) SmoothedRTT() time.Duration { return m.smoothedRTT }
func (m mockRTTStats) MeanDeviation() time.Duration {
	return m.smoothedRTT / 4
}
func (m mockRTTStats) MaxAckDelay() time.Duration                        { return 25 * time.Millisecond }
func (m mockRTTStats) PTO(includeMaxAckDelay bool) time.Duration         { return 3 * m.smoothedRTT }
func (m mockRTTStats) SetMaxAckDelay(mad time.Duration)                  {}
func (m mockRTTStats) SetInitialRTT(t time.Duration)                     {}
func (m mockRTTStats) OnConnectionMigration()                            {}
func (m mockRTTStats) ExpireSmoothedMetrics()                            {}
func (m mockRTTStats) UpdateRTT(sendDelta, ackDelay time.Duration, now time.Time) {}

func TestBBRSetMaxDatagramSizeShrinkAndEmptyCongestionEvent(t *testing.T) {
	sender := bbr.NewBbrSender(bbr.DefaultClock{}, 1252)

	// 1. Even before SetRTTStatsProvider is wired, empty OnCongestionEventEx must never panic.
	now := time.Now()
	sender.OnCongestionEventEx(0, now, nil, nil)
	sender.OnCongestionEventEx(0, now, []congestion.AckedPacketInfo{}, []congestion.LostPacketInfo{})

	sender.SetRTTStatsProvider(mockRTTStats{
		minRTT:      20 * time.Millisecond,
		smoothedRTT: 25 * time.Millisecond,
	})

	// 2. Shrinking max_udp_payload_size (e.g. 1252 -> 1200 on mobile TUN / IPv6 migration) must NOT panic.
	sender.SetMaxDatagramSize(1200)
	if cwnd := sender.GetCongestionWindow(); cwnd < 4*1200 {
		t.Fatalf("expected cwnd >= 4*1200 after shrinking datagram size, got %d", cwnd)
	}

	// Grow and shrink again while cwnd == minCongestionWindow edge case is exercised.
	sender.SetMaxDatagramSize(1350)
	sender.SetMaxDatagramSize(1200)

	// 3. Normal packet send + empty, ack-only, and loss-only congestion events must all succeed without panic.
	sender.OnPacketSent(now, 0, 1, 1200, true)
	sender.OnPacketSent(now.Add(time.Millisecond), 1200, 2, 1200, true)
	sender.OnCongestionEventEx(2400, now.Add(20*time.Millisecond), nil, nil)
	sender.OnCongestionEventEx(2400, now.Add(21*time.Millisecond), []congestion.AckedPacketInfo{
		{PacketNumber: 1, BytesAcked: 1200},
	}, nil)
	sender.OnCongestionEventEx(1200, now.Add(22*time.Millisecond), nil, []congestion.LostPacketInfo{
		{PacketNumber: 2, BytesLost: 1200},
	})
}

func TestHy2BrutalGating(t *testing.T) {
	// Default server config (down_mbps == 0 -> maxTx == 0): MUST always select BBR (0) even if client claims 1 Gbps.
	if got := selectHy2BrutalTx(0, 125_000_000); got != 0 {
		t.Fatalf("expected BBR (0) when server maxTx == 0, got %d", got)
	}
	// Server configured down_mbps > 0, but client did not request Brutal (clientRx == 0): MUST select BBR (0).
	if got := selectHy2BrutalTx(25_000_000, 0); got != 0 {
		t.Fatalf("expected BBR (0) when clientRx == 0, got %d", got)
	}
	// Both > 0: capped to min(clientRx, maxTx).
	if got := selectHy2BrutalTx(25_000_000, 100_000_000); got != 25_000_000 {
		t.Fatalf("expected Brutal capped at 25_000_000, got %d", got)
	}
	if got := selectHy2BrutalTx(25_000_000, 10_000_000); got != 10_000_000 {
		t.Fatalf("expected Brutal at clientRx 10_000_000, got %d", got)
	}
}

func TestUDPManagerSessionCapEvictionAndRemoveByPrefix(t *testing.T) {
	_, echoAddr := startEchoUDP(t)
	echoHost, echoPortStr, err := net.SplitHostPort(echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	echoPort, _ := strconv.Atoi(echoPortStr)

	out := newOut(t)
	udpMgr := NewUDPManager(out, 60*time.Second)
	t.Cleanup(func() { udpMgr.Close() })

	// 1. Verify RemoveByPrefix removes ONLY matching prefix keys and updates activeSess accurately.
	for i := 0; i < 5; i++ {
		if err := udpMgr.SendPacket(fmt.Sprintf("hy2:10:%d", i), echoHost, echoPort, []byte("ping"), nil); err != nil {
			t.Fatalf("send hy2:10:%d: %v", i, err)
		}
	}
	for i := 0; i < 3; i++ {
		if err := udpMgr.SendPacket(fmt.Sprintf("hy2:100:%d", i), echoHost, echoPort, []byte("ping"), nil); err != nil {
			t.Fatalf("send hy2:100:%d: %v", i, err)
		}
	}
	if err := udpMgr.SendPacket("socks5:127.0.0.1:9999", echoHost, echoPort, []byte("ping"), nil); err != nil {
		t.Fatalf("send socks5: %v", err)
	}

	if got := udpMgr.activeSess.Load(); got != 9 {
		t.Fatalf("expected 9 active sessions, got %d", got)
	}

	// Prefix "hy2:10:" must NOT touch "hy2:100:*" or "socks5:*".
	udpMgr.RemoveByPrefix("hy2:10:")
	if got := udpMgr.activeSess.Load(); got != 4 {
		t.Fatalf("expected 4 active sessions after RemoveByPrefix(hy2:10:), got %d", got)
	}
	udpMgr.mu.RLock()
	for k := range udpMgr.sessions {
		if len(k) >= 7 && k[:7] == "hy2:10:" {
			udpMgr.mu.RUnlock()
			t.Fatalf("leaked session key %q after RemoveByPrefix", k)
		}
	}
	udpMgr.mu.RUnlock()
	udpMgr.RemoveByPrefix("hy2:100:")
	udpMgr.RemoveSession("socks5:127.0.0.1:9999")
	if got := udpMgr.activeSess.Load(); got != 0 {
		t.Fatalf("expected 0 active sessions after cleanup, got %d", got)
	}

	// 2. Verify port 53 short DNS TTL vs regular UDP TTL.
	if err := udpMgr.SendPacket("dns:test:1", echoHost, 53, []byte("dns"), nil); err != nil {
		t.Fatalf("send dns: %v", err)
	}
	if err := udpMgr.SendPacket("quic:test:1", echoHost, echoPort, []byte("quic"), nil); err != nil {
		t.Fatalf("send quic: %v", err)
	}
	udpMgr.mu.RLock()
	dnsSess := udpMgr.sessions["dns:test:1"]
	quicSess := udpMgr.sessions["quic:test:1"]
	udpMgr.mu.RUnlock()
	if got := udpMgr.sessionTTL(dnsSess); got != 12*time.Second {
		t.Fatalf("expected DNS session TTL 12s, got %v", got)
	}
	if got := udpMgr.sessionTTL(quicSess); got != 60*time.Second {
		t.Fatalf("expected non-DNS session TTL 60s, got %v", got)
	}
	udpMgr.RemoveSession("dns:test:1")
	udpMgr.RemoveSession("quic:test:1")

	// 3. Verify maxUDPSessions (4096) cap evicts the oldest session cleanly without exceeding cap or leaking.
	const extra = 8
	for i := 0; i < maxUDPSessions+extra; i++ {
		key := fmt.Sprintf("cap:%d", i)
		if err := udpMgr.SendPacket(key, echoHost, echoPort, []byte("x"), nil); err != nil {
			t.Fatalf("SendPacket %d failed: %v", i, err)
		}
		if i == 0 {
			// Ensure cap:0..cap:7 clearly have older timestamps than later entries as well as lower seq.
			udpMgr.mu.RLock()
			if s, ok := udpMgr.sessions[key]; ok {
				s.lastActive.Store(time.Now().Add(-30 * time.Second).UnixNano())
			}
			udpMgr.mu.RUnlock()
		}
	}

	if got := udpMgr.activeSess.Load(); got != maxUDPSessions {
		t.Fatalf("expected activeSess capped at %d, got %d", maxUDPSessions, got)
	}
	udpMgr.mu.RLock()
	sessLen := len(udpMgr.sessions)
	_, oldestStillPresent := udpMgr.sessions["cap:0"]
	_, newestPresent := udpMgr.sessions[fmt.Sprintf("cap:%d", maxUDPSessions+extra-1)]
	udpMgr.mu.RUnlock()

	if sessLen != maxUDPSessions {
		t.Fatalf("expected len(sessions) == %d, got %d", maxUDPSessions, sessLen)
	}
	if oldestStillPresent {
		t.Fatal("expected oldest session cap:0 to be evicted at maxUDPSessions cap")
	}
	if !newestPresent {
		t.Fatal("expected newest session to be present in sessions map")
	}
}

// buildMinimalDNSAReply constructs a minimal valid DNS A response for 127.0.0.1 matching the query transaction ID and question section.
func buildMinimalDNSAReply(query []byte) []byte {
	if len(query) < 12 {
		return nil
	}
	// Locate end of QNAME + QTYPE(2) + QCLASS(2)
	pos := 12
	for pos < len(query) && query[pos] != 0 {
		labelLen := int(query[pos])
		if labelLen&0xC0 != 0 {
			return nil
		}
		pos += 1 + labelLen
	}
	pos += 1 + 4 // null label + QTYPE + QCLASS
	if pos > len(query) {
		return nil
	}
	qtype := binary.BigEndian.Uint16(query[pos-4 : pos-2])

	resp := make([]byte, 12, pos+16)
	copy(resp[0:2], query[0:2])               // Transaction ID
	binary.BigEndian.PutUint16(resp[2:4], 0x8180) // Standard query response, No error
	binary.BigEndian.PutUint16(resp[4:6], 1)  // QDCOUNT = 1
	if qtype == 1 {                           // Type A
		binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT = 1
	}
	resp = append(resp, query[12:pos]...)
	if qtype == 1 {
		// Name pointer 0xC00C, Type A (1), Class IN (1), TTL 60s, RDLENGTH 4, 127.0.0.1
		ans := []byte{
			0xC0, 0x0C,
			0x00, 0x01,
			0x00, 0x01,
			0x00, 0x00, 0x00, 0x3C,
			0x00, 0x04,
			127, 0, 0, 1,
		}
		resp = append(resp, ans...)
	}
	return resp
}

func TestUDPSendPacketNonBlockingSlowDNS(t *testing.T) {
	_, echoAddr := startEchoUDP(t)
	_, echoPortStr, err := net.SplitHostPort(echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	echoPort, _ := strconv.Atoi(echoPortStr)

	// Start a controlled local DNS server:
	// - "blackhole.test." never replies (simulating dead/3s-timeout upstream DNS)
	// - "slow40ms.test." sleeps 40ms before answering A=127.0.0.1
	dnsConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dnsConn.Close() })
	dnsServerAddr := dnsConn.LocalAddr().String()

	go func() {
		buf := make([]byte, 1500)
		for {
			n, raddr, rerr := dnsConn.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			// Check whether QNAME starts with "\x09blackhole"
			if n > 22 && pkt[12] == 9 && string(pkt[13:22]) == "blackhole" {
				continue // drop to force 3s timeout
			}
			go func(q []byte, dst *net.UDPAddr) {
				time.Sleep(40 * time.Millisecond)
				if reply := buildMinimalDNSAReply(q); reply != nil {
					_, _ = dnsConn.WriteToUDP(reply, dst)
				}
			}(pkt, raddr)
		}
	}()

	origResolver := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp", dnsServerAddr)
		},
	}
	t.Cleanup(func() { net.DefaultResolver = origResolver })

	out := newOut(t)
	udpMgr := NewUDPManager(out, 10*time.Second)
	t.Cleanup(func() { udpMgr.Close() })

	// 1. Unresolvable / blackhole 3s domain MUST return non-blocking in <100ms instead of stalling 3s!
	start := time.Now()
	if err := udpMgr.SendPacket("hy2:1:1", "blackhole.test", echoPort, []byte("probe"), nil); err != nil {
		t.Fatalf("unexpected error on async fallback: %v", err)
	}
	if elapsed := time.Since(start); elapsed >= 100*time.Millisecond {
		t.Fatalf("SendPacket blocked for %v on slow/unresolvable DNS (want <100ms)", elapsed)
	}

	// 2. IP literal target succeeds immediately and echoes synchronously.
	ipEchoCh := make(chan string, 1)
	startIP := time.Now()
	if err := udpMgr.SendPacket("hy2:1:2", "127.0.0.1", echoPort, []byte("ip-fast"), func(_ string, _ int, resp []byte) error {
		ipEchoCh <- string(resp)
		return nil
	}); err != nil {
		t.Fatalf("SendPacket to IP failed: %v", err)
	}
	if elapsed := time.Since(startIP); elapsed >= 50*time.Millisecond {
		t.Fatalf("SendPacket to IP took %v (want <50ms)", elapsed)
	}
	select {
	case got := <-ipEchoCh:
		if got != "ip-fast" {
			t.Fatalf("IP echo mismatch: got %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for IP UDP echo")
	}

	// 3. Slow (40ms) domain returns in <100ms, preserves copied payload even when caller mutates buffer,
	//    delivers packet once resolved, and populates Outbound.dnsCache so subsequent sends are instant!
	slowEchoCh := make(chan string, 2)
	var echoCount atomic.Int32
	reusableBuf := []byte("slow-domain-payload")

	startSlow := time.Now()
	err = udpMgr.SendPacket("hy2:1:3", "slow40ms.test", echoPort, reusableBuf, func(_ string, _ int, resp []byte) error {
		echoCount.Add(1)
		slowEchoCh <- string(resp)
		return nil
	})
	if err != nil {
		t.Fatalf("SendPacket to slow40ms.test failed: %v", err)
	}
	if elapsed := time.Since(startSlow); elapsed >= 100*time.Millisecond {
		t.Fatalf("SendPacket to slow domain took %v (want <100ms)", elapsed)
	}
	// Mutate caller's slice immediately (simulating socks5.go reusing udpBufPool buffer).
	reusableBuf[0] = 'X'

	select {
	case got := <-slowEchoCh:
		if got != "slow-domain-payload" {
			t.Fatalf("async DNS payload corrupted by caller buffer reuse: got %q, want %q", got, "slow-domain-payload")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for async slow-DNS UDP echo")
	}

	// Subsequent SendPacket to now-cached "slow40ms.test" must hit Outbound.dnsCache immediately (<10ms)!
	startCached := time.Now()
	if err := udpMgr.SendPacket("hy2:1:3", "slow40ms.test", echoPort, []byte("cached-fast"), func(_ string, _ int, resp []byte) error {
		slowEchoCh <- string(resp)
		return nil
	}); err != nil {
		t.Fatalf("SendPacket to cached domain failed: %v", err)
	}
	if elapsed := time.Since(startCached); elapsed >= 20*time.Millisecond {
		t.Fatalf("cached domain SendPacket took %v (want <20ms)", elapsed)
	}
	select {
	case got := <-slowEchoCh:
		if got != "cached-fast" {
			t.Fatalf("cached echo mismatch: got %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for cached domain UDP echo")
	}
}
