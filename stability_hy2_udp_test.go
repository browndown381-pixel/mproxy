package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mproxy/internal/hy2cc/bbr"
	"mproxy/internal/hy2cc/brutal"
	"mproxy/internal/hy2cc/common"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/quicvarint"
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

	// 3. Normal packet send (post-send bytesInFlight matching apernet/quic-go) + empty, ack-only, and loss-only congestion events.
	sender.OnPacketSent(now, 1200, 1, 1200, true)
	sender.OnPacketSent(now.Add(time.Millisecond), 2400, 2, 1200, true)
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
	if got := udpMgr.sessionTTL(dnsSess); got != udpDNSMaxTTL {
		t.Fatalf("expected DNS session TTL %v, got %v", udpDNSMaxTTL, got)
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
	stopDNS := make(chan struct{})
	t.Cleanup(func() {
		close(stopDNS)
		_ = dnsConn.Close()
	})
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
				select {
				case <-stopDNS:
					return
				case <-time.After(40 * time.Millisecond):
				}
				if reply := buildMinimalDNSAReply(q); reply != nil {
					_, _ = dnsConn.WriteToUDP(reply, dst)
				}
			}(pkt, raddr)
		}
	}()

	out := newOut(t)
	out.sysResolver = &net.Resolver{
		PreferGo: true,
		Dial:     udpDialTo(dnsServerAddr, nil),
	}
	udpMgr := NewUDPManager(out, 10*time.Second)
	t.Cleanup(func() { udpMgr.Close() })

	// 1. Unresolvable / blackhole 3s domain MUST return non-blocking (<500ms) instead of stalling 3s!
	start := time.Now()
	if err := udpMgr.SendPacket("hy2:1:1", "blackhole.test", echoPort, []byte("probe"), nil); err != nil {
		t.Fatalf("unexpected error on async fallback: %v", err)
	}
	if elapsed := time.Since(start); elapsed >= 500*time.Millisecond {
		t.Fatalf("SendPacket blocked for %v on slow/unresolvable DNS (want <500ms)", elapsed)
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
	if elapsed := time.Since(startIP); elapsed >= 300*time.Millisecond {
		t.Fatalf("SendPacket to IP took %v (want <300ms)", elapsed)
	}
	select {
	case got := <-ipEchoCh:
		if got != "ip-fast" {
			t.Fatalf("IP echo mismatch: got %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for IP UDP echo")
	}

	// 3. Slow (40ms) domain returns non-blocking (<500ms), preserves copied payload even when caller mutates buffer,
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
	if elapsed := time.Since(startSlow); elapsed >= 500*time.Millisecond {
		t.Fatalf("SendPacket to slow domain took %v (want <500ms)", elapsed)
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

	// Subsequent SendPacket to now-cached "slow40ms.test" must hit Outbound.dnsCache immediately!
	startCached := time.Now()
	if err := udpMgr.SendPacket("hy2:1:3", "slow40ms.test", echoPort, []byte("cached-fast"), func(_ string, _ int, resp []byte) error {
		slowEchoCh <- string(resp)
		return nil
	}); err != nil {
		t.Fatalf("SendPacket to cached domain failed: %v", err)
	}
	if elapsed := time.Since(startCached); elapsed >= 200*time.Millisecond {
		t.Fatalf("cached domain SendPacket took %v (want <200ms)", elapsed)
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

type fakeBBRClock struct {
	now time.Time
}

func (c *fakeBBRClock) Now() time.Time { return c.now }

func TestBBRBandwidthForPacerPhases(t *testing.T) {
	fc := &fakeBBRClock{now: time.Unix(1_700_000_000, 0)}
	sender := bbr.NewBbrSender(fc, 1252)

	// 1. STARTUP cold start (before SetRTTStatsProvider & before any bandwidth sample):
	// bandwidthForPacer MUST use PacingRate(), NOT clamp to minBps (65536).
	const minBps = congestion.ByteCount(65536)
	coldNilRTT := sender.BandwidthForPacer()
	if sender.ModeName() != "STARTUP" {
		t.Fatalf("expected initial mode STARTUP, got %s", sender.ModeName())
	}
	if sender.BandwidthEstimate() != 0 {
		t.Fatalf("expected 0 bandwidth estimate on cold start, got %d", sender.BandwidthEstimate())
	}
	if coldNilRTT <= minBps {
		t.Fatalf("cold start bandwidthForPacer clamped to minBps=%d (got %d); expected PacingRate()-derived rate", minBps, coldNilRTT)
	}
	if want := congestion.ByteCount(sender.PacingRate() / bbr.BytesPerSecond); coldNilRTT != want {
		t.Fatalf("cold start bandwidthForPacer=%d != PacingRate()/8=%d", coldNilRTT, want)
	}

	rtt := 50 * time.Millisecond
	sender.SetRTTStatsProvider(mockRTTStats{minRTT: rtt, smoothedRTT: rtt})
	coldWithRTT := sender.BandwidthForPacer()
	if coldWithRTT <= coldNilRTT {
		t.Fatalf("expected faster cold-start pacing with 50ms RTT than 100ms default: got %d vs %d", coldWithRTT, coldNilRTT)
	}

	// 2. Drive a constant 500 KB/s link (1250B every 2.5ms) with 50ms RTT and >=40 packets in flight
	// so samples are non-app-limited and BBR transitions STARTUP -> DRAIN.
	const (
		pktSize = congestion.ByteCount(1250)
		spacing = 2500 * time.Microsecond // 1250B / 2.5ms = 500,000 B/s
	)
	type sentPkt struct {
		pn      congestion.PacketNumber
		ackTime time.Time
	}
	var (
		nextPN   congestion.PacketNumber = 1
		inFlight congestion.ByteCount
		queue    []sentPkt
	)

	sendOne := func() {
		pn := nextPN
		nextPN++
		inFlight += pktSize
		sender.OnPacketSent(fc.now, inFlight, pn, pktSize, true)
		queue = append(queue, sentPkt{pn: pn, ackTime: fc.now.Add(rtt)})
	}

	// Pre-fill 36 packets (45,000B > IW 40,064B and > BDP 25,000B) in 36ms (< 50ms RTT)
	// so the first ack observes RTT=50ms (BDP=25,000B) while inFlight=45,000B stays above BDP
	// and BBR transitions cleanly into DRAIN without immediately skipping to PROBE_BW.
	for i := 0; i < 36; i++ {
		sendOne()
		fc.now = fc.now.Add(time.Millisecond)
	}
	fc.now = queue[0].ackTime

	enteredDrain := false
	for step := 0; step < 300; step++ {
		sendOne()
		if len(queue) > 0 && !fc.now.Before(queue[0].ackTime) {
			p := queue[0]
			queue = queue[1:]
			prior := inFlight
			inFlight -= pktSize
			sender.OnCongestionEventEx(prior, fc.now, []congestion.AckedPacketInfo{
				{PacketNumber: p.pn, BytesAcked: pktSize},
			}, nil)
			if sender.ModeName() == "DRAIN" {
				enteredDrain = true
				break
			}
		}
		fc.now = fc.now.Add(spacing)
	}
	if !enteredDrain {
		t.Fatalf("failed to transition BBR from STARTUP to DRAIN (current mode=%s, bw=%d)", sender.ModeName(), sender.BandwidthEstimate())
	}

	// 3. Verify DRAIN pacing rate is strictly LESS than bottleneck bandwidth (drainGain ~= 1/2.885),
	// NOT 2.0x bottleneck bandwidth from congestionWindowGain.
	bwBytesPerSec := congestion.ByteCount(sender.BandwidthEstimate() / bbr.BytesPerSecond)
	drainPacerBps := sender.BandwidthForPacer()
	if drainPacerBps >= bwBytesPerSec {
		t.Fatalf("DRAIN bandwidthForPacer (%d B/s) must be < bottleneck bandwidth (%d B/s)", drainPacerBps, bwBytesPerSec)
	}
	if want := congestion.ByteCount(sender.PacingRate() / bbr.BytesPerSecond); drainPacerBps != want {
		t.Fatalf("DRAIN bandwidthForPacer=%d != PacingRate()/8=%d", drainPacerBps, want)
	}
	// Verify the live pacer enforces the slower DRAIN rate (> 4ms per 1252B packet at ~173KB/s vs ~1.25ms at 1MB/s).
	for i := 0; i < 16 && sender.HasPacingBudget(fc.now); i++ {
		pn := nextPN
		nextPN++
		sender.OnPacketSent(fc.now, inFlight, pn, pktSize, false)
	}
	drainDelay := sender.TimeUntilSend(inFlight).Sub(fc.now)
	if drainDelay < 4*time.Millisecond {
		t.Fatalf("expected DRAIN pacer delay >= 4ms for ~173KB/s, got %v (pacerBps=%d)", drainDelay, drainPacerBps)
	}

	// 4. Ack in-flight packets without sending new ones so inFlight <= BDP and BBR enters PROBE_BW.
	enteredProbeBW := false
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		if p.ackTime.After(fc.now) {
			fc.now = p.ackTime
		}
		prior := inFlight
		inFlight -= pktSize
		sender.OnCongestionEventEx(prior, fc.now, []congestion.AckedPacketInfo{
			{PacketNumber: p.pn, BytesAcked: pktSize},
		}, nil)
		if sender.ModeName() == "PROBE_BW" {
			enteredProbeBW = true
			break
		}
	}
	if !enteredProbeBW {
		t.Fatalf("failed to transition BBR from DRAIN to PROBE_BW (current mode=%s)", sender.ModeName())
	}

	// 5. Step through PROBE_BW gain cycle phases and verify bandwidthForPacer tracks pacingGain (0.75/1.0/1.25),
	// NEVER 2.0x cwndGain.
	seenLow := false
	seenCruise := false
	seenHigh := false
	for cycle := 0; cycle < 20; cycle++ {
		fc.now = fc.now.Add(rtt + 5*time.Millisecond)
		// Send a burst > 1.25*BDP (~35 packets) then ack 1 packet so updateGainCyclePhase can advance cleanly.
		for j := 0; j < 2; j++ {
			sendOne()
			fc.now = fc.now.Add(spacing)
		}
		if len(queue) > 0 {
			p := queue[0]
			queue = queue[1:]
			if p.ackTime.After(fc.now) {
				fc.now = p.ackTime
			}
			prior := inFlight
			inFlight -= pktSize
			sender.OnCongestionEventEx(prior, fc.now, []congestion.AckedPacketInfo{
				{PacketNumber: p.pn, BytesAcked: pktSize},
			}, nil)
		}
		if sender.ModeName() != "PROBE_BW" {
			continue
		}
		gain := sender.PacingGain()
		pacerBps := sender.BandwidthForPacer()
		bwBps := congestion.ByteCount(sender.BandwidthEstimate() / bbr.BytesPerSecond)
		wantBps := congestion.ByteCount(sender.PacingRate() / bbr.BytesPerSecond)
		if wantBps < minBps {
			wantBps = minBps
		}
		if pacerBps != wantBps {
			t.Fatalf("PROBE_BW bandwidthForPacer=%d != PacingRate()/8=%d (gain=%.2f)", pacerBps, wantBps, gain)
		}
		if pacerBps > congestion.ByteCount(1.35*float64(bwBps)) {
			t.Fatalf("PROBE_BW bandwidthForPacer=%d inflated toward 2.0x cwndGain (bw=%d, gain=%.2f)", pacerBps, bwBps, gain)
		}
		switch {
		case gain < 0.9:
			seenLow = true
			if pacerBps >= bwBps {
				t.Fatalf("PROBE_BW 0.75x phase should pace below bw (%d >= %d)", pacerBps, bwBps)
			}
		case gain > 1.1:
			seenHigh = true
		default:
			seenCruise = true
		}
	}
	if !seenCruise || (!seenLow && !seenHigh) {
		t.Fatalf("expected to observe multiple PROBE_BW pacingGain phases (seenLow=%v seenCruise=%v seenHigh=%v)", seenLow, seenCruise, seenHigh)
	}
}

func TestBBRMaxAckHeightTrackerExtraAckedAndRound(t *testing.T) {
	tracker := bbr.NewMaxAckHeightTracker(10)
	tracker.SetReduceExtraAckedOnBandwidthIncrease(true)

	t0 := time.Unix(1_700_000_000, 0)
	bw100k := bbr.Bandwidth(100_000) * bbr.BytesPerSecond // 100 KB/s

	// Start epoch at round 5 with 2000B (> expected 1000B after 10ms so epoch continues).
	if got := tracker.Update(bw100k, false, 5, 10, 1, t0, 2000); got != 0 {
		t.Fatalf("initial epoch start should return 0 extraAcked, got %d", got)
	}

	// 10ms later at round 5: expectedBytesAcked = 1000B, aggregationEpochBytes = 7000B -> extraBytesAcked = 6000B.
	// Previously stored expectedBytesAcked (1000) and omitted round (0).
	extra := tracker.Update(bw100k, false, 5, 20, 2, t0.Add(10*time.Millisecond), 5000)
	if extra != 6000 {
		t.Fatalf("expected returned extraBytesAcked=6000, got %d", extra)
	}
	if got := tracker.Get(); got != 6000 {
		t.Fatalf("expected MaxAckHeight()=6000 (extraBytesAcked), got %d (buggy expectedBytesAcked would be 1000)", got)
	}
	if r := tracker.BestRound(); r != 5 {
		t.Fatalf("expected stored event round=5, got %d", r)
	}

	// Bandwidth doubles at round 8 (isNewMaxBandwidth=true):
	// Reinsertion recalculates best.extraAcked = 7000 - 2000 = 5000 and MUST reinsert at best.round=5 (not 0).
	bw200k := bbr.Bandwidth(200_000) * bbr.BytesPerSecond
	_ = tracker.Update(bw200k, true, 8, 30, 3, t0.Add(200*time.Millisecond), 1000) // starts new epoch at t0+200ms
	if got := tracker.Get(); got != 5000 {
		t.Fatalf("expected recalculated MaxAckHeight()=5000 after bw increase, got %d", got)
	}
	if r := tracker.BestRound(); r != 5 {
		t.Fatalf("expected reinserted best round=5, got %d", r)
	}

	// At round 12 (12 - 5 = 7 <= window 10, whereas 12 - 0 = 12 > 10):
	// A smaller sample MUST NOT prematurely expire the round-5 peak!
	_ = tracker.Update(bw200k, false, 12, 40, 4, t0.Add(200*time.Millisecond), 1000) // delta=0 -> expected=0, extra=2000
	if got := tracker.Get(); got != 5000 {
		t.Fatalf("round-5 peak prematurely expired at round 12 (got %d, want 5000)", got)
	}

	// At round 16 (16 - 5 = 11 > window 10):
	// The round-5 peak MUST now expire properly!
	_ = tracker.Update(bw200k, false, 16, 50, 5, t0.Add(400*time.Millisecond), 500) // resets epoch
	_ = tracker.Update(bw200k, false, 16, 60, 6, t0.Add(400*time.Millisecond), 700) // delta=0 -> extra=1200
	if got := tracker.Get(); got != 2000 {
		t.Fatalf("expected round-5 peak (5000) to expire by round 16 and promote round-12 sample (2000), got %d", got)
	}
	if r := tracker.BestRound(); r != 12 {
		t.Fatalf("expected promoted best round=12, got %d", r)
	}
}

func TestHy2AuthResponseAutoAndPadding(t *testing.T) {
	seenLens := make(map[int]struct{})
	seenLongPad := false
	for i := 0; i < 64; i++ {
		frame := buildHy2AuthResponseFrame(true, 0)
		seenLens[len(frame)] = struct{}{}
		hdrs, err := readH3Headers(bufio.NewReader(bytes.NewReader(frame)))
		if err != nil {
			t.Fatalf("iter %d: readH3Headers failed: %v", i, err)
		}
		if hdrs[":status"] != "233" || hdrs["hysteria-udp"] != "true" || hdrs["hysteria-cc-rx"] != "auto" {
			t.Fatalf("iter %d: unexpected auth headers for maxRx=0: %+v", i, hdrs)
		}
		pad := hdrs["hysteria-padding"]
		if len(pad) < hy2PaddingMinLen || len(pad) > hy2PaddingMaxLen {
			t.Fatalf("iter %d: hysteria-padding len=%d outside [%d,%d]", i, len(pad), hy2PaddingMinLen, hy2PaddingMaxLen)
		}
		if len(pad) >= 127 {
			seenLongPad = true
		}
		for j := 0; j < len(pad); j++ {
			if pad[j] < 0x21 || pad[j] > 0x7e {
				t.Fatalf("iter %d: non-printable byte 0x%02x in hysteria-padding", i, pad[j])
			}
		}
	}
	if len(seenLens) < 4 {
		t.Fatalf("expected randomized /auth response frame lengths, only saw %d distinct lengths", len(seenLens))
	}
	if !seenLongPad {
		t.Fatal("expected at least one hysteria-padding >= 127 bytes across 64 samples to exercise QPACK multi-byte length encoding")
	}

	// Non-zero maxRx must emit numeric string.
	capped := buildHy2AuthResponseFrame(false, 6250000)
	hdrs, err := readH3Headers(bufio.NewReader(bytes.NewReader(capped)))
	if err != nil {
		t.Fatalf("readH3Headers on capped auth response failed: %v", err)
	}
	if hdrs[":status"] != "233" || hdrs["hysteria-udp"] != "false" || hdrs["hysteria-cc-rx"] != "6250000" {
		t.Fatalf("unexpected capped auth headers: %+v", hdrs)
	}
	if len(hdrs["hysteria-padding"]) < hy2PaddingMinLen {
		t.Fatalf("expected non-empty hysteria-padding on capped auth response, got %q", hdrs["hysteria-padding"])
	}
}

func TestHy2UDPFramesRespectSmallMaxSize(t *testing.T) {
	addr := "203.0.113.10:443"
	hdrLen := 8 + int(quicvarint.Len(uint64(len(addr)))) + len(addr)

	// 1. maxSize <= hdrLen MUST return nil (never divide by zero or exceed maxSize).
	for _, maxSize := range []int{0, -10, hdrLen - 1, hdrLen} {
		if frames := encodeHy2UDPFrames(1, 2, addr, []byte("hello"), maxSize); frames != nil {
			t.Fatalf("expected nil frames when maxSize=%d <= hdrLen=%d, got %d frames", maxSize, hdrLen, len(frames))
		}
	}

	// 2. maxSize - hdrLen < 128 (previously bumped maxChunk to 512, producing frames far larger than maxSize!).
	payload := bytes.Repeat([]byte("ABCD1234"), 20) // 160 bytes
	for _, maxChunk := range []int{1, 16, 40, 127} {
		maxSize := hdrLen + maxChunk
		frames := encodeHy2UDPFrames(99, 77, addr, payload, maxSize)
		if len(frames) == 0 {
			t.Fatalf("expected valid fragments for maxSize=%d (maxChunk=%d), got nil", maxSize, maxChunk)
		}
		var reassembled []byte
		for i, f := range frames {
			if len(f) > maxSize {
				t.Fatalf("maxSize=%d: fragment %d length %d exceeds maxSize!", maxSize, i, len(f))
			}
			sID, pID, fID, fCnt, gotAddr, data, ok := parseHy2UDP(f)
			if !ok || sID != 99 || pID != 77 || int(fID) != i || int(fCnt) != len(frames) || gotAddr != addr {
				t.Fatalf("maxSize=%d frag %d parse mismatch: ok=%v addr=%q", maxSize, i, ok, gotAddr)
			}
			reassembled = append(reassembled, data...)
		}
		if !bytes.Equal(reassembled, payload) {
			t.Fatalf("maxSize=%d: reassembled payload mismatch", maxSize)
		}
	}

	// 3. Payload requiring > 255 fragments at tiny maxSize must return nil cleanly.
	huge := bytes.Repeat([]byte("Z"), 300)
	if frames := encodeHy2UDPFrames(1, 1, addr, huge, hdrLen+1); frames != nil {
		t.Fatalf("expected nil when >255 fragments required, got %d frames", len(frames))
	}
}

func TestHy2StreamLimitAndMasquerade(t *testing.T) {
	// 1. Per-session stream limit clamping + global Guard enforcement without leaking slots.
	if got := hy2SessionStreamLimit(Limits{MaxConnsPerIP: 0}); got != 256 {
		t.Fatalf("expected floor 256 for zero MaxConnsPerIP, got %d", got)
	}
	if got := hy2SessionStreamLimit(Limits{MaxConnsPerIP: 512}); got != 512 {
		t.Fatalf("expected 512 for MaxConnsPerIP=512, got %d", got)
	}
	if got := hy2SessionStreamLimit(Limits{MaxConnsPerIP: 4096}); got != 1024 {
		t.Fatalf("expected cap 1024 for MaxConnsPerIP=4096, got %d", got)
	}

	g := NewGuard(Limits{MaxConns: 3, MaxConnsPerIP: 512})
	defer g.Close()
	h := &hy2Handler{guard: g, lim: Limits{MaxConns: 3, MaxConnsPerIP: 512}}
	sessSem := make(chan struct{}, 2)

	// Acquire 2 slots (hits sessionSem cap=2 even though guard has 3).
	if !h.acquireStreamSlot(sessSem) || !h.acquireStreamSlot(sessSem) {
		t.Fatal("expected first 2 stream slots to succeed")
	}
	if h.acquireStreamSlot(sessSem) {
		t.Fatal("expected 3rd stream slot to be rejected by sessionSem cap")
	}
	// Release 1, then saturate guard.sem from outside to verify global guard rejection does not leak sessionSem.
	h.releaseStreamSlot(sessSem)
	g.sem <- struct{}{}
	g.sem <- struct{}{}
	if h.acquireStreamSlot(sessSem) {
		t.Fatal("expected stream slot to be rejected when global guard.sem is full")
	}
	if len(sessSem) != 1 {
		t.Fatalf("sessionSem leaked slot on global guard rejection: len=%d, want 1", len(sessSem))
	}
	<-g.sem
	<-g.sem
	h.releaseStreamSlot(sessSem)
	if len(sessSem) != 0 || len(g.sem) != 0 {
		t.Fatalf("expected empty semaphores after release: sess=%d guard=%d", len(sessSem), len(g.sem))
	}

	// 2. Masquerade HTTP/1.1 fetch (with 256KB body bound) + clean fallback to embeddedHTML.
	bigBody := strings.Repeat("M", maxHy2MasqueradeBody+1024)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, bigBody)
	}))
	defer ts.Close()

	var out bytes.Buffer
	writeH3Masquerade(context.Background(), &out, strings.TrimPrefix(ts.URL, "http://"))
	br := bufio.NewReader(&out)
	hdrs, err := readH3Headers(br)
	if err != nil {
		t.Fatalf("readH3Headers on masquerade response failed: %v", err)
	}
	if hdrs[":status"] != "200" || hdrs["content-type"] != "text/plain" {
		t.Fatalf("unexpected masquerade headers: %+v", hdrs)
	}
	frameType, err := quicvarint.Read(br)
	if err != nil || frameType != 0x00 {
		t.Fatalf("expected HTTP/3 DATA frame (0x00), got type=%d err=%v", frameType, err)
	}
	dataLen, err := quicvarint.Read(br)
	if err != nil || dataLen != maxHy2MasqueradeBody {
		t.Fatalf("expected masquerade body bounded at %d bytes, got %d (err=%v)", maxHy2MasqueradeBody, dataLen, err)
	}

	// Unreachable masquerade must fall back cleanly to embeddedHTML.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	var fbOut bytes.Buffer
	writeH3Masquerade(context.Background(), &fbOut, deadAddr)
	if !bytes.Contains(fbOut.Bytes(), []byte("Edge Node Gateway")) {
		t.Fatal("expected unreachable masquerade to fall back to embeddedHTML")
	}
}

func TestUDPManagerSurvivesTransientHandlerErrorsAndExitsOnPermanent(t *testing.T) {
	_, echoAddr := startEchoUDP(t)
	echoHost, echoPortStr, err := net.SplitHostPort(echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	echoPort, _ := strconv.Atoi(echoPortStr)

	out := newOut(t)
	udpMgr := NewUDPManager(out, 10*time.Second)
	t.Cleanup(func() { udpMgr.Close() })

	// 1. Transient handler errors (e.g. Hy2 SendDatagram temporary congestion/too-large) MUST NOT kill the session,
	// and a subsequent successful delivery MUST reset the consecutive error counter.
	transientErr := errors.New("temporary quic datagram congestion")
	var callNum atomic.Int32
	delivered := make(chan string, 4)

	handler := func(_ string, _ int, resp []byte) error {
		n := callNum.Add(1)
		// Fail packets 1..5 transiently, succeed on 6, fail 7..11 transiently, succeed on 12.
		if (n >= 1 && n <= 5) || (n >= 7 && n <= 11) {
			return transientErr
		}
		delivered <- string(resp)
		return nil
	}

	const key = "hy2:transient:1"
	if err := udpMgr.SendPacket(key, echoHost, echoPort, []byte("pkt-1"), handler); err != nil {
		t.Fatalf("initial SendPacket failed: %v", err)
	}
	udpMgr.mu.RLock()
	origSess := udpMgr.sessions[key]
	udpMgr.mu.RUnlock()
	if origSess == nil {
		t.Fatal("expected UDPSession to exist after first SendPacket")
	}

	for i := 2; i <= 6; i++ {
		if err := udpMgr.SendPacket(key, echoHost, echoPort, []byte(fmt.Sprintf("pkt-%d", i)), handler); err != nil {
			t.Fatalf("SendPacket %d failed: %v", i, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case got := <-delivered:
		if got != "pkt-6" {
			t.Fatalf("expected pkt-6 after 5 transient failures, got %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for pkt-6 after transient handler errors")
	}

	for i := 7; i <= 12; i++ {
		if err := udpMgr.SendPacket(key, echoHost, echoPort, []byte(fmt.Sprintf("pkt-%d", i)), handler); err != nil {
			t.Fatalf("SendPacket %d failed: %v", i, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case got := <-delivered:
		if got != "pkt-12" {
			t.Fatalf("expected pkt-12 after second transient burst, got %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for pkt-12 after consecutive error reset")
	}

	udpMgr.mu.RLock()
	curSess := udpMgr.sessions[key]
	udpMgr.mu.RUnlock()
	if curSess != origSess {
		t.Fatal("UDPSession was unexpectedly recreated/destroyed during transient handler errors")
	}
	udpMgr.RemoveSession(key)

	// 2. Reaching maxConsecutiveUDPHandlerErrors (16) consecutive transient errors MUST terminate the session.
	const burstKey = "hy2:transient:burst"
	errTick := make(chan struct{}, maxConsecutiveUDPHandlerErrors+1)
	burstHandler := func(_ string, _ int, _ []byte) error {
		errTick <- struct{}{}
		return transientErr
	}
	for i := 0; i < maxConsecutiveUDPHandlerErrors; i++ {
		if err := udpMgr.SendPacket(burstKey, echoHost, echoPort, []byte("fail"), burstHandler); err != nil {
			t.Fatalf("burst SendPacket %d failed: %v", i, err)
		}
		select {
		case <-errTick:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for transient handler failure %d", i+1)
		}
		if i == maxConsecutiveUDPHandlerErrors-2 {
			// After 15 consecutive transient errors, the session must STILL be alive.
			if got := udpMgr.activeSess.Load(); got != 1 {
				t.Fatalf("expected session still alive after %d transient errors, activeSess=%d", i+1, got)
			}
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for udpMgr.activeSess.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := udpMgr.activeSess.Load(); got != 0 {
		t.Fatalf("expected session to terminate after %d consecutive transient errors, activeSess=%d", maxConsecutiveUDPHandlerErrors, got)
	}

	// 3. Permanent errors MUST immediately terminate the session on the first occurrence.
	permCases := []struct {
		name string
		err  error
	}{
		{"net.ErrClosed", fmt.Errorf("send: %w", net.ErrClosed)},
		{"io.EOF", io.EOF},
		{"context.Canceled", context.Canceled},
		{"context.DeadlineExceeded", context.DeadlineExceeded},
	}
	for _, tc := range permCases {
		t.Run(tc.name, func(t *testing.T) {
			pKey := "hy2:perm:" + tc.name
			var calls atomic.Int32
			if err := udpMgr.SendPacket(pKey, echoHost, echoPort, []byte("boom"), func(_ string, _ int, _ []byte) error {
				calls.Add(1)
				return tc.err
			}); err != nil {
				t.Fatalf("SendPacket failed: %v", err)
			}
			dl := time.Now().Add(2 * time.Second)
			for time.Now().Before(dl) {
				udpMgr.mu.RLock()
				_, exists := udpMgr.sessions[pKey]
				udpMgr.mu.RUnlock()
				if !exists {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			udpMgr.mu.RLock()
			_, stillExists := udpMgr.sessions[pKey]
			udpMgr.mu.RUnlock()
			if stillExists {
				t.Fatalf("session %s did not exit on permanent error %v", pKey, tc.err)
			}
			if calls.Load() != 1 {
				t.Fatalf("expected handler called once before permanent exit, got %d", calls.Load())
			}
		})
	}
}

func TestBBRPortHoppingOutOfOrderAckPreservesBandwidthAndBytesAcked(t *testing.T) {
	fc := &fakeBBRClock{now: time.Unix(1_700_000_000, 0)}
	const pktSize = congestion.ByteCount(1250)
	sender := bbr.NewBbrSender(fc, pktSize)
	rtt := 40 * time.Millisecond
	sender.SetRTTStatsProvider(mockRTTStats{minRTT: rtt, smoothedRTT: rtt})

	// 1. Verify OnPacketSent follows apernet/quic-go's post-send bytesInFlight convention (NO double-counting `+ bytes`)
	// and OnCongestionEventEx clamps negative underflow to 0 so PROBE_RTT can never get stuck.
	sender.OnPacketSent(fc.now, pktSize, 1, pktSize, true)
	if got := sender.BytesInFlight(); got != pktSize {
		t.Fatalf("expected BytesInFlight=%d after first retransmittable packet, got %d", pktSize, got)
	}
	sender.OnPacketSent(fc.now, pktSize, 2, 64, false)
	if got := sender.BytesInFlight(); got != pktSize {
		t.Fatalf("expected non-retransmittable packet not to inflate BytesInFlight, got %d", got)
	}
	// Pass priorInFlight=0 while ACKing pktSize to verify < 0 clamp to 0
	fc.now = fc.now.Add(rtt)
	sender.OnCongestionEventEx(0, fc.now, []congestion.AckedPacketInfo{
		{PacketNumber: 1, BytesAcked: pktSize},
	}, nil)
	if got := sender.BytesInFlight(); got != 0 {
		t.Fatalf("expected BytesInFlight clamped to 0 on underflow, got %d", got)
	}

	// 2. Drive >600 packets on a 10 MB/s (80 Mbps) link so packet numbers exceed maxPacketReorderWindow (512),
	// then simulate 12 rounds of 64-packet out-of-order ACKs caused by Hysteria 2 Port Hopping (20000-50000).
	const spacing = 125 * time.Microsecond // 1250B / 125us = 10,000,000 B/s (80 Mbps)
	var (
		nextPN    congestion.PacketNumber = 3
		inFlight  congestion.ByteCount
		sentCount congestion.ByteCount = 1 // packet #1 already sent & acked above
	)

	// Warmup 600 sequential packets in 10-packet flights so PN > 512 and BBR establishes baseline bandwidth.
	for batch := 0; batch < 10; batch++ {
		const flight = 60
		batchPNs := make([]congestion.PacketNumber, 0, flight)
		for i := 0; i < flight; i++ {
			pn := nextPN
			nextPN++
			inFlight += pktSize
			sender.OnPacketSent(fc.now, inFlight, pn, pktSize, true)
			sentCount++
			batchPNs = append(batchPNs, pn)
			fc.now = fc.now.Add(spacing)
		}
		fc.now = fc.now.Add(rtt)
		for _, pn := range batchPNs {
			prior := inFlight
			inFlight -= pktSize
			sender.OnCongestionEventEx(prior, fc.now, []congestion.AckedPacketInfo{
				{PacketNumber: pn, BytesAcked: pktSize},
			}, nil)
			fc.now = fc.now.Add(spacing)
		}
	}

	wantWarmupAcked := sentCount * pktSize
	if got := sender.TotalBytesAcked(); got != wantWarmupAcked {
		t.Fatalf("warmup TotalBytesAcked mismatch: got %d, want %d", got, wantWarmupAcked)
	}
	baselineBW := sender.BandwidthEstimate()
	if baselineBW <= 0 {
		t.Fatalf("expected positive baseline BandwidthEstimate, got %d", baselineBW)
	}

	// 3. Simulate 12 rounds of 64-packet Port-Hopping reordering (enough rounds to completely age out
	// warmup samples from BBR's 10-RTT maxBandwidth WindowedFilter!):
	// In each round, 65 packets [base .. base+64] are sent in flight; packet base+64 arrives FIRST on the
	// hopped UDP port, followed 1ms later by the 64 earlier packets [base .. base+63]!
	// Under the old `leastUnacked = lastAcked - 2` bug, ACKing base+64 wiped out [base .. base+61] from
	// connectionStateMap, losing 62/65 packets of TotalBytesAcked and collapsing BandwidthEstimate!
	for hopRound := 0; hopRound < 12; hopRound++ {
		const burst = 65 // 64 earlier packets + 1 fast hopped packet
		pns := make([]congestion.PacketNumber, burst)
		for i := 0; i < burst; i++ {
			pn := nextPN
			nextPN++
			pns[i] = pn
			inFlight += pktSize
			sender.OnPacketSent(fc.now, inFlight, pn, pktSize, true)
			sentCount++
			fc.now = fc.now.Add(spacing)
		}

		// Fast hopped packet (pns[64], 64 packets ahead of pns[0]!) arrives first
		fc.now = fc.now.Add(rtt)
		prior := inFlight
		inFlight -= pktSize
		sender.OnCongestionEventEx(prior, fc.now, []congestion.AckedPacketInfo{
			{PacketNumber: pns[burst-1], BytesAcked: pktSize},
		}, nil)

		// The 64 reordered in-flight packets [pns[0] .. pns[63]] arrive over the next 64*spacing
		fc.now = fc.now.Add(time.Millisecond)
		for i := 0; i < burst-1; i += 8 {
			acked := make([]congestion.AckedPacketInfo, 0, 8)
			priorBatch := inFlight
			for j := i; j < i+8 && j < burst-1; j++ {
				acked = append(acked, congestion.AckedPacketInfo{
					PacketNumber: pns[j],
					BytesAcked:   pktSize,
				})
				inFlight -= pktSize
			}
			fc.now = fc.now.Add(8 * spacing)
			sender.OnCongestionEventEx(priorBatch, fc.now, acked, nil)
		}
	}

	wantTotalAcked := sentCount * pktSize
	if got := sender.TotalBytesAcked(); got != wantTotalAcked {
		t.Fatalf("64-packet out-of-order Port Hopping dropped ACKed bytes: got TotalBytesAcked=%d, want %d (lost %d bytes)",
			got, wantTotalAcked, wantTotalAcked-got)
	}

	postHopBW := sender.BandwidthEstimate()
	minHealthyBW := bbr.Bandwidth(float64(baselineBW) * 0.70)
	if postHopBW < minHealthyBW {
		t.Fatalf("BBR BandwidthEstimate collapsed under 64-packet Port Hopping reordering: postHopBW=%d < 70%% of baselineBW=%d",
			postHopBW, baselineBW)
	}
	if cwnd := sender.GetCongestionWindow(); cwnd < 32*pktSize {
		t.Fatalf("expected healthy BBR congestion window >= %d after Port Hopping rounds, got %d", 32*pktSize, cwnd)
	}
}

func TestBBRPostSendBytesInFlightFirstRTTAndIdleResume(t *testing.T) {
	fc := &fakeBBRClock{now: time.Unix(1_700_000_000, 0)}
	const pktSize = congestion.ByteCount(1280)
	const rtt = 50 * time.Millisecond
	sender := bbr.NewBbrSender(fc, pktSize)
	sender.SetRTTStatsProvider(mockRTTStats{minRTT: rtt, smoothedRTT: rtt})

	// 1. Packet #0 sent with apernet/quic-go post-send bytesInFlight (= pktSize, NOT 0):
	//    - BytesInFlight() must equal pktSize (no double-counting).
	//    - bandwidthSampler must recognize priorInFlight == 0 and produce a valid first-RTT bandwidth & RTT sample!
	sender.OnPacketSent(fc.now, pktSize, 0, pktSize, true)
	if got := sender.BytesInFlight(); got != pktSize {
		t.Fatalf("packet #0 BytesInFlight=%d, want %d (must not double-count)", got, pktSize)
	}

	fc.now = fc.now.Add(rtt)
	sender.OnCongestionEventEx(pktSize, fc.now, []congestion.AckedPacketInfo{
		{PacketNumber: 0, BytesAcked: pktSize},
	}, nil)
	if got := sender.BytesInFlight(); got != 0 {
		t.Fatalf("expected BytesInFlight=0 after packet #0 ACK, got %d", got)
	}
	if bw := sender.BandwidthEstimate(); bw == 0 {
		t.Fatal("packet #0 produced 0 BandwidthEstimate (first-RTT sampling broken under post-send bytesInFlight convention)")
	}

	// 2. Idle > 10s (minRttExpiry), then resume with a retransmittable data packet (post-send bytesInFlight == pktSize):
	//    - priorInFlight == 0 MUST set exitingQuiescence = true so the first post-idle ACK does NOT collapse into PROBE_RTT!
	fc.now = fc.now.Add(15 * time.Second)
	sender.OnPacketSent(fc.now, pktSize, 1, pktSize, true)
	if got := sender.BytesInFlight(); got != pktSize {
		t.Fatalf("post-idle BytesInFlight=%d, want %d", got, pktSize)
	}
	fc.now = fc.now.Add(rtt)
	sender.OnCongestionEventEx(pktSize, fc.now, []congestion.AckedPacketInfo{
		{PacketNumber: 1, BytesAcked: pktSize},
	}, nil)
	if sender.ModeName() == "PROBE_RTT" {
		t.Fatalf("idle-resume after 15s collapsed into PROBE_RTT (exitingQuiescence was not set for post-send bytesInFlight)")
	}
	if cwnd := sender.GetCongestionWindow(); cwnd <= 4*pktSize {
		t.Fatalf("idle-resume cwnd collapsed to %d (<= 4*pktSize=%d)", cwnd, 4*pktSize)
	}
}

func TestBBRAndPacerInt64OverflowSaturation(t *testing.T) {
	// 1. bytesFromBandwidthAndTimeDelta: 1 Gbps * 15s (QUIC KeepAlivePeriod) = 1.875 GB (previously wrapped to -430.8 MB!)
	const bw1Gbps = bbr.Bandwidth(1_000_000_000)
	const bw10Gbps = bbr.Bandwidth(10_000_000_000)
	if got := bbr.BytesFromBandwidthAndTimeDelta(bw1Gbps, 15*time.Second); got != 1_875_000_000 {
		t.Fatalf("1 Gbps * 15s = %d bytes, want 1875000000", got)
	}
	if got := bbr.BytesFromBandwidthAndTimeDelta(bw10Gbps, 15*time.Second); got != 18_750_000_000 {
		t.Fatalf("10 Gbps * 15s = %d bytes, want 18750000000", got)
	}
	if got := bbr.BytesFromBandwidthAndTimeDelta(bw1Gbps, 0); got != 0 {
		t.Fatalf("1 Gbps * 0 = %d, want 0", got)
	}
	if got := bbr.BytesFromBandwidthAndTimeDelta(bw1Gbps, -time.Second); got != 0 {
		t.Fatalf("1 Gbps * -1s = %d, want 0", got)
	}
	if got := bbr.BytesFromBandwidthAndTimeDelta(bbr.Bandwidth(math.MaxUint64), 15*time.Second); got != congestion.ByteCount(math.MaxInt64) {
		t.Fatalf("MaxUint64 * 15s = %d, want MaxInt64 saturation", got)
	}

	// 2. MaxAckHeightTracker at 1 Gbps after 15s KeepAlive gap MUST reset epoch (extraAcked=0), NEVER poison with +430.8 MB!
	tracker := bbr.NewMaxAckHeightTracker(10)
	t0 := time.Unix(1_700_000_000, 0)
	_ = tracker.Update(bw1Gbps, false, 1, 10, 1, t0, 5000)
	if extra := tracker.Update(bw1Gbps, false, 2, 20, 2, t0.Add(15*time.Second), 1250); extra != 0 {
		t.Fatalf("1 Gbps * 15s MaxAckHeightTracker returned extraAcked=%d (want 0, overflow poisoned tracker)", extra)
	}
	if got := tracker.Get(); got != 0 {
		t.Fatalf("expected MaxAckHeightTracker.Get() == 0 after 15s idle reset, got %d", got)
	}
	// Extreme saturation (MaxUint64 bps) must also reset cleanly without float64->int64 wrap.
	if extra := tracker.Update(bbr.Bandwidth(math.MaxUint64), false, 3, 30, 3, t0.Add(30*time.Second), 1250); extra != 0 {
		t.Fatalf("MaxUint64 * 15s MaxAckHeightTracker returned extraAcked=%d, want 0", extra)
	}

	// 3. bdpFromRttAndBandwidth: 10 Gbps * 1s = 1.25 GB (previously wrapped negative, collapsing cwnd to 5 KB!)
	if got := bbr.BDPFromRttAndBandwidth(time.Second, bw10Gbps); got != 1_250_000_000 {
		t.Fatalf("BDP(1s, 10 Gbps) = %d, want 1250000000", got)
	}
	if got := bbr.BDPFromRttAndBandwidth(2*time.Second, 5_000_000_000); got != 1_250_000_000 {
		t.Fatalf("BDP(2s, 5 Gbps) = %d, want 1250000000", got)
	}
	if got := bbr.BDPFromRttAndBandwidth(10*time.Second, bbr.Bandwidth(math.MaxUint64)); got != congestion.ByteCount(math.MaxInt64) {
		t.Fatalf("BDP(10s, MaxUint64) = %d, want MaxInt64 saturation", got)
	}
	if got := bbr.BDPFromRttAndBandwidth(-time.Millisecond, bw1Gbps); got != 0 {
		t.Fatalf("BDP(-1ms, 1 Gbps) = %d, want 0", got)
	}

	// 4. Pacer.Budget positive two's-complement wraparound at 10 Gbps (1.25e9 B/s) * 14,757,395,259 ns (> 2^64)
	//    + clock rollback now.Before(lastSentTime) + bw==0 TimeUntilSend guard!
	pacer10G := common.NewPacer(func() congestion.ByteCount { return 1_250_000_000 })
	pacer10G.SentPacket(t0, pacer10G.Budget(t0)) // drain budget to 0
	wrapTime := t0.Add(14_757_395_259 * time.Nanosecond)
	if got := pacer10G.Budget(wrapTime); got < 10*congestion.InitialPacketSizeIPv4 {
		t.Fatalf("Pacer.Budget wrapped around at 10Gbps * 14.757s: got %d, want full maxBurst", got)
	}
	// Clock rollback must not subtract from budgetAtLastSent.
	pacerRollback := common.NewPacer(func() congestion.ByteCount { return 1_000_000 })
	pacerRollback.SentPacket(t0, 1000)
	bAtT0 := pacerRollback.Budget(t0)
	if bPast := pacerRollback.Budget(t0.Add(-5 * time.Second)); bPast != bAtT0 {
		t.Fatalf("Pacer.Budget with now < lastSentTime returned %d, want %d", bPast, bAtT0)
	}
	// Zero-bandwidth TimeUntilSend must never divide by zero.
	pacerZero := common.NewPacer(func() congestion.ByteCount { return 0 })
	pacerZero.SentPacket(t0, pacerZero.Budget(t0))
	if next := pacerZero.TimeUntilSend(); !next.Equal(t0.Add(congestion.MinPacingDelay)) {
		t.Fatalf("zero-bw Pacer.TimeUntilSend() = %v, want %v", next, t0.Add(congestion.MinPacingDelay))
	}
}

func TestBBRRingBufferShrinksWhenEmptied(t *testing.T) {
	var rb bbr.RingBuffer[int]
	rb.Init(256)
	if rb.Cap() != 256 {
		t.Fatalf("initial RingBuffer cap = %d, want 256", rb.Cap())
	}

	const n = 4096
	for i := 0; i < n; i++ {
		rb.PushBack(i)
	}
	if rb.Len() != n || rb.Cap() < n {
		t.Fatalf("after %d PushBacks: len=%d cap=%d", n, rb.Len(), rb.Cap())
	}
	for i := 0; i < n; i++ {
		if got := rb.PopFront(); got != i {
			t.Fatalf("PopFront #%d = %d, want %d", i, got, i)
		}
	}
	if !rb.Empty() {
		t.Fatal("expected RingBuffer to be empty after popping all items")
	}
	if rb.Cap() != 256 {
		t.Fatalf("RingBuffer failed to shrink when emptied: cap=%d, want 256", rb.Cap())
	}

	// Grow past 2048 again, then Clear() must also shrink back to 256 and remain reusable.
	for i := 0; i < 3000; i++ {
		rb.PushBack(i)
	}
	if rb.Cap() <= 2048 {
		t.Fatalf("expected RingBuffer cap > 2048 before Clear(), got %d", rb.Cap())
	}
	rb.Clear()
	if !rb.Empty() || rb.Cap() != 256 {
		t.Fatalf("after Clear(): empty=%v cap=%d, want true / 256", rb.Empty(), rb.Cap())
	}
	rb.PushBack(42)
	if got := rb.PopFront(); got != 42 || !rb.Empty() {
		t.Fatalf("RingBuffer unusable after shrink: got %d, empty=%v", got, rb.Empty())
	}
}

func TestBrutalSenderBoundsAndNilRTTStats(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)

	// 1. NewBrutalSender(0) and NewBrutalSender(1): nil rttStats must not panic (defaults to 100ms),
	//    rate floor 65536 B/s prevents div-by-zero and 21-minute pacer stalls.
	for _, bps := range []uint64{0, 1, 1024} {
		bs := brutal.NewBrutalSender(bps)
		cwnd := bs.GetCongestionWindow()
		if cwnd < congestion.InitialPacketSizeIPv4 {
			t.Fatalf("NewBrutalSender(%d) nil-rtt cwnd=%d < maxDatagramSize", bps, cwnd)
		}
		// Drain initial burst, then verify TimeUntilSend is bounded (~19ms per 1252B at 64 KiB/s, never div-by-zero or 21m).
		for i := 0; i < 20 && bs.HasPacingBudget(now); i++ {
			bs.OnPacketSent(now, congestion.ByteCount(i+1)*congestion.InitialPacketSizeIPv4, congestion.PacketNumber(i), congestion.InitialPacketSizeIPv4, true)
		}
		delay := bs.TimeUntilSend(congestion.InitialPacketSizeIPv4).Sub(now)
		if delay <= 0 || delay > 100*time.Millisecond {
			t.Fatalf("NewBrutalSender(%d) TimeUntilSend delay=%v outside (0, 100ms] (64 KiB/s floor broken)", bps, delay)
		}
		// OnCongestionEventEx with nil rttStats must not panic.
		acked := make([]congestion.AckedPacketInfo, 60)
		bs.OnCongestionEventEx(0, now, acked, nil)
	}

	// 2. High bps + large RTT must cap GetCongestionWindow() at MaxCongestionWindowPackets * maxDatagramSize.
	bsHigh := brutal.NewBrutalSender(10_000_000_000) // 10 GB/s
	bsHigh.SetRTTStatsProvider(mockRTTStats{minRTT: time.Second, smoothedRTT: time.Second})
	maxCwnd := congestion.ByteCount(congestion.MaxCongestionWindowPackets) * congestion.InitialPacketSizeIPv4
	if got := bsHigh.GetCongestionWindow(); got != maxCwnd {
		t.Fatalf("BrutalSender uncapped cwnd=%d, want cap %d", got, maxCwnd)
	}
}

func TestUDPManagerSlowDNSTimeoutAlignedAndCleanupFlushesCached(t *testing.T) {
	if udpSlowDNSTimeout != dnsLookupTimeout {
		t.Fatalf("udpSlowDNSTimeout=%v != dnsLookupTimeout=%v", udpSlowDNSTimeout, dnsLookupTimeout)
	}

	_, echoAddr := startEchoUDP(t)
	_, echoPortStr, err := net.SplitHostPort(echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	echoPort, _ := strconv.Atoi(echoPortStr)

	out := newOut(t)
	const host = "race-cleanup-flush.udp.test"
	out.lookupIP = func(ctx context.Context, network, h string) ([]net.IP, error) {
		// Simulate lookupAndCache populating dnsCache right as ResolveTarget returns an error/timeout.
		time.Sleep(25 * time.Millisecond)
		out.dnsMu.Lock()
		out.dnsCache[h] = dnsEntry{
			ips:       []net.IP{net.IPv4(127, 0, 0, 1)},
			expiresAt: time.Now().Add(dnsCacheTTL),
		}
		out.dnsMu.Unlock()
		return nil, context.DeadlineExceeded
	}

	udpMgr := NewUDPManager(out, 10*time.Second)
	t.Cleanup(func() { udpMgr.Close() })

	echoCh := make(chan string, 1)
	if err := udpMgr.SendPacket("hy2:flush:1", host, echoPort, []byte("must-not-drop"), func(_ string, _ int, resp []byte) error {
		echoCh <- string(resp)
		return nil
	}); err != nil {
		t.Fatalf("SendPacket failed: %v", err)
	}

	select {
	case got := <-echoCh:
		if got != "must-not-drop" {
			t.Fatalf("unexpected echoed payload: got %q, want %q", got, "must-not-drop")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("queued UDP packet was dropped instead of flushed when dnsCache populated before cleanupQueue")
	}
}
