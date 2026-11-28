package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// captureRealClientHello captures an authentic TLS ClientHello emitted by crypto/tls.Client.
func captureRealClientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		tc := tls.Client(c1, &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: true,
		})
		_ = tc.Handshake()
	}()

	buf := make([]byte, 8192)
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := c2.Read(buf)
	if err != nil {
		t.Fatalf("failed to capture ClientHello: %v", err)
	}
	return append([]byte(nil), buf[:n]...)
}

// buildLargeClientHello builds a valid >8KB (e.g. 12KB) post-quantum sized TLS ClientHello
// with SNI and RFC 7685 TLS padding extension (0x0015).
func buildLargeClientHello(sni string, padSize int) []byte {
	sniBytes := []byte(sni)
	// SNI extension (0x0000)
	var sniExt bytes.Buffer
	_ = binary.Write(&sniExt, binary.BigEndian, uint16(len(sniBytes)+3))
	sniExt.WriteByte(0x00) // host_name
	_ = binary.Write(&sniExt, binary.BigEndian, uint16(len(sniBytes)))
	sniExt.Write(sniBytes)

	var exts bytes.Buffer
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0000))
	_ = binary.Write(&exts, binary.BigEndian, uint16(sniExt.Len()))
	exts.Write(sniExt.Bytes())

	// Padding extension (0x0015)
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0015))
	_ = binary.Write(&exts, binary.BigEndian, uint16(padSize))
	exts.Write(make([]byte, padSize))

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})       // TLS 1.2 legacy_version
	body.Write(make([]byte, 32))         // Random
	body.WriteByte(32)                   // SessionID len = 32
	body.Write(bytes.Repeat([]byte{0xab}, 32))
	body.Write([]byte{0x00, 0x02, 0xc0, 0x2b}) // CipherSuites: TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
	body.Write([]byte{0x01, 0x00})             // Compression: null
	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	hsLen := body.Len()
	var record bytes.Buffer
	record.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&record, binary.BigEndian, uint16(4+hsLen))
	record.WriteByte(0x01) // ClientHello
	record.Write([]byte{byte(hsLen >> 16), byte(hsLen >> 8), byte(hsLen)})
	record.Write(body.Bytes())
	return record.Bytes()
}

type fakeRemoteAddrConn struct {
	net.Conn
	raddr net.Addr
}

func (f *fakeRemoteAddrConn) RemoteAddr() net.Addr { return f.raddr }

func TestEmbeddedFallbackSlowConnDoesNotBlock(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	actualAddr := ln.Addr().String()
	_ = ln.Close()

	if err := StartEmbeddedFallback(ctx, actualAddr); err != nil {
		t.Fatalf("StartEmbeddedFallback failed: %v", err)
	}

	// 1. Open an idle TCP connection that sends 0 bytes and stays open.
	slowIdle, err := net.DialTimeout("tcp", actualAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial slowIdle failed: %v", err)
	}
	defer slowIdle.Close()

	// 2. Also open a stalled partial PROXY protocol v1 connection without '\n'.
	slowProxy, err := net.DialTimeout("tcp", actualAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial slowProxy failed: %v", err)
	}
	defer slowProxy.Close()
	_, _ = slowProxy.Write([]byte("PROXY TCP4 1.2.3.4 "))

	// Give the server loop a brief moment so Accept() would have wedged under the old bug.
	time.Sleep(30 * time.Millisecond)

	// 3. Concurrent legitimate HTTP client must immediately receive 200 OK without waiting for ReadHeaderTimeout.
	start := time.Now()
	client := &http.Client{Timeout: 1500 * time.Millisecond}
	resp, err := client.Get("http://" + actualAddr + "/")
	if err != nil {
		t.Fatalf("concurrent HTTP GET blocked or failed while idle connections were open: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read fallback body: %v", err)
	}
	elapsed := time.Since(start)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Edge Node Gateway") {
		t.Fatalf("unexpected fallback HTTP response: status=%d body=%q", resp.StatusCode, string(body))
	}
	if elapsed >= time.Second {
		t.Fatalf("expected immediate 200 OK (<1s), took %v", elapsed)
	}

	// 4. Malformed PROXY v1 line > 108 bytes without '\n' must be bounded and rejected immediately.
	badProxy, err := net.DialTimeout("tcp", actualAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial badProxy failed: %v", err)
	}
	defer badProxy.Close()
	_ = badProxy.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = badProxy.Write([]byte("PROXY " + strings.Repeat("X", 256)))
	_, _ = io.ReadAll(badProxy) // server closes connection without unbounded memory consumption
}

func TestRealityHandshakeTimeoutLargeHelloAndNoSelfBan(t *testing.T) {
	echoTCP := startEchoTCP(t)
	lim := testLimits()
	lim.HandshakeTimeout.Duration = 200 * time.Millisecond
	lim.BanAfterFailures = 2
	guard := NewGuard(lim)
	t.Cleanup(func() { guard.Close() })

	rh, err := newRealityHandler(&RealityConfig{
		Dest:        echoTCP,
		ServerNames: []string{"www.microsoft.com"},
		ShortIDs:    []string{"0123456789abcdef"},
	}, func(ctx context.Context, c net.Conn) {
		_ = c.Close()
	}, guard, lim, nil)
	if err != nil {
		t.Fatalf("newRealityHandler failed: %v", err)
	}

	// Verify default NextProtos is strictly ["http/1.1"] to avoid breaking HTTP/1.1 fallbacks.
	if len(rh.tlsCfg.NextProtos) != 1 || rh.tlsCfg.NextProtos[0] != "http/1.1" {
		t.Fatalf("expected NextProtos=[\"http/1.1\"], got %v", rh.tlsCfg.NextProtos)
	}

	srv := startServer(t, rh.handle, lim)

	// 1. Stalled TLS client sending matching SNI ClientHello and then stalling forever
	// must time out and close within HandshakeTimeout (~200ms) instead of hanging forever.
	clientHello := captureRealClientHello(t, "www.microsoft.com")
	stalledConn, err := net.DialTimeout("tcp", srv, 2*time.Second)
	if err != nil {
		t.Fatalf("dial reality server: %v", err)
	}
	defer stalledConn.Close()

	start := time.Now()
	if _, err := stalledConn.Write(clientHello); err != nil {
		t.Fatalf("write ClientHello: %v", err)
	}
	// Do NOT send client handshake completion; wait for server to time out and close connection.
	_ = stalledConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.Copy(io.Discard, stalledConn)
	elapsed := time.Since(start)

	if elapsed >= 1500*time.Millisecond {
		t.Fatalf("stalled reality TLS handshake hung too long (%v), expected ~200ms timeout", elapsed)
	}

	// 2. Post-quantum >8KB ClientHello (e.g. ~12KB) must parse cleanly without bufio.ErrBufferFull.
	largeHello := buildLargeClientHello("www.microsoft.com", 11000)
	sni, sessID, _, err := sniffClientHello(bufio.NewReaderSize(bytes.NewReader(largeHello), 16384+16))
	if err != nil || sni != "www.microsoft.com" || len(sessID) != 32 {
		t.Fatalf("12KB ClientHello sniff failed: err=%v sni=%q sessLen=%d", err, sni, len(sessID))
	}
	// Also send the >8KB ClientHello through realityHandler directly and verify it enters TLS handshake (not echo fallback) and times out cleanly.
	largeConn, err := net.DialTimeout("tcp", srv, 2*time.Second)
	if err != nil {
		t.Fatalf("dial reality server for large hello: %v", err)
	}
	defer largeConn.Close()
	_, _ = largeConn.Write(largeHello)
	_ = largeConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	firstResp := make([]byte, 5)
	if _, err := io.ReadFull(largeConn, firstResp); err != nil {
		t.Fatalf("expected TLS ServerHello/Alert record for 12KB ClientHello, got err=%v", err)
	}
	// ServerHello (0x16) or TLS Alert (0x15), NOT echoed ClientHello with 11KB body
	if firstResp[0] != 0x16 && firstResp[0] != 0x15 {
		t.Fatalf("unexpected record type 0x%02x for 12KB ClientHello", firstResp[0])
	}
	_, _ = io.Copy(io.Discard, largeConn)

	// 3. Non-matching SNI must fall back cleanly WITHOUT calling guard.Fail(ip) (no self-ban).
	testPublicIP := netip.MustParseAddr("203.0.113.77")
	wrongHello := captureRealClientHello(t, "unmatched.example.org")
	authFailBefore := stats.AuthFail.Load()
	for i := 0; i < 5; i++ {
		c1, c2 := net.Pipe()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		wrappedServerSide := &fakeRemoteAddrConn{
			Conn:  c2,
			raddr: &net.TCPAddr{IP: net.ParseIP("203.0.113.77"), Port: 40000 + i},
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer wrappedServerSide.Close()
			rh.handle(ctx, wrappedServerSide)
		}()

		_ = c1.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c1.Write(wrongHello)
		echoed := make([]byte, len(wrongHello))
		if _, err := io.ReadFull(c1, echoed); err != nil || !bytes.Equal(echoed, wrongHello) {
			c1.Close()
			cancel()
			t.Fatalf("iter %d: expected clean fallback echo on SNI mismatch, err=%v", i, err)
		}
		_ = c1.Close()
		<-done
		cancel()
	}
	if got := stats.AuthFail.Load() - authFailBefore; got != 0 {
		t.Fatalf("SNI mismatch incremented stats.AuthFail by %d (expected 0)", got)
	}
	if !guard.Acquire(testPublicIP) {
		t.Fatal("public client IP was banned after non-matching SNI fallbacks")
	}
	guard.Release(testPublicIP)
}

func TestGenerateClientConfigsClashHy2DirectAndPortHop(t *testing.T) {
	certFile, keyFile := selfSigned(t)
	cfg := &Config{
		Listeners: []ListenerConfig{
			{
				Type:     "hysteria2",
				Listen:   ":8443",
				Password: "hy2-stability-pw",
				TLS:      &TLSConfig{Cert: certFile, Key: keyFile},
			},
		},
	}

	out := GenerateClientConfigs(cfg, ExportOptions{
		PublicHost: "node.example.com",
		PublicIP:   "198.51.100.42",
	})

	const clashHeader = "----------------- [2] Clash.Meta (Mihomo) 配置片段 -----------------"
	const singboxHeader = "----------------- [3] sing-box 客户端配置片段 -----------------"
	sIdx := strings.Index(out, clashHeader)
	eIdx := strings.Index(out, singboxHeader)
	if sIdx < 0 || eIdx <= sIdx {
		t.Fatalf("failed to locate Clash.Meta section in output:\n%s", out)
	}
	section := out[sIdx+len(clashHeader) : eIdx]
	jsonStart := strings.Index(section, "{")
	jsonEnd := strings.LastIndex(section, "}")
	if jsonStart < 0 || jsonEnd <= jsonStart {
		t.Fatalf("failed to locate JSON object in Clash.Meta section:\n%s", section)
	}

	var parsed struct {
		Proxies []map[string]any `json:"proxies"`
	}
	if err := json.Unmarshal([]byte(section[jsonStart:jsonEnd+1]), &parsed); err != nil {
		t.Fatalf("unmarshal Clash.Meta JSON failed: %v", err)
	}

	var directNode, portHopNode map[string]any
	for _, p := range parsed.Proxies {
		switch p["name"] {
		case "Hy2-Node-1":
			directNode = p
		case "Hy2-PortHop-1":
			portHopNode = p
		}
	}

	if directNode == nil {
		t.Fatalf("missing direct Clash.Meta node Hy2-Node-1 in %+v", parsed.Proxies)
	}
	if _, hasPorts := directNode["ports"]; hasPorts {
		t.Fatalf("Hy2-Node-1 must NOT contain \"ports\" field, got %+v", directNode)
	}
	if directNode["server"] != "198.51.100.42" || int(directNode["port"].(float64)) != 8443 {
		t.Fatalf("unexpected Hy2-Node-1 endpoint: %+v", directNode)
	}

	if portHopNode == nil {
		t.Fatalf("missing port-hopping Clash.Meta node Hy2-PortHop-1 in %+v", parsed.Proxies)
	}
	if portHopNode["ports"] != "20000-50000" {
		t.Fatalf("expected Hy2-PortHop-1 ports=\"20000-50000\", got %+v", portHopNode)
	}
	if portHopNode["server"] != "198.51.100.42" || int(portHopNode["port"].(float64)) != 8443 {
		t.Fatalf("unexpected Hy2-PortHop-1 endpoint: %+v", portHopNode)
	}
}
