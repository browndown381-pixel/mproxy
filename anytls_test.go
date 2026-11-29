package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type anytlsFrame struct {
	cmd      byte
	streamID uint32
	data     []byte
}

func writeAnyTLSFrame(w io.Writer, mu *sync.Mutex, cmd byte, streamID uint32, payload []byte) error {
	buf := make([]byte, anytlsFrameHeaderLen+len(payload))
	buf[0] = cmd
	binary.BigEndian.PutUint32(buf[1:5], streamID)
	binary.BigEndian.PutUint16(buf[5:7], uint16(len(payload)))
	copy(buf[7:], payload)
	if mu != nil {
		mu.Lock()
		defer mu.Unlock()
	}
	_, err := w.Write(buf)
	return err
}

func readAnyTLSFrame(r io.Reader) (anytlsFrame, error) {
	var hdr [anytlsFrameHeaderLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return anytlsFrame{}, err
	}
	cmd := hdr[0]
	sid := binary.BigEndian.Uint32(hdr[1:5])
	dlen := int(binary.BigEndian.Uint16(hdr[5:7]))
	var data []byte
	if dlen > 0 {
		data = make([]byte, dlen)
		if _, err := io.ReadFull(r, data); err != nil {
			return anytlsFrame{}, err
		}
	}
	return anytlsFrame{cmd: cmd, streamID: sid, data: data}, nil
}

func writeAnyTLSHandshake(w io.Writer, password string, pad0Len int) error {
	sum := sha256.Sum256([]byte(password))
	buf := make([]byte, 32+2+pad0Len)
	copy(buf[:32], sum[:])
	binary.BigEndian.PutUint16(buf[32:34], uint16(pad0Len))
	if pad0Len > 0 {
		_, _ = rand.Read(buf[34:])
	}
	_, err := w.Write(buf)
	return err
}

func freeLocalTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestAnyTLSV2MultiplexedConcurrentStreams(t *testing.T) {
	echoTCP := startEchoTCP(t)
	certFile, keyFile := selfSigned(t)
	listenAddr := freeLocalTCPAddr(t)

	cfg := &Config{
		LogLevel: "error",
		Limits:   testLimits(),
		Outbound: OutboundConfig{DialTimeout: Duration{3 * time.Second}},
		Listeners: []ListenerConfig{
			{
				Type:      "anytls",
				Listen:    listenAddr,
				TLS:       &TLSConfig{Cert: certFile, Key: keyFile},
				Password:  "primary-anytls-secret",
				Passwords: []string{"backup-anytls-secret"},
				Users:     map[string]string{"alice": "alice-anytls-secret"},
			},
		},
	}
	setDefaults(cfg)

	runCtx, runCancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- run(runCtx, cfg)
	}()
	t.Cleanup(func() {
		runCancel()
		<-runDone
	})

	// Wait until main.go listener is accepting TLS connections and verify H2 ALPN negotiation
	var tlsConn *tls.Conn
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 500 * time.Millisecond}, "tcp", listenAddr, &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2", "http/1.1"},
		})
		if err == nil {
			tlsConn = c
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if tlsConn == nil {
		t.Fatalf("failed to connect to AnyTLS server on %s", listenAddr)
	}
	defer tlsConn.Close()

	if gotALPN := tlsConn.ConnectionState().NegotiatedProtocol; gotALPN != "h2" {
		t.Fatalf("expected AnyTLS outer TLS ALPN to negotiate \"h2\", got %q", gotALPN)
	}

	_ = tlsConn.SetDeadline(time.Now().Add(8 * time.Second))
	var writeMu sync.Mutex

	// Authenticate using secondary user password to verify multi-source password loading
	if err := writeAnyTLSHandshake(tlsConn, "alice-anytls-secret", 48); err != nil {
		t.Fatalf("writeAnyTLSHandshake failed: %v", err)
	}

	// Send cmdSettings(v=2) and client cmdWaste frame
	settingsPayload := []byte("v=2\nclient=sing-box 1.12.0\npadding-md5=0123456789abcdef0123456789abcdef\n")
	if err := writeAnyTLSFrame(tlsConn, &writeMu, cmdSettings, 0, settingsPayload); err != nil {
		t.Fatalf("write cmdSettings failed: %v", err)
	}
	if err := writeAnyTLSFrame(tlsConn, &writeMu, cmdWaste, 0, bytes.Repeat([]byte{0xaa}, 96)); err != nil {
		t.Fatalf("write cmdWaste failed: %v", err)
	}

	// First server frame must be cmdServerSettings("v=2") on stream 0
	srvSettings, err := readAnyTLSFrame(tlsConn)
	if err != nil {
		t.Fatalf("read cmdServerSettings failed: %v", err)
	}
	if srvSettings.cmd != cmdServerSettings || srvSettings.streamID != 0 || string(srvSettings.data) != "v=2" {
		t.Fatalf("unexpected server settings frame: cmd=%d sid=%d data=%q", srvSettings.cmd, srvSettings.streamID, srvSettings.data)
	}

	// Demux reader loop for multiplexed responses
	const numStreams = 20
	type streamRecv struct {
		synAckCh chan []byte
		dataCh   chan []byte
		finCh    chan struct{}
		finOnce  sync.Once
	}
	streams := make(map[uint32]*streamRecv, numStreams+1)
	for sid := uint32(1); sid <= numStreams+1; sid++ {
		streams[sid] = &streamRecv{
			synAckCh: make(chan []byte, 1),
			dataCh:   make(chan []byte, 32),
			finCh:    make(chan struct{}),
		}
	}
	heartRespCh := make(chan uint32, 1)
	var wasteFramesSeen atomic.Int32
	var wasteBytesSeen atomic.Int32
	readerErrCh := make(chan error, 1)

	go func() {
		br := bufio.NewReaderSize(tlsConn, 65536)
		for {
			f, err := readAnyTLSFrame(br)
			if err != nil {
				readerErrCh <- err
				return
			}
			switch f.cmd {
			case cmdWaste:
				wasteFramesSeen.Add(1)
				wasteBytesSeen.Add(int32(len(f.data)))
			case cmdHeartResponse:
				select {
				case heartRespCh <- f.streamID:
				default:
				}
			case cmdSYNACK:
				if sr, ok := streams[f.streamID]; ok {
					select {
					case sr.synAckCh <- f.data:
					default:
					}
				}
			case cmdPSH:
				if sr, ok := streams[f.streamID]; ok {
					sr.dataCh <- f.data
				}
			case cmdFIN:
				if sr, ok := streams[f.streamID]; ok {
					sr.finOnce.Do(func() { close(sr.finCh) })
				}
			}
		}
	}()

	// Verify cmdHeartRequest -> cmdHeartResponse
	if err := writeAnyTLSFrame(tlsConn, &writeMu, cmdHeartRequest, 777, nil); err != nil {
		t.Fatalf("write cmdHeartRequest failed: %v", err)
	}
	select {
	case gotHeartID := <-heartRespCh:
		if gotHeartID != 777 {
			t.Fatalf("unexpected heart response streamID: got %d, want 777", gotHeartID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for cmdHeartResponse")
	}

	// Open 20 concurrent cmdSYN streams to echoTCP with interleaved cmdWaste padding
	targetAddrBytes := addrBytes(t, echoTCP)
	var wg sync.WaitGroup
	errCh := make(chan error, numStreams)

	for i := 1; i <= numStreams; i++ {
		sid := uint32(i)
		wg.Add(1)
		go func(streamID uint32) {
			defer wg.Done()
			sr := streams[streamID]

			if err := writeAnyTLSFrame(tlsConn, &writeMu, cmdSYN, streamID, nil); err != nil {
				errCh <- fmt.Errorf("stream %d SYN write: %w", streamID, err)
				return
			}
			if streamID%3 == 0 {
				_ = writeAnyTLSFrame(tlsConn, &writeMu, cmdWaste, 0, make([]byte, 73))
			}

			msg := []byte(fmt.Sprintf("anytls-v2-mux-stream-%02d-payload-%s", streamID, strings.Repeat("X", 128)))
			firstPush := append(append([]byte(nil), targetAddrBytes...), msg[:32]...)
			if err := writeAnyTLSFrame(tlsConn, &writeMu, cmdPSH, streamID, firstPush); err != nil {
				errCh <- fmt.Errorf("stream %d PSH1 write: %w", streamID, err)
				return
			}
			if err := writeAnyTLSFrame(tlsConn, &writeMu, cmdPSH, streamID, msg[32:]); err != nil {
				errCh <- fmt.Errorf("stream %d PSH2 write: %w", streamID, err)
				return
			}

			select {
			case ackPayload := <-sr.synAckCh:
				if len(ackPayload) != 0 {
					errCh <- fmt.Errorf("stream %d expected empty SYNACK, got error %q", streamID, ackPayload)
					return
				}
			case <-time.After(3 * time.Second):
				errCh <- fmt.Errorf("stream %d timed out waiting for cmdSYNACK", streamID)
				return
			}

			var echoed []byte
			for len(echoed) < len(msg) {
				select {
				case chunk := <-sr.dataCh:
					echoed = append(echoed, chunk...)
				case <-time.After(3 * time.Second):
					errCh <- fmt.Errorf("stream %d echo timeout (got %d/%d bytes)", streamID, len(echoed), len(msg))
					return
				}
			}
			if !bytes.Equal(echoed, msg) {
				errCh <- fmt.Errorf("stream %d echo mismatch: got %q, want %q", streamID, echoed, msg)
				return
			}

			// Send client half-close cmdFIN and verify server echoes clean cmdFIN
			if err := writeAnyTLSFrame(tlsConn, &writeMu, cmdFIN, streamID, nil); err != nil {
				errCh <- fmt.Errorf("stream %d FIN write: %w", streamID, err)
				return
			}
			select {
			case <-sr.finCh:
			case <-time.After(3 * time.Second):
				errCh <- fmt.Errorf("stream %d timed out waiting for server cmdFIN", streamID)
				return
			}
		}(sid)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Verify Anti-TLS-in-TLS early shaping emitted cmdWaste frames alongside first small (<900B) data frames
	if gotWaste := wasteFramesSeen.Load(); gotWaste < anytlsEarlyShapingFrames {
		t.Fatalf("expected at least %d early-shaping cmdWaste frames from server, got %d", anytlsEarlyShapingFrames, gotWaste)
	}
	if gotBytes := wasteBytesSeen.Load(); gotBytes < int32(anytlsEarlyShapingFrames*64) {
		t.Fatalf("expected early-shaping cmdWaste total bytes >= %d, got %d", anytlsEarlyShapingFrames*64, gotBytes)
	}

	// Verify dial failure on stream #21 returns non-empty v2 cmdSYNACK error + cmdFIN without killing session
	closedAddr := freeLocalTCPAddr(t)
	failSid := uint32(numStreams + 1)
	if err := writeAnyTLSFrame(tlsConn, &writeMu, cmdSYN, failSid, nil); err != nil {
		t.Fatal(err)
	}
	if err := writeAnyTLSFrame(tlsConn, &writeMu, cmdPSH, failSid, addrBytes(t, closedAddr)); err != nil {
		t.Fatal(err)
	}
	select {
	case ackErr := <-streams[failSid].synAckCh:
		if len(ackErr) == 0 {
			t.Fatal("expected non-empty cmdSYNACK error payload for unreachable TCP target")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for error cmdSYNACK on unreachable target")
	}
	select {
	case <-streams[failSid].finCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for cmdFIN after unreachable target")
	}

	// Verify protocol rule: sending cmdSYN BEFORE cmdSettings immediately closes the session
	badConn, err := tls.Dial("tcp", listenAddr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer badConn.Close()
	_ = badConn.SetDeadline(time.Now().Add(2 * time.Second))
	if err := writeAnyTLSHandshake(badConn, "primary-anytls-secret", 0); err != nil {
		t.Fatal(err)
	}
	if err := writeAnyTLSFrame(badConn, nil, cmdSYN, 1, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := readAnyTLSFrame(badConn); err == nil {
		t.Fatal("expected session to close immediately when cmdSYN is sent before cmdSettings")
	}
}

func TestAnyTLSUoTV2ConnectAndPacket(t *testing.T) {
	_, echoUDP := startEchoUDP(t)
	udpHost, udpPortStr, _ := net.SplitHostPort(echoUDP)
	udpPort, _ := strconv.Atoi(udpPortStr)

	lim := testLimits()
	out := newOut(t)
	guard := NewGuard(lim)
	t.Cleanup(func() { guard.Close() })
	udpMgr := NewUDPManager(out, 5*time.Second)
	t.Cleanup(func() { udpMgr.Close() })

	ah, err := newAnyTLSHandler(ListenerConfig{
		Type:     "anytls",
		Password: "uot-test-password",
	}, out, guard, lim, udpMgr)
	if err != nil {
		t.Fatal(err)
	}
	srv := startServer(t, ah.handle, lim)

	conn, err := net.DialTimeout("tcp", srv, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if err := writeAnyTLSHandshake(conn, "uot-test-password", 16); err != nil {
		t.Fatal(err)
	}
	if err := writeAnyTLSFrame(conn, nil, cmdSettings, 0, []byte("v=2\nclient=mihomo\n")); err != nil {
		t.Fatal(err)
	}

	readNonWaste := func() anytlsFrame {
		t.Helper()
		for {
			f, err := readAnyTLSFrame(conn)
			if err != nil {
				t.Fatalf("readAnyTLSFrame failed: %v", err)
			}
			if f.cmd == cmdWaste {
				continue
			}
			return f
		}
	}

	if f := readNonWaste(); f.cmd != cmdServerSettings || string(f.data) != "v=2" {
		t.Fatalf("expected cmdServerSettings v=2, got %+v", f)
	}

	// 1. UoT v2 Connect mode (isConnect == 1) on stream 1
	uotV2Target, err := writeAddr(nil, uotMagicV2, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAnyTLSFrame(conn, nil, cmdSYN, 1, nil); err != nil {
		t.Fatal(err)
	}
	if err := writeAnyTLSFrame(conn, nil, cmdPSH, 1, uotV2Target); err != nil {
		t.Fatal(err)
	}
	if f := readNonWaste(); f.cmd != cmdSYNACK || f.streamID != 1 || len(f.data) != 0 {
		t.Fatalf("expected empty cmdSYNACK on UoT v2 connect stream 1, got %+v", f)
	}

	var connectReq bytes.Buffer
	connectReq.WriteByte(1) // isConnect = 1
	uotDst, err := appendUoTAddr(nil, udpHost, udpPort)
	if err != nil {
		t.Fatal(err)
	}
	connectReq.Write(uotDst)
	msgConnect := []byte("hello anytls uot v2 connect mode")
	_ = binary.Write(&connectReq, binary.BigEndian, uint16(len(msgConnect)))
	connectReq.Write(msgConnect)

	if err := writeAnyTLSFrame(conn, nil, cmdPSH, 1, connectReq.Bytes()); err != nil {
		t.Fatal(err)
	}

	resp1 := readNonWaste()
	if resp1.cmd != cmdPSH || resp1.streamID != 1 || len(resp1.data) < 2 {
		t.Fatalf("unexpected UoT connect response frame: %+v", resp1)
	}
	gotLen1 := int(binary.BigEndian.Uint16(resp1.data[0:2]))
	if gotLen1 != len(msgConnect) || !bytes.Equal(resp1.data[2:2+gotLen1], msgConnect) {
		t.Fatalf("UoT v2 connect payload mismatch: got %q, want %q", resp1.data[2:], msgConnect)
	}
	_ = writeAnyTLSFrame(conn, nil, cmdFIN, 1, nil)
	if f := readNonWaste(); f.cmd != cmdFIN || f.streamID != 1 {
		t.Fatalf("expected cmdFIN for closed UoT stream 1, got %+v", f)
	}

	// 2. UoT v2 Non-Connect Packet mode (isConnect == 0) on stream 2
	if err := writeAnyTLSFrame(conn, nil, cmdSYN, 2, nil); err != nil {
		t.Fatal(err)
	}
	if err := writeAnyTLSFrame(conn, nil, cmdPSH, 2, uotV2Target); err != nil {
		t.Fatal(err)
	}
	if f := readNonWaste(); f.cmd != cmdSYNACK || f.streamID != 2 || len(f.data) != 0 {
		t.Fatalf("expected empty cmdSYNACK on UoT v2 packet stream 2, got %+v", f)
	}

	var pktReq bytes.Buffer
	pktReq.WriteByte(0) // isConnect = 0
	pktReq.Write(uotDst)
	msgPacket := []byte("hello anytls uot v2 packet mode")
	_ = binary.Write(&pktReq, binary.BigEndian, uint16(len(msgPacket)))
	pktReq.Write(msgPacket)

	if err := writeAnyTLSFrame(conn, nil, cmdPSH, 2, pktReq.Bytes()); err != nil {
		t.Fatal(err)
	}

	resp2 := readNonWaste()
	if resp2.cmd != cmdPSH || resp2.streamID != 2 {
		t.Fatalf("unexpected UoT packet response frame: %+v", resp2)
	}
	rReader := bytes.NewReader(resp2.data)
	rHost, rPort, err := readUoTAddr(rReader)
	if err != nil {
		t.Fatalf("readUoTAddr on response failed: %v", err)
	}
	if rHost != udpHost || rPort != udpPort {
		t.Fatalf("UoT packet response source mismatch: got %s:%d, want %s:%d", rHost, rPort, udpHost, udpPort)
	}
	var gotLen2 uint16
	if err := binary.Read(rReader, binary.BigEndian, &gotLen2); err != nil {
		t.Fatal(err)
	}
	gotPayload2 := make([]byte, gotLen2)
	if _, err := io.ReadFull(rReader, gotPayload2); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotPayload2, msgPacket) {
		t.Fatalf("UoT v2 packet payload mismatch: got %q, want %q", gotPayload2, msgPacket)
	}

	// 3. Also verify sing/common/uot Request{IsConnect: false, Destination: 0.0.0.0:0} compatibility on stream 3
	if err := writeAnyTLSFrame(conn, nil, cmdSYN, 3, nil); err != nil {
		t.Fatal(err)
	}
	if err := writeAnyTLSFrame(conn, nil, cmdPSH, 3, uotV2Target); err != nil {
		t.Fatal(err)
	}
	if f := readNonWaste(); f.cmd != cmdSYNACK || f.streamID != 3 {
		t.Fatalf("expected cmdSYNACK on stream 3, got %+v", f)
	}
	var singPkt bytes.Buffer
	singPkt.WriteByte(0)
	zeroDst, _ := appendUoTAddr(nil, "0.0.0.0", 0)
	singPkt.Write(zeroDst)
	singPkt.Write(uotDst)
	msgSing := []byte("sing-box lazy uot packet")
	_ = binary.Write(&singPkt, binary.BigEndian, uint16(len(msgSing)))
	singPkt.Write(msgSing)
	if err := writeAnyTLSFrame(conn, nil, cmdPSH, 3, singPkt.Bytes()); err != nil {
		t.Fatal(err)
	}
	resp3 := readNonWaste()
	if resp3.cmd != cmdPSH || resp3.streamID != 3 || !bytes.HasSuffix(resp3.data, msgSing) {
		t.Fatalf("unexpected sing-box UoT response: %+v", resp3)
	}

	// 4. Verify UoT v1 (sp.v1.udp-over-tcp.arpa) packet echo & UoT IPv4/IPv6/Domain address codec
	for _, tc := range []struct {
		host string
		port int
	}{
		{"127.0.0.1", 53},
		{"2001:4860:4860::8888", 443},
		{"dns.google", 853},
	} {
		raw, err := appendUoTAddr(nil, tc.host, tc.port)
		if err != nil {
			t.Fatalf("appendUoTAddr(%s:%d) failed: %v", tc.host, tc.port, err)
		}
		gotH, gotP, err := readUoTAddr(bytes.NewReader(raw))
		if err != nil || gotH != tc.host || gotP != tc.port {
			t.Fatalf("UoT addr roundtrip mismatch: got %s:%d (err=%v), want %s:%d", gotH, gotP, err, tc.host, tc.port)
		}
	}

	uotV1Target, _ := writeAddr(nil, uotMagicV1, 0)
	if err := writeAnyTLSFrame(conn, nil, cmdSYN, 4, nil); err != nil {
		t.Fatal(err)
	}
	if err := writeAnyTLSFrame(conn, nil, cmdPSH, 4, uotV1Target); err != nil {
		t.Fatal(err)
	}
	if f := readNonWaste(); f.cmd != cmdSYNACK || f.streamID != 4 {
		t.Fatalf("expected cmdSYNACK on UoT v1 stream 4, got %+v", f)
	}
	var v1Pkt bytes.Buffer
	v1Pkt.Write(uotDst)
	msgV1 := []byte("hello anytls uot v1")
	_ = binary.Write(&v1Pkt, binary.BigEndian, uint16(len(msgV1)))
	v1Pkt.Write(msgV1)
	if err := writeAnyTLSFrame(conn, nil, cmdPSH, 4, v1Pkt.Bytes()); err != nil {
		t.Fatal(err)
	}
	resp4 := readNonWaste()
	if resp4.cmd != cmdPSH || resp4.streamID != 4 || !bytes.HasSuffix(resp4.data, msgV1) {
		t.Fatalf("unexpected UoT v1 response: %+v", resp4)
	}

	// Close session and verify RemoveByPrefix releases all AnyTLS UDP sessions
	_ = conn.Close()
	cleanupDeadline := time.Now().Add(time.Second)
	for time.Now().Before(cleanupDeadline) && udpMgr.activeSess.Load() > 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if rem := udpMgr.activeSess.Load(); rem != 0 {
		t.Fatalf("expected 0 active UDP sessions after AnyTLS session exit, got %d", rem)
	}

	// 5. Verify UoT v2 isConnect=1 to port 443 closes stream immediately (cmdFIN) when SendPacket errors
	outBlocked, err := NewOutbound(OutboundConfig{DialTimeout: Duration{2 * time.Second}, BlockPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	udpBlocked := NewUDPManager(outBlocked, 5*time.Second)
	t.Cleanup(func() { udpBlocked.Close() })
	ahBlocked, err := newAnyTLSHandler(ListenerConfig{Type: "anytls", Password: "pw"}, outBlocked, guard, lim, udpBlocked)
	if err != nil {
		t.Fatal(err)
	}
	srvBlocked := startServer(t, ahBlocked.handle, lim)
	cBlocked, err := net.DialTimeout("tcp", srvBlocked, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cBlocked.Close()
	_ = cBlocked.SetDeadline(time.Now().Add(2 * time.Second))
	_ = writeAnyTLSHandshake(cBlocked, "pw", 0)
	_ = writeAnyTLSFrame(cBlocked, nil, cmdSettings, 0, []byte("v=2\n"))
	_, _ = readAnyTLSFrame(cBlocked) // cmdServerSettings
	_ = writeAnyTLSFrame(cBlocked, nil, cmdSYN, 1, nil)
	_ = writeAnyTLSFrame(cBlocked, nil, cmdPSH, 1, uotV2Target)
	_, _ = readAnyTLSFrame(cBlocked) // cmdSYNACK

	var quicReq bytes.Buffer
	quicReq.WriteByte(1) // isConnect = 1
	qDst, _ := appendUoTAddr(nil, "127.0.0.1", 443)
	quicReq.Write(qDst)
	_ = binary.Write(&quicReq, binary.BigEndian, uint16(5))
	quicReq.WriteString("quic!")
	_ = writeAnyTLSFrame(cBlocked, nil, cmdPSH, 1, quicReq.Bytes())

	for {
		f, err := readAnyTLSFrame(cBlocked)
		if err != nil {
			t.Fatalf("expected fast cmdFIN on blocked UDP:443 UoT connect stream, got err=%v", err)
		}
		if f.cmd == cmdWaste {
			continue
		}
		if f.cmd != cmdFIN || f.streamID != 1 {
			t.Fatalf("expected immediate cmdFIN on stream 1 for blocked UDP:443, got %+v", f)
		}
		break
	}
}

func TestAnyTLSWrongPasswordFallbackAndNoSelfBanOnHTTP(t *testing.T) {
	// Start fallback server that echoes HTTP 200 OK for GET and echoes raw bytes for binary probes
	fbLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fbLn.Close() })
	go func() {
		for {
			c, err := fbLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				br := bufio.NewReader(conn)
				peek, err := br.Peek(4)
				if err == nil && string(peek) == "GET " {
					_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nfallback-ok"))
					return
				}
				_, _ = io.Copy(conn, br)
			}(c)
		}
	}()

	lim := testLimits()
	lim.BanAfterFailures = 2
	out := newOut(t)
	guard := NewGuard(lim)
	t.Cleanup(func() { guard.Close() })

	ah, err := newAnyTLSHandler(ListenerConfig{
		Type:     "anytls",
		Password: "correct-anytls-password",
		Fallback: fbLn.Addr().String(),
	}, out, guard, lim, nil)
	if err != nil {
		t.Fatal(err)
	}

	userIP := netip.MustParseAddr("203.0.113.55")
	authFailBefore := stats.AuthFail.Load()

	// 1. Multiple HTTP GET requests and empty pre-connects from public IP must fall back cleanly WITHOUT Guard.Fail
	for i := 0; i < 4; i++ {
		c1, c2 := net.Pipe()
		done := make(chan struct{})
		wrapped := &fakeRemoteAddrConn{
			Conn:  c2,
			raddr: &net.TCPAddr{IP: net.ParseIP("203.0.113.55"), Port: 41000 + i},
		}
		go func() {
			defer close(done)
			defer wrapped.Close()
			ah.handle(context.Background(), wrapped)
		}()

		_ = c1.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c1.Write([]byte("GET /index.html HTTP/1.1\r\nHost: aws.mzstd.xyz\r\n\r\n")); err != nil {
			t.Fatal(err)
		}
		resp, err := io.ReadAll(c1)
		_ = c1.Close()
		<-done
		if err != nil || !strings.Contains(string(resp), "200 OK") || !strings.Contains(string(resp), "fallback-ok") {
			t.Fatalf("iter %d: expected HTTP fallback 200 OK, got %q (err=%v)", i, resp, err)
		}
	}

	// Empty EOF preconnect
	{
		c1, c2 := net.Pipe()
		done := make(chan struct{})
		wrapped := &fakeRemoteAddrConn{
			Conn:  c2,
			raddr: &net.TCPAddr{IP: net.ParseIP("203.0.113.55"), Port: 41999},
		}
		go func() {
			defer close(done)
			defer wrapped.Close()
			ah.handle(context.Background(), wrapped)
		}()
		_ = c1.Close()
		<-done
	}

	if got := stats.AuthFail.Load() - authFailBefore; got != 0 {
		t.Fatalf("HTTP GET / empty EOF wrongly incremented stats.AuthFail by %d", got)
	}
	if !guard.Acquire(userIP) {
		t.Fatal("legitimate browser IP was wrongly self-banned on HTTP GET probes")
	}
	guard.Release(userIP)

	// 2. Wrong 32-byte SHA-256 password hash MUST trigger Guard.Fail AND forward full initial bytes to fallback
	attackerIP := netip.MustParseAddr("198.51.100.88")
	wrongHash := sha256.Sum256([]byte("wrong-attacker-password"))
	probePayload := append(wrongHash[:], []byte("trailing-probe-bytes")...)

	for i := 0; i < 2; i++ {
		c1, c2 := net.Pipe()
		done := make(chan struct{})
		wrapped := &fakeRemoteAddrConn{
			Conn:  c2,
			raddr: &net.TCPAddr{IP: net.ParseIP("198.51.100.88"), Port: 52000 + i},
		}
		go func() {
			defer close(done)
			defer wrapped.Close()
			ah.handle(context.Background(), wrapped)
		}()

		_ = c1.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c1.Write(probePayload); err != nil {
			t.Fatal(err)
		}
		echoed := make([]byte, len(probePayload))
		if _, err := io.ReadFull(c1, echoed); err != nil || !bytes.Equal(echoed, probePayload) {
			_ = c1.Close()
			<-done
			t.Fatalf("iter %d: expected wrong-password probe to forward all %d bytes to fallback, got %q (err=%v)", i, len(probePayload), echoed, err)
		}
		_ = c1.Close()
		<-done
	}

	if got := stats.AuthFail.Load() - authFailBefore; got != 2 {
		t.Fatalf("expected stats.AuthFail to increment by 2 on wrong password hashes, got %d", got)
	}
	if guard.Acquire(attackerIP) {
		t.Fatal("expected attacker IP to be banned after 2 wrong-password failures")
	}
}

func TestSubExportAnyTLSAndVision(t *testing.T) {
	// Generate CA-signed trusted domain certificate for aws.mzstd.xyz
	caPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "Let's Encrypt Fake Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	leafPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(11),
		Subject:      pkix.Name{CommonName: "aws.mzstd.xyz"},
		DNSNames:     []string{"aws.mzstd.xyz"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(t.TempDir(), "cert.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}

	rPriv, rPub, err := GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}

	const vlessUUID = "f62e9241-9bb8-e7b9-a94f-f3a1c8c89ba6"
	cfg := &Config{
		Listeners: []ListenerConfig{
			{
				Type:   "vless",
				Listen: "0.0.0.0:443",
				Users:  map[string]string{"default": vlessUUID},
				TLS:    &TLSConfig{Cert: certPath},
			},
			{
				Type:      "vless",
				Listen:    "0.0.0.0:2053",
				Passwords: []string{vlessUUID},
				Reality: &RealityConfig{
					Dest:        "www.microsoft.com:443",
					ServerNames: []string{"www.microsoft.com"},
					PrivateKey:  rPriv,
					ShortIDs:    []string{"0123456789abcdef"},
				},
			},
			{
				Type:     "anytls",
				Listen:   "0.0.0.0:8443",
				Password: "anytls-test-password",
				TLS:      &TLSConfig{Cert: certPath},
			},
		},
	}

	out := GenerateClientConfigs(cfg, ExportOptions{
		PublicHost: "aws.mzstd.xyz",
		PublicIP:   "3.138.204.5",
	})

	// 1. Verify Universal URIs
	wantAnyTLS := "anytls://anytls-test-password@3.138.204.5:8443?sni=aws.mzstd.xyz&fp=chrome&insecure=0#mproxy-AnyTLS"
	if !strings.Contains(out, wantAnyTLS) {
		t.Fatalf("missing expected AnyTLS URI %q in:\n%s", wantAnyTLS, out)
	}
	wantVLESSTLSVision := "vless://" + vlessUUID + "@3.138.204.5:443?encryption=none&flow=xtls-rprx-vision&security=tls&sni=aws.mzstd.xyz&fp=chrome&type=tcp#mproxy-VLESS-TLS-Vision"
	if !strings.Contains(out, wantVLESSTLSVision) {
		t.Fatalf("missing expected VLESS-TLS-Vision URI %q in:\n%s", wantVLESSTLSVision, out)
	}
	wantVLESSRealityVision := "vless://" + vlessUUID + "@3.138.204.5:2053?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=" + rPub + "&sid=0123456789abcdef&type=tcp#mproxy-VLESS-Reality-Vision"
	if !strings.Contains(out, wantVLESSRealityVision) {
		t.Fatalf("missing expected VLESS-Reality-Vision URI %q in:\n%s", wantVLESSRealityVision, out)
	}
	wantWSS := "vless://" + vlessUUID + "@aws.mzstd.xyz:443?encryption=none&security=tls&sni=aws.mzstd.xyz&fp=chrome&alpn=http%2F1.1&type=ws"
	if !strings.Contains(out, wantWSS) {
		t.Fatalf("expected WSS 443 link without flow to be preserved, got:\n%s", out)
	}

	// 2. Verify Clash.Meta JSON fragment
	const clashHeader = "----------------- [2] Clash.Meta (Mihomo) 配置片段 -----------------"
	const singboxHeader = "----------------- [3] sing-box 客户端配置片段 -----------------"
	const cfHeader = "----------------- [4] Cloudflare CDN 中转部署指引 -----------------"

	cIdx := strings.Index(out, clashHeader)
	sIdx := strings.Index(out, singboxHeader)
	fIdx := strings.Index(out, cfHeader)
	if cIdx < 0 || sIdx <= cIdx || fIdx <= sIdx {
		t.Fatalf("missing expected config headers in output:\n%s", out)
	}

	clashSec := out[cIdx+len(clashHeader) : sIdx]
	var clashParsed struct {
		Proxies []map[string]any `json:"proxies"`
	}
	cJSON := clashSec[strings.Index(clashSec, "{") : strings.LastIndex(clashSec, "}")+1]
	if err := json.Unmarshal([]byte(cJSON), &clashParsed); err != nil {
		t.Fatalf("unmarshal Clash.Meta JSON failed: %v", err)
	}

	var clashAnyTLS, clashVLESSTLS, clashVLESSReality map[string]any
	for _, p := range clashParsed.Proxies {
		switch p["name"] {
		case "AnyTLS-Node-3":
			clashAnyTLS = p
		case "VLESS-TLS-1":
			clashVLESSTLS = p
		case "VLESS-Reality-2":
			clashVLESSReality = p
		}
	}
	if clashAnyTLS == nil {
		t.Fatalf("missing AnyTLS-Node-3 in Clash.Meta proxies: %+v", clashParsed.Proxies)
	}
	if clashAnyTLS["type"] != "anytls" || clashAnyTLS["server"] != "3.138.204.5" || int(clashAnyTLS["port"].(float64)) != 8443 ||
		clashAnyTLS["sni"] != "aws.mzstd.xyz" || clashAnyTLS["skip-cert-verify"] != false ||
		int(clashAnyTLS["min-idle-session"].(float64)) != 2 ||
		int(clashAnyTLS["idle-session-check-interval"].(float64)) != 30 ||
		int(clashAnyTLS["idle-session-timeout"].(float64)) != 30 ||
		clashAnyTLS["client-fingerprint"] != "chrome" {
		t.Fatalf("unexpected Clash.Meta AnyTLS-Node-3 fields: %+v", clashAnyTLS)
	}
	if clashVLESSTLS == nil || clashVLESSTLS["flow"] != "xtls-rprx-vision" || clashVLESSTLS["client-fingerprint"] != "chrome" {
		t.Fatalf("expected flow=xtls-rprx-vision & client-fingerprint=chrome on Clash VLESS-TLS-1, got %+v", clashVLESSTLS)
	}
	if clashVLESSReality == nil || clashVLESSReality["flow"] != "xtls-rprx-vision" {
		t.Fatalf("expected flow=xtls-rprx-vision on Clash VLESS-Reality-2, got %+v", clashVLESSReality)
	}

	// 3. Verify sing-box JSON fragment
	sbSec := out[sIdx+len(singboxHeader) : fIdx]
	sbJSON := sbSec[strings.Index(sbSec, "[") : strings.LastIndex(sbSec, "]")+1]
	var sbOutbounds []map[string]any
	if err := json.Unmarshal([]byte(sbJSON), &sbOutbounds); err != nil {
		t.Fatalf("unmarshal sing-box JSON failed: %v", err)
	}

	var sbAnyTLS, sbVLESSTLS, sbVLESSReality map[string]any
	for _, o := range sbOutbounds {
		switch o["tag"] {
		case "anytls-node-3":
			sbAnyTLS = o
		case "vless-tls-1":
			sbVLESSTLS = o
		case "vless-reality-2":
			sbVLESSReality = o
		}
	}
	if sbAnyTLS == nil || sbAnyTLS["type"] != "anytls" || int(sbAnyTLS["min_idle_session"].(float64)) != 2 ||
		sbAnyTLS["idle_session_check_interval"] != "30s" || sbAnyTLS["idle_session_timeout"] != "30s" {
		t.Fatalf("unexpected sing-box anytls-node-3: %+v", sbAnyTLS)
	}
	sbTLS, _ := sbAnyTLS["tls"].(map[string]any)
	if sbTLS == nil || sbTLS["insecure"] != false || sbTLS["server_name"] != "aws.mzstd.xyz" {
		t.Fatalf("unexpected sing-box anytls tls block: %+v", sbTLS)
	}
	if sbVLESSTLS == nil || sbVLESSTLS["flow"] != "xtls-rprx-vision" {
		t.Fatalf("expected flow=xtls-rprx-vision on sing-box vless-tls-1, got %+v", sbVLESSTLS)
	}
	if sbVLESSReality == nil || sbVLESSReality["flow"] != "xtls-rprx-vision" {
		t.Fatalf("expected flow=xtls-rprx-vision on sing-box vless-reality-2, got %+v", sbVLESSReality)
	}
}
