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
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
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

	// Wait until main.go listener is accepting TLS connections and verify HTTP/1.1 ALPN negotiation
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

	if gotALPN := tlsConn.ConnectionState().NegotiatedProtocol; gotALPN != "http/1.1" {
		t.Fatalf("expected AnyTLS outer TLS ALPN to negotiate \"http/1.1\", got %q", gotALPN)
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

			// Send client cmdFIN; server MUST NOT echo a redundant cmdFIN back when peer initiated close
			if err := writeAnyTLSFrame(tlsConn, &writeMu, cmdFIN, streamID, nil); err != nil {
				errCh <- fmt.Errorf("stream %d FIN write: %w", streamID, err)
				return
			}
		}(sid)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	// Verify no redundant cmdFIN was echoed on client-closed streams 1..numStreams
	for sid := uint32(1); sid <= numStreams; sid++ {
		select {
		case <-streams[sid].finCh:
			t.Fatalf("stream %d received redundant echoed cmdFIN after client-initiated cmdFIN", sid)
		default:
		}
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

	// 2. UoT v2 Non-Connect Packet mode (isConnect == 0) with non-zero Request.Destination (8.8.8.8:53) on stream 2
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
	initTargetDst, err := appendUoTAddr(nil, "8.8.8.8", 53)
	if err != nil {
		t.Fatal(err)
	}
	pktReq.Write(initTargetDst) // Request.Destination = 8.8.8.8:53 (discarded in non-connect mode)
	pktReq.Write(uotDst)        // Actual packet #1 destination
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

	// 3b. Verify invalid UoT v2 isConnect flag (> 1) immediately rejects and closes stream with cmdFIN
	if err := writeAnyTLSFrame(conn, nil, cmdSYN, 5, nil); err != nil {
		t.Fatal(err)
	}
	if err := writeAnyTLSFrame(conn, nil, cmdPSH, 5, uotV2Target); err != nil {
		t.Fatal(err)
	}
	if f := readNonWaste(); f.cmd != cmdSYNACK || f.streamID != 5 {
		t.Fatalf("expected cmdSYNACK on stream 5, got %+v", f)
	}
	if err := writeAnyTLSFrame(conn, nil, cmdPSH, 5, []byte{2}); err != nil {
		t.Fatal(err)
	}
	if f := readNonWaste(); f.cmd != cmdFIN || f.streamID != 5 {
		t.Fatalf("expected immediate cmdFIN on invalid UoT v2 flag=2, got %+v", f)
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
	if clashVLESSTLS == nil || clashVLESSTLS["flow"] != "xtls-rprx-vision" || clashVLESSTLS["client-fingerprint"] != "chrome" || clashVLESSTLS["packet-encoding"] != "xudp" {
		t.Fatalf("expected flow=xtls-rprx-vision, client-fingerprint=chrome, packet-encoding=xudp on Clash VLESS-TLS-1, got %+v", clashVLESSTLS)
	}
	if clashVLESSReality == nil || clashVLESSReality["flow"] != "xtls-rprx-vision" || clashVLESSReality["packet-encoding"] != "xudp" {
		t.Fatalf("expected flow=xtls-rprx-vision & packet-encoding=xudp on Clash VLESS-Reality-2, got %+v", clashVLESSReality)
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

func TestAnyTLSClientFINAbortsStreamingDownloadAndPreservesSmallHalfClose(t *testing.T) {
	// 1. Upstream streaming server trying to push 16 MiB continuously; records exact abort time & bytes written.
	var upstreamBytesWritten atomic.Int64
	upstreamAborted := make(chan struct{})
	var abortOnce sync.Once

	streamLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = streamLn.Close() })
	go func() {
		c, aErr := streamLn.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		defer abortOnce.Do(func() { close(upstreamAborted) })
		_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		chunk := bytes.Repeat([]byte("V"), 32*1024)
		for i := 0; i < 512; i++ { // 16 MiB total if not aborted
			n, wErr := c.Write(chunk)
			if n > 0 {
				upstreamBytesWritten.Add(int64(n))
			}
			if wErr != nil {
				return
			}
		}
	}()

	// 2. Small HTTP-style half-close server: waits for client EOF before sending 32 KiB response (< 64 KiB cap).
	wantHalfCloseResp := bytes.Repeat([]byte("H"), 32*1024)
	halfCloseLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = halfCloseLn.Close() })
	go func() {
		c, aErr := halfCloseLn.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		reqBytes, rErr := io.ReadAll(c)
		if rErr != nil || !strings.HasPrefix(string(reqBytes), "GET /small") {
			return
		}
		_, _ = c.Write(wantHalfCloseResp)
	}()

	lim := testLimits()
	out := newOut(t)
	guard := NewGuard(lim)
	t.Cleanup(func() { guard.Close() })

	ah, err := newAnyTLSHandler(ListenerConfig{
		Type:     "anytls",
		Password: "fin-abort-secret",
	}, out, guard, lim, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := startServer(t, ah.handle, lim)

	conn, err := net.DialTimeout("tcp", srv, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))

	var writeMu sync.Mutex
	if err := writeAnyTLSHandshake(conn, "fin-abort-secret", 0); err != nil {
		t.Fatal(err)
	}
	if err := writeAnyTLSFrame(conn, &writeMu, cmdSettings, 0, []byte("v=2\n")); err != nil {
		t.Fatal(err)
	}
	if f, err := readAnyTLSFrame(conn); err != nil || f.cmd != cmdServerSettings {
		t.Fatalf("expected cmdServerSettings, got %+v err=%v", f, err)
	}

	stream1PSH := make(chan int, 1)
	stream2SynAck := make(chan []byte, 1)
	var stream2Data bytes.Buffer
	var stream2Mu sync.Mutex
	stream2Done := make(chan struct{})
	var stream2DoneOnce sync.Once
	stream2FIN := make(chan struct{})
	var stream2FINOnce sync.Once
	var maxFrameLenSeen atomic.Int32

	go func() {
		br := bufio.NewReaderSize(conn, 65536)
		for {
			f, rErr := readAnyTLSFrame(br)
			if rErr != nil {
				return
			}
			if f.cmd == cmdPSH {
				for {
					cur := maxFrameLenSeen.Load()
					if int32(len(f.data)) <= cur || maxFrameLenSeen.CompareAndSwap(cur, int32(len(f.data))) {
						break
					}
				}
			}
			switch {
			case f.streamID == 1 && f.cmd == cmdPSH:
				select {
				case stream1PSH <- len(f.data):
				default:
				}
			case f.streamID == 2 && f.cmd == cmdSYNACK:
				select {
				case stream2SynAck <- f.data:
				default:
				}
			case f.streamID == 2 && f.cmd == cmdPSH:
				stream2Mu.Lock()
				stream2Data.Write(f.data)
				ready := stream2Data.Len() >= len(wantHalfCloseResp)
				stream2Mu.Unlock()
				if ready {
					stream2DoneOnce.Do(func() { close(stream2Done) })
				}
			case f.streamID == 2 && f.cmd == cmdFIN:
				stream2FINOnce.Do(func() { close(stream2FIN) })
			}
		}
	}()

	// Open stream 1 to 16 MiB streaming server
	if err := writeAnyTLSFrame(conn, &writeMu, cmdSYN, 1, nil); err != nil {
		t.Fatal(err)
	}
	if err := writeAnyTLSFrame(conn, &writeMu, cmdPSH, 1, addrBytes(t, streamLn.Addr().String())); err != nil {
		t.Fatal(err)
	}

	select {
	case <-stream1PSH:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for first streaming cmdPSH on stream 1")
	}

	// Client cancels tab -> sends cmdFIN on stream 1; upstream MUST abort within <400ms instead of streaming 16 MiB!
	finSentAt := time.Now()
	if err := writeAnyTLSFrame(conn, &writeMu, cmdFIN, 1, nil); err != nil {
		t.Fatal(err)
	}

	select {
	case <-upstreamAborted:
		elapsed := time.Since(finSentAt)
		if elapsed >= 400*time.Millisecond {
			t.Fatalf("expected upstream streaming download to abort within <400ms after client cmdFIN, took %v", elapsed)
		}
	case <-time.After(400 * time.Millisecond):
		t.Fatalf("upstream streaming download did not abort within 400ms after client cmdFIN (wrote %d bytes)", upstreamBytesWritten.Load())
	}

	if gotMax := maxFrameLenSeen.Load(); gotMax <= 0 || gotMax > anytlsMaxWriteChunk {
		t.Fatalf("expected outbound cmdPSH frames chunked to <= %d bytes, got max=%d", anytlsMaxWriteChunk, gotMax)
	}

	// Verify small (<64 KiB) HTTP half-close on stream 2 over the same session still succeeds 100%!
	if err := writeAnyTLSFrame(conn, &writeMu, cmdSYN, 2, nil); err != nil {
		t.Fatal(err)
	}
	req2 := append(addrBytes(t, halfCloseLn.Addr().String()), []byte("GET /small HTTP/1.0\r\n\r\n")...)
	if err := writeAnyTLSFrame(conn, &writeMu, cmdPSH, 2, req2); err != nil {
		t.Fatal(err)
	}
	if err := writeAnyTLSFrame(conn, &writeMu, cmdFIN, 2, nil); err != nil {
		t.Fatal(err)
	}

	select {
	case ack := <-stream2SynAck:
		if len(ack) != 0 {
			t.Fatalf("expected empty SYNACK on stream 2, got %q", ack)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for stream 2 SYNACK")
	}

	select {
	case <-stream2Done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for stream 2 small half-close response")
	}

	// Verify server did NOT echo a redundant cmdFIN back after client already sent cmdFIN
	select {
	case <-stream2FIN:
		t.Fatal("received redundant server cmdFIN after client-initiated cmdFIN on stream 2")
	case <-time.After(50 * time.Millisecond):
	}

	stream2Mu.Lock()
	gotResp := append([]byte(nil), stream2Data.Bytes()...)
	stream2Mu.Unlock()
	if !bytes.Equal(gotResp, wantHalfCloseResp) {
		t.Fatalf("small half-close response mismatch: got %d bytes, want %d bytes", len(gotResp), len(wantHalfCloseResp))
	}
}

func TestAnyTLSStreamSlotRecyclingAndLongevityGuards(t *testing.T) {
	// Upstream server immediately writes a short greeting and closes (upstream-initiated close).
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = upLn.Close() })
	go func() {
		for {
			c, aErr := upLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte("ok-upstream-bye"))
			}(c)
		}
	}()

	// Tight global Guard cap (6 slots total: 1 outer session + at most 5 extra concurrent streams)
	// Opening 48 streams across batches MUST recycle streamSem & Guard.sem cleanly with zero slot leaks!
	lim := testLimits()
	lim.MaxConns = 6
	lim.MaxConnsPerIP = 6
	out := newOut(t)
	guard := NewGuard(lim)
	t.Cleanup(func() { guard.Close() })

	ah, err := newAnyTLSHandler(ListenerConfig{
		Type:     "anytls",
		Password: "slot-recycle-pw",
	}, out, guard, lim, nil)
	if err != nil {
		t.Fatal(err)
	}

	cClient, cServer := net.Pipe()
	defer cClient.Close()
	wrappedServer := &fakeRemoteAddrConn{
		Conn:  cServer,
		raddr: &net.TCPAddr{IP: net.ParseIP("203.0.113.77"), Port: 44001},
	}
	clientIP := addrOf(wrappedServer)
	if !guard.Acquire(clientIP) {
		t.Fatal("initial Guard.Acquire failed")
	}
	sessDone := make(chan struct{})
	go func() {
		defer close(sessDone)
		defer guard.Release(clientIP)
		defer wrappedServer.Close()
		ah.handle(context.Background(), wrappedServer)
	}()

	_ = cClient.SetDeadline(time.Now().Add(8 * time.Second))
	var writeMu sync.Mutex
	if err := writeAnyTLSHandshake(cClient, "slot-recycle-pw", 0); err != nil {
		t.Fatal(err)
	}
	if err := writeAnyTLSFrame(cClient, &writeMu, cmdSettings, 0, []byte("v=2\n")); err != nil {
		t.Fatal(err)
	}
	if f, err := readAnyTLSFrame(cClient); err != nil || f.cmd != cmdServerSettings {
		t.Fatalf("expected cmdServerSettings, got %+v err=%v", f, err)
	}

	type finTracker struct {
		synErr chan []byte
		finCh  chan struct{}
		once   sync.Once
	}
	const totalStreams = 48
	const batchSize = 4
	trackers := make(map[uint32]*finTracker, totalStreams)
	for sid := uint32(1); sid <= totalStreams; sid++ {
		trackers[sid] = &finTracker{
			synErr: make(chan []byte, 1),
			finCh:  make(chan struct{}),
		}
	}

	go func() {
		br := bufio.NewReaderSize(cClient, 65536)
		for {
			f, rErr := readAnyTLSFrame(br)
			if rErr != nil {
				return
			}
			tr := trackers[f.streamID]
			if tr == nil {
				continue
			}
			switch f.cmd {
			case cmdSYNACK:
				select {
				case tr.synErr <- f.data:
				default:
				}
			case cmdFIN:
				tr.once.Do(func() { close(tr.finCh) })
			}
		}
	}()

	target := addrBytes(t, upLn.Addr().String())
	for base := 1; base <= totalStreams; base += batchSize {
		for offset := 0; offset < batchSize; offset++ {
			sid := uint32(base + offset)
			if err := writeAnyTLSFrame(cClient, &writeMu, cmdSYN, sid, nil); err != nil {
				t.Fatal(err)
			}
			if err := writeAnyTLSFrame(cClient, &writeMu, cmdPSH, sid, target); err != nil {
				t.Fatal(err)
			}
		}
		for offset := 0; offset < batchSize; offset++ {
			sid := uint32(base + offset)
			tr := trackers[sid]
			select {
			case synAck := <-tr.synErr:
				if len(synAck) != 0 {
					t.Fatalf("stream %d rejected (slot leak!): %q", sid, synAck)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("stream %d timed out waiting for SYNACK", sid)
			}
			select {
			case <-tr.finCh:
			case <-time.After(2 * time.Second):
				t.Fatalf("stream %d timed out waiting for upstream cmdFIN", sid)
			}
			// Client echoes cmdFIN on Stream.Close() -> server must release slots immediately!
			if err := writeAnyTLSFrame(cClient, &writeMu, cmdFIN, sid, nil); err != nil {
				t.Fatal(err)
			}
		}
		// Wait briefly for Guard.sem to return to 1 (only the outer AnyTLS connection itself)
		recycleDeadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(recycleDeadline) && len(guard.sem) > 1 {
			time.Sleep(2 * time.Millisecond)
		}
		if gotSem := len(guard.sem); gotSem != 1 {
			t.Fatalf("after batch starting at %d, expected len(guard.sem)==1, got %d", base, gotSem)
		}
	}

	_ = cClient.Close()
	<-sessDone
	if gotSem := len(guard.sem); gotSem != 0 {
		t.Fatalf("expected len(guard.sem)==0 after session exit, got %d", gotSem)
	}

	// Verify HalfCloseGrace() contracts, stream/buffer caps, trust refresh, pushData stall isolation, & wsConn post-close Write rejection
	if anytlsMaxStreamsPerSess != 2048 || anytlsMaxStreamReadBuf != 1024*1024 {
		t.Fatalf("unexpected AnyTLS constants: maxStreams=%d maxReadBuf=%d", anytlsMaxStreamsPerSess, anytlsMaxStreamReadBuf)
	}
	pA, pB := net.Pipe()
	defer pA.Close()
	defer pB.Close()
	go func() { _, _ = io.Copy(io.Discard, pB) }()

	dummySess := newAnyTLSSession(context.Background(), ah, pA, time.Second, 80*time.Millisecond)
	defer dummySess.shutdown()
	dummySt := newAnyTLSStream(dummySess, 99, false)
	if got := dummySt.HalfCloseGrace(); got != 1*time.Second {
		t.Fatalf("expected anytlsStream.HalfCloseGrace()==1s, got %v", got)
	}

	// Verify openStream refreshes Guard.AuthSuccess when lastTrustRefresh > 10m
	trustIP := netip.MustParseAddr("203.0.113.88")
	dummySess.clientIP = trustIP
	dummySess.lastTrustRefresh.Store(time.Now().Add(-11 * time.Minute).UnixNano())
	dummySess.openStream(101)
	guard.mu.Lock()
	_, trustedRefreshed := guard.trusted[trustIP]
	guard.mu.Unlock()
	if !trustedRefreshed {
		t.Fatal("expected openStream after >10m to refresh Guard.AuthSuccess(clientIP)")
	}
	if st101 := dummySess.getStream(101); st101 != nil {
		_ = st101.Close()
	}

	// Verify pushData stall closes ONLY the stalled stream (returns nil) without killing the session
	usedGlob, slotOK := dummySess.acquireStreamSlots()
	if !slotOK {
		t.Fatal("acquireStreamSlots failed for stallSt")
	}
	stallSt := newAnyTLSStream(dummySess, 102, usedGlob)
	if err := stallSt.pushData(make([]byte, anytlsMaxStreamReadBuf)); err != nil {
		t.Fatalf("initial 1MiB pushData failed: %v", err)
	}
	stallStart := time.Now()
	if err := stallSt.pushData([]byte("backpressure-overflow")); err != nil {
		t.Fatalf("expected stalled pushData to return nil so s.serve continues, got %v", err)
	}
	if stallElapsed := time.Since(stallStart); stallElapsed >= 500*time.Millisecond {
		t.Fatalf("stalled pushData took %v (expected ~80ms capped stallWait)", stallElapsed)
	}
	if dummySess.isClosed() {
		t.Fatal("single-stream pushData backpressure wrongly closed the entire AnyTLS session")
	}
	dummySess.streamWg.Wait()

	var qsc quicStreamConn
	if got := qsc.HalfCloseGrace(); got != 3*time.Second {
		t.Fatalf("expected quicStreamConn.HalfCloseGrace()==3s, got %v", got)
	}

	w1, w2 := net.Pipe()
	defer w1.Close()
	defer w2.Close()
	go func() { _, _ = io.Copy(io.Discard, w2) }()
	wc := &wsConn{Conn: w1, r: bufio.NewReader(w1), closed: make(chan struct{}), pingDone: make(chan struct{})}
	_ = wc.CloseWrite()
	if n, wErr := wc.Write([]byte("post-close-payload")); n != 0 || wErr != errClosedWS {
		t.Fatalf("expected wsConn.Write after CloseWrite to return (0, errClosedWS), got (%d, %v)", n, wErr)
	}
}

func TestAnyTLSHeartResponseNonBlockingUnderConcurrentStreamWrites(t *testing.T) {
	// Upstream streams 2 MiB per stream across 4 concurrent streams so s.writeMu sees heavy 16KB frame traffic.
	streamLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = streamLn.Close() })
	go func() {
		chunk := bytes.Repeat([]byte("S"), 32*1024)
		for {
			c, aErr := streamLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
				for i := 0; i < 64; i++ { // 2 MiB per stream
					if _, wErr := conn.Write(chunk); wErr != nil {
						return
					}
				}
			}(c)
		}
	}()

	lim := testLimits()
	out := newOut(t)
	guard := NewGuard(lim)
	t.Cleanup(func() { guard.Close() })

	ah, err := newAnyTLSHandler(ListenerConfig{
		Type:     "anytls",
		Password: "heartbeat-under-load",
	}, out, guard, lim, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := startServer(t, ah.handle, lim)

	conn, err := net.DialTimeout("tcp", srv, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))

	var writeMu sync.Mutex
	if err := writeAnyTLSHandshake(conn, "heartbeat-under-load", 0); err != nil {
		t.Fatal(err)
	}
	if err := writeAnyTLSFrame(conn, &writeMu, cmdSettings, 0, []byte("v=2\n")); err != nil {
		t.Fatal(err)
	}
	if f, err := readAnyTLSFrame(conn); err != nil || f.cmd != cmdServerSettings {
		t.Fatalf("expected cmdServerSettings, got %+v err=%v", f, err)
	}

	const numLoadStreams = 4
	firstDataSeen := make(chan struct{}, numLoadStreams)
	heartRespCh := make(chan uint32, 16)
	allDone := make(chan struct{})
	var finCount atomic.Int32

	go func() {
		br := bufio.NewReaderSize(conn, 65536)
		seenStream := make(map[uint32]bool)
		for {
			f, rErr := readAnyTLSFrame(br)
			if rErr != nil {
				return
			}
			switch f.cmd {
			case cmdPSH:
				if len(f.data) > anytlsMaxWriteChunk {
					t.Errorf("cmdPSH frame %d bytes exceeded anytlsMaxWriteChunk %d", len(f.data), anytlsMaxWriteChunk)
				}
				if !seenStream[f.streamID] {
					seenStream[f.streamID] = true
					firstDataSeen <- struct{}{}
				}
			case cmdHeartResponse:
				heartRespCh <- f.streamID
			case cmdFIN:
				if finCount.Add(1) == numLoadStreams {
					close(allDone)
				}
			}
		}
	}()

	target := addrBytes(t, streamLn.Addr().String())
	for sid := uint32(1); sid <= numLoadStreams; sid++ {
		if err := writeAnyTLSFrame(conn, &writeMu, cmdSYN, sid, nil); err != nil {
			t.Fatal(err)
		}
		if err := writeAnyTLSFrame(conn, &writeMu, cmdPSH, sid, target); err != nil {
			t.Fatal(err)
		}
	}

	// Wait until active cmdPSH frames are flowing on the streams
	select {
	case <-firstDataSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for stream load to start")
	}

	// Issue 5 sequential heartbeats under active concurrent stream writes and assert fast pong response
	for i := 0; i < 5; i++ {
		wantID := uint32(9000 + i)
		start := time.Now()
		if err := writeAnyTLSFrame(conn, &writeMu, cmdHeartRequest, wantID, nil); err != nil {
			t.Fatal(err)
		}
		select {
		case gotID := <-heartRespCh:
			if gotID != wantID {
				t.Fatalf("heartbeat %d streamID mismatch: got %d, want %d", i, gotID, wantID)
			}
			if rtt := time.Since(start); rtt >= 400*time.Millisecond {
				t.Fatalf("heartbeat %d took %v under concurrent stream writes (want <400ms)", i, rtt)
			}
		case <-time.After(400 * time.Millisecond):
			t.Fatalf("heartbeat %d timed out waiting for cmdHeartResponse under concurrent stream writes", i)
		}
	}

	select {
	case <-allDone:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for load streams to complete")
	}
}

func TestAnyTLSPerStreamWriteDeadlineIsolation(t *testing.T) {
	certFile, keyFile := selfSigned(t)
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	srvConnCh := make(chan *tls.Conn, 1)
	go func() {
		raw, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		tc := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}})
		if hsErr := tc.Handshake(); hsErr != nil {
			_ = tc.Close()
			return
		}
		srvConnCh <- tc
	}()

	cliTLS, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer cliTLS.Close()
	_ = cliTLS.SetDeadline(time.Now().Add(5 * time.Second))

	var srvTLS *tls.Conn
	select {
	case srvTLS = <-srvConnCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for server TLS handshake")
	}
	defer srvTLS.Close()

	lim := testLimits()
	out := newOut(t)
	guard := NewGuard(lim)
	t.Cleanup(func() { guard.Close() })
	ah, err := newAnyTLSHandler(ListenerConfig{Type: "anytls", Password: "dl-iso-pw"}, out, guard, lim, nil)
	if err != nil {
		t.Fatal(err)
	}

	sess := newAnyTLSSession(context.Background(), ah, srvTLS, 3*time.Second, 5*time.Second)
	defer sess.shutdown()

	st1 := newAnyTLSStream(sess, 1, false)
	st2 := newAnyTLSStream(sess, 2, false)

	// 1. Stream 1 expires its write deadline -> st1.Write MUST return os.ErrDeadlineExceeded
	// WITHOUT poisoning the shared outer *tls.Conn or shutting down the session.
	_ = st1.SetWriteDeadline(time.Now().Add(-time.Second))
	if _, wErr := st1.Write([]byte("expired-stream-1")); !errors.Is(wErr, os.ErrDeadlineExceeded) {
		t.Fatalf("expected os.ErrDeadlineExceeded on expired st1.Write, got %v", wErr)
	}

	// 2. Also simulate a deadline expiring while waiting to acquire sess.writeMu.Lock():
	// writeRawLocked MUST detect expiry after locking without passing expired deadline to srvTLS.
	sess.writeMu.Lock()
	writeResCh := make(chan error, 1)
	go func() {
		raw := make([]byte, anytlsFrameHeaderLen+4)
		raw[0] = cmdPSH
		binary.BigEndian.PutUint32(raw[1:5], 1)
		binary.BigEndian.PutUint16(raw[5:7], 4)
		copy(raw[7:], "late")
		writeResCh <- sess.writeRawLocked(raw, time.Now().Add(20*time.Millisecond).UnixNano())
	}()
	time.Sleep(40 * time.Millisecond)
	sess.writeMu.Unlock()

	if wErr := <-writeResCh; !errors.Is(wErr, os.ErrDeadlineExceeded) {
		t.Fatalf("expected os.ErrDeadlineExceeded from writeRawLocked after lock wait, got %v", wErr)
	}
	if sess.isClosed() {
		t.Fatal("expired per-stream write deadline wrongly closed multiplexed AnyTLS session")
	}

	// 3. Sibling stream 2 MUST still write cleanly over the exact same outer *tls.Conn!
	want := []byte("sibling-stream-2-still-healthy")
	if n, wErr := st2.Write(want); wErr != nil || n != len(want) {
		t.Fatalf("sibling st2.Write failed after st1 deadline expiry: n=%d err=%v", n, wErr)
	}

	for {
		f, rErr := readAnyTLSFrame(cliTLS)
		if rErr != nil {
			t.Fatalf("client failed reading sibling stream 2 frame over shared *tls.Conn: %v", rErr)
		}
		if f.cmd == cmdWaste {
			continue
		}
		if f.cmd != cmdPSH || f.streamID != 2 || !bytes.Equal(f.data, want) {
			t.Fatalf("unexpected frame on sibling stream 2: cmd=%d sid=%d data=%q", f.cmd, f.streamID, f.data)
		}
		break
	}
}

func TestAnyTLSDirectConfigPaddingAndHeartRequestCoalescing(t *testing.T) {
	lc := ListenerConfig{
		Type: "anytls",
		AnyTLS: &AnyTLSConfig{
			Password:      "nested-direct-pw",
			PaddingScheme: []string{"stop=4", "  0=30-30  ", ""},
		},
	}
	if got := extractAnyTLSExtraPassword(lc); got != "nested-direct-pw" {
		t.Fatalf("extractAnyTLSExtraPassword = %q, want nested-direct-pw", got)
	}
	if got := extractAnyTLSPrimaryPassword(lc); got != "nested-direct-pw" {
		t.Fatalf("extractAnyTLSPrimaryPassword = %q, want nested-direct-pw", got)
	}
	scheme := extractAnyTLSPaddingScheme(lc)
	if len(scheme) != 2 || scheme[0] != "stop=4" || scheme[1] != "0=30-30" {
		t.Fatalf("extractAnyTLSPaddingScheme = %v, want [stop=4 0=30-30]", scheme)
	}

	lim := testLimits()
	out := newOut(t)
	guard := NewGuard(lim)
	t.Cleanup(func() { guard.Close() })
	ah, err := newAnyTLSHandler(lc, out, guard, lim, nil)
	if err != nil {
		t.Fatalf("newAnyTLSHandler with lc.AnyTLS failed: %v", err)
	}

	cClient, cServer := net.Pipe()
	defer cClient.Close()
	sess := newAnyTLSSession(context.Background(), ah, cServer, 2*time.Second, 5*time.Second)
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		defer cServer.Close()
		sess.serve(bufio.NewReader(cServer))
	}()
	t.Cleanup(func() {
		_ = cClient.Close()
		<-serveDone
	})

	_ = cClient.SetDeadline(time.Now().Add(4 * time.Second))
	if err := writeAnyTLSFrame(cClient, nil, cmdSettings, 0, []byte("v=2\npadding-md5=00000000000000000000000000000000\n")); err != nil {
		t.Fatal(err)
	}
	if f, err := readAnyTLSFrame(cClient); err != nil || f.cmd != cmdServerSettings || string(f.data) != "v=2" {
		t.Fatalf("expected cmdServerSettings v=2, got %+v err=%v", f, err)
	}
	if f, err := readAnyTLSFrame(cClient); err != nil || f.cmd != cmdUpdatePaddingScheme || string(f.data) != "stop=4\n0=30-30" {
		t.Fatalf("expected cmdUpdatePaddingScheme from direct lc.AnyTLS, got %+v err=%v", f, err)
	}

	// Hold writeMu while sending 2 pings back-to-back; verify latest pongStreamID (200) is NOT lost!
	sess.writeMu.Lock()
	if err := writeAnyTLSFrame(cClient, nil, cmdHeartRequest, 100, nil); err != nil {
		sess.writeMu.Unlock()
		t.Fatal(err)
	}
	if err := writeAnyTLSFrame(cClient, nil, cmdHeartRequest, 200, nil); err != nil {
		sess.writeMu.Unlock()
		t.Fatal(err)
	}
	time.Sleep(25 * time.Millisecond)
	sess.writeMu.Unlock()

	saw200 := false
	for i := 0; i < 2; i++ {
		f, err := readAnyTLSFrame(cClient)
		if err != nil {
			t.Fatalf("read cmdHeartResponse #%d failed: %v", i, err)
		}
		if f.cmd != cmdHeartResponse {
			t.Fatalf("expected cmdHeartResponse, got %+v", f)
		}
		if f.streamID == 200 {
			saw200 = true
			break
		}
	}
	if !saw200 {
		t.Fatal("latest cmdHeartRequest streamID=200 was lost while earlier pong was in flight")
	}
}

func TestRealityReplayCacheRejection(t *testing.T) {
	// 1. Unit-test realityReplayCache TTL expiry and bounded dual-generation rotation.
	rc := newRealityReplayCache(4, 150*time.Second)
	t0 := time.Unix(1_700_000_000, 0)
	var sid1, sid2 [32]byte
	sid1[0] = 1
	sid2[0] = 2

	if rc.seenOrAdd(sid1, t0) {
		t.Fatal("first insert must not be flagged as replay")
	}
	if !rc.seenOrAdd(sid1, t0.Add(149*time.Second)) {
		t.Fatal("duplicate within TTL must be rejected as replay")
	}
	if rc.seenOrAdd(sid1, t0.Add(151*time.Second)) {
		t.Fatal("entry past TTL should be allowed again")
	}
	// Fill past max=4 to force cur -> prev rotation; sid2 in prev must still be caught within TTL.
	if rc.seenOrAdd(sid2, t0) {
		t.Fatal("fresh sid2 should be accepted")
	}
	for i := byte(10); i < 16; i++ {
		var k [32]byte
		k[0] = i
		rc.seenOrAdd(k, t0)
	}
	if !rc.seenOrAdd(sid2, t0.Add(10*time.Second)) {
		t.Fatal("sid2 moved to prev generation should still be rejected within TTL")
	}
	if len(rc.cur) > 4 || len(rc.prev) > 4 {
		t.Fatalf("replay cache exceeded per-gen bound 4: cur=%d prev=%d", len(rc.cur), len(rc.prev))
	}

	// 2. End-to-end REALITY server: first ClientHello succeeds; exact replay diverts to fallbackToDest!
	echoDest := startEchoTCP(t)
	lim := testLimits()
	lim.HandshakeTimeout.Duration = 300 * time.Millisecond
	guard := NewGuard(lim)
	t.Cleanup(func() { guard.Close() })

	priv, pub, err := GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}

	var innerHits atomic.Int32
	rh, err := newRealityHandler(&RealityConfig{
		Dest:        echoDest,
		ServerNames: []string{"www.microsoft.com"},
		PrivateKey:  priv,
		PublicKey:   pub,
		ShortIDs:    []string{"0123456789abcdef"},
	}, func(ctx context.Context, c net.Conn) {
		innerHits.Add(1)
		_ = c.Close()
	}, guard, lim, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := startServer(t, rh.handle, lim)

	authHello, _, _, _ := buildRealityClientHello(t, pub, "www.microsoft.com", "0123456789abcdef", time.Now(), 0)

	// First attempt: authentic REALITY ServerHello (0x16, 0x03, 0x03, ..., 0x02)
	c1, err := net.DialTimeout("tcp", srv, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c1.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c1.Write(authHello); err != nil {
		c1.Close()
		t.Fatal(err)
	}
	var shHdr [6]byte
	if _, err := io.ReadFull(c1, shHdr[:]); err != nil {
		c1.Close()
		t.Fatalf("first valid REALITY ClientHello failed to get ServerHello: %v", err)
	}
	c1.Close()
	if shHdr[0] != 0x16 || shHdr[5] != 0x02 {
		t.Fatalf("expected TLS ServerHello (0x16..0x02) on first handshake, got %x", shHdr)
	}

	// Second attempt: exact replay of authHello MUST be rejected & transparently echoed by fallbackToDest!
	c2, err := net.DialTimeout("tcp", srv, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c2.Write(authHello); err != nil {
		t.Fatal(err)
	}
	echoed := make([]byte, len(authHello))
	if _, err := io.ReadFull(c2, echoed); err != nil || !bytes.Equal(echoed, authHello) {
		t.Fatalf("expected replayed REALITY ClientHello to divert to fallbackToDest echo, err=%v", err)
	}
	if innerHits.Load() != 0 {
		t.Fatalf("replayed REALITY ClientHello wrongly reached inner handler (%d times)", innerHits.Load())
	}
}

func TestHy2ListenerClosesUDPConnDefragCapAndMasqueradeCache(t *testing.T) {
	// 1. hy2Listener.Close() MUST close underlying *net.UDPConn so the exact UDP port is immediately reusable.
	certFile, keyFile := selfSigned(t)
	probeUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	hy2Addr := probeUDP.LocalAddr().String()
	_ = probeUDP.Close()

	lim := testLimits()
	out := newOut(t)
	guard := NewGuard(lim)
	t.Cleanup(func() { guard.Close() })
	var wg sync.WaitGroup
	ctx, cancel := context.WithCancel(context.Background())

	ln, err := StartHy2Listener(ctx, ListenerConfig{
		Type:     "hysteria2",
		Listen:   hy2Addr,
		Password: "hy2-close-test",
		TLS:      &TLSConfig{Cert: certFile, Key: keyFile},
	}, out, guard, lim, nil, &wg)
	if err != nil {
		cancel()
		t.Fatalf("StartHy2Listener failed: %v", err)
	}
	cancel()
	if err := ln.Close(); err != nil {
		t.Fatalf("hy2Listener.Close failed: %v", err)
	}
	// Re-binding the exact same UDP port immediately proves zero UDP FD leak!
	rebindAddr, err := net.ResolveUDPAddr("udp", hy2Addr)
	if err != nil {
		t.Fatal(err)
	}
	rebound, err := net.ListenUDP("udp", rebindAddr)
	if err != nil {
		t.Fatalf("failed to rebind UDP port %s after hy2Listener.Close() (FD leaked!): %v", hy2Addr, err)
	}
	_ = rebound.Close()

	// 2. hy2Defrag enforces <= 65535 reassembled payload size before bytes.Join.
	d := newHy2Defrag()
	now := time.Now()
	if _, _, ok := d.feed(now, 1, 1, 0, 2, "8.8.8.8:53", []byte("hello ")); ok {
		t.Fatal("incomplete defrag should not complete")
	}
	gotAddr, gotData, ok := d.feed(now, 1, 1, 1, 2, "8.8.8.8:53", []byte("world"))
	if !ok || gotAddr != "8.8.8.8:53" || string(gotData) != "hello world" {
		t.Fatalf("valid defrag mismatch: ok=%v addr=%q data=%q", ok, gotAddr, gotData)
	}

	// Oversized 60 * 1200B = 72000B (> 65535) fragment burst MUST be dropped cleanly without reassembly!
	bigChunk := bytes.Repeat([]byte("A"), 1200)
	for i := uint8(0); i < 60; i++ {
		if _, data, done := d.feed(now, 9, 9, i, 60, "8.8.8.8:53", bigChunk); done {
			t.Fatalf("oversized fragment burst unexpectedly reassembled %d bytes", len(data))
		}
	}

	// 3. hy2MasqueradeClient MUST NOT follow redirects, and fetchHy2Masquerade MUST cache for 60s.
	var targetHits atomic.Int32
	var redirHits atomic.Int32
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/target" {
			targetHits.Add(1)
			_, _ = io.WriteString(w, "should-not-be-followed")
			return
		}
		redirHits.Add(1)
		w.Header().Set("Location", "/target")
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusFound)
		_, _ = io.WriteString(w, "redirect-landing")
	}))
	defer redirSrv.Close()

	for i := 0; i < 5; i++ {
		sc, ct, body, ok := fetchHy2Masquerade(context.Background(), redirSrv.URL)
		if !ok || sc != http.StatusFound || ct != "text/html" || string(body) != "redirect-landing" {
			t.Fatalf("iter %d: unexpected masquerade redirect response: ok=%v sc=%d ct=%q body=%q", i, ok, sc, ct, body)
		}
	}
	if targetHits.Load() != 0 {
		t.Fatalf("hy2MasqueradeClient followed redirect %d times (expected 0)", targetHits.Load())
	}
	if redirHits.Load() != 1 {
		t.Fatalf("expected masquerade cache to hit origin once across 5 fetches, got %d hits", redirHits.Load())
	}
}

func TestMainCertCheckMetricsSubTokenUDPFalseAndTrojanReality(t *testing.T) {
	// 1. validateConfigCerts catches broken/missing cert files and accepts valid cert files.
	certFile, keyFile := selfSigned(t)
	if err := validateConfigCerts(&Config{
		Listeners: []ListenerConfig{{Type: "anytls", Listen: ":8443", TLS: &TLSConfig{Cert: certFile, Key: keyFile}}},
	}); err != nil {
		t.Fatalf("validateConfigCerts rejected valid cert: %v", err)
	}
	if err := validateConfigCerts(&Config{
		Listeners: []ListenerConfig{{Type: "anytls", Listen: ":8443", TLS: &TLSConfig{Cert: filepath.Join(t.TempDir(), "missing.pem"), Key: keyFile}}},
	}); err == nil {
		t.Fatal("validateConfigCerts accepted missing cert file")
	}

	// 2. /metrics MUST enforce cfg.SubToken via ?token= or X-Sub-Token.
	cfgToken := &Config{SubToken: "audit-metrics-secret"}
	mux := newMetricsMux(cfgToken, nil)

	recNoTok := httptest.NewRecorder()
	mux.ServeHTTP(recNoTok, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if recNoTok.Code != http.StatusUnauthorized {
		t.Fatalf("/metrics without token: got %d, want 401", recNoTok.Code)
	}

	recBadTok := httptest.NewRecorder()
	mux.ServeHTTP(recBadTok, httptest.NewRequest(http.MethodGet, "/metrics?token=wrong", nil))
	if recBadTok.Code != http.StatusUnauthorized {
		t.Fatalf("/metrics with wrong token: got %d, want 401", recBadTok.Code)
	}

	recQuery := httptest.NewRecorder()
	mux.ServeHTTP(recQuery, httptest.NewRequest(http.MethodGet, "/metrics?token=audit-metrics-secret", nil))
	if recQuery.Code != http.StatusOK || !strings.Contains(recQuery.Body.String(), `"active"`) {
		t.Fatalf("/metrics with ?token=: got %d body=%q", recQuery.Code, recQuery.Body.String())
	}

	reqHdr := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqHdr.Header.Set("X-Sub-Token", "audit-metrics-secret")
	recHdr := httptest.NewRecorder()
	mux.ServeHTTP(recHdr, reqHdr)
	if recHdr.Code != http.StatusOK {
		t.Fatalf("/metrics with X-Sub-Token: got %d, want 200", recHdr.Code)
	}

	muxOpen := newMetricsMux(&Config{}, nil)
	recOpen := httptest.NewRecorder()
	muxOpen.ServeHTTP(recOpen, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if recOpen.Code != http.StatusOK {
		t.Fatalf("/metrics with empty SubToken: got %d, want 200", recOpen.Code)
	}

	// 3. Enforce "udp": false on SOCKS5 & AnyTLS and prevent double-TLS on Trojan+Reality in main.go run().
	echoTCP := startEchoTCP(t)
	rPriv, rPub, err := GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	disableUDP := false
	socksAddr := freeLocalTCPAddr(t)
	anytlsAddr := freeLocalTCPAddr(t)
	trojanRealityAddr := freeLocalTCPAddr(t)
	anytlsRealityAddr := freeLocalTCPAddr(t)

	cfg := &Config{
		LogLevel: "error",
		Limits:   testLimits(),
		Outbound: OutboundConfig{DialTimeout: Duration{3 * time.Second}},
		Listeners: []ListenerConfig{
			{
				Type:   "socks5",
				Listen: socksAddr,
				UDP:    &disableUDP,
			},
			{
				Type:     "anytls",
				Listen:   anytlsAddr,
				UDP:      &disableUDP,
				Password: "udp-off-anytls",
				TLS:      &TLSConfig{Cert: certFile, Key: keyFile},
			},
			{
				Type:      "trojan",
				Listen:    trojanRealityAddr,
				Passwords: []string{"trojan-reality-pw"},
				// Deliberately set BOTH TLS and Reality to prove main.go clears trojanLC.TLS (no double-TLS!)
				TLS: &TLSConfig{Cert: certFile, Key: keyFile},
				Reality: &RealityConfig{
					Dest:        echoTCP,
					ServerNames: []string{"www.microsoft.com"},
					PrivateKey:  rPriv,
					PublicKey:   rPub,
					ShortIDs:    []string{"0123456789abcdef"},
				},
			},
			{
				Type:     "anytls",
				Listen:   anytlsRealityAddr,
				Password: "anytls-reality-h2",
				Reality: &RealityConfig{
					Dest:        echoTCP,
					ServerNames: []string{"www.microsoft.com"},
					PrivateKey:  rPriv,
					PublicKey:   rPub,
					ShortIDs:    []string{"0123456789abcdef"},
				},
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

	// Wait until SOCKS5 listener is ready and verify UDP ASSOCIATE is rejected when udp=false.
	var sc net.Conn
	dl := time.Now().Add(3 * time.Second)
	for time.Now().Before(dl) {
		c, dErr := net.DialTimeout("tcp", socksAddr, 300*time.Millisecond)
		if dErr == nil {
			sc = c
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if sc == nil {
		t.Fatalf("failed to connect to socks5 %s", socksAddr)
	}
	defer sc.Close()
	_ = sc.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = sc.Write([]byte{5, 1, 0})
	mRep := make([]byte, 2)
	if _, err := io.ReadFull(sc, mRep); err != nil || mRep[1] != 0 {
		t.Fatalf("socks5 greeting failed: %v %v", mRep, err)
	}
	_, _ = sc.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	uRep := make([]byte, 10)
	if _, err := io.ReadFull(sc, uRep); err != nil {
		t.Fatalf("socks5 udp associate reply read failed: %v", err)
	}
	if uRep[1] == 0 {
		t.Fatalf("expected socks5 UDP ASSOCIATE to be rejected when udp=false, got success %v", uRep)
	}

	// Verify AnyTLS UoT is rejected when udp=false.
	ac, err := tls.Dial("tcp", anytlsAddr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ac.Close()
	_ = ac.SetDeadline(time.Now().Add(3 * time.Second))
	_ = writeAnyTLSHandshake(ac, "udp-off-anytls", 0)
	_ = writeAnyTLSFrame(ac, nil, cmdSettings, 0, []byte("v=2\n"))
	_, _ = readAnyTLSFrame(ac) // cmdServerSettings
	uotV2Target, _ := writeAddr(nil, uotMagicV2, 0)
	_ = writeAnyTLSFrame(ac, nil, cmdSYN, 1, nil)
	_ = writeAnyTLSFrame(ac, nil, cmdPSH, 1, uotV2Target)
	synAck, err := readAnyTLSFrame(ac)
	if err != nil || synAck.cmd != cmdSYNACK || !strings.Contains(string(synAck.data), "udp relay disabled") {
		t.Fatalf("expected AnyTLS cmdSYNACK 'udp relay disabled' when udp=false, got %+v err=%v", synAck, err)
	}

	// Verify Trojan + Reality works with a SINGLE TLS handshake (no double-TLS).
	trClient := dialRealityTLS13(t, trojanRealityAddr, rPub, "www.microsoft.com", "0123456789abcdef", 0)
	defer trClient.Close()
	trHash := sha256.Sum224([]byte("trojan-reality-pw"))
	trReq := fmt.Sprintf("%x\r\n", trHash)
	var trBuf bytes.Buffer
	trBuf.WriteString(trReq)
	trBuf.WriteByte(0x01) // TCP CONNECT
	trBuf.Write(addrBytes(t, echoTCP))
	trBuf.WriteString("\r\nhello-trojan-reality")
	if err := trClient.WriteApp(trBuf.Bytes()); err != nil {
		t.Fatalf("trojan+reality WriteApp failed: %v", err)
	}
	gotTR, err := trClient.ReadApp()
	if err != nil || string(gotTR) != "hello-trojan-reality" {
		t.Fatalf("trojan+reality echo failed (double-TLS?): got %q err=%v", gotTR, err)
	}

	// Verify AnyTLS + Reality works end-to-end via main.go (configured with NextProtos ["h2", "http/1.1"]).
	arClient := dialRealityTLS13(t, anytlsRealityAddr, rPub, "www.microsoft.com", "0123456789abcdef", 0)
	defer arClient.Close()
	var hsBuf bytes.Buffer
	_ = writeAnyTLSHandshake(&hsBuf, "anytls-reality-h2", 0)
	_ = writeAnyTLSFrame(&hsBuf, nil, cmdSettings, 0, []byte("v=2\n"))
	if err := arClient.WriteApp(hsBuf.Bytes()); err != nil {
		t.Fatalf("anytls+reality WriteApp failed: %v", err)
	}
	gotAR, err := arClient.ReadApp()
	if err != nil || len(gotAR) < anytlsFrameHeaderLen || gotAR[0] != cmdServerSettings {
		t.Fatalf("anytls+reality failed to return cmdServerSettings: got %x err=%v", gotAR, err)
	}
}

func TestSubExportIPv6SIP002EscapingXUDPExpiredCertAndTrojanAnyTLSModes(t *testing.T) {
	// Generate an EXPIRED CA-signed certificate to verify isTrustedCertForHost rejects expired certs.
	caPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-48 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	leafPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	expiredTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(101),
		Subject:      pkix.Name{CommonName: "expired.example.com"},
		DNSNames:     []string{"expired.example.com"},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     time.Now().Add(-time.Minute),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	expDER, err := x509.CreateCertificate(rand.Reader, expiredTmpl, caTmpl, &leafPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	expCertPath := filepath.Join(t.TempDir(), "expired.pem")
	if err := os.WriteFile(expCertPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: expDER}), 0600); err != nil {
		t.Fatal(err)
	}
	if isTrustedCertForHost(expCertPath, "expired.example.com") {
		t.Fatal("isTrustedCertForHost must return false for expired certificate")
	}

	rPriv, rPub, err := GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}

	specialPW := "p@ss:w/rd?#%"
	escapedPW := escapeURIUserInfo(specialPW)
	ssPW := "p+s/w=d?"
	wantSSUserInfo := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:" + ssPW))

	cfg := &Config{
		Listeners: []ListenerConfig{
			{
				// VLESS with BOTH Passwords and Users: MUST pick Passwords[0]
				Type:      "vless",
				Listen:    "[::]:443",
				Passwords: []string{"11111111-1111-1111-1111-111111111111"},
				Users:     map[string]string{"z": "99999999-9999-9999-9999-999999999999"},
				Reality: &RealityConfig{
					Dest:        "www.microsoft.com:443",
					ServerNames: []string{"www.microsoft.com"},
					PrivateKey:  rPriv,
					ShortIDs:    []string{"0123456789abcdef"},
				},
			},
			{
				// VLESS with ONLY Users: MUST deterministically sort keys and pick "alpha"
				Type:   "vless",
				Listen: "[::]:8444",
				Users: map[string]string{
					"zeta":  "22222222-2222-2222-2222-222222222222",
					"alpha": "33333333-3333-3333-3333-333333333333",
					"mid":   "44444444-4444-4444-4444-444444444444",
				},
				TLS: &TLSConfig{Cert: expCertPath},
			},
			{
				Type:     "anytls",
				Listen:   "[::]:8443",
				Password: specialPW,
				TLS:      &TLSConfig{Cert: expCertPath},
			},
			{
				Type:      "anytls",
				Listen:    "[::]:8445",
				Password:  specialPW,
				Transport: &TransportConfig{Type: "ws", WS: &WSConfig{Path: "/at-ws"}},
				TLS:       &TLSConfig{Cert: expCertPath},
			},
			{
				Type:     "hysteria2",
				Listen:   "[::]:8446",
				Password: specialPW,
				TLS:      &TLSConfig{Cert: expCertPath},
			},
			{
				Type:      "trojan",
				Listen:    "[::]:8447",
				Passwords: []string{specialPW},
				TLS:       &TLSConfig{Cert: expCertPath},
			},
			{
				Type:      "trojan",
				Listen:    "[::]:8448",
				Passwords: []string{specialPW},
				Reality: &RealityConfig{
					Dest:        "www.microsoft.com:443",
					ServerNames: []string{"www.microsoft.com"},
					PrivateKey:  rPriv,
					ShortIDs:    []string{"abcdef0123456789"},
				},
			},
			{
				Type:      "trojan",
				Listen:    "[::]:8449",
				Passwords: []string{specialPW},
				Transport: &TransportConfig{Type: "ws", WS: &WSConfig{Path: "/tr-ws"}},
				TLS:       &TLSConfig{Cert: expCertPath},
			},
			{
				Type:     "shadowsocks",
				Listen:   "[::]:8388",
				Method:   "aes-256-gcm",
				Password: ssPW,
			},
		},
	}

	out := GenerateClientConfigs(cfg, ExportOptions{
		PublicHost: "2001:db8::1",
		PublicIP:   "2001:db8::1",
	})

	// Check IPv6 bracketing, password escaping, SIP002 RawURLEncoding, sorted VLESS UUID, and Trojan/AnyTLS modes
	for _, want := range []string{
		"vless://11111111-1111-1111-1111-111111111111@[2001:db8::1]:443?encryption=none&flow=xtls-rprx-vision&security=reality",
		"vless://33333333-3333-3333-3333-333333333333@[2001:db8::1]:8444?encryption=none&flow=xtls-rprx-vision&security=tls&allowInsecure=1",
		"anytls://" + escapedPW + "@[2001:db8::1]:8443?sni=www.microsoft.com&fp=chrome&insecure=1#mproxy-AnyTLS",
		"anytls://" + escapedPW + "@[2001:db8::1]:8445?security=tls&sni=www.microsoft.com&fp=chrome&alpn=http%2F1.1&insecure=1&type=ws&host=2001:db8::1&path=%2Fat-ws#mproxy-AnyTLS-WS",
		"hysteria2://" + escapedPW + "@[2001:db8::1]:8446?sni=www.microsoft.com&alpn=h3&insecure=1#mproxy-Hysteria2",
		"trojan://" + escapedPW + "@[2001:db8::1]:8447?security=tls&sni=www.microsoft.com&allowInsecure=1#mproxy-Trojan",
		"trojan://" + escapedPW + "@[2001:db8::1]:8448?security=reality&sni=www.microsoft.com&fp=chrome&pbk=" + rPub + "&sid=abcdef0123456789&type=tcp#mproxy-Trojan-Reality",
		"trojan://" + escapedPW + "@[2001:db8::1]:8449?security=tls&allowInsecure=1&sni=www.microsoft.com&fp=chrome&alpn=http%2F1.1&type=ws&host=2001:db8::1&path=%2Ftr-ws#mproxy-Trojan-WS",
		"ss://" + wantSSUserInfo + "@[2001:db8::1]:8388#mproxy-Shadowsocks",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing expected URI fragment %q in output:\n%s", want, out)
		}
	}

	// Verify misleading hardcoded header texts were removed
	if strings.Contains(out, "已自动配置 skip-cert-verify: true") || strings.Contains(out, "已自动配置 insecure: true") {
		t.Fatalf("misleading hardcoded skip-cert-verify/insecure header text still present:\n%s", out)
	}

	// Verify Clash.Meta JSON includes packet-encoding: xudp on VLESS-Vision and exports Trojan Reality/WS & AnyTLS WS
	const clashHeader = "----------------- [2] Clash.Meta (Mihomo) 配置片段 -----------------"
	const singboxHeader = "----------------- [3] sing-box 客户端配置片段 -----------------"
	cIdx := strings.Index(out, clashHeader)
	sIdx := strings.Index(out, singboxHeader)
	clashSec := out[cIdx+len(clashHeader) : sIdx]
	cJSON := clashSec[strings.Index(clashSec, "{") : strings.LastIndex(clashSec, "}")+1]
	var clashParsed struct {
		Proxies []map[string]any `json:"proxies"`
	}
	if err := json.Unmarshal([]byte(cJSON), &clashParsed); err != nil {
		t.Fatalf("unmarshal Clash JSON failed: %v", err)
	}
	seen := make(map[string]map[string]any)
	for _, p := range clashParsed.Proxies {
		name, _ := p["name"].(string)
		seen[name] = p
	}
	if seen["VLESS-Reality-1"]["packet-encoding"] != "xudp" || seen["VLESS-TLS-2"]["packet-encoding"] != "xudp" {
		t.Fatalf("expected packet-encoding=xudp on Clash VLESS-Vision nodes: %+v %+v", seen["VLESS-Reality-1"], seen["VLESS-TLS-2"])
	}
	if seen["AnyTLS-WS-4"] == nil || seen["AnyTLS-WS-4"]["network"] != "ws" {
		t.Fatalf("expected AnyTLS-WS-4 in Clash proxies: %+v", seen["AnyTLS-WS-4"])
	}
	if seen["Trojan-Reality-7"] == nil || seen["Trojan-Reality-7"]["reality-opts"] == nil {
		t.Fatalf("expected Trojan-Reality-7 in Clash proxies: %+v", seen["Trojan-Reality-7"])
	}
	if seen["Trojan-WS-8"] == nil || seen["Trojan-WS-8"]["network"] != "ws" {
		t.Fatalf("expected Trojan-WS-8 in Clash proxies: %+v", seen["Trojan-WS-8"])
	}
}
