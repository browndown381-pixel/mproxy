package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
)

func buildVLESSFlowAddon(flow string) []byte {
	out := make([]byte, 0, 2+len(flow))
	out = append(out, 0x0a, byte(len(flow)))
	out = append(out, flow...)
	return out
}

func startEchoTLS13Server(t *testing.T) string {
	t.Helper()
	certFile, keyFile := selfSigned(t)
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatalf("load keypair: %v", err)
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("listen tls13 echo: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

type dripFirstWritesConn struct {
	net.Conn
	mu            sync.Mutex
	remainingDrip int
	chunkSize     int
}

func (d *dripFirstWritesConn) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.remainingDrip <= 0 || len(p) <= d.chunkSize {
		if d.remainingDrip > 0 {
			d.remainingDrip -= len(p)
		}
		return d.Conn.Write(p)
	}
	total := 0
	for total < len(p) {
		step := len(p) - total
		if d.remainingDrip > 0 && step > d.chunkSize {
			step = d.chunkSize
		}
		n, err := d.Conn.Write(p[total : total+step])
		total += n
		if d.remainingDrip > 0 {
			d.remainingDrip -= n
			time.Sleep(time.Millisecond)
		}
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

type tapReadConn struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

func (t *tapReadConn) Read(p []byte) (int, error) {
	n, err := t.Conn.Read(p)
	if n > 0 {
		t.mu.Lock()
		t.buf.Write(p[:n])
		t.mu.Unlock()
	}
	return n, err
}

func (t *tapReadConn) Bytes() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]byte(nil), t.buf.Bytes()...)
}

func startFragmentedEchoTLS13Server(t *testing.T, chunkSize int) string {
	t.Helper()
	certFile, keyFile := selfSigned(t)
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatalf("load keypair: %v", err)
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rawLn.Close() })

	go func() {
		for {
			raw, err := rawLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				dripped := &dripFirstWritesConn{Conn: c, remainingDrip: 2048, chunkSize: chunkSize}
				tc := tls.Server(dripped, tlsCfg)
				if err := tc.Handshake(); err != nil {
					return
				}
				_, _ = io.Copy(tc, tc)
			}(raw)
		}
	}()
	return rawLn.Addr().String()
}

type recordedVisionFrame struct {
	cmd        byte
	contentLen int
	paddingLen int
}

// testVisionClientConn 模拟真实 Xray-core / sing-box / Mihomo 客户端侧的 VLESS + XTLS-Vision 连接包装器，
// 同时记录服务端下发的 VLESS 响应头、16B UUID 与每一帧 Vision 控制指令供断言校验。
type testVisionClientConn struct {
	net.Conn
	userUUID [16]byte

	outerTLS    *tls.Conn
	rawNetConn  net.Conn
	tlsInput    *bytes.Reader
	tlsRawInput *bytes.Buffer
	canSplice   bool

	// Read 状态
	gotVLESSResp   bool
	vlessResp      [2]byte
	gotServerUUID  bool
	serverUUID     [16]byte
	withinPadding  bool
	readDirect     bool
	pendingCmd     byte
	contentRemain  int
	paddingRemain  int
	framesMu       sync.Mutex
	receivedFrames []recordedVisionFrame
	rawBytesRead   int

	// Write 状态
	wmu           sync.Mutex
	writePadding  bool
	writeFirst    bool
	writeDirect   bool
	seenInnerTLS  bool
	seenAppRecord bool
}

func newTestVisionClientConn(c net.Conn, uuid [16]byte) *testVisionClientConn {
	tc, rawConn, _, tlsIn, tlsRawIn, canSplice := extractOuterTLSBuffers(c)
	return &testVisionClientConn{
		Conn:          c,
		userUUID:      uuid,
		outerTLS:      tc,
		rawNetConn:    rawConn,
		tlsInput:      tlsIn,
		tlsRawInput:   tlsRawIn,
		canSplice:     canSplice,
		withinPadding: true,
		writePadding:  true,
		writeFirst:    true,
	}
}

func (c *testVisionClientConn) snapshotFrames() ([]recordedVisionFrame, [2]byte, [16]byte, int) {
	c.framesMu.Lock()
	defer c.framesMu.Unlock()
	cp := append([]recordedVisionFrame(nil), c.receivedFrames...)
	return cp, c.vlessResp, c.serverUUID, c.rawBytesRead
}

func (c *testVisionClientConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !c.gotVLESSResp {
		if _, err := io.ReadFull(c.Conn, c.vlessResp[:]); err != nil {
			return 0, err
		}
		if c.vlessResp != [2]byte{0x00, 0x00} {
			return 0, fmt.Errorf("invalid vless response header: %v", c.vlessResp)
		}
		c.gotVLESSResp = true
	}

	for c.withinPadding && !c.readDirect {
		if c.contentRemain > 0 {
			toRead := min(len(p), c.contentRemain)
			n, err := c.Conn.Read(p[:toRead])
			c.contentRemain -= n
			if err != nil {
				return n, err
			}
			if c.contentRemain > 0 {
				return n, nil
			}
			if c.paddingRemain > 0 {
				if _, err := io.CopyN(io.Discard, c.Conn, int64(c.paddingRemain)); err != nil {
					return n, err
				}
				c.paddingRemain = 0
			}
			c.finishFrame()
			if n > 0 {
				return n, nil
			}
			continue
		}

		if !c.gotServerUUID {
			if _, err := io.ReadFull(c.Conn, c.serverUUID[:]); err != nil {
				return 0, err
			}
			if subtle.ConstantTimeCompare(c.serverUUID[:], c.userUUID[:]) != 1 {
				return 0, fmt.Errorf("server vision uuid mismatch: got %x, want %x", c.serverUUID, c.userUUID)
			}
			c.gotServerUUID = true
		}

		var hdr [5]byte
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			return 0, err
		}
		cmd := hdr[0]
		contentLen := int(binary.BigEndian.Uint16(hdr[1:3]))
		paddingLen := int(binary.BigEndian.Uint16(hdr[3:5]))

		c.framesMu.Lock()
		c.receivedFrames = append(c.receivedFrames, recordedVisionFrame{
			cmd:        cmd,
			contentLen: contentLen,
			paddingLen: paddingLen,
		})
		c.framesMu.Unlock()

		c.pendingCmd = cmd
		c.contentRemain = contentLen
		c.paddingRemain = paddingLen

		if c.contentRemain == 0 {
			if c.paddingRemain > 0 {
				if _, err := io.CopyN(io.Discard, c.Conn, int64(c.paddingRemain)); err != nil {
					return 0, err
				}
				c.paddingRemain = 0
			}
			c.finishFrame()
			continue
		}
	}

	var (
		n   int
		err error
	)
	if c.readDirect && c.rawNetConn != nil {
		if c.tlsInput != nil && c.tlsInput.Len() > 0 {
			n, err = c.tlsInput.Read(p)
		} else if c.tlsRawInput != nil && c.tlsRawInput.Len() > 0 {
			n, err = c.tlsRawInput.Read(p)
		} else {
			n, err = c.rawNetConn.Read(p)
		}
	} else {
		n, err = c.Conn.Read(p)
	}
	if n > 0 {
		c.framesMu.Lock()
		c.rawBytesRead += n
		c.framesMu.Unlock()
	}
	return n, err
}

func (c *testVisionClientConn) finishFrame() {
	switch c.pendingCmd {
	case visionCmdEnd:
		c.withinPadding = false
	case visionCmdDirect:
		c.withinPadding = false
		c.readDirect = true
	}
}

func (c *testVisionClientConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()

	if !c.writePadding {
		dst := c.Conn
		if c.writeDirect && c.rawNetConn != nil {
			dst = c.rawNetConn
		}
		if _, err := dst.Write(p); err != nil {
			return 0, err
		}
		return len(p), nil
	}

	if c.writeFirst && len(p) >= 3 && p[0] == 0x16 && p[1] == 0x03 {
		c.seenInnerTLS = true
	}

	if !c.seenInnerTLS {
		if err := c.writeClientFrame(visionCmdEnd, p, 32); err != nil {
			return 0, err
		}
		c.writePadding = false
		return len(p), nil
	}

	// 检测客户端发出的首个内层 TLS 1.3 ApplicationData (0x17 0x03 0x03) 记录偏移
	appOff := findClientTLSAppDataOffset(p)
	if appOff >= 0 {
		if appOff > 0 {
			if err := c.writeClientFrame(visionCmdContinue, p[:appOff], 64); err != nil {
				return 0, err
			}
		}
		cmd := visionCmdEnd
		if c.canSplice {
			cmd = visionCmdDirect
		}
		directChunk, tail := splitDirectChunk(p[appOff:], appOff == 0)
		if err := c.writeClientFrame(cmd, directChunk, 48); err != nil {
			return 0, err
		}
		c.writePadding = false
		if cmd == visionCmdDirect && c.rawNetConn != nil {
			c.writeDirect = true
		}
		if len(tail) > 0 {
			dst := c.Conn
			if c.writeDirect && c.rawNetConn != nil {
				dst = c.rawNetConn
			}
			if _, err := dst.Write(tail); err != nil {
				return 0, err
			}
		}
		return len(p), nil
	}

	padLen := 64
	if len(p) < 900 {
		padLen = 900 - len(p) + 50
	}
	if err := c.writeClientFrame(visionCmdContinue, p, padLen); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *testVisionClientConn) writeClientFrame(cmd byte, content []byte, padLen int) error {
	var buf bytes.Buffer
	if c.writeFirst {
		buf.Write(c.userUUID[:])
		c.writeFirst = false
	}
	var hdr [5]byte
	hdr[0] = cmd
	binary.BigEndian.PutUint16(hdr[1:3], uint16(len(content)))
	binary.BigEndian.PutUint16(hdr[3:5], uint16(padLen))
	buf.Write(hdr[:])
	buf.Write(content)
	if padLen > 0 {
		pad := make([]byte, padLen)
		_, _ = rand.Read(pad)
		buf.Write(pad)
	}
	_, err := c.Conn.Write(buf.Bytes())
	return err
}

func findClientTLSAppDataOffset(p []byte) int {
	off := 0
	for off+5 <= len(p) {
		recType := p[off]
		verMaj := p[off+1]
		verMin := p[off+2]
		recLen := int(binary.BigEndian.Uint16(p[off+3 : off+5]))
		if verMaj != 0x03 || verMin > 0x04 || recLen > 18432 {
			return -1
		}
		if recType == 0x17 && verMaj == 0x03 && verMin == 0x03 {
			return off
		}
		if off+5+recLen > len(p) {
			return -1
		}
		off += 5 + recLen
	}
	return -1
}

func buildVLESSTCPReqHeader(t *testing.T, uuid [16]byte, addon []byte, dstAddr string) []byte {
	t.Helper()
	h, pStr, err := net.SplitHostPort(dstAddr)
	if err != nil {
		t.Fatalf("split host port %q: %v", dstAddr, err)
	}
	portNum, err := strconv.Atoi(pStr)
	if err != nil {
		t.Fatalf("atoi port %q: %v", pStr, err)
	}
	var out []byte
	out = append(out, 0x00)
	out = append(out, uuid[:]...)
	out = append(out, byte(len(addon)))
	out = append(out, addon...)
	out = append(out, 0x01) // TCP
	out = appendVLESSAddr(out, h, portNum)
	return out
}

func TestParseVLESSAddonsFlow(t *testing.T) {
	validVision := []byte("\x0a\x10xtls-rprx-vision")
	if got := parseVLESSAddonsFlow(validVision); got != "xtls-rprx-vision" {
		t.Fatalf("got %q, want %q", got, "xtls-rprx-vision")
	}

	// Flow (field 1) + Seed (field 2)
	withTrailingSeed := append(append([]byte(nil), validVision...), "\x12\x08seed1234"...)
	if got := parseVLESSAddonsFlow(withTrailingSeed); got != "xtls-rprx-vision" {
		t.Fatalf("with trailing seed: got %q, want %q", got, "xtls-rprx-vision")
	}

	// Seed (field 2) + varint (field 3) + 64-bit (field 4) + 32-bit (field 5) before Flow (field 1)
	var complexValid []byte
	complexValid = append(complexValid, "\x12\x06abcdef"...)          // field 2 (bytes)
	complexValid = append(complexValid, 0x18, 0x96, 0x01)             // field 3 (varint 150)
	complexValid = append(complexValid, 0x21, 1, 2, 3, 4, 5, 6, 7, 8) // field 4 (64-bit)
	complexValid = append(complexValid, 0x2d, 9, 10, 11, 12)          // field 5 (32-bit)
	complexValid = append(complexValid, validVision...)               // field 1 (Flow)
	if got := parseVLESSAddonsFlow(complexValid); got != "xtls-rprx-vision" {
		t.Fatalf("complex valid protobuf: got %q, want %q", got, "xtls-rprx-vision")
	}

	// Empty addons & Seed-only addons
	if got := parseVLESSAddonsFlow(nil); got != "" {
		t.Fatalf("nil addon: got %q, want empty", got)
	}
	if got := parseVLESSAddonsFlow([]byte{}); got != "" {
		t.Fatalf("empty addon: got %q, want empty", got)
	}
	if got := parseVLESSAddonsFlow([]byte("\x12\x04seed")); got != "" {
		t.Fatalf("seed-only addon: got %q, want empty", got)
	}

	// Malformed protobuf inputs (must never panic and must return "")
	malformedCases := [][]byte{
		{0x80}, // truncated varint tag
		{0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 1}, // overlong >10B varint
		{0x00, 0x00},                          // illegal fieldNum == 0
		{0x02, 0x03, 'a', 'b', 'c'},           // illegal fieldNum == 0 length-delimited
		{0x0b, 0x01, 0x02},                    // deprecated wire type 3
		{0x0c},                                // deprecated wire type 4
		{0x0e},                                // invalid wire type 6
		{0x0f},                                // invalid wire type 7
		{0x0a, 0x80},                          // truncated length varint
		{0x0a, 0x10, 's', 'h', 'o', 'r', 't'}, // length exceeds buffer
		{0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}, // max uint64 length overflow
		{0x21, 1, 2, 3}, // truncated 64-bit wire type 1
		{0x2d, 1, 2},    // truncated 32-bit wire type 5
		append(append([]byte(nil), validVision...), 0x12, 0x20, 'x'), // valid Flow followed by truncated Seed
	}
	for i, bad := range malformedCases {
		if got := parseVLESSAddonsFlow(bad); got != "" {
			t.Fatalf("malformed case %d (%x): expected empty flow, got %q", i, bad, got)
		}
	}
}

func TestVLESSVisionTLS13DirectSpliceEndToEnd(t *testing.T) {
	targetTLS13 := startEchoTLS13Server(t)
	lim := testLimits()
	lim.IdleTimeout.Duration = 10 * time.Second
	out := newOut(t)
	guard := NewGuard(lim)
	t.Cleanup(func() { guard.Close() })
	udpMgr := NewUDPManager(out, 5*time.Second)
	t.Cleanup(func() { udpMgr.Close() })

	const testUUIDStr = "a5e18239-6523-446f-b258-2e06180632a7"
	uBytes, err := parseUUID(testUUIDStr)
	if err != nil {
		t.Fatal(err)
	}

	vh, err := newVLESSHandler(ListenerConfig{
		Type:      "vless",
		Passwords: []string{testUUIDStr},
	}, out, guard, lim, udpMgr)
	if err != nil {
		t.Fatal(err)
	}

	runVisionTLS13Verify := func(t *testing.T, targetAddr string, dialTransport func() net.Conn) {
		t.Helper()
		rawConn := dialTransport()
		defer rawConn.Close()
		_ = rawConn.SetDeadline(time.Now().Add(10 * time.Second))

		reqHdr := buildVLESSTCPReqHeader(t, uBytes, buildVLESSFlowAddon(visionFlow), targetAddr)
		if _, err := rawConn.Write(reqHdr); err != nil {
			t.Fatalf("write VLESS Vision request header: %v", err)
		}

		visionClient := newTestVisionClientConn(rawConn, uBytes)
		innerTLS := tls.Client(visionClient, &tls.Config{
			ServerName:         "localhost",
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
			MaxVersion:         tls.VersionTLS13,
		})
		defer innerTLS.Close()

		if err := innerTLS.Handshake(); err != nil {
			t.Fatalf("inner TLS 1.3 handshake over Vision failed: %v", err)
		}
		if st := innerTLS.ConnectionState(); st.Version != tls.VersionTLS13 {
			t.Fatalf("expected inner TLS 1.3, got 0x%04x", st.Version)
		}

		// 发送并校验 256 KiB 大流量双向传输（跨越 Direct 0x02 裸流切换）
		const payloadSize = 256 * 1024
		sendPayload := make([]byte, payloadSize)
		if _, err := rand.Read(sendPayload); err != nil {
			t.Fatal(err)
		}

		writeErrCh := make(chan error, 1)
		go func() {
			// 分多次写入，验证客户端侧首帧 Direct(0x02) + 后续裸流无缝拼接
			const chunk = 32 * 1024
			for off := 0; off < len(sendPayload); off += chunk {
				if _, wErr := innerTLS.Write(sendPayload[off : off+chunk]); wErr != nil {
					writeErrCh <- wErr
					return
				}
			}
			writeErrCh <- nil
		}()

		recvPayload := make([]byte, payloadSize)
		if _, err := io.ReadFull(innerTLS, recvPayload); err != nil {
			t.Fatalf("read 256KB echoed payload over Vision Direct splice failed: %v", err)
		}
		if wErr := <-writeErrCh; wErr != nil {
			t.Fatalf("write 256KB payload over Vision failed: %v", wErr)
		}
		if !bytes.Equal(recvPayload, sendPayload) {
			t.Fatal("256KB echoed payload mismatch after Vision Direct splice")
		}

		frames, vResp, srvUUID, rawBytes := visionClient.snapshotFrames()
		if vResp != [2]byte{0x00, 0x00} {
			t.Fatalf("expected VLESS response [0x00,0x00], got %v", vResp)
		}
		if srvUUID != uBytes {
			t.Fatalf("expected server Vision UUID %x, got %x", uBytes, srvUUID)
		}
		if len(frames) < 2 {
			t.Fatalf("expected at least 2 Vision frames (Continue + Direct), got %d: %+v", len(frames), frames)
		}

		// 首帧应为 ServerHello Continue(0x00) 且具备长填充保护 (contentLen + paddingLen >= 900)
		first := frames[0]
		if first.cmd != visionCmdContinue {
			t.Fatalf("expected first Vision frame cmd=0x00 (Continue), got 0x%02x", first.cmd)
		}
		if first.contentLen > 0 && first.contentLen < 900 && first.contentLen+first.paddingLen < 900 {
			t.Fatalf("expected handshake long padding >= 900B total, got content=%d pad=%d", first.contentLen, first.paddingLen)
		}

		// 末帧必须精确通过 visionCmdDirect (0x02) 切入零开销直通模式
		last := frames[len(frames)-1]
		if last.cmd != visionCmdDirect {
			t.Fatalf("expected final Vision transition frame cmd=0x02 (Direct), got 0x%02x (frames=%+v)", last.cmd, frames)
		}
		for i := 0; i < len(frames)-1; i++ {
			if frames[i].cmd != visionCmdContinue {
				t.Fatalf("expected intermediate frame %d to be Continue(0x00), got 0x%02x", i, frames[i].cmd)
			}
		}
		if rawBytes < payloadSize {
			t.Fatalf("expected >= %d bytes transferred via unframed Direct splice, got %d", payloadSize, rawBytes)
		}
	}

	t.Run("DirectHandler_InnerTLS13Splice256KB", func(t *testing.T) {
		srvPlain := startServer(t, vh.handle, lim)
		runVisionTLS13Verify(t, targetTLS13, func() net.Conn {
			c, err := net.DialTimeout("tcp", srvPlain, 3*time.Second)
			if err != nil {
				t.Fatalf("dial vless server: %v", err)
			}
			return c
		})
	})

	t.Run("OuterTLS13_ZeroDoubleEncryptionRawTCPSplice256KB", func(t *testing.T) {
		certFile, keyFile := selfSigned(t)
		outerCert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			t.Fatal(err)
		}
		outerTLSCfg := &tls.Config{
			Certificates: []tls.Certificate{outerCert},
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"http/1.1"},
		}
		srvOuterTLS := startServer(t, func(ctx context.Context, c net.Conn) {
			tc := tls.Server(c, outerTLSCfg)
			if err := tc.Handshake(); err != nil {
				return
			}
			vh.handle(ctx, tc)
		}, lim)

		runVisionTLS13Verify(t, targetTLS13, func() net.Conn {
			rawTCP, err := net.DialTimeout("tcp", srvOuterTLS, 3*time.Second)
			if err != nil {
				t.Fatalf("dial outer tls server: %v", err)
			}
			tc := tls.Client(rawTCP, &tls.Config{
				ServerName:         "localhost",
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS13,
				MaxVersion:         tls.VersionTLS13,
			})
			if err := tc.Handshake(); err != nil {
				_ = rawTCP.Close()
				t.Fatalf("outer TLS 1.3 handshake failed: %v", err)
			}
			return tc
		})

		// 进一步验证上游 TLS 1.3 握手记录被切成 211B 微小 TCP 分片时，外层裸 TCP 线上所有记录边界依然 100% 合法对齐
		fragTarget := startFragmentedEchoTLS13Server(t, 211)
		var tapped *tapReadConn
		runVisionTLS13Verify(t, fragTarget, func() net.Conn {
			rawTCP, err := net.DialTimeout("tcp", srvOuterTLS, 3*time.Second)
			if err != nil {
				t.Fatalf("dial outer tls server: %v", err)
			}
			tapped = &tapReadConn{Conn: rawTCP}
			tc := tls.Client(tapped, &tls.Config{
				ServerName:         "localhost",
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS13,
				MaxVersion:         tls.VersionTLS13,
			})
			if err := tc.Handshake(); err != nil {
				_ = rawTCP.Close()
				t.Fatalf("outer TLS 1.3 handshake failed: %v", err)
			}
			return tc
		})

		wire := tapped.Bytes()
		pos := 0
		recCount := 0
		for pos < len(wire) {
			if pos+5 > len(wire) {
				t.Fatalf("truncated TLS record header on outer TCP wire at offset %d/%d", pos, len(wire))
			}
			rt := wire[pos]
			maj := wire[pos+1]
			minV := wire[pos+2]
			rlen := int(binary.BigEndian.Uint16(wire[pos+3 : pos+5]))
			if (rt != 0x16 && rt != 0x14 && rt != 0x17 && rt != 0x15) || maj != 0x03 || minV > 0x04 || rlen > 18432 {
				t.Fatalf("broken TLS record boundary on outer TCP wire at offset %d (rec #%d): hdr=%x", pos, recCount, wire[pos:pos+5])
			}
			if pos+5+rlen > len(wire) {
				t.Fatalf("incomplete TLS record on outer TCP wire at offset %d: need %d, have %d", pos, rlen, len(wire)-pos-5)
			}
			pos += 5 + rlen
			recCount++
		}
		if recCount < 10 {
			t.Fatalf("expected >= 10 outer+spliced TLS records for 256KB transfer, got %d", recCount)
		}
	})
}

func TestVLESSVisionNonTLSFallbackEndCommand(t *testing.T) {
	echoTCP := startEchoTCP(t)
	lim := testLimits()
	out := newOut(t)
	guard := NewGuard(lim)
	t.Cleanup(func() { guard.Close() })

	const testUUIDStr = "a5e18239-6523-446f-b258-2e06180632a7"
	uBytes, _ := parseUUID(testUUIDStr)

	vh, err := newVLESSHandler(ListenerConfig{
		Type:      "vless",
		Passwords: []string{testUUIDStr},
	}, out, guard, lim, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := startServer(t, vh.handle, lim)

	// 1. 非 TLS 明文流（如 HTTP/自定义协议）：先行发送空内容帧 (contentLen=0) 验证不触发 (0, nil)，随后发送非 TLS 载荷，
	// 验证服务端立即通过 visionCmdEnd (0x01) 退出填充并原样中继后续裸流
	c, err := net.DialTimeout("tcp", srv, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	reqHdr := buildVLESSTCPReqHeader(t, uBytes, buildVLESSFlowAddon(visionFlow), echoTCP)
	// 先附带一个 contentLen=0, padLen=37 的 Continue 帧，再附带真实非 TLS End(0x01) 帧
	var firstBurst bytes.Buffer
	firstBurst.Write(reqHdr)
	firstBurst.Write(uBytes[:])
	firstBurst.Write([]byte{visionCmdContinue, 0x00, 0x00, 0x00, 37})
	firstBurst.Write(make([]byte, 37))

	msg1 := []byte("GET /non-tls-over-vision HTTP/1.1\r\nHost: example.com\r\n\r\n")
	var hdr1 [5]byte
	hdr1[0] = visionCmdEnd
	binary.BigEndian.PutUint16(hdr1[1:3], uint16(len(msg1)))
	binary.BigEndian.PutUint16(hdr1[3:5], 29)
	firstBurst.Write(hdr1[:])
	firstBurst.Write(msg1)
	firstBurst.Write(make([]byte, 29))

	if _, err := c.Write(firstBurst.Bytes()); err != nil {
		t.Fatalf("write initial non-TLS Vision frames: %v", err)
	}

	vc := newTestVisionClientConn(c, uBytes)
	vc.writeFirst = false
	vc.writePadding = false

	got1 := make([]byte, len(msg1))
	if _, err := io.ReadFull(vc, got1); err != nil {
		t.Fatalf("read echoed msg1 over Vision non-TLS failed: %v", err)
	}
	if !bytes.Equal(got1, msg1) {
		t.Fatalf("msg1 mismatch: got %q, want %q", got1, msg1)
	}

	frames, _, srvUUID, _ := vc.snapshotFrames()
	if srvUUID != uBytes {
		t.Fatalf("server UUID mismatch: got %x, want %x", srvUUID, uBytes)
	}
	if len(frames) != 1 || frames[0].cmd != visionCmdEnd {
		t.Fatalf("expected exactly 1 server Vision frame with visionCmdEnd(0x01), got %+v", frames)
	}

	// 验证过渡至 visionCmdEnd 后，后续双向多包直接裸流收发无任何额外帧头
	msg2 := bytes.Repeat([]byte("raw-after-vision-end-"), 200)
	if _, err := vc.Write(msg2); err != nil {
		t.Fatalf("write raw msg2 after End failed: %v", err)
	}
	got2 := make([]byte, len(msg2))
	if _, err := io.ReadFull(vc, got2); err != nil {
		t.Fatalf("read raw msg2 after End failed: %v", err)
	}
	if !bytes.Equal(got2, msg2) {
		t.Fatal("msg2 mismatch after visionCmdEnd transition")
	}
	framesAfter, _, _, _ := vc.snapshotFrames()
	if len(framesAfter) != 1 {
		t.Fatalf("expected zero additional Vision frames after End(0x01), got %d", len(framesAfter))
	}

	// 2. 验证未知非空 Flow 被干净拒绝，不污染流
	badFlowConn, err := net.DialTimeout("tcp", srv, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer badFlowConn.Close()
	_ = badFlowConn.SetDeadline(time.Now().Add(2 * time.Second))
	badReq := buildVLESSTCPReqHeader(t, uBytes, buildVLESSFlowAddon("xtls-rprx-unsupported"), echoTCP)
	_, _ = badFlowConn.Write(badReq)
	var tmp [8]byte
	if n, rErr := badFlowConn.Read(tmp[:]); rErr == nil || n != 0 {
		t.Fatalf("expected unsupported flow connection to close cleanly with 0 bytes, got n=%d err=%v", n, rErr)
	}

	// 3. 验证内层 Vision 首帧携带错误 UUID 时立即拒绝断开
	badUUIDConn, err := net.DialTimeout("tcp", srv, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer badUUIDConn.Close()
	_ = badUUIDConn.SetDeadline(time.Now().Add(2 * time.Second))
	var wrongUUID [16]byte
	wrongUUID[0] = 0xff
	var badPkt bytes.Buffer
	badPkt.Write(buildVLESSTCPReqHeader(t, uBytes, buildVLESSFlowAddon(visionFlow), echoTCP))
	badPkt.Write(wrongUUID[:])
	badPkt.Write([]byte{visionCmdEnd, 0x00, 0x04, 0x00, 0x00, 't', 'e', 's', 't'})
	_, _ = badUUIDConn.Write(badPkt.Bytes())
	if n, rErr := badUUIDConn.Read(tmp[:]); rErr == nil || n != 0 {
		t.Fatalf("expected wrong inner Vision UUID to close with 0 bytes, got n=%d err=%v", n, rErr)
	}
}

func TestVLESSLegacyPlainCoexistence(t *testing.T) {
	echoTCP := startEchoTCP(t)
	_, echoUDP := startEchoUDP(t)
	targetTLS13 := startEchoTLS13Server(t)

	lim := testLimits()
	out := newOut(t)
	guard := NewGuard(lim)
	t.Cleanup(func() { guard.Close() })
	udpMgr := NewUDPManager(out, 5*time.Second)
	t.Cleanup(func() { udpMgr.Close() })

	const testUUIDStr = "a5e18239-6523-446f-b258-2e06180632a7"
	uBytes, _ := parseUUID(testUUIDStr)

	// 同一个 vlessHandler 实例同时服务 Vision TLS1.3、传统 VLESS TCP (addonLen==0) 与传统 VLESS UDP
	vh, err := newVLESSHandler(ListenerConfig{
		Type:      "vless",
		Passwords: []string{testUUIDStr},
	}, out, guard, lim, udpMgr)
	if err != nil {
		t.Fatal(err)
	}
	srv := startServer(t, vh.handle, lim)

	var wg sync.WaitGroup
	errCh := make(chan error, 3)

	// (a) 传统无 Flow VLESS TCP：先读 2B [0x00, 0x00] 响应头，再发送明文回显
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, err := net.DialTimeout("tcp", srv, 3*time.Second)
		if err != nil {
			errCh <- err
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))

		req := buildVLESSTCPReqHeader(t, uBytes, nil, echoTCP)
		if _, err := c.Write(req); err != nil {
			errCh <- err
			return
		}
		var resp [2]byte
		if _, err := io.ReadFull(c, resp[:]); err != nil || resp != [2]byte{0, 0} {
			errCh <- fmt.Errorf("plain vless resp err=%v resp=%v", err, resp)
			return
		}
		msg := []byte("legacy-plain-vless-coexistence-ok")
		if _, err := c.Write(msg); err != nil {
			errCh <- err
			return
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
			errCh <- fmt.Errorf("plain vless echo mismatch: got=%q err=%v", got, err)
		}
	}()

	// (b) 传统 VLESS UDP (cmd=0x02, addonLen==0)
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, err := net.DialTimeout("tcp", srv, 3*time.Second)
		if err != nil {
			errCh <- err
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))

		h, pStr, _ := net.SplitHostPort(echoUDP)
		pn, _ := strconv.Atoi(pStr)
		var hdr []byte
		hdr = append(hdr, 0x00)
		hdr = append(hdr, uBytes[:]...)
		hdr = append(hdr, 0x00, 0x02) // addonLen=0, cmd=UDP
		hdr = appendVLESSAddr(hdr, h, pn)

		udpMsg := []byte("legacy-vless-udp-ok")
		var pkt [2]byte
		binary.BigEndian.PutUint16(pkt[:], uint16(len(udpMsg)))
		hdr = append(hdr, pkt[:]...)
		hdr = append(hdr, udpMsg...)
		if _, err := c.Write(hdr); err != nil {
			errCh <- err
			return
		}

		var resp [2]byte
		if _, err := io.ReadFull(c, resp[:]); err != nil || resp != [2]byte{0, 0} {
			errCh <- fmt.Errorf("plain vless udp resp err=%v resp=%v", err, resp)
			return
		}
		var rLen uint16
		if err := binary.Read(c, binary.BigEndian, &rLen); err != nil {
			errCh <- fmt.Errorf("plain vless udp len err=%v", err)
			return
		}
		got := make([]byte, rLen)
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, udpMsg) {
			errCh <- fmt.Errorf("plain vless udp mismatch: got=%q err=%v", got, err)
		}
	}()

	// (c) 并行 Vision TLS 1.3 连接
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, err := net.DialTimeout("tcp", srv, 3*time.Second)
		if err != nil {
			errCh <- err
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))

		req := buildVLESSTCPReqHeader(t, uBytes, buildVLESSFlowAddon(visionFlow), targetTLS13)
		if _, err := c.Write(req); err != nil {
			errCh <- err
			return
		}
		vc := newTestVisionClientConn(c, uBytes)
		tc := tls.Client(vc, &tls.Config{
			ServerName:         "localhost",
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
		})
		defer tc.Close()
		msg := []byte("concurrent-vision-tls13-ok")
		if _, err := tc.Write(msg); err != nil {
			errCh <- err
			return
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(tc, got); err != nil || !bytes.Equal(got, msg) {
			errCh <- fmt.Errorf("vision tls13 echo mismatch: got=%q err=%v", got, err)
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestVLESSQUICPort443FastCloseAndXUDPSessionEnd(t *testing.T) {
	lim := testLimits()
	// 使用 BlockPrivate: true 使 127.0.0.1 目标在 SendPacket 立即返回错误，验证 UDP:443 零延迟断流与 XUDP SessionStatusEnd
	outBlocked, err := NewOutbound(OutboundConfig{
		DialTimeout:  Duration{2 * time.Second},
		BlockPrivate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	guard := NewGuard(lim)
	t.Cleanup(func() { guard.Close() })
	udpMgr := NewUDPManager(outBlocked, 5*time.Second)
	t.Cleanup(func() { udpMgr.Close() })

	const testUUIDStr = "a5e18239-6523-446f-b258-2e06180632a7"
	uBytes, _ := parseUUID(testUUIDStr)

	vh, err := newVLESSHandler(ListenerConfig{
		Type:      "vless",
		Passwords: []string{testUUIDStr},
	}, outBlocked, guard, lim, udpMgr)
	if err != nil {
		t.Fatal(err)
	}
	srv := startServer(t, vh.handle, lim)

	// 1. 标准 VLESS UDP (cmd=0x02) 访问 443 端口失败时立即关闭连接（<300ms，绝不傻等超时）
	{
		c, err := net.DialTimeout("tcp", srv, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))

		var pkt []byte
		pkt = append(pkt, 0x00)
		pkt = append(pkt, uBytes[:]...)
		pkt = append(pkt, 0x00, 0x02) // addonLen=0, cmd=UDP
		pkt = appendVLESSAddr(pkt, "127.0.0.1", 443)
		quicInit := []byte("quic-initial-packet")
		pkt = append(pkt, byte(len(quicInit)>>8), byte(len(quicInit)))
		pkt = append(pkt, quicInit...)

		start := time.Now()
		if _, err := c.Write(pkt); err != nil {
			t.Fatal(err)
		}
		var vResp [2]byte
		if _, err := io.ReadFull(c, vResp[:]); err != nil {
			t.Fatalf("read vless udp resp hdr: %v", err)
		}
		var eofBuf [8]byte
		n, rErr := c.Read(eofBuf[:])
		elapsed := time.Since(start)
		if n != 0 || !errors.Is(rErr, io.EOF) {
			t.Fatalf("expected immediate EOF on blocked UDP:443 stream, got n=%d err=%v", n, rErr)
		}
		if elapsed > 500*time.Millisecond {
			t.Fatalf("expected fast 0ms close on UDP:443 error, took %v", elapsed)
		}
	}

	// 2. VLESS XUDP (cmd=0x03) 访问 dst.port == 443 失败时立即回写 6 字节 SessionStatusEnd [0x00, 0x04, id_hi, id_lo, 0x03, 0x00]
	for _, useVision := range []bool{false, true} {
		name := "PlainXUDP"
		if useVision {
			name = "VisionXUDP"
		}
		t.Run(name, func(t *testing.T) {
			c, err := net.DialTimeout("tcp", srv, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))

			var addon []byte
			if useVision {
				addon = buildVLESSFlowAddon(visionFlow)
			}
			var vHdr []byte
			vHdr = append(vHdr, 0x00)
			vHdr = append(vHdr, uBytes[:]...)
			vHdr = append(vHdr, byte(len(addon)))
			vHdr = append(vHdr, addon...)
			vHdr = append(vHdr, 0x03) // cmd=Mux/XUDP

			if _, err := c.Write(vHdr); err != nil {
				t.Fatal(err)
			}

			const quicSessID uint16 = 0x1234
			meta := []byte{byte(quicSessID >> 8), byte(quicSessID & 0xff), 0x01, 0x01, 0x02}
			meta = appendVLESSAddr(meta, "127.0.0.1", 443)
			meta = append(meta, make([]byte, 8)...)
			quicPayload := []byte("quic-client-hello")

			var xudpFrame bytes.Buffer
			_ = binary.Write(&xudpFrame, binary.BigEndian, uint16(len(meta)))
			xudpFrame.Write(meta)
			_ = binary.Write(&xudpFrame, binary.BigEndian, uint16(len(quicPayload)))
			xudpFrame.Write(quicPayload)

			var rw io.ReadWriter = c
			if useVision {
				rw = newTestVisionClientConn(c, uBytes)
			} else {
				var vResp [2]byte
				if _, err := io.ReadFull(c, vResp[:]); err != nil || vResp != [2]byte{0, 0} {
					t.Fatalf("read xudp vless resp: %v %v", err, vResp)
				}
			}

			start := time.Now()
			if _, err := rw.Write(xudpFrame.Bytes()); err != nil {
				t.Fatalf("write xudp 443 frame: %v", err)
			}

			var gotEnd [6]byte
			if _, err := io.ReadFull(rw, gotEnd[:]); err != nil {
				t.Fatalf("read XUDP SessionStatusEnd failed: %v", err)
			}
			elapsed := time.Since(start)
			wantEnd := [6]byte{0x00, 0x04, 0x12, 0x34, 0x03, 0x00}
			if gotEnd != wantEnd {
				t.Fatalf("XUDP SessionStatusEnd mismatch: got %x, want %x", gotEnd, wantEnd)
			}
			if elapsed > 500*time.Millisecond {
				t.Fatalf("expected immediate XUDP SessionStatusEnd (<500ms), took %v", elapsed)
			}
		})
	}
}

func TestVisionRejectsTLS13HelloRetryRequest(t *testing.T) {
	buildServerHelloBody := func(random [32]byte) []byte {
		var body []byte
		body = append(body, 0x03, 0x03) // legacy_version TLS 1.2
		body = append(body, random[:]...)
		body = append(body, 0x00)       // session_id_len = 0
		body = append(body, 0x13, 0x01) // TLS_AES_128_GCM_SHA256
		body = append(body, 0x00)       // compression method = null
		// Extensions: supported_versions (0x002b), len=2, TLS 1.3 (0x0304)
		body = append(body, 0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04)
		return body
	}
	wrapHandshakeRecord := func(hsType byte, hsBody []byte) []byte {
		hsMsg := make([]byte, 4+len(hsBody))
		hsMsg[0] = hsType
		hsMsg[1] = byte(len(hsBody) >> 16)
		hsMsg[2] = byte(len(hsBody) >> 8)
		hsMsg[3] = byte(len(hsBody))
		copy(hsMsg[4:], hsBody)

		rec := make([]byte, 5+len(hsMsg))
		rec[0] = 0x16
		rec[1], rec[2] = 0x03, 0x03
		binary.BigEndian.PutUint16(rec[3:5], uint16(len(hsMsg)))
		copy(rec[5:], hsMsg)
		return rec
	}

	var normalRand [32]byte
	for i := range normalRand {
		normalRand[i] = byte(i + 1)
	}
	realSHBody := buildServerHelloBody(normalRand)
	hrrBody := buildServerHelloBody(tls13HelloRetryRequestRandom)

	if !isServerHelloTLS13(realSHBody) {
		t.Fatal("expected normal TLS 1.3 ServerHello to return true")
	}
	if isServerHelloTLS13(hrrBody) {
		t.Fatal("RFC 8446 §4.1.3 HelloRetryRequest magic Random MUST be rejected by isServerHelloTLS13")
	}

	// Verify visionConn record scanner ignores HRR and only sets isTLS13 on the subsequent real ServerHello
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	var uid [16]byte
	vc := newVisionConn(c1, uid, false)

	hrrRec := wrapHandshakeRecord(0x02, hrrBody)
	if appStart, recEnd := vc.scanServerTLSRecords(hrrRec); appStart != -1 || recEnd != -1 {
		t.Fatalf("unexpected app record match on HRR: (%d, %d)", appStart, recEnd)
	}
	if vc.isTLS13 {
		t.Fatal("visionConn MUST NOT mark isTLS13=true after HelloRetryRequest")
	}

	realSHRec := wrapHandshakeRecord(0x02, realSHBody)
	if appStart, recEnd := vc.scanServerTLSRecords(realSHRec); appStart != -1 || recEnd != -1 {
		t.Fatalf("unexpected app record match on real ServerHello: (%d, %d)", appStart, recEnd)
	}
	if !vc.isTLS13 {
		t.Fatal("visionConn MUST mark isTLS13=true after subsequent real TLS 1.3 ServerHello")
	}
}
