package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func buildMaskedWSFrame(opcode byte, payload []byte, mask [4]byte) []byte {
	var hdr []byte
	hdr = append(hdr, 0x80|(opcode&0x0F))
	n := len(payload)
	switch {
	case n < 126:
		hdr = append(hdr, 0x80|byte(n))
	case n <= 65535:
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n))
	default:
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		hdr = append(hdr, 0x80|127)
		hdr = append(hdr, ext[:]...)
	}
	hdr = append(hdr, mask[:]...)
	out := make([]byte, len(hdr)+n)
	copy(out, hdr)
	for i := 0; i < n; i++ {
		out[len(hdr)+i] = payload[i] ^ mask[i&3]
	}
	return out
}

func readServerWSFrame(r io.Reader) (opcode byte, payload []byte, err error) {
	var b [2]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, nil, err
	}
	opcode = b[0] & 0x0F
	masked := (b[1] & 0x80) != 0
	lenCode := int(b[1] & 0x7F)
	var plen int
	switch lenCode {
	case 126:
		var s [2]byte
		if _, err := io.ReadFull(r, s[:]); err != nil {
			return 0, nil, err
		}
		plen = int(binary.BigEndian.Uint16(s[:]))
	case 127:
		var l [8]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return 0, nil, err
		}
		plen = int(binary.BigEndian.Uint64(l[:]))
	default:
		plen = lenCode
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return 0, nil, err
		}
	}
	payload = make([]byte, plen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i&3]
		}
	}
	return opcode, payload, nil
}

func dialUpgradedWSPair(t *testing.T, cfg *WSConfig) (client net.Conn, clientBR *bufio.Reader, serverWS *wsConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	type upgradeRes struct {
		ws  net.Conn
		err error
	}
	ch := make(chan upgradeRes, 1)
	go func() {
		raw, aErr := ln.Accept()
		if aErr != nil {
			ch <- upgradeRes{err: aErr}
			return
		}
		br := bufio.NewReaderSize(raw, 8192)
		wsC, uErr := UpgradeWebSocket(raw, br, cfg)
		if uErr != nil {
			_ = raw.Close()
		}
		ch <- upgradeRes{ws: wsC, err: uErr}
	}()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	req := "GET /ws HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if _, err := c.Write([]byte(req)); err != nil {
		_ = c.Close()
		t.Fatalf("write upgrade req: %v", err)
	}
	cbr := bufio.NewReaderSize(c, 8192)
	resp, err := http.ReadResponse(cbr, nil)
	if err != nil || resp.StatusCode != 101 {
		_ = c.Close()
		t.Fatalf("upgrade response failed: err=%v status=%v", err, resp)
	}

	res := <-ch
	if res.err != nil {
		_ = c.Close()
		t.Fatalf("server UpgradeWebSocket failed: %v", res.err)
	}
	wc := res.ws.(*wsConn)
	t.Cleanup(func() {
		_ = c.Close()
		_ = wc.Close()
	})
	return c, cbr, wc
}

// 1. 客户端发送 128 KiB (131072B, lenCode == 127) 带掩码二进制帧，端到端流式解掩码与回显成功，不触发 errWSFrameLarge
func TestWSLarge128KiBMaskedFrameEndToEnd(t *testing.T) {
	echoTCP := startEchoTCP(t)
	lim := testLimits()
	out := newOut(t)
	guard := NewGuard(lim)
	defer guard.Close()

	testUUID := "a5e18239-6523-446f-b258-2e06180632a7"
	vh, err := newVLESSHandler(ListenerConfig{Passwords: []string{testUUID}}, out, guard, lim, nil)
	if err != nil {
		t.Fatal(err)
	}

	wsCfg := &WSConfig{Path: "/vless-ws"}
	handler := func(ctx context.Context, c net.Conn) {
		br := bufio.NewReaderSize(c, 8192)
		wsC, uErr := UpgradeWebSocket(c, br, wsCfg)
		if uErr != nil {
			return
		}
		defer wsC.Close()
		vh.handle(ctx, wsC)
	}
	srv := startServer(t, handler, lim)

	c, err := net.Dial("tcp", srv)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))

	req := "GET /vless-ws HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if _, err := c.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReaderSize(c, 16384)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("ws upgrade failed: err=%v, status=%v", err, resp)
	}

	// 构造 VLESS 头部 + 128 KiB 随机负载，封装进单个 lenCode == 127 的 131098B WS 二进制帧（或先发头部再发纯 128 KiB 帧）
	uBytes, _ := parseUUID(testUUID)
	h, pStr, _ := net.SplitHostPort(echoTCP)
	var pn int
	for _, ch := range pStr {
		pn = pn*10 + int(ch-'0')
	}
	var portB [2]byte
	binary.BigEndian.PutUint16(portB[:], uint16(pn))

	var vlessHdr []byte
	vlessHdr = append(vlessHdr, 0x00)
	vlessHdr = append(vlessHdr, uBytes[:]...)
	vlessHdr = append(vlessHdr, 0x00, 0x01)
	vlessHdr = append(vlessHdr, portB[:]...)
	vlessHdr = append(vlessHdr, 0x01)
	vlessHdr = append(vlessHdr, net.ParseIP(h).To4()...)

	if _, err := c.Write(buildMaskedWSFrame(0x02, vlessHdr, [4]byte{0x11, 0x22, 0x33, 0x44})); err != nil {
		t.Fatalf("write vless header frame: %v", err)
	}

	const payloadSize = 128 * 1024 // 131072 bytes (lenCode == 127)
	bigPayload := make([]byte, payloadSize)
	if _, err := rand.Read(bigPayload); err != nil {
		t.Fatal(err)
	}
	mask := [4]byte{0xAA, 0x55, 0xF0, 0x0F}
	frame128K := buildMaskedWSFrame(0x02, bigPayload, mask)
	if frame128K[1] != (0x80 | 127) {
		t.Fatalf("expected lenCode=127 header byte 0xFF, got 0x%02x", frame128K[1])
	}

	errCh := make(chan error, 1)
	go func() {
		_, wErr := c.Write(frame128K)
		errCh <- wErr
	}()

	// 读取服务端返回的 2B VLESS 响应头 + 128 KiB 回显数据（服务端可能拆分为多个 <=65535B WS 帧返回）
	wantTotal := 2 + payloadSize
	var got bytes.Buffer
	got.Grow(wantTotal)
	for got.Len() < wantTotal {
		op, chunk, rErr := readServerWSFrame(br)
		if rErr != nil {
			t.Fatalf("read echoed ws frame after %d/%d bytes: %v", got.Len(), wantTotal, rErr)
		}
		if op == 0x09 {
			continue
		}
		if op != 0x02 {
			t.Fatalf("unexpected opcode 0x%02x", op)
		}
		got.Write(chunk)
	}

	if wErr := <-errCh; wErr != nil {
		t.Fatalf("client write 128KiB frame failed: %v", wErr)
	}

	all := got.Bytes()
	if all[0] != 0x00 || all[1] != 0x00 {
		t.Fatalf("invalid vless response header: %v", all[:2])
	}
	if !bytes.Equal(all[2:], bigPayload) {
		t.Fatalf("128KiB echoed payload mismatch")
	}

	// 同时用非对齐小缓冲区 (1003B) 直接验证跨多次 Read 调用的流式解掩码正确性
	rawClient, _, serverWS := dialUpgradedWSPair(t, nil)
	go func() {
		_, _ = rawClient.Write(frame128K)
	}()
	var streamed bytes.Buffer
	smallBuf := make([]byte, 1003) // 故意取非 4 倍数验证 frameMaskPos 跨次推进
	for streamed.Len() < payloadSize {
		n, rErr := serverWS.Read(smallBuf)
		if rErr != nil {
			t.Fatalf("streaming small-buf read failed at %d: %v", streamed.Len(), rErr)
		}
		streamed.Write(smallBuf[:n])
	}
	if !bytes.Equal(streamed.Bytes(), bigPayload) {
		t.Fatalf("streaming small-buffer unmask mismatch")
	}
}

// 2. 畸形超大长度帧 lenCode == 127 (0xFFFFFFFFFFFFFFFF 及最高位为 1 的负溢出帧) 返回干净错误且绝不 panic
func TestWSMalformedLen127OverflowNoPanic(t *testing.T) {
	cases := []struct {
		name   string
		lenU64 uint64
	}{
		{name: "all_ones_max_uint64", lenU64: 0xFFFFFFFFFFFFFFFF},
		{name: "msb_set_int64_min", lenU64: 0x8000000000000000},
		{name: "exceeds_default_16MiB", lenU64: (16 << 20) + 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rawClient, _, serverWS := dialUpgradedWSPair(t, nil)
			var rawFrame [14]byte
			rawFrame[0] = 0x82
			rawFrame[1] = 0x80 | 127
			binary.BigEndian.PutUint64(rawFrame[2:10], tc.lenU64)
			rawFrame[10] = 0x01
			rawFrame[11] = 0x02
			rawFrame[12] = 0x03
			rawFrame[13] = 0x04

			if _, err := rawClient.Write(rawFrame[:]); err != nil {
				t.Fatalf("write malformed frame: %v", err)
			}

			buf := make([]byte, 1024)
			n, err := serverWS.Read(buf)
			if n != 0 || !errors.Is(err, errWSFrameLarge) {
				t.Fatalf("expected (0, errWSFrameLarge), got (%d, %v)", n, err)
			}
		})
	}
}

// 3. 空负载二进制帧 (payloadLen == 0) 后紧跟真实数据帧，绝不返回违反 io.Reader 契约的 (0, nil)
func TestWSEmptyFrameFollowedByRealFrame(t *testing.T) {
	rawClient, _, serverWS := dialUpgradedWSPair(t, nil)

	emptyBin := buildMaskedWSFrame(0x02, nil, [4]byte{0xde, 0xad, 0xbe, 0xef})
	emptyCont := buildMaskedWSFrame(0x00, []byte{}, [4]byte{0x01, 0x02, 0x03, 0x04})
	want := []byte("real-payload-after-empty-frames")
	realFrame := buildMaskedWSFrame(0x02, want, [4]byte{0x99, 0x88, 0x77, 0x66})

	combined := append(append(emptyBin, emptyCont...), realFrame...)
	if _, err := rawClient.Write(combined); err != nil {
		t.Fatalf("write frames: %v", err)
	}

	buf := make([]byte, 128)
	n, err := serverWS.Read(buf)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if n == 0 {
		t.Fatalf("io.Reader contract violated: Read returned (0, nil)")
	}
	if !bytes.Equal(buf[:n], want) {
		t.Fatalf("got %q, want %q", buf[:n], want)
	}
}

// 4. 交错 Ping 控制帧更新 LastActiveNano() 并立即回发 Pong，且 wsConn.Close() 干净停止后台 pingLoop
func TestWSPingPongUpdatesLastActiveAndCloseStopsPingLoop(t *testing.T) {
	rawClient, clientBR, serverWS := dialUpgradedWSPair(t, nil)
	_ = rawClient.SetDeadline(time.Now().Add(5 * time.Second))

	before := serverWS.LastActiveNano()
	if before <= 0 {
		t.Fatalf("expected initial LastActiveNano > 0, got %d", before)
	}
	time.Sleep(15 * time.Millisecond)

	pingPayload := []byte("keepalive-check")
	pingFrame := buildMaskedWSFrame(0x09, pingPayload, [4]byte{0x12, 0x34, 0x56, 0x78})
	dataPayload := []byte("app-stream-bytes")
	dataFrame := buildMaskedWSFrame(0x02, dataPayload, [4]byte{0x87, 0x65, 0x43, 0x21})

	if _, err := rawClient.Write(append(pingFrame, dataFrame...)); err != nil {
		t.Fatalf("write ping+data: %v", err)
	}

	readBuf := make([]byte, 64)
	n, err := serverWS.Read(readBuf)
	if err != nil {
		t.Fatalf("serverWS.Read failed: %v", err)
	}
	if !bytes.Equal(readBuf[:n], dataPayload) {
		t.Fatalf("got data %q, want %q", readBuf[:n], dataPayload)
	}

	after := serverWS.LastActiveNano()
	if after <= before {
		t.Fatalf("expected LastActiveNano to advance: before=%d after=%d", before, after)
	}

	// 验证客户端收到精确回显的 Pong 帧 (0x0A)
	op, pongData, err := readServerWSFrame(clientBR)
	if err != nil {
		t.Fatalf("read server pong failed: %v", err)
	}
	if op != 0x0A || !bytes.Equal(pongData, pingPayload) {
		t.Fatalf("expected pong (0x0A, %q), got (0x%02x, %q)", pingPayload, op, pongData)
	}

	// 验证后台 pingLoop 正在运行，且调用 serverWS.Close() 后立即无泄漏退出
	select {
	case <-serverWS.pingDone:
		t.Fatalf("pingLoop exited prematurely before Close()")
	default:
	}

	if err := serverWS.Close(); err != nil {
		t.Fatalf("serverWS.Close() failed: %v", err)
	}

	select {
	case <-serverWS.pingDone:
	case <-time.After(time.Second):
		t.Fatalf("pingLoop did not stop promptly after wsConn.Close()")
	}

	// 额外验证空闲阈值到达时 runPingLoop 主动下发 0x09 Ping 帧
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	wc := &wsConn{
		Conn:     c1,
		r:        bufio.NewReader(c1),
		closed:   make(chan struct{}),
		pingDone: make(chan struct{}),
	}
	wc.lastActive.Store(time.Now().Add(-30 * time.Second).UnixNano())
	go wc.runPingLoop(40*time.Millisecond, 10*time.Millisecond)

	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	pingOp, srvPingPayload, err := readServerWSFrame(c2)
	if err != nil {
		t.Fatalf("expected server keepalive ping frame, got err: %v", err)
	}
	if pingOp != 0x09 || len(srvPingPayload) != 0 {
		t.Fatalf("expected empty ping (0x09), got op=0x%02x len=%d", pingOp, len(srvPingPayload))
	}
	_ = wc.Close()
	select {
	case <-wc.pingDone:
	case <-time.After(time.Second):
		t.Fatalf("custom pingLoop did not exit on Close()")
	}
}

// 5. extractRealClientIP 严格隔离信任边界：
//   - 仅当直连对端属于 Cloudflare 官方 CIDR 时采信 CF-Connecting-IP，本地/私网反代绝不信任客户端可伪造的 CF-Connecting-IP；
//   - 本地/私网反代优先信任 X-Real-IP，其次从右向左解析 X-Forwarded-For 跳过可信代理/Cloudflare/私网跳；
//   - 拒绝解析结果为回环/私网/未指定/Cloudflare 的伪造头，并忽略不可信公网 IP 8.8.8.8 伪造头。
func TestWSExtractRealClientIPSpoofProtection(t *testing.T) {
	makeReq := func(hdrs map[string][]string) *http.Request {
		r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(
			"GET /ws HTTP/1.1\r\nHost: example.com\r\n\r\n",
		)))
		if err != nil {
			t.Fatal(err)
		}
		for k, vals := range hdrs {
			for _, v := range vals {
				r.Header.Add(k, v)
			}
		}
		return r
	}

	// 来自 127.0.0.1（本地 Nginx/Caddy 反代）：绝不信任客户端可伪造的 CF-Connecting-IP
	reqLocalCF := makeReq(map[string][]string{"CF-Connecting-IP": {"198.51.100.42"}})
	if got := extractRealClientIP(&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 54321}, reqLocalCF); got != nil {
		t.Fatalf("from 127.0.0.1 with only CF-Connecting-IP: expected nil, got %v", got)
	}
	if got := extractRealClientIP(&net.TCPAddr{IP: net.ParseIP("10.0.0.5"), Port: 54321}, reqLocalCF); got != nil {
		t.Fatalf("from private 10.0.0.5 with only CF-Connecting-IP: expected nil, got %v", got)
	}

	// 来自 127.0.0.1：信任有效公网 X-Real-IP，拒绝伪造回环/私网/未指定/Cloudflare X-Real-IP
	reqLocalXRI := makeReq(map[string][]string{"X-Real-IP": {"198.51.100.42"}})
	if got := extractRealClientIP(&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 54321}, reqLocalXRI); got == nil || got.String() != "198.51.100.42" {
		t.Fatalf("from 127.0.0.1 X-Real-IP: expected 198.51.100.42, got %v", got)
	}
	for _, bad := range []string{"127.0.0.1", "10.0.0.2", "192.168.1.1", "0.0.0.0", "::", "172.68.1.1", "2606:4700::1"} {
		reqBadXRI := makeReq(map[string][]string{"X-Real-IP": {bad}})
		if got := extractRealClientIP(&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 54321}, reqBadXRI); got != nil {
			t.Fatalf("from 127.0.0.1 bad X-Real-IP %q: expected nil, got %v", bad, got)
		}
	}

	// 来自 127.0.0.1：从右向左解析 X-Forwarded-For，跳过私网与 Cloudflare 跳并返回最右侧真实公网客户端 IP（忽略左侧伪造 1.1.1.1）
	reqXFF := makeReq(map[string][]string{
		"X-Real-IP":       {"172.68.1.1"}, // Nginx 位于 Cloudflare 后方时 X-Real-IP 可能为 CF 边缘 IP，应安全跳过并回落右起 XFF
		"X-Forwarded-For": {"1.1.1.1, 198.51.100.42, 172.68.1.1, 10.0.0.2"},
	})
	if got := extractRealClientIP(&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 54321}, reqXFF); got == nil || got.String() != "198.51.100.42" {
		t.Fatalf("from 127.0.0.1 right-to-left XFF: expected 198.51.100.42, got %v", got)
	}

	// 多行 X-Forwarded-For 头：从最后一行最右侧取值
	reqMultiXFF := makeReq(map[string][]string{
		"X-Forwarded-For": {"1.1.1.1", "203.0.113.9, 127.0.0.1"},
	})
	if got := extractRealClientIP(&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 54321}, reqMultiXFF); got == nil || got.String() != "203.0.113.9" {
		t.Fatalf("from 127.0.0.1 multi-header XFF: expected 203.0.113.9, got %v", got)
	}

	// 来自 172.68.1.1（Cloudflare 官方 CIDR 172.64.0.0/13）：信任有效公网 CF-Connecting-IP，拒绝伪造私网/回环/未指定/CF
	reqCF := makeReq(map[string][]string{"CF-Connecting-IP": {"203.0.113.77"}})
	gotCF := extractRealClientIP(&net.TCPAddr{IP: net.ParseIP("172.68.1.1"), Port: 443}, reqCF)
	if gotCF == nil || gotCF.String() != "203.0.113.77" {
		t.Fatalf("from Cloudflare 172.68.1.1: expected 203.0.113.77, got %v", gotCF)
	}
	for _, bad := range []string{"127.0.0.1", "10.0.0.1", "0.0.0.0", "104.16.0.1"} {
		reqCFBad := makeReq(map[string][]string{"CF-Connecting-IP": {bad}})
		if got := extractRealClientIP(&net.TCPAddr{IP: net.ParseIP("172.68.1.1"), Port: 443}, reqCFBad); got != nil {
			t.Fatalf("from Cloudflare bad CF-Connecting-IP %q: expected nil, got %v", bad, got)
		}
	}

	// 来自 Cloudflare IPv6 (2606:4700::1)：信任 CF-Connecting-IP
	reqCF6 := makeReq(map[string][]string{"CF-Connecting-IP": {"203.0.113.88"}})
	gotCF6 := extractRealClientIP(&net.TCPAddr{IP: net.ParseIP("2606:4700::1"), Port: 443}, reqCF6)
	if gotCF6 == nil || gotCF6.String() != "203.0.113.88" {
		t.Fatalf("from Cloudflare IPv6 2606:4700::1: expected 203.0.113.88, got %v", gotCF6)
	}

	// 来自不可信公网 IP 8.8.8.8：伪造的 CF-Connecting-IP / X-Real-IP / X-Forwarded-For 必须一律忽略（返回 nil）
	reqSpoof := makeReq(map[string][]string{
		"CF-Connecting-IP": {"198.51.100.99"},
		"X-Real-IP":        {"198.51.100.99"},
		"X-Forwarded-For":  {"198.51.100.99, 1.1.1.1"},
	})
	gotSpoof := extractRealClientIP(&net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 60000}, reqSpoof)
	if gotSpoof != nil {
		t.Fatalf("from untrusted public IP 8.8.8.8: expected nil, got %v", gotSpoof)
	}
}

// 6. 回归测试：即使外层预先设置了已过期的 WriteDeadline，Pong 回复、pingLoop 保活帧与 CloseWrite 仍能正常写出且清理过期超时
func TestWSControlFrameSurvivedExpiredWriteDeadline(t *testing.T) {
	rawClient, clientBR, serverWS := dialUpgradedWSPair(t, nil)
	_ = rawClient.SetDeadline(time.Now().Add(5 * time.Second))

	// (a) 模拟外层遗留已过期的 WriteDeadline，验证收到客户端 Ping 后 Pong 控制帧正常写出且不报 i/o timeout
	if err := serverWS.Conn.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}

	pingPayload := []byte("stale-deadline-pong")
	pingFrame := buildMaskedWSFrame(0x09, pingPayload, [4]byte{0x21, 0x43, 0x65, 0x87})
	dataPayload := []byte("after-stale-deadline")
	dataFrame := buildMaskedWSFrame(0x02, dataPayload, [4]byte{0x10, 0x20, 0x30, 0x40})
	if _, err := rawClient.Write(append(pingFrame, dataFrame...)); err != nil {
		t.Fatalf("client write failed: %v", err)
	}

	buf := make([]byte, 64)
	n, err := serverWS.Read(buf)
	if err != nil {
		t.Fatalf("serverWS.Read failed: %v", err)
	}
	if !bytes.Equal(buf[:n], dataPayload) {
		t.Fatalf("got %q, want %q", buf[:n], dataPayload)
	}

	op, gotPong, err := readServerWSFrame(clientBR)
	if err != nil {
		t.Fatalf("expected pong despite prior expired WriteDeadline, got err: %v", err)
	}
	if op != 0x0A || !bytes.Equal(gotPong, pingPayload) {
		t.Fatalf("expected pong (0x0A, %q), got (0x%02x, %q)", pingPayload, op, gotPong)
	}

	// 验证 writeControlFrame 成功后已清除过期 WriteDeadline，后续普通数据帧写出同样正常
	if _, err := serverWS.Write([]byte("downstream-ok")); err != nil {
		t.Fatalf("serverWS.Write after control frame failed: %v", err)
	}
	op, gotData, err := readServerWSFrame(clientBR)
	if err != nil || op != 0x02 || string(gotData) != "downstream-ok" {
		t.Fatalf("expected downstream binary frame, got op=0x%02x data=%q err=%v", op, gotData, err)
	}

	// (b) 模拟后台 pingLoop 触发前底层连接带有已过期的 WriteDeadline，验证服务端 Ping 保活帧正常写出且协程不退出
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	_ = c1.SetWriteDeadline(time.Now().Add(-time.Second))

	wc := &wsConn{
		Conn:     c1,
		r:        bufio.NewReader(c1),
		closed:   make(chan struct{}),
		pingDone: make(chan struct{}),
	}
	wc.lastActive.Store(time.Now().Add(-30 * time.Second).UnixNano())
	go wc.runPingLoop(40*time.Millisecond, 10*time.Millisecond)

	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	srvOp, srvPayload, err := readServerWSFrame(c2)
	if err != nil {
		t.Fatalf("expected pingLoop control frame despite expired WriteDeadline, got err: %v", err)
	}
	if srvOp != 0x09 || len(srvPayload) != 0 {
		t.Fatalf("expected empty ping (0x09), got op=0x%02x len=%d", srvOp, len(srvPayload))
	}

	// 再次注入过期 WriteDeadline，验证 CloseWrite 同样能成功发出 0x08 Close 帧
	_ = c1.SetWriteDeadline(time.Now().Add(-time.Second))
	errCh := make(chan error, 1)
	go func() {
		errCh <- wc.CloseWrite()
	}()
	closeOp, _, err := readServerWSFrame(c2)
	if err != nil || closeOp != 0x08 {
		t.Fatalf("expected Close frame (0x08) on CloseWrite despite expired WriteDeadline, got op=0x%02x err=%v", closeOp, err)
	}
	if cwErr := <-errCh; cwErr != nil {
		t.Fatalf("CloseWrite returned err: %v", cwErr)
	}

	_ = wc.Close()
	select {
	case <-wc.pingDone:
	case <-time.After(time.Second):
		t.Fatalf("pingLoop did not stop on Close()")
	}
}

// 7. 并发 Write + SetWriteDeadline + Ping/Pong 控制帧无竞争、不丢弃未来 WriteDeadline、且 SetDeadline(now) 立即解除阻塞
func TestWSConcurrentWriteSetWriteDeadlineAndPingPong(t *testing.T) {
	// (a) 并发写数据帧、反复设置/清除 SetWriteDeadline、同时服务端读循环回发 Pong 控制帧
	rawClient, clientBR, serverWS := dialUpgradedWSPair(t, nil)
	_ = rawClient.SetDeadline(time.Now().Add(10 * time.Second))

	const numFrames = 200
	const numPings = 40

	var wg sync.WaitGroup
	errCh := make(chan error, 4)

	// 服务端并发写数据帧 + 交替更新/清除 SetWriteDeadline
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < numFrames; i++ {
			if i%4 == 0 {
				if err := serverWS.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
					errCh <- fmt.Errorf("SetWriteDeadline(future) at %d: %w", i, err)
					return
				}
			} else if i%4 == 2 {
				if err := serverWS.SetWriteDeadline(time.Time{}); err != nil {
					errCh <- fmt.Errorf("SetWriteDeadline(zero) at %d: %w", i, err)
					return
				}
			}
			msg := fmt.Sprintf("frame-%03d", i)
			if _, err := serverWS.Write([]byte(msg)); err != nil {
				errCh <- fmt.Errorf("serverWS.Write %d: %w", i, err)
				return
			}
		}
	}()

	// 客户端持续发送 Ping 控制帧，触发服务端 Read 内的 writeControlFrame(0x0A) 与 Write/SetWriteDeadline 并发交错
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < numPings; i++ {
			p := fmt.Sprintf("ping-%02d", i)
			frame := buildMaskedWSFrame(0x09, []byte(p), [4]byte{byte(i), 0x22, 0x33, 0x44})
			if _, err := rawClient.Write(frame); err != nil {
				errCh <- fmt.Errorf("client ping write %d: %w", i, err)
				return
			}
			if i%5 == 0 {
				time.Sleep(time.Millisecond)
			}
		}
		doneFrame := buildMaskedWSFrame(0x02, []byte("ALL_PINGS_SENT"), [4]byte{0xAA, 0xBB, 0xCC, 0xDD})
		if _, err := rawClient.Write(doneFrame); err != nil {
			errCh <- fmt.Errorf("client done write: %w", err)
		}
	}()

	// 服务端读协程消费所有 Ping（触发 Pong）直到收到最终数据帧
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 64)
		n, err := serverWS.Read(buf)
		if err != nil {
			errCh <- fmt.Errorf("serverWS.Read: %w", err)
			return
		}
		if string(buf[:n]) != "ALL_PINGS_SENT" {
			errCh <- fmt.Errorf("unexpected client final payload: %q", buf[:n])
		}
	}()

	// 客户端读取全部 200 个数据帧与 40 个 Pong 帧
	gotData := 0
	gotPongs := 0
	for gotData < numFrames || gotPongs < numPings {
		op, payload, err := readServerWSFrame(clientBR)
		if err != nil {
			t.Fatalf("readServerWSFrame failed (data=%d pongs=%d): %v", gotData, gotPongs, err)
		}
		switch op {
		case 0x02:
			want := fmt.Sprintf("frame-%03d", gotData)
			if string(payload) != want {
				t.Fatalf("data frame %d mismatch: got %q, want %q", gotData, string(payload), want)
			}
			gotData++
		case 0x0A:
			gotPongs++
		case 0x09:
			// ignore periodic server ping
		default:
			t.Fatalf("unexpected opcode 0x%02x", op)
		}
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// (b) 验证 writeControlFrame 成功后会完整恢复未过期的调用方 WriteDeadline，而不会将其清空为永久阻塞
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	wc := &wsConn{
		Conn:     p1,
		r:        bufio.NewReader(p1),
		closed:   make(chan struct{}),
		pingDone: make(chan struct{}),
	}
	wc.lastActive.Store(time.Now().Add(-time.Minute).UnixNano())

	if err := wc.SetWriteDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}

	// 仅读取一次服务端 Ping 帧后停止读取，随后 wc.Write 必须在原 150ms WriteDeadline 到期时超时返回
	pingReadDone := make(chan error, 1)
	go func() {
		_ = p2.SetReadDeadline(time.Now().Add(time.Second))
		op, _, err := readServerWSFrame(p2)
		if err == nil && op != 0x09 {
			err = fmt.Errorf("expected ping 0x09, got 0x%02x", op)
		}
		pingReadDone <- err
	}()
	wc.wmu.Lock()
	ctrlErr := wc.writeControlFrame(0x09, nil)
	wc.wmu.Unlock()
	if ctrlErr != nil {
		t.Fatalf("writeControlFrame failed: %v", ctrlErr)
	}
	if err := <-pingReadDone; err != nil {
		t.Fatalf("peer read ping failed: %v", err)
	}

	startWrite := time.Now()
	_, wErr := wc.Write([]byte("must-respect-restored-deadline"))
	elapsed := time.Since(startWrite)
	var ne net.Error
	if !errors.As(wErr, &ne) || !ne.Timeout() {
		t.Fatalf("expected timeout error from restored future WriteDeadline, got %v", wErr)
	}
	if elapsed > 800*time.Millisecond {
		t.Fatalf("Write waited %v instead of respecting ~150ms restored WriteDeadline", elapsed)
	}

	// (c) 验证 SetDeadline(time.Now()) 立即唤醒阻塞在底层 Write 中的 wsConn.Write（绝不在 wmu 上死锁）
	q1, q2 := net.Pipe()
	defer q1.Close()
	defer q2.Close()
	wcAbort := &wsConn{
		Conn:     q1,
		r:        bufio.NewReader(q1),
		closed:   make(chan struct{}),
		pingDone: make(chan struct{}),
	}
	var writeDone atomic.Bool
	abortErrCh := make(chan error, 1)
	go func() {
		_, err := wcAbort.Write([]byte("blocked-write"))
		writeDone.Store(true)
		abortErrCh <- err
	}()
	time.Sleep(20 * time.Millisecond)
	if writeDone.Load() {
		t.Fatal("expected wcAbort.Write to be blocked on unread net.Pipe")
	}
	if err := wcAbort.SetDeadline(time.Now()); err != nil {
		t.Fatalf("SetDeadline(now): %v", err)
	}
	select {
	case err := <-abortErrCh:
		var timeoutErr net.Error
		if !errors.As(err, &timeoutErr) || !timeoutErr.Timeout() {
			t.Fatalf("expected timeout error after SetDeadline(now), got %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("SetDeadline(time.Now()) deadlocked or failed to unblock wsConn.Write")
	}
}

// 8. 回归测试：普通 Sec-WebSocket-Protocol 子协议名（chat/trojan/binary/vless）绝不误解码为 0-RTT early data，
// 而真实的 >=18B Base64 early data 及显式 ?ed=2048 客户端仍正常提取
func TestWSSubprotocolNotMisdecodedAsEarlyData(t *testing.T) {
	upgradeWithProto := func(t *testing.T, path, protoHdr string) (net.Conn, *http.Response, *wsConn) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		type res struct {
			ws  net.Conn
			err error
		}
		ch := make(chan res, 1)
		go func() {
			raw, aErr := ln.Accept()
			if aErr != nil {
				ch <- res{err: aErr}
				return
			}
			br := bufio.NewReaderSize(raw, 8192)
			wsC, uErr := UpgradeWebSocket(raw, br, nil)
			if uErr != nil {
				_ = raw.Close()
			}
			ch <- res{ws: wsC, err: uErr}
		}()

		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		req := "GET " + path + " HTTP/1.1\r\n" +
			"Host: example.com\r\n" +
			"Upgrade: websocket\r\n" +
			"Connection: Upgrade\r\n" +
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
			"Sec-WebSocket-Version: 13\r\n"
		if protoHdr != "" {
			req += "Sec-WebSocket-Protocol: " + protoHdr + "\r\n"
		}
		req += "\r\n"
		if _, err := c.Write([]byte(req)); err != nil {
			_ = c.Close()
			t.Fatalf("write upgrade req: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReaderSize(c, 8192), nil)
		if err != nil || resp.StatusCode != 101 {
			_ = c.Close()
			t.Fatalf("upgrade failed: err=%v resp=%v", err, resp)
		}
		r := <-ch
		if r.err != nil {
			_ = c.Close()
			t.Fatalf("server upgrade failed: %v", r.err)
		}
		wc := r.ws.(*wsConn)
		t.Cleanup(func() {
			_ = c.Close()
			_ = wc.Close()
		})
		return c, resp, wc
	}

	// (a) 普通子协议名不得被当作 0-RTT early data 注入数据流
	for _, proto := range []string{"chat", "trojan", "binary", "vless", "chat, binary"} {
		t.Run("subprotocol_"+proto, func(t *testing.T) {
			client, resp, serverWS := upgradeWithProto(t, "/ws", proto)
			if gotEcho := resp.Header.Get("Sec-WebSocket-Protocol"); gotEcho != "" {
				t.Fatalf("expected empty echoed Sec-WebSocket-Protocol for %q, got %q", proto, gotEcho)
			}
			want := []byte("clean-app-payload")
			frame := buildMaskedWSFrame(0x02, want, [4]byte{0x12, 0x34, 0x56, 0x78})
			if _, err := client.Write(frame); err != nil {
				t.Fatalf("client write frame: %v", err)
			}
			buf := make([]byte, 64)
			n, err := serverWS.Read(buf)
			if err != nil {
				t.Fatalf("serverWS.Read: %v", err)
			}
			if !bytes.Equal(buf[:n], want) {
				t.Fatalf("subprotocol %q corrupted read stream: got %x (%q), want %x (%q)", proto, buf[:n], buf[:n], want, want)
			}
		})
	}

	// (b) 真实的 >=18B Base64 0-RTT early data（即使未携带 ?ed= 参数）仍正常解码并回显
	t.Run("real_early_data_ge_18B", func(t *testing.T) {
		edPayload := make([]byte, 26)
		for i := range edPayload {
			edPayload[i] = byte(0xA0 + i)
		}
		token := base64.RawURLEncoding.EncodeToString(edPayload)
		_, resp, serverWS := upgradeWithProto(t, "/vless-ws", token)
		if gotEcho := resp.Header.Get("Sec-WebSocket-Protocol"); gotEcho != token {
			t.Fatalf("expected echoed Sec-WebSocket-Protocol %q, got %q", token, gotEcho)
		}
		buf := make([]byte, 64)
		n, err := serverWS.Read(buf)
		if err != nil {
			t.Fatalf("serverWS.Read early data: %v", err)
		}
		if !bytes.Equal(buf[:n], edPayload) {
			t.Fatalf("early data mismatch: got %x, want %x", buf[:n], edPayload)
		}
	})

	// (c) 显式携带 ?ed=2048 查询参数时，短 Base64 early data 仍按 0-RTT 提取
	t.Run("explicit_ed_query_short_payload", func(t *testing.T) {
		edPayload := []byte("short-ed")
		token := base64.RawURLEncoding.EncodeToString(edPayload)
		_, resp, serverWS := upgradeWithProto(t, "/vless-ws?ed=2048", token)
		if gotEcho := resp.Header.Get("Sec-WebSocket-Protocol"); gotEcho != token {
			t.Fatalf("expected echoed Sec-WebSocket-Protocol %q, got %q", token, gotEcho)
		}
		buf := make([]byte, 64)
		n, err := serverWS.Read(buf)
		if err != nil {
			t.Fatalf("serverWS.Read short ?ed=2048 early data: %v", err)
		}
		if !bytes.Equal(buf[:n], edPayload) {
			t.Fatalf("short ?ed=2048 early data mismatch: got %q, want %q", buf[:n], edPayload)
		}
	})
}

// 9. P0-1 回归测试：无载荷空闲 WS 连接即使客户端持续自动回发 Pong 响应服务端 Ping，也必须在 IdleTimeout 到期后被 relay 正常回收
func TestWSIdleTimeoutReapsDespiteServerPingPong(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	up1, up2 := net.Pipe()
	defer up1.Close()
	defer up2.Close()

	now := time.Now().UnixNano()
	wc := &wsConn{
		Conn:     c1,
		r:        bufio.NewReaderSize(c1, 4096),
		closed:   make(chan struct{}),
		pingDone: make(chan struct{}),
	}
	wc.lastActive.Store(now)
	wc.lastCtrlPong.Store(now)
	go wc.runPingLoop(35*time.Millisecond, 20*time.Millisecond)

	// 模拟客户端自动响应每一次服务端 Ping (0x09) 并回发带掩码 Pong (0x0A)，不发送任何应用载荷
	var pongsSent atomic.Int32
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		for {
			_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
			op, payload, err := readServerWSFrame(c2)
			if err != nil {
				return
			}
			if op == 0x09 {
				pong := buildMaskedWSFrame(0x0A, payload, [4]byte{0x13, 0x37, 0x42, 0x99})
				_ = c2.SetWriteDeadline(time.Now().Add(time.Second))
				if _, wErr := c2.Write(pong); wErr != nil {
					return
				}
				pongsSent.Add(1)
			}
		}
	}()

	const idleTimeout = 200 * time.Millisecond
	relayDone := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(relayDone)
		relay(wc, up1, idleTimeout)
	}()

	select {
	case <-relayDone:
		elapsed := time.Since(start)
		if elapsed > 1200*time.Millisecond {
			t.Fatalf("idle WS connection took too long to reap (%v), expected ~%v", elapsed, idleTimeout)
		}
	case <-time.After(2 * time.Second):
		_ = wc.Close()
		_ = up1.Close()
		t.Fatal("idle WS connection was NEVER reaped: server Ping/Pong defeated IdleTimeout!")
	}

	if gotLast := wc.LastActiveNano(); gotLast != now {
		t.Fatalf("Pong must not overwrite LastActiveNano(): init=%d got=%d", now, gotLast)
	}
	if pongsSent.Load() < 2 {
		t.Fatalf("expected peer to answer >=2 server Pings with Pong before idle reap, got %d", pongsSent.Load())
	}
	select {
	case <-wc.pingDone:
	case <-time.After(time.Second):
		t.Fatal("pingLoop did not exit after relay reaped idle WS connection")
	}
	_ = c2.Close()
	<-clientDone
}

// 10. P0-1 回归测试：死对端在服务端发出 Ping 后 2*interval 内未回发 Pong 时，runPingLoop 主动关闭底层连接并退出
func TestWSDeadPeerUnansweredPingClosesConn(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	now := time.Now().UnixNano()
	wc := &wsConn{
		Conn:     c1,
		r:        bufio.NewReaderSize(c1, 4096),
		closed:   make(chan struct{}),
		pingDone: make(chan struct{}),
	}
	wc.lastActive.Store(now)
	wc.lastCtrlPong.Store(now)
	go wc.runPingLoop(30*time.Millisecond, 15*time.Millisecond)

	// 对端读取服务端 Ping 但绝不回复 Pong（模拟静默断网/死对端）
	var pingsSeen atomic.Int32
	peerDone := make(chan struct{})
	go func() {
		defer close(peerDone)
		for {
			_ = c2.SetReadDeadline(time.Now().Add(time.Second))
			op, _, err := readServerWSFrame(c2)
			if err != nil {
				return
			}
			if op == 0x09 {
				pingsSeen.Add(1)
			}
		}
	}()

	start := time.Now()
	select {
	case <-wc.pingDone:
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("dead peer ping close took too long: %v", elapsed)
		}
	case <-time.After(1500 * time.Millisecond):
		_ = wc.Close()
		t.Fatal("runPingLoop failed to close dead peer connection after unanswered Ping")
	}

	if pingsSeen.Load() == 0 {
		t.Fatal("expected at least one Ping sent before closing dead peer")
	}
	// 底层 c1 必须已被关闭，peer 读循环应迅速收到 EOF/ErrClosed 退出
	select {
	case <-peerDone:
	case <-time.After(time.Second):
		t.Fatal("peer read did not observe connection close after dead-peer reap")
	}
}

// 11. Low #13 & P0-4 回归测试：WS 严格路径边界匹配（/ws 拒绝 /ws2）与超大 HTTP Upgrade 头（>32 KiB）拒绝
func TestWSPathBoundaryAndOversizedHeaderRejection(t *testing.T) {
	runUpgrade := func(reqRaw string, cfg *WSConfig) (int, error) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		errCh := make(chan error, 1)
		go func() {
			defer c2.Close()
			_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
			br := bufio.NewReaderSize(c2, 8192)
			wsC, err := UpgradeWebSocket(c2, br, cfg)
			if err == nil {
				_ = wsC.Close()
			}
			errCh <- err
		}()

		_ = c1.SetDeadline(time.Now().Add(2 * time.Second))
		go func() {
			_, _ = c1.Write([]byte(reqRaw))
		}()

		resp, rErr := http.ReadResponse(bufio.NewReaderSize(c1, 4096), nil)
		srvErr := <-errCh
		if rErr != nil || resp == nil {
			return 0, srvErr
		}
		return resp.StatusCode, srvErr
	}

	makeUpgradeReq := func(path string) string {
		return "GET " + path + " HTTP/1.1\r\n" +
			"Host: example.com\r\n" +
			"Upgrade: websocket\r\n" +
			"Connection: Upgrade\r\n" +
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
			"Sec-WebSocket-Version: 13\r\n\r\n"
	}

	cfg := &WSConfig{Path: "/ws"}
	for _, okPath := range []string{"/ws", "/ws/", "/ws/sub", "/ws?ed=2048"} {
		status, err := runUpgrade(makeUpgradeReq(okPath), cfg)
		if err != nil || status != 101 {
			t.Fatalf("path %q expected 101, got status=%d err=%v", okPath, status, err)
		}
	}
	for _, badPath := range []string{"/ws2", "/ws-other", "/other"} {
		status, err := runUpgrade(makeUpgradeReq(badPath), cfg)
		if err == nil || status != 404 {
			t.Fatalf("path %q expected 404 rejection, got status=%d err=%v", badPath, status, err)
		}
	}

	// 超大 >32 KiB Upgrade 请求头必须立即以 errHTTPHeaderTooLarge 拒绝
	var huge strings.Builder
	huge.WriteString("GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n")
	for i := 0; i < 400; i++ {
		huge.WriteString("X-Huge: " + strings.Repeat("Z", 100) + "\r\n")
	}
	huge.WriteString("\r\n")
	_, err := runUpgrade(huge.String(), cfg)
	if !errors.Is(err, errHTTPHeaderTooLarge) {
		t.Fatalf("expected errHTTPHeaderTooLarge on >32KiB WS upgrade header, got %v", err)
	}
}

// 12. P0-7 回归测试：经 Cloudflare / 本地反代 WS 还原的真实公网 IP 在 VLESS 与 Trojan 上均严格受 Guard 封禁与单 IP 并发限额约束
func TestWSRealIPGuardBanAndPerIPLimitEnforcement(t *testing.T) {
	echoTCP := startEchoTCP(t)
	out := newOut(t)
	lim := testLimits()
	lim.MaxConnsPerIP = 1
	lim.BanAfterFailures = 2
	lim.BanDuration.Duration = time.Minute
	lim.HandshakeTimeout.Duration = 2 * time.Second
	guard := NewGuard(lim)
	t.Cleanup(guard.Close)

	const testUUID = "a5e18239-6523-446f-b258-2e06180632a7"
	vh, err := newVLESSHandler(ListenerConfig{
		Type:      "vless",
		Passwords: []string{testUUID},
		Transport: &TransportConfig{Type: "ws", WS: &WSConfig{Path: "/vless-ws"}},
	}, out, guard, lim, nil)
	if err != nil {
		t.Fatal(err)
	}

	const trojanPW = "trojan-ws-realip-pw"
	th, err := newTrojanHandler(ListenerConfig{
		Type:      "trojan",
		Passwords: []string{trojanPW},
	}, out, guard, lim, nil)
	if err != nil {
		t.Fatal(err)
	}

	// 构造模拟来自 Cloudflare 边缘 172.68.1.1 的升级后 wsConn（内含真实访客 IP）
	dialCFWS := func(t *testing.T, realClientIP string, h Handler) (client net.Conn, done chan struct{}) {
		t.Helper()
		c1, c2 := net.Pipe()
		cfRaw := &fakeRemoteAddrConn{
			Conn:  c2,
			raddr: &net.TCPAddr{IP: net.ParseIP("172.68.1.1"), Port: 44321},
		}
		done = make(chan struct{})
		go func() {
			defer close(done)
			defer cfRaw.Close()
			br := acquireReader(cfRaw)
			defer releaseReader(br)
			wsC, uErr := UpgradeWebSocket(cfRaw, br, &WSConfig{Path: "/ws"})
			if uErr != nil {
				return
			}
			defer wsC.Close()
			h(context.Background(), wsC)
		}()

		_ = c1.SetDeadline(time.Now().Add(3 * time.Second))
		req := "GET /ws HTTP/1.1\r\n" +
			"Host: example.com\r\n" +
			"Upgrade: websocket\r\n" +
			"Connection: Upgrade\r\n" +
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
			"Sec-WebSocket-Version: 13\r\n" +
			"CF-Connecting-IP: " + realClientIP + "\r\n\r\n"
		if _, err := c1.Write([]byte(req)); err != nil {
			_ = c1.Close()
			t.Fatalf("write upgrade req: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReaderSize(c1, 4096), nil)
		if err != nil || resp.StatusCode != 101 {
			_ = c1.Close()
			t.Fatalf("upgrade failed: err=%v resp=%v", err, resp)
		}
		return c1, done
	}

	// (a) Per-IP 并发上限校验（MaxConnsPerIP=1）：同一真实 IP 第二条并发 WS 连接必须被拒绝并增加 stats.Rejected，首条关闭后恢复
	const ipLimitTest = "198.51.100.61"
	conn1, done1 := dialCFWS(t, ipLimitTest, vh.handle)
	// 等待 conn1 进入 vh.handle 并持有 g.conns[ipLimitTest] == 1
	deadline := time.Now().Add(time.Second)
	ipLimitAddr := netip.MustParseAddr(ipLimitTest)
	for time.Now().Before(deadline) {
		guard.mu.Lock()
		cnt := guard.conns[ipLimitAddr]
		guard.mu.Unlock()
		if cnt == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	rejBefore := stats.Rejected.Load()
	conn2, done2 := dialCFWS(t, ipLimitTest, vh.handle)
	select {
	case <-done2:
	case <-time.After(time.Second):
		_ = conn2.Close()
		t.Fatal("second concurrent WS connection for same real IP should have been rejected immediately")
	}
	_ = conn2.Close()
	if stats.Rejected.Load() <= rejBefore {
		t.Fatal("expected stats.Rejected to increment when WS real IP exceeds MaxConnsPerIP")
	}

	// 关闭 conn1 后，g.conns[ipLimitAddr] 必须归零释放
	_ = conn1.Close()
	<-done1
	guard.mu.Lock()
	remConns := guard.conns[ipLimitAddr]
	guard.mu.Unlock()
	if remConns != 0 {
		t.Fatalf("expected g.conns[%s] == 0 after close, got %d", ipLimitTest, remConns)
	}

	// (b) 封禁校验（VLESS + Trojan）：恶意真实 IP 连续 2 次非法认证被拉黑后，第 3 次经 Cloudflare 连入立即被拦截（stats.Banned++），
	// 而另一合法真实 IP 经同一 Cloudflare 节点仍正常通过！
	const badIP = "198.51.100.71"
	const goodIP = "198.51.100.72"

	// 2 次非法 VLESS UUID 认证触发 Guard.Fail(badIP) 封禁
	badVLESS := make([]byte, 1+16+2)
	badVLESS[0] = 0x00
	for i := 1; i <= 16; i++ {
		badVLESS[i] = 0xEE
	}
	for i := 0; i < 2; i++ {
		c, done := dialCFWS(t, badIP, vh.handle)
		_, _ = c.Write(buildMaskedWSFrame(0x02, badVLESS, [4]byte{1, 2, 3, 4}))
		<-done
		_ = c.Close()
	}

	// 第 3 次经 Cloudflare 连入 VLESS 与 Trojan 均应被 acquireWSRealIP 立即拒绝且 stats.Banned++
	bannedBefore := stats.Banned.Load()
	c3, done3 := dialCFWS(t, badIP, vh.handle)
	select {
	case <-done3:
	case <-time.After(time.Second):
		_ = c3.Close()
		t.Fatal("banned real IP was not rejected by VLESS acquireWSRealIP")
	}
	_ = c3.Close()
	if stats.Banned.Load() != bannedBefore+1 {
		t.Fatalf("expected stats.Banned to increment by 1 for VLESS banned real IP, got delta=%d", stats.Banned.Load()-bannedBefore)
	}

	c4, done4 := dialCFWS(t, badIP, th.handle)
	select {
	case <-done4:
	case <-time.After(time.Second):
		_ = c4.Close()
		t.Fatal("banned real IP was not rejected by Trojan acquireWSRealIP")
	}
	_ = c4.Close()
	if stats.Banned.Load() != bannedBefore+2 {
		t.Fatalf("expected stats.Banned to increment by 1 for Trojan banned real IP, got delta=%d", stats.Banned.Load()-bannedBefore)
	}

	// 另一合法真实 IP 经同一 Cloudflare 节点 172.68.1.1 访问 Trojan-WS 依然畅通无阻
	cGood, doneGood := dialCFWS(t, goodIP, th.handle)
	sum := sha256.Sum224([]byte(trojanPW))
	var tReq []byte
	tReq = append(tReq, []byte(hex.EncodeToString(sum[:]))...)
	tReq = append(tReq, '\r', '\n', 0x01)
	tReq = append(tReq, addrBytes(t, echoTCP)...)
	tReq = append(tReq, '\r', '\n')
	tReq = append(tReq, []byte("hello-cf-trojan")...)
	if _, err := cGood.Write(buildMaskedWSFrame(0x02, tReq, [4]byte{5, 6, 7, 8})); err != nil {
		t.Fatalf("write good trojan-ws frame: %v", err)
	}
	op, payload, err := readServerWSFrame(cGood)
	if err != nil || op != 0x02 || string(payload) != "hello-cf-trojan" {
		t.Fatalf("good real IP behind same Cloudflare edge failed: op=0x%02x payload=%q err=%v", op, payload, err)
	}
	_ = cGood.Close()
	<-doneGood
}
