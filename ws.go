package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultWSMaxFrameLen = 16 << 20 // 16 MiB 默认单帧上限（兼容大包测速与文件上传）
	wsPingInterval       = 30 * time.Second
	wsPingIdleThreshold  = 25 * time.Second
)

var (
	wsGUID                 = []byte("258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
	errInvalidWS           = errors.New("invalid websocket upgrade request")
	errClosedWS            = errors.New("websocket connection closed")
	errWSFrameLarge        = errors.New("websocket frame exceeds max size")
	errWSControlFrameLarge = errors.New("websocket control frame exceeds 125 bytes")

	wsWritePool = sync.Pool{
		New: func() any {
			b := make([]byte, 65535+16)
			return &b
		},
	}
)

// WSConfig WebSocket 传输层配置（专用于 Cloudflare 等 CDN 反向代理中转及直连 WSS）
type WSConfig struct {
	Path        string            `json:"path"`          // 匹配的 HTTP 路径，例如 "/vless-ws"
	Host        string            `json:"host"`          // 校验的 Host 头（可选）
	Headers     map[string]string `json:"headers"`       // 校验的自定义 HTTP 头（可选）
	MaxFrameLen int               `json:"max_frame_len"` // 最大单帧长度（默认 16 MiB）
}

// wsConn 将底层 TCP/TLS 流包装为全双工 WebSocket 二进制帧流，实现完整 net.Conn + closeWriter + lastActiveProvider 接口
type wsConn struct {
	net.Conn
	r             *bufio.Reader
	remoteAddr    net.Addr
	readLeft      []byte
	wmu           sync.Mutex
	dmu           sync.Mutex
	writeDeadline time.Time
	deadlineGen   uint64
	inCtrlWrite   bool
	closedWrite   bool
	maxLen        int

	// 流式零分配数据帧读取状态
	frameRemain  int64
	frameMasked  bool
	frameMask    [4]byte
	frameMaskPos int
	hdrBuf       [8]byte
	ctrlBuf      [125]byte

	// 最近载荷活跃时间戳（供 relay IdleTimeout 判断）与控制面心跳 Pong 时间戳（独立追踪避免服务端 Ping/Pong 永久架空 IdleTimeout）
	lastActive   atomic.Int64
	lastCtrlPong atomic.Int64
	closeOnce    sync.Once
	closed       chan struct{}
	pingDone     chan struct{}
}

func (c *wsConn) RemoteAddr() net.Addr {
	if c.remoteAddr != nil {
		return c.remoteAddr
	}
	return c.Conn.RemoteAddr()
}

// LastActiveNano 返回最近一次载荷收发或客户端主动 Ping 的 UnixNano 时间戳，供 relay 双向空闲检测读取
func (c *wsConn) LastActiveNano() int64 {
	return c.lastActive.Load()
}

func (c *wsConn) stopPing() {
	c.closeOnce.Do(func() {
		if c.closed != nil {
			close(c.closed)
		}
	})
}

func (c *wsConn) SetWriteDeadline(t time.Time) error {
	c.dmu.Lock()
	c.writeDeadline = t
	c.deadlineGen++
	if c.inCtrlWrite && (t.IsZero() || t.After(time.Now())) {
		c.dmu.Unlock()
		return nil
	}
	err := c.Conn.SetWriteDeadline(t)
	c.dmu.Unlock()
	return err
}

func (c *wsConn) SetDeadline(t time.Time) error {
	c.dmu.Lock()
	c.writeDeadline = t
	c.deadlineGen++
	if c.inCtrlWrite && (t.IsZero() || t.After(time.Now())) {
		c.dmu.Unlock()
		return c.Conn.SetReadDeadline(t)
	}
	err := c.Conn.SetDeadline(t)
	c.dmu.Unlock()
	return err
}

func (c *wsConn) Close() error {
	c.stopPing()
	return c.Conn.Close()
}

func (c *wsConn) pingLoop() {
	c.runPingLoop(wsPingInterval, wsPingIdleThreshold)
}

func (c *wsConn) runPingLoop(interval, idleThreshold time.Duration) {
	if c.pingDone != nil {
		defer close(c.pingDone)
	}
	if interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	pingSent := false
	for {
		select {
		case <-c.closed:
			return
		case <-ticker.C:
			latest := max(c.lastActive.Load(), c.lastCtrlPong.Load())
			if pingSent && time.Since(time.Unix(0, latest)) >= 2*interval {
				c.wmu.Lock()
				cw := c.closedWrite
				c.wmu.Unlock()
				if !cw {
					_ = c.Close()
				}
				return
			}
			if time.Since(time.Unix(0, latest)) < idleThreshold {
				pingSent = false
				continue
			}
			c.wmu.Lock()
			if c.closedWrite {
				c.wmu.Unlock()
				return
			}
			err := c.writeControlFrame(0x09, nil)
			c.wmu.Unlock()
			if err != nil {
				return
			}
			pingSent = true
		}
	}
}

func (c *wsConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	if len(c.readLeft) > 0 {
		n := copy(p, c.readLeft)
		c.readLeft = c.readLeft[n:]
		if len(c.readLeft) == 0 {
			c.readLeft = nil
		}
		now := time.Now().UnixNano()
		c.lastActive.Store(now)
		c.lastCtrlPong.Store(now)
		return n, nil
	}

	maxFrame := c.maxLen
	if maxFrame <= 0 {
		maxFrame = defaultWSMaxFrameLen
	}

	for {
		if c.frameRemain > 0 {
			toRead := len(p)
			if int64(toRead) > c.frameRemain {
				toRead = int(c.frameRemain)
			}
			n, err := c.r.Read(p[:toRead])
			if n > 0 {
				if c.frameMasked {
					mask := c.frameMask
					pos := c.frameMaskPos
					for i := 0; i < n; i++ {
						p[i] ^= mask[(pos+i)&3]
					}
					c.frameMaskPos = (pos + n) & 3
				}
				c.frameRemain -= int64(n)
				now := time.Now().UnixNano()
				c.lastActive.Store(now)
				c.lastCtrlPong.Store(now)
				return n, nil
			}
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					c.stopPing()
				}
				return 0, err
			}
			continue
		}

		if _, err := io.ReadFull(c.r, c.hdrBuf[:2]); err != nil {
			if errors.Is(err, net.ErrClosed) {
				c.stopPing()
			}
			return 0, err
		}

		opcode := c.hdrBuf[0] & 0x0F
		masked := (c.hdrBuf[1] & 0x80) != 0
		lenCode := int(c.hdrBuf[1] & 0x7F)

		var payloadLen int64
		switch lenCode {
		case 126:
			if _, err := io.ReadFull(c.r, c.hdrBuf[:2]); err != nil {
				return 0, err
			}
			payloadLen = int64(binary.BigEndian.Uint16(c.hdrBuf[:2]))
		case 127:
			if _, err := io.ReadFull(c.r, c.hdrBuf[:8]); err != nil {
				return 0, err
			}
			u64 := binary.BigEndian.Uint64(c.hdrBuf[:8])
			if u64 > (1<<63-1) || u64 > uint64(maxFrame) {
				return 0, errWSFrameLarge
			}
			payloadLen = int64(u64)
		default:
			payloadLen = int64(lenCode)
		}

		if payloadLen < 0 || payloadLen > int64(maxFrame) {
			return 0, errWSFrameLarge
		}
		if opcode >= 0x08 && payloadLen > 125 {
			return 0, errWSControlFrameLarge
		}

		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(c.r, maskKey[:]); err != nil {
				return 0, err
			}
		}

		if opcode >= 0x08 {
			ctrlPayload := c.ctrlBuf[:payloadLen]
			if payloadLen > 0 {
				if _, err := io.ReadFull(c.r, ctrlPayload); err != nil {
					return 0, err
				}
				if masked {
					for i := range ctrlPayload {
						ctrlPayload[i] ^= maskKey[i&3]
					}
				}
			}

			now := time.Now().UnixNano()
			switch opcode {
			case 0x08: // 关闭帧 (Close) -> 尽力回显 Close 后返回 EOF
				c.lastActive.Store(now)
				c.lastCtrlPong.Store(now)
				c.wmu.Lock()
				if !c.closedWrite {
					c.closedWrite = true
					var echo []byte
					if len(ctrlPayload) >= 2 {
						echo = ctrlPayload[:2]
					}
					_ = c.writeControlFrame(0x08, echo)
				}
				c.wmu.Unlock()
				return 0, io.EOF

			case 0x09: // 客户端主动心跳 Ping -> 更新载荷与控制面活跃时间并响应 Pong (0x0A)
				c.lastActive.Store(now)
				c.lastCtrlPong.Store(now)
				c.wmu.Lock()
				if !c.closedWrite {
					_ = c.writeControlFrame(0x0A, ctrlPayload)
				}
				c.wmu.Unlock()
				continue

			case 0x0A: // 心跳 Pong -> 仅更新控制面存活时间，不覆盖载荷 lastActive 以保留 IdleTimeout 回收
				c.lastCtrlPong.Store(now)
				continue

			default:
				continue
			}
		}

		switch opcode {
		case 0x00, 0x01, 0x02: // 分片延续帧 / 文本帧 / 二进制帧
			if payloadLen == 0 {
				c.lastCtrlPong.Store(time.Now().UnixNano())
				continue
			}
			c.frameRemain = payloadLen
			c.frameMasked = masked
			c.frameMask = maskKey
			c.frameMaskPos = 0

		default:
			if payloadLen > 0 {
				if _, err := io.CopyN(io.Discard, c.r, payloadLen); err != nil {
					return 0, err
				}
			}
			continue
		}
	}
}

// Write 将帧头与负载拼合后执行单次底层 Write，减少 50% 系统调用与外层 TLS Record 切片开销
func (c *wsConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closedWrite {
		return 0, errClosedWS
	}

	bp := wsWritePool.Get().(*[]byte)
	defer wsWritePool.Put(bp)
	frameBuf := *bp

	maxChunk := c.maxLen
	if maxChunk <= 0 || maxChunk > 65535 {
		maxChunk = 65535
	}

	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxChunk {
			chunk = p[:maxChunk]
		}
		p = p[len(chunk):]

		n := len(chunk)
		var hlen int
		frameBuf[0] = 0x82 // FIN + Binary Frame (0x02)
		if n < 126 {
			frameBuf[1] = byte(n)
			hlen = 2
		} else {
			frameBuf[1] = 126
			binary.BigEndian.PutUint16(frameBuf[2:4], uint16(n))
			hlen = 4
		}

		copy(frameBuf[hlen:], chunk)
		if _, err := c.Conn.Write(frameBuf[:hlen+n]); err != nil {
			if errors.Is(err, net.ErrClosed) {
				c.stopPing()
			}
			return written, err
		}
		written += n
		now := time.Now().UnixNano()
		c.lastActive.Store(now)
		c.lastCtrlPong.Store(now)
	}
	return written, nil
}

// CloseWrite 发送标准 RFC 6455 Close 帧并半关闭写端，避免客户端报 close 1006 unexpected EOF
func (c *wsConn) CloseWrite() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closedWrite {
		return nil
	}
	c.closedWrite = true
	_ = c.writeControlFrame(0x08, nil)
	closeWrite(c.Conn)
	return nil
}

func (c *wsConn) writeControlFrame(opcode byte, data []byte) error {
	var frame [130]byte
	frame[0] = 0x80 | (opcode & 0x0F)
	frame[1] = byte(len(data) & 0x7F)
	n := copy(frame[2:], data)

	c.dmu.Lock()
	c.inCtrlWrite = true
	gen := c.deadlineGen
	_ = c.Conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	c.dmu.Unlock()

	_, err := c.Conn.Write(frame[:2+n])

	c.dmu.Lock()
	c.inCtrlWrite = false
	if err == nil && c.deadlineGen == gen && (c.writeDeadline.IsZero() || !c.writeDeadline.After(time.Now())) {
		c.writeDeadline = time.Time{}
		_ = c.Conn.SetWriteDeadline(time.Time{})
	} else {
		_ = c.Conn.SetWriteDeadline(c.writeDeadline)
	}
	c.dmu.Unlock()
	return err
}

// UpgradeWebSocket 读取有界 HTTP 请求并执行 WebSocket 协议升级
func UpgradeWebSocket(raw net.Conn, br *bufio.Reader, cfg *WSConfig) (net.Conn, error) {
	req, err := readBoundedHTTPRequest(br, defaultMaxHTTPHeaderBytes)
	if err != nil {
		return nil, fmt.Errorf("read upgrade request: %w", err)
	}
	return UpgradeWebSocketWithRequest(raw, br, req, cfg)
}

// UpgradeWebSocketWithRequest 复用已解析的 *http.Request 完成握手及 ?ed=2048 0-RTT 首包提取
func UpgradeWebSocketWithRequest(raw net.Conn, br *bufio.Reader, req *http.Request, cfg *WSConfig) (net.Conn, error) {
	// 1. 路径校验（严格边界匹配：/ws 仅匹配 /ws 或 /ws/...，不误放行 /ws2）
	if cfg != nil && cfg.Path != "" {
		reqPath := req.URL.Path
		prefix := strings.TrimRight(cfg.Path, "/") + "/"
		if reqPath != cfg.Path && !strings.HasPrefix(reqPath, prefix) {
			_, _ = raw.Write([]byte("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
			return nil, fmt.Errorf("ws path mismatch: got %q, want %q", reqPath, cfg.Path)
		}
	}

	// 1.1 Host 校验（若配置）
	if cfg != nil && cfg.Host != "" {
		reqHost := req.Host
		if h, _, err := net.SplitHostPort(reqHost); err == nil {
			reqHost = h
		}
		if !strings.EqualFold(reqHost, cfg.Host) {
			_, _ = raw.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
			return nil, fmt.Errorf("ws host mismatch: got %q, want %q", req.Host, cfg.Host)
		}
	}

	// 1.2 自定义 Headers 校验（若配置）
	if cfg != nil && len(cfg.Headers) > 0 {
		for k, v := range cfg.Headers {
			if req.Header.Get(k) != v {
				_, _ = raw.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
				return nil, fmt.Errorf("ws header mismatch for %q", k)
			}
		}
	}

	// 2. 协议头升级校验
	if !containsFold(req.Header.Get("Upgrade"), "websocket") {
		_, _ = raw.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		return nil, errInvalidWS
	}

	key := req.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		_, _ = raw.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		return nil, errors.New("missing Sec-WebSocket-Key")
	}

	// 3. 计算 Sec-WebSocket-Accept = Base64(SHA1(Key + GUID))
	h := sha1.New()
	h.Write([]byte(key))
	h.Write(wsGUID)
	accept := base64.StdEncoding.EncodeToString(h.Sum(nil))

	// 4. 解析真实客户端 IP（仅当底层直连对端为回环/私网/链路本地或 Cloudflare 官方回源网段时采信代理头）
	rawRemote := raw.RemoteAddr()
	realIP := extractRealClientIP(rawRemote, req)
	resolvedRemote := rawRemote
	if realIP != nil {
		port := 0
		if ta, ok := rawRemote.(*net.TCPAddr); ok {
			port = ta.Port
		} else if rawRemote != nil {
			if _, ps, err := net.SplitHostPort(rawRemote.String()); err == nil {
				if p, pErr := strconv.Atoi(ps); pErr == nil {
					port = p
				}
			}
		}
		resolvedRemote = &net.TCPAddr{IP: realIP, Port: port}
	}

	// 4.5 支持 Xray / v2rayN / sing-box 的 WebSocket 0-RTT Early Data (?ed=2048)
	// 仅当 Base64 解码结果长度 >= 18B（VLESS >= 26B / Trojan >= 58B）或显式携带 ?ed= 参数时视作 0-RTT 首包，
	// 避免 "chat" / "binary" / "trojan" 等普通短子协议名被误解码为二进制数据注入代理流
	var earlyData []byte
	var echoProtocol string
	if protoHdr := req.Header.Get("Sec-WebSocket-Protocol"); protoHdr != "" {
		hasEDQuery := req.URL != nil && req.URL.Query().Get("ed") != ""
		for _, part := range strings.Split(protoHdr, ",") {
			token := strings.TrimSpace(part)
			if token == "" {
				continue
			}
			var decoded []byte
			if d, err := base64.RawURLEncoding.DecodeString(token); err == nil {
				decoded = d
			} else if d, err := base64.URLEncoding.DecodeString(token); err == nil {
				decoded = d
			} else if d, err := base64.StdEncoding.DecodeString(token); err == nil {
				decoded = d
			} else if d, err := base64.RawStdEncoding.DecodeString(token); err == nil {
				decoded = d
			}
			if len(decoded) >= 18 || (hasEDQuery && len(decoded) > 0) {
				earlyData = decoded
				echoProtocol = token
				break
			}
		}
	}

	// 5. 响应 101 Switching Protocols
	var resp string
	if echoProtocol != "" {
		resp = fmt.Sprintf("HTTP/1.1 101 Switching Protocols\r\n"+
			"Upgrade: websocket\r\n"+
			"Connection: Upgrade\r\n"+
			"Sec-WebSocket-Accept: %s\r\n"+
			"Sec-WebSocket-Protocol: %s\r\n\r\n", accept, echoProtocol)
	} else {
		resp = fmt.Sprintf("HTTP/1.1 101 Switching Protocols\r\n"+
			"Upgrade: websocket\r\n"+
			"Connection: Upgrade\r\n"+
			"Sec-WebSocket-Accept: %s\r\n\r\n", accept)
	}

	if _, err := raw.Write([]byte(resp)); err != nil {
		return nil, err
	}

	maxLen := defaultWSMaxFrameLen
	if cfg != nil && cfg.MaxFrameLen > 0 {
		maxLen = cfg.MaxFrameLen
	}

	wc := &wsConn{
		Conn:       raw,
		r:          br,
		remoteAddr: resolvedRemote,
		readLeft:   earlyData,
		maxLen:     maxLen,
		closed:     make(chan struct{}),
		pingDone:   make(chan struct{}),
	}
	now := time.Now().UnixNano()
	wc.lastActive.Store(now)
	wc.lastCtrlPong.Store(now)
	go wc.pingLoop()
	return wc, nil
}

func wsAddrToNetIP(rawAddr net.Addr) (netip.Addr, bool) {
	if rawAddr == nil {
		return netip.Addr{}, false
	}
	switch a := rawAddr.(type) {
	case *net.TCPAddr:
		if addr, ok := netip.AddrFromSlice(a.IP); ok {
			return addr.Unmap(), true
		}
	case *net.UDPAddr:
		if addr, ok := netip.AddrFromSlice(a.IP); ok {
			return addr.Unmap(), true
		}
	case *net.IPAddr:
		if addr, ok := netip.AddrFromSlice(a.IP); ok {
			return addr.Unmap(), true
		}
	}
	s := strings.TrimSpace(rawAddr.String())
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	if idx := strings.IndexByte(s, '%'); idx >= 0 {
		s = s[:idx]
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap(), true
	}
	return netip.Addr{}, false
}

func isLocalTrustedProxyIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

func parsePublicClientIP(s string) net.IP {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return nil
	}
	addr = addr.Unmap()
	if !addr.IsValid() ||
		addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() ||
		isCloudflareIP(addr) {
		return nil
	}
	return net.IP(addr.AsSlice())
}

func extractXFFRightToLeft(values []string) net.IP {
	for vi := len(values) - 1; vi >= 0; vi-- {
		parts := strings.Split(values[vi], ",")
		for i := len(parts) - 1; i >= 0; i-- {
			clean := strings.TrimSpace(parts[i])
			if clean == "" {
				continue
			}
			addr, err := netip.ParseAddr(clean)
			if err != nil {
				return nil
			}
			addr = addr.Unmap()
			if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsInterfaceLocalMulticast() {
				return nil
			}
			if isLocalTrustedProxyIP(addr) || isCloudflareIP(addr) {
				continue
			}
			return net.IP(addr.AsSlice())
		}
	}
	return nil
}

// extractRealClientIP 提取可信反向代理或 Cloudflare CDN 回源头中的真实访客 IP：
//   - 仅当直连对端属于 Cloudflare 官方回源网段时信任 CF-Connecting-IP（绝不从本地/私网 Nginx 采信客户端可伪造的 CF-Connecting-IP）；
//   - 对于本地/私网反向代理，优先检查 X-Real-IP，其次从右向左解析 X-Forwarded-For 并跳过可信代理/Cloudflare/私网跳；
//   - 所有解析结果均严格拒绝回环、私网、未指定、组播及 Cloudflare IP，防止伪造白名单绕过。
func extractRealClientIP(rawAddr net.Addr, req *http.Request) net.IP {
	if req == nil {
		return nil
	}
	rawIP, ok := wsAddrToNetIP(rawAddr)
	if !ok || !rawIP.IsValid() {
		return nil
	}
	if isCloudflareIP(rawIP) {
		if cfHdr := strings.TrimSpace(req.Header.Get("CF-Connecting-IP")); cfHdr != "" {
			return parsePublicClientIP(cfHdr)
		}
		return extractXFFRightToLeft(req.Header.Values("X-Forwarded-For"))
	}
	if isLocalTrustedProxyIP(rawIP) {
		if ip := parsePublicClientIP(req.Header.Get("X-Real-IP")); ip != nil {
			return ip
		}
		return extractXFFRightToLeft(req.Header.Values("X-Forwarded-For"))
	}
	return nil
}

// acquireWSRealIP 对经由 Cloudflare/Nginx WebSocket 反代还原出的真实公网客户端 IP 实施 Guard 黑名单封禁与单 IP 并发限额校验。
// 不重复占用全局 g.sem（外层 Server.Serve 已为底层 TCP 连接持有 1 个全局名额）。
func acquireWSRealIP(g *Guard, c net.Conn) (release func(), ok bool) {
	if g == nil || c == nil {
		return nil, true
	}
	wc, isWS := c.(*wsConn)
	if !isWS || wc == nil || wc.remoteAddr == nil {
		return nil, true
	}
	realIP := addrOf(wc)
	if !realIP.IsValid() {
		return nil, true
	}
	realIP = realIP.Unmap()
	rawIP := addrOf(wc.Conn)
	if rawIP.IsValid() {
		rawIP = rawIP.Unmap()
	}
	if realIP == rawIP || isTrustedProxyPeer(realIP) {
		return nil, true
	}

	g.mu.Lock()
	now := time.Now()
	until, isTrusted := g.trusted[realIP]
	isTrusted = isTrusted && now.Before(until)
	if !isTrusted {
		if f := g.fails[realIP]; f != nil && now.Before(f.until) {
			g.mu.Unlock()
			stats.Banned.Add(1)
			return nil, false
		}
	}
	maxPerIP := g.lim.MaxConnsPerIP
	if isTrusted && maxPerIP < 2048 {
		maxPerIP = 2048
	}
	if g.conns[realIP] >= maxPerIP {
		g.mu.Unlock()
		stats.Rejected.Add(1)
		return nil, false
	}
	g.conns[realIP]++
	g.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			if g.conns[realIP]--; g.conns[realIP] <= 0 {
				delete(g.conns, realIP)
			}
			g.mu.Unlock()
		})
	}, true
}
