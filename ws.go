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

	// Cloudflare 官方回源 IPv4 / IPv6 网段列表，仅对可信回源节点信任真实访客 IP 头
	wsCloudflarePrefixes = func() []netip.Prefix {
		cidrs := []string{
			"173.245.48.0/20",
			"103.21.244.0/22",
			"103.22.200.0/22",
			"103.31.4.0/22",
			"141.101.64.0/18",
			"108.162.192.0/18",
			"190.93.240.0/20",
			"188.114.96.0/20",
			"197.234.240.0/22",
			"198.41.128.0/17",
			"162.158.0.0/15",
			"104.16.0.0/13",
			"104.24.0.0/14",
			"172.64.0.0/13",
			"131.0.72.0/22",
			"2400:cb00::/32",
			"2606:4700::/32",
			"2803:f800::/32",
			"2405:b500::/32",
			"2405:8100::/32",
			"2a06:98c0::/29",
			"2c0f:f248::/32",
		}
		out := make([]netip.Prefix, 0, len(cidrs))
		for _, s := range cidrs {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}()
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

	// 最近活跃时间戳与服务端 Ping 保活协程控制
	lastActive atomic.Int64
	closeOnce  sync.Once
	closed     chan struct{}
	pingDone   chan struct{}
}

func (c *wsConn) RemoteAddr() net.Addr {
	if c.remoteAddr != nil {
		return c.remoteAddr
	}
	return c.Conn.RemoteAddr()
}

// LastActiveNano 返回最近一次收发数据或心跳的 UnixNano 时间戳，供 relay 双向空闲检测读取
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
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-c.closed:
			return
		case <-ticker.C:
			if time.Since(time.Unix(0, c.lastActive.Load())) < idleThreshold {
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
		c.lastActive.Store(time.Now().UnixNano())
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
				c.lastActive.Store(time.Now().UnixNano())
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

			case 0x09: // 心跳 Ping -> 更新活跃时间并响应 Pong (0x0A)
				c.lastActive.Store(now)
				c.wmu.Lock()
				if !c.closedWrite {
					_ = c.writeControlFrame(0x0A, ctrlPayload)
				}
				c.wmu.Unlock()
				continue

			case 0x0A: // 心跳 Pong -> 更新活跃时间
				c.lastActive.Store(now)
				continue

			default:
				c.lastActive.Store(now)
				continue
			}
		}

		switch opcode {
		case 0x00, 0x01, 0x02: // 分片延续帧 / 文本帧 / 二进制帧
			if payloadLen == 0 {
				c.lastActive.Store(time.Now().UnixNano())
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
		c.lastActive.Store(time.Now().UnixNano())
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

// UpgradeWebSocket 读取 HTTP 请求并执行 WebSocket 协议升级
func UpgradeWebSocket(raw net.Conn, br *bufio.Reader, cfg *WSConfig) (net.Conn, error) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return nil, fmt.Errorf("read upgrade request: %w", err)
	}
	return UpgradeWebSocketWithRequest(raw, br, req, cfg)
}

// UpgradeWebSocketWithRequest 复用已解析的 *http.Request 完成握手及 ?ed=2048 0-RTT 首包提取
func UpgradeWebSocketWithRequest(raw net.Conn, br *bufio.Reader, req *http.Request, cfg *WSConfig) (net.Conn, error) {
	// 1. 路径校验
	if cfg != nil && cfg.Path != "" {
		reqPath := req.URL.Path
		if !strings.HasPrefix(reqPath, cfg.Path) {
			_, _ = raw.Write([]byte("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
			return nil, fmt.Errorf("ws path mismatch: got %q, want prefix %q", reqPath, cfg.Path)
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
	wc.lastActive.Store(time.Now().UnixNano())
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

func wsIsTrustedProxyPeer(rawAddr net.Addr) bool {
	peerIP, ok := wsAddrToNetIP(rawAddr)
	if !ok || !peerIP.IsValid() {
		return false
	}
	if peerIP.IsLoopback() || peerIP.IsPrivate() || peerIP.IsLinkLocalUnicast() || peerIP.IsLinkLocalMulticast() {
		return true
	}
	for _, pfx := range wsCloudflarePrefixes {
		if pfx.Contains(peerIP) {
			return true
		}
	}
	return false
}

// extractRealClientIP 提取可信反向代理或 Cloudflare CDN 回源头中的真实访客 IP，拒绝公网直连伪造请求头
func extractRealClientIP(rawAddr net.Addr, req *http.Request) net.IP {
	if req == nil || !wsIsTrustedProxyPeer(rawAddr) {
		return nil
	}
	if cfIP := req.Header.Get("CF-Connecting-IP"); cfIP != "" {
		if ip := net.ParseIP(strings.TrimSpace(cfIP)); ip != nil {
			return ip
		}
	}
	if xri := req.Header.Get("X-Real-IP"); xri != "" {
		if ip := net.ParseIP(strings.TrimSpace(xri)); ip != nil {
			return ip
		}
	}
	if xff := req.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		for _, part := range parts {
			clean := strings.TrimSpace(part)
			if ip := net.ParseIP(clean); ip != nil {
				if nip, err := netip.ParseAddr(ip.String()); err == nil {
					nip = nip.Unmap()
					if !nip.IsPrivate() && !nip.IsLoopback() {
						return ip
					}
				}
			}
		}
	}
	return nil
}
