package main

import (
	"context"
	"crypto/subtle"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type httpHandler struct {
	users map[string]string
	out   *Outbound
	guard *Guard
	lim   Limits
}

func (h *httpHandler) authOK(r *http.Request) bool {
	if len(h.users) == 0 {
		return true
	}
	u, p, ok := parseProxyBasic(r.Header.Get("Proxy-Authorization"))
	if !ok {
		return false
	}
	pw, found := h.users[u]
	return found && subtle.ConstantTimeCompare([]byte(pw), []byte(p)) == 1
}

func parseProxyBasic(v string) (string, string, bool) {
	req := &http.Request{Header: http.Header{"Authorization": {v}}}
	return req.BasicAuth()
}

func (h *httpHandler) handle(ctx context.Context, c net.Conn) {
	ip := addrOf(c)
	hsTimeout := h.lim.HandshakeTimeout.Duration
	if hsTimeout <= 0 {
		hsTimeout = 10 * time.Second
	}
	_ = c.SetDeadline(time.Now().Add(hsTimeout))
	br := acquireReader(c)
	defer releaseReader(br)

	req, err := readBoundedHTTPRequest(br, defaultMaxHTTPHeaderBytes)
	if err != nil {
		return
	}
	if !h.authOK(req) {
		_, _ = c.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		if h.guard != nil && strings.TrimSpace(req.Header.Get("Proxy-Authorization")) != "" {
			h.guard.Fail(ip)
		}
		return
	}
	if len(h.users) > 0 && h.guard != nil {
		h.guard.AuthSuccess(ip)
	}

	var host string
	var port int
	if req.Method == http.MethodConnect {
		hs, ps, err := net.SplitHostPort(req.Host)
		if err != nil {
			httpErr(c, 400)
			return
		}
		host = hs
		port, _ = strconv.Atoi(ps)
	} else {
		if req.URL.Host == "" {
			httpErr(c, 400)
			return
		}
		host = req.URL.Hostname()
		port = 80
		if p := req.URL.Port(); p != "" {
			port, _ = strconv.Atoi(p)
		} else if req.URL.Scheme == "https" {
			port = 443
		}
	}
	if port <= 0 || port > 65535 {
		httpErr(c, 400)
		return
	}

	dctx, cancel := context.WithTimeout(ctx, hsTimeout)
	up, err := h.out.Dial(dctx, host, port)
	cancel()
	if err != nil {
		httpErr(c, 502)
		return
	}

	if req.Method == http.MethodConnect {
		_ = c.SetWriteDeadline(time.Now().Add(hsTimeout))
		if _, err := c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			_ = up.Close()
			return
		}
		_ = c.SetDeadline(time.Time{})
		relay(&bufConn{Conn: c, r: br}, up, h.lim.IdleTimeout.Duration)
		return
	}

	// 普通 HTTP 转发：剥离所有 Proxy-* 头，以有界截止时间写入上游后半关闭写端，仅单向转发响应 up -> c（杜绝后续管线化请求泄露 Proxy-Authorization）
	for k := range req.Header {
		if len(k) >= 6 && strings.EqualFold(k[:6], "proxy-") {
			req.Header.Del(k)
		}
	}
	req.Header.Set("Connection", "close")
	req.RequestURI = ""

	deadline := time.Now().Add(hsTimeout)
	_ = c.SetDeadline(deadline)
	_ = up.SetDeadline(deadline)
	if err := req.Write(up); err != nil {
		_ = up.Close()
		return
	}
	_ = c.SetDeadline(time.Time{})
	_ = up.SetDeadline(time.Time{})

	closeWrite(up)
	relayHTTPResponse(c, up, h.lim.IdleTimeout.Duration)
}

func relayHTTPResponse(dst, src net.Conn, idle time.Duration) {
	defer src.Close()
	bp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bp)
	buf := *bp

	for {
		if idle > 0 {
			_ = src.SetReadDeadline(time.Now().Add(idle))
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			if idle > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(idle))
			}
			nw, werr := dst.Write(buf[:n])
			if nw > 0 {
				stats.BytesDown.Add(int64(nw))
			}
			if werr != nil || nw != n {
				return
			}
		}
		if rerr != nil {
			return
		}
	}
}

func httpErr(c net.Conn, code int) {
	_, _ = c.Write([]byte("HTTP/1.1 " + strconv.Itoa(code) + " " + http.StatusText(code) + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
}
