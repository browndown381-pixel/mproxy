package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// AnyTLS v1 / v2 Multiplexing Frame Commands (compatible with anytls-go, sing-box 1.12+, Mihomo, v2rayN, Shadowrocket, NekoBox)
const (
	cmdWaste               byte = 0  // Padding / waste bytes (discarded by receiver)
	cmdSYN                 byte = 1  // Open logical stream
	cmdPSH                 byte = 2  // Stream data push
	cmdFIN                 byte = 3  // Stream EOF / half-close
	cmdSettings            byte = 4  // Client session settings (e.g. v=2\nclient=...\npadding-md5=...)
	cmdAlert               byte = 5  // Fatal alert / close session
	cmdUpdatePaddingScheme byte = 6  // Server pushes custom padding scheme lines
	cmdSYNACK              byte = 7  // v2 stream open acknowledgement (empty = ok, non-empty = error message)
	cmdHeartRequest        byte = 8  // Keepalive ping
	cmdHeartResponse       byte = 9  // Keepalive pong
	cmdServerSettings      byte = 10 // v2 server settings acknowledgement (e.g. "v=2")

	anytlsFrameHeaderLen        = 7
	anytlsMaxPayloadLen         = 65535
	anytlsMaxWriteChunk         = 16384 - anytlsFrameHeaderLen
	anytlsWriteBufSize          = anytlsMaxPayloadLen + 16
	anytlsMaxStreamsPerSess     = 2048
	anytlsMaxStreamReadBuf      = 1024 * 1024
	anytlsMaxStreamStallWait    = 5 * time.Second
	anytlsPostRemoteFINMaxBytes = 64 * 1024
	anytlsPostRemoteFINMaxGrace = 2 * time.Second
	anytlsTrustRefreshInterval  = 10 * time.Minute
	anytlsFallbackMaxIdle       = 30 * time.Second
	anytlsEarlyShapingFrames    = 6
	anytlsEarlyShapingThresh    = 900

	uotMagicV2     = "sp.v2.udp-over-tcp.arpa"
	uotMagicV1     = "sp.v1.udp-over-tcp.arpa"
	uotMagicLegacy = "sp.udp-over-tcp.arpa"
)

var anytlsWriteBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, anytlsWriteBufSize)
		return &b
	},
}

// extractAnyTLSExtraPassword reads lc.AnyTLS.Password via reflect if AnyTLSConfig is present on ListenerConfig.
func extractAnyTLSExtraPassword(lc ListenerConfig) string {
	v := reflect.ValueOf(lc).FieldByName("AnyTLS")
	if !v.IsValid() || v.Kind() != reflect.Pointer || v.IsNil() {
		return ""
	}
	elem := v.Elem()
	if elem.Kind() != reflect.Struct {
		return ""
	}
	pwField := elem.FieldByName("Password")
	if pwField.IsValid() && pwField.Kind() == reflect.String {
		return pwField.String()
	}
	return ""
}

// extractAnyTLSPaddingScheme reads lc.AnyTLS.PaddingScheme via reflect if AnyTLSConfig is present on ListenerConfig.
func extractAnyTLSPaddingScheme(lc ListenerConfig) []string {
	v := reflect.ValueOf(lc).FieldByName("AnyTLS")
	if !v.IsValid() || v.Kind() != reflect.Pointer || v.IsNil() {
		return nil
	}
	elem := v.Elem()
	if elem.Kind() != reflect.Struct {
		return nil
	}
	psField := elem.FieldByName("PaddingScheme")
	if !psField.IsValid() || psField.Kind() != reflect.Slice || psField.Type().Elem().Kind() != reflect.String {
		return nil
	}
	if psField.Len() == 0 {
		return nil
	}
	out := make([]string, 0, psField.Len())
	for i := 0; i < psField.Len(); i++ {
		if line := strings.TrimSpace(psField.Index(i).String()); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// extractAnyTLSPrimaryPassword returns the primary AnyTLS password configured on lc for subscription export.
func extractAnyTLSPrimaryPassword(lc ListenerConfig) string {
	if lc.Password != "" {
		return lc.Password
	}
	if extra := extractAnyTLSExtraPassword(lc); extra != "" {
		return extra
	}
	for _, p := range lc.Passwords {
		if p != "" {
			return p
		}
	}
	if len(lc.Users) > 0 {
		keys := make([]string, 0, len(lc.Users))
		for k := range lc.Users {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if pw := lc.Users[k]; pw != "" {
				return pw
			}
		}
	}
	return ""
}

type anytlsHandler struct {
	hashes        [][32]byte
	paddingRaw    []byte
	paddingMD5    string
	fallback      string
	proxyProtocol bool
	allowUDP      bool
	out           *Outbound
	guard         *Guard
	lim           Limits
	udpMgr        *UDPManager
}

func newAnyTLSHandler(lc ListenerConfig, out *Outbound, g *Guard, lim Limits, udpMgr *UDPManager) (*anytlsHandler, error) {
	seen := make(map[[32]byte]struct{})
	var hashes [][32]byte
	addPW := func(pw string) {
		if pw == "" {
			return
		}
		sum := sha256.Sum256([]byte(pw))
		if _, exists := seen[sum]; !exists {
			seen[sum] = struct{}{}
			hashes = append(hashes, sum)
		}
	}

	addPW(lc.Password)
	addPW(extractAnyTLSExtraPassword(lc))
	for _, pw := range lc.Passwords {
		addPW(pw)
	}
	if len(lc.Users) > 0 {
		keys := make([]string, 0, len(lc.Users))
		for k := range lc.Users {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			addPW(lc.Users[k])
		}
	}
	if len(hashes) == 0 {
		return nil, errors.New("anytls requires at least one non-empty password")
	}

	var paddingRaw []byte
	var paddingMD5 string
	if scheme := extractAnyTLSPaddingScheme(lc); len(scheme) > 0 {
		joined := strings.Join(scheme, "\n")
		paddingRaw = []byte(joined)
		sum := md5.Sum(paddingRaw)
		paddingMD5 = hex.EncodeToString(sum[:])
	}

	return &anytlsHandler{
		hashes:        hashes,
		paddingRaw:    paddingRaw,
		paddingMD5:    paddingMD5,
		fallback:      lc.Fallback,
		proxyProtocol: lc.FallbackProxyProtocol,
		allowUDP:      lc.IsUDP(),
		out:           out,
		guard:         g,
		lim:           lim,
		udpMgr:        udpMgr,
	}, nil
}

func isAnyTLSHTTPProbe(peek4 []byte) bool {
	if len(peek4) < 4 {
		return false
	}
	return isHTTPMethodPrefix(peek4) || string(peek4[:4]) == "PRI "
}

func (h *anytlsHandler) hasHashPrefix4(p4 []byte) bool {
	if len(p4) < 4 {
		return false
	}
	for i := range h.hashes {
		if bytes.Equal(h.hashes[i][:4], p4[:4]) {
			return true
		}
	}
	return false
}

func (h *anytlsHandler) handle(ctx context.Context, c net.Conn) {
	ip := addrOf(c)
	hsTimeout := h.lim.HandshakeTimeout.Duration
	if hsTimeout <= 0 {
		hsTimeout = 10 * time.Second
	}
	idleTimeout := h.lim.IdleTimeout.Duration
	if idleTimeout <= 0 {
		idleTimeout = 5 * time.Minute
	}

	_ = c.SetDeadline(time.Now().Add(hsTimeout))
	br := acquireReader(c)
	defer releaseReader(br)

	// 1. Quiet return on empty pre-connect EOF / timeout without Guard.Fail
	if _, err := br.Peek(1); err != nil {
		return
	}

	// 2. HTTP/1.1 & HTTP/2 browser probe detection -> clean fallback without Guard.Fail
	if peek4, err := br.Peek(4); err == nil && isAnyTLSHTTPProbe(peek4) && !h.hasHashPrefix4(peek4) {
		h.doFallback(ctx, c, br, hsTimeout, idleTimeout)
		return
	}

	// 3. Peek 32-byte SHA-256(password) authentication token
	authPeek, err := br.Peek(32)
	if err != nil {
		if h.fallback != "" && br.Buffered() > 0 {
			h.doFallback(ctx, c, br, hsTimeout, idleTimeout)
		}
		return
	}

	matched := 0
	for i := range h.hashes {
		matched |= subtle.ConstantTimeCompare(h.hashes[i][:], authPeek)
	}
	if matched != 1 {
		if h.guard != nil {
			h.guard.Fail(ip)
		}
		if h.fallback != "" {
			h.doFallback(ctx, c, br, hsTimeout, idleTimeout)
			return
		}
		drainTimeout := min(idleTimeout, 2*time.Second)
		if drainTimeout <= 0 {
			drainTimeout = 2 * time.Second
		}
		_ = c.SetReadDeadline(time.Now().Add(drainTimeout))
		_, _ = io.CopyN(io.Discard, br, 16*1024)
		return
	}

	_, _ = br.Discard(32)
	if h.guard != nil {
		h.guard.AuthSuccess(ip)
	}

	// 4. Read initial padding0 length (uint16 BE) and discard padding0 bytes
	var pad0LenBuf [2]byte
	if _, err := io.ReadFull(br, pad0LenBuf[:]); err != nil {
		return
	}
	pad0Len := binary.BigEndian.Uint16(pad0LenBuf[:])
	if pad0Len > 0 {
		if _, err := io.CopyN(io.Discard, br, int64(pad0Len)); err != nil {
			return
		}
	}

	_ = c.SetDeadline(time.Time{})
	enableTCPNoDelay(c)

	sess := newAnyTLSSession(ctx, h, c, hsTimeout, idleTimeout)
	sess.serve(br)
}

func (h *anytlsHandler) doFallback(ctx context.Context, c net.Conn, br *bufio.Reader, hsTimeout, idleTimeout time.Duration) {
	if h.fallback == "" {
		return
	}
	dialTimeout := 3 * time.Second
	if hsTimeout > 0 && hsTimeout < dialTimeout {
		dialTimeout = hsTimeout
	}
	d := net.Dialer{Timeout: dialTimeout}
	fb, err := d.DialContext(ctx, "tcp", h.fallback)
	if err != nil {
		return
	}
	if h.proxyProtocol {
		_ = fb.SetWriteDeadline(time.Now().Add(dialTimeout))
		hdr := buildProxyProtocolV1Header(c.RemoteAddr(), c.LocalAddr())
		if _, wErr := fb.Write(hdr); wErr != nil {
			_ = fb.Close()
			return
		}
		_ = fb.SetWriteDeadline(time.Time{})
	}
	fbIdle := anytlsFallbackMaxIdle
	if idleTimeout > 0 && idleTimeout < fbIdle {
		fbIdle = idleTimeout
	}
	_ = c.SetDeadline(time.Time{})
	relay(&bufConn{Conn: c, r: br}, fb, fbIdle)
}

type anytlsSession struct {
	h           *anytlsHandler
	conn        net.Conn
	clientIP    netip.Addr
	seq         uint64
	hsTimeout   time.Duration
	idleTimeout time.Duration

	ctx              context.Context
	cancel           context.CancelFunc
	done             chan struct{}
	closeOnce        sync.Once
	closed           atomic.Bool
	lastActive       atomic.Int64
	lastTrustRefresh atomic.Int64
	seenSettings     atomic.Bool
	peerVersion      atomic.Int32
	earlyDataOut     atomic.Int32
	pongPending      atomic.Bool

	writeMu sync.Mutex

	streamsMu     sync.RWMutex
	streams       map[uint32]*anytlsStream
	activeStreams atomic.Int32
	streamSem     chan struct{}
	streamWg      sync.WaitGroup
}

func newAnyTLSSession(parentCtx context.Context, h *anytlsHandler, conn net.Conn, hsTimeout, idleTimeout time.Duration) *anytlsSession {
	ctx, cancel := context.WithCancel(parentCtx)
	s := &anytlsSession{
		h:           h,
		conn:        conn,
		clientIP:    addrOf(conn),
		seq:         udpSeq.Add(1),
		hsTimeout:   hsTimeout,
		idleTimeout: idleTimeout,
		ctx:         ctx,
		cancel:      cancel,
		done:        make(chan struct{}),
		streams:     make(map[uint32]*anytlsStream),
		streamSem:   make(chan struct{}, anytlsMaxStreamsPerSess),
	}
	s.peerVersion.Store(1)
	now := time.Now().UnixNano()
	s.lastActive.Store(now)
	s.lastTrustRefresh.Store(now)
	return s
}

func (s *anytlsSession) touch() {
	s.lastActive.Store(time.Now().UnixNano())
}

func (s *anytlsSession) isClosed() bool {
	return s.closed.Load()
}

func (s *anytlsSession) shutdown() {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.cancel()
		close(s.done)
		_ = s.conn.Close()

		s.streamsMu.Lock()
		all := make([]*anytlsStream, 0, len(s.streams))
		for id, st := range s.streams {
			all = append(all, st)
			delete(s.streams, id)
		}
		s.streamsMu.Unlock()

		for _, st := range all {
			st.abortFromSession()
		}

		if s.h.udpMgr != nil {
			s.h.udpMgr.RemoveByPrefix(fmt.Sprintf("anytls:%d:", s.seq))
		}
	})
}

func (s *anytlsSession) serve(br *bufio.Reader) {
	defer func() {
		s.shutdown()
		s.streamWg.Wait()
	}()

	readPoll := s.idleTimeout
	if readPoll > 15*time.Second {
		readPoll = 15 * time.Second
	}
	if readPoll <= 0 {
		readPoll = 30 * time.Second
	}

	var hdr [anytlsFrameHeaderLen]byte
	for {
		if s.isClosed() || s.ctx.Err() != nil {
			return
		}

		_ = s.conn.SetReadDeadline(time.Now().Add(readPoll))
		nHdr, err := io.ReadFull(br, hdr[:])
		if err != nil {
			if nHdr == 0 {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					if s.idleTimeout <= 0 || time.Since(time.Unix(0, s.lastActive.Load())) < s.idleTimeout {
						continue
					}
				}
			}
			return
		}

		s.touch()
		cmd := hdr[0]
		streamID := binary.BigEndian.Uint32(hdr[1:5])
		dataLen := int(binary.BigEndian.Uint16(hdr[5:7]))

		if dataLen > 0 {
			_ = s.conn.SetReadDeadline(time.Now().Add(s.idleTimeout))
		}

		switch cmd {
		case cmdWaste:
			if dataLen > 0 {
				if _, err := io.CopyN(io.Discard, br, int64(dataLen)); err != nil {
					return
				}
			}

		case cmdSYN:
			// Protocol invariant: client MUST send cmdSettings before opening any cmdSYN stream
			if !s.seenSettings.Load() {
				return
			}
			if dataLen > 0 {
				if _, err := io.CopyN(io.Discard, br, int64(dataLen)); err != nil {
					return
				}
			}
			s.openStream(streamID)

		case cmdPSH:
			if dataLen == 0 {
				continue
			}
			st := s.getStream(streamID)
			if st == nil {
				// Stream already closed: discard payload cleanly without tearing down multiplexed session
				if _, err := io.CopyN(io.Discard, br, int64(dataLen)); err != nil {
					return
				}
				continue
			}
			chunk := make([]byte, dataLen)
			if _, err := io.ReadFull(br, chunk); err != nil {
				return
			}
			if err := st.pushData(chunk); err != nil {
				return
			}

		case cmdFIN:
			if dataLen > 0 {
				if _, err := io.CopyN(io.Discard, br, int64(dataLen)); err != nil {
					return
				}
			}
			if st := s.getStream(streamID); st != nil {
				st.markRemoteFIN()
			}

		case cmdSettings:
			var payload []byte
			if dataLen > 0 {
				payload = make([]byte, dataLen)
				if _, err := io.ReadFull(br, payload); err != nil {
					return
				}
			}
			if err := s.handleClientSettings(payload); err != nil {
				return
			}

		case cmdAlert:
			if dataLen > 0 {
				_, _ = io.CopyN(io.Discard, br, int64(dataLen))
			}
			return

		case cmdUpdatePaddingScheme, cmdSYNACK, cmdServerSettings:
			if dataLen > 0 {
				if _, err := io.CopyN(io.Discard, br, int64(dataLen)); err != nil {
					return
				}
			}

		case cmdHeartRequest:
			if dataLen > 0 {
				if _, err := io.CopyN(io.Discard, br, int64(dataLen)); err != nil {
					return
				}
			}
			if s.pongPending.CompareAndSwap(false, true) {
				sid := streamID
				s.streamWg.Add(1)
				go func() {
					defer s.streamWg.Done()
					defer s.pongPending.Store(false)
					_ = s.writeControlFrame(cmdHeartResponse, sid, nil)
				}()
			}

		case cmdHeartResponse:
			if dataLen > 0 {
				if _, err := io.CopyN(io.Discard, br, int64(dataLen)); err != nil {
					return
				}
			}
			s.touch()

		default:
			return
		}
	}
}

func (s *anytlsSession) handleClientSettings(payload []byte) error {
	var clientPadMD5 string
	for _, line := range strings.Split(string(payload), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "v":
			if ver, err := strconv.Atoi(v); err == nil && ver > 0 {
				s.peerVersion.Store(int32(ver))
			}
		case "padding-md5":
			clientPadMD5 = v
		}
	}

	firstSettings := !s.seenSettings.Swap(true)
	if firstSettings && s.peerVersion.Load() >= 2 {
		if err := s.writeControlFrame(cmdServerSettings, 0, []byte("v=2")); err != nil {
			return err
		}
	}
	if firstSettings && len(s.h.paddingRaw) > 0 && clientPadMD5 != "" && !strings.EqualFold(clientPadMD5, s.h.paddingMD5) {
		if err := s.writeControlFrame(cmdUpdatePaddingScheme, 0, s.h.paddingRaw); err != nil {
			return err
		}
	}
	return nil
}

func (s *anytlsSession) getStream(streamID uint32) *anytlsStream {
	s.streamsMu.RLock()
	st := s.streams[streamID]
	s.streamsMu.RUnlock()
	return st
}

func (s *anytlsSession) acquireStreamSlots() (usedGlobalSem bool, ok bool) {
	select {
	case s.streamSem <- struct{}{}:
	default:
		return false, false
	}

	// Stream #1 shares the outer session's Guard connection slot; concurrent streams 2..N also check global Guard.sem.
	cur := s.activeStreams.Add(1)
	if cur > 1 && s.h.guard != nil && cap(s.h.guard.sem) > 1 {
		select {
		case s.h.guard.sem <- struct{}{}:
			return true, true
		default:
			s.activeStreams.Add(-1)
			<-s.streamSem
			return false, false
		}
	}
	return false, true
}

func (s *anytlsSession) releaseStreamSlots(usedGlobalSem bool) {
	s.activeStreams.Add(-1)
	if usedGlobalSem && s.h.guard != nil {
		<-s.h.guard.sem
	}
	<-s.streamSem
}

func (s *anytlsSession) openStream(streamID uint32) {
	if s.isClosed() {
		return
	}

	if s.h.guard != nil && s.clientIP.IsValid() {
		last := s.lastTrustRefresh.Load()
		if time.Since(time.Unix(0, last)) > anytlsTrustRefreshInterval {
			nowNano := time.Now().UnixNano()
			if s.lastTrustRefresh.CompareAndSwap(last, nowNano) {
				s.h.guard.AuthSuccess(s.clientIP)
			}
		}
	}

	usedGlobalSem, ok := s.acquireStreamSlots()
	if !ok {
		if s.peerVersion.Load() >= 2 {
			_ = s.writeControlFrame(cmdSYNACK, streamID, []byte("stream concurrency limit exceeded"))
		}
		_ = s.writeControlFrame(cmdFIN, streamID, nil)
		return
	}

	st := newAnyTLSStream(s, streamID, usedGlobalSem)

	s.streamsMu.Lock()
	if s.isClosed() {
		s.streamsMu.Unlock()
		st.releaseSlots()
		return
	}
	if _, exists := s.streams[streamID]; exists {
		s.streamsMu.Unlock()
		st.releaseSlots()
		return
	}
	s.streams[streamID] = st
	s.streamWg.Add(1)
	s.streamsMu.Unlock()

	go s.handleStream(st)
}

func (s *anytlsSession) writeControlFrame(cmd byte, streamID uint32, payload []byte) error {
	if s.isClosed() {
		return net.ErrClosed
	}
	if len(payload) > anytlsMaxPayloadLen {
		payload = payload[:anytlsMaxPayloadLen]
	}

	bp := anytlsWriteBufPool.Get().(*[]byte)
	defer anytlsWriteBufPool.Put(bp)
	buf := *bp

	buf[0] = cmd
	binary.BigEndian.PutUint32(buf[1:5], streamID)
	binary.BigEndian.PutUint16(buf[5:7], uint16(len(payload)))
	total := anytlsFrameHeaderLen + len(payload)
	if len(payload) > 0 {
		copy(buf[anytlsFrameHeaderLen:total], payload)
	}

	return s.writeRawLocked(buf[:total], 0)
}

func (s *anytlsSession) writeDataFrame(streamID uint32, payload []byte, streamDeadlineNano int64) error {
	if s.isClosed() {
		return net.ErrClosed
	}

	bp := anytlsWriteBufPool.Get().(*[]byte)
	defer anytlsWriteBufPool.Put(bp)
	buf := *bp

	buf[0] = cmdPSH
	binary.BigEndian.PutUint32(buf[1:5], streamID)
	binary.BigEndian.PutUint16(buf[5:7], uint16(len(payload)))
	total := anytlsFrameHeaderLen + len(payload)
	copy(buf[anytlsFrameHeaderLen:total], payload)

	// Anti-TLS-in-TLS Outbound Early Shaping:
	// For the first 6 outbound data frames on a new session, if payload < 900 bytes (e.g. inner ServerHello/Cert),
	// coalesce a trailing cmdWaste(0) frame (64..256 random bytes) into the same single-syscall TLS record!
	frameNum := s.earlyDataOut.Add(1)
	if frameNum <= anytlsEarlyShapingFrames && len(payload) < anytlsEarlyShapingThresh {
		var r [2]byte
		_, _ = rand.Read(r[:])
		padLen := 64 + int(binary.BigEndian.Uint16(r[:]))%(256-64+1)
		if total+anytlsFrameHeaderLen+padLen <= len(buf) {
			buf[total] = cmdWaste
			binary.BigEndian.PutUint32(buf[total+1:total+5], 0)
			binary.BigEndian.PutUint16(buf[total+5:total+7], uint16(padLen))
			_, _ = rand.Read(buf[total+anytlsFrameHeaderLen : total+anytlsFrameHeaderLen+padLen])
			total += anytlsFrameHeaderLen + padLen
		}
	}

	return s.writeRawLocked(buf[:total], streamDeadlineNano)
}

func (s *anytlsSession) writeRawLocked(raw []byte, streamDeadlineNano int64) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.isClosed() {
		return net.ErrClosed
	}

	now := time.Now()
	dl := now.Add(s.idleTimeout)
	if s.idleTimeout <= 0 {
		dl = now.Add(5 * time.Minute)
	}
	if streamDeadlineNano > 0 {
		sdl := time.Unix(0, streamDeadlineNano)
		if sdl.Before(dl) {
			dl = sdl
		}
	}

	_ = s.conn.SetWriteDeadline(dl)
	written := 0
	for written < len(raw) {
		n, err := s.conn.Write(raw[written:])
		if n > 0 {
			written += n
		}
		if err != nil {
			_ = s.conn.SetWriteDeadline(time.Time{})
			go s.shutdown()
			return err
		}
		if n == 0 {
			_ = s.conn.SetWriteDeadline(time.Time{})
			go s.shutdown()
			return io.ErrShortWrite
		}
	}
	_ = s.conn.SetWriteDeadline(time.Time{})
	s.touch()
	return nil
}

func (s *anytlsSession) handleStream(st *anytlsStream) {
	defer s.streamWg.Done()
	defer st.Close()

	_ = st.SetReadDeadline(time.Now().Add(s.hsTimeout))
	host, port, err := readAddr(st)
	if err != nil {
		return
	}

	// SagerNet UDP-over-TCP v1 / v2 handling
	if host == uotMagicV2 || host == uotMagicV1 || host == uotMagicLegacy {
		if s.h.udpMgr == nil || !s.h.allowUDP {
			if s.peerVersion.Load() >= 2 {
				_ = s.writeControlFrame(cmdSYNACK, st.id, []byte("udp relay disabled"))
			}
			return
		}
		if s.peerVersion.Load() >= 2 {
			if err := s.writeControlFrame(cmdSYNACK, st.id, nil); err != nil {
				return
			}
		}
		s.handleUoTStream(st, host == uotMagicV2)
		return
	}

	// Standard TCP stream
	_ = st.SetReadDeadline(time.Time{})
	dctx, cancel := context.WithTimeout(s.ctx, s.hsTimeout)
	up, err := s.h.out.Dial(dctx, host, port)
	cancel()
	if err != nil {
		if s.peerVersion.Load() >= 2 {
			errMsg := []byte(err.Error())
			if len(errMsg) > 256 {
				errMsg = errMsg[:256]
			}
			_ = s.writeControlFrame(cmdSYNACK, st.id, errMsg)
		}
		return
	}

	if s.peerVersion.Load() >= 2 {
		if wErr := s.writeControlFrame(cmdSYNACK, st.id, nil); wErr != nil {
			_ = up.Close()
			return
		}
	}

	_ = st.SetDeadline(time.Time{})
	relay(st, up, s.idleTimeout)
}

// readUoTAddr parses SagerNet M.SocksaddrSerializer inside UoT:
// ATYP 0x00 = IPv4 (4B), 0x01 = IPv6 (16B), 0x02 = Domain (1B len + domain), followed by 2B Port BE.
func readUoTAddr(r io.Reader) (host string, port int, err error) {
	var atyp [1]byte
	if _, err = io.ReadFull(r, atyp[:]); err != nil {
		return "", 0, err
	}
	switch atyp[0] {
	case 0x00: // IPv4
		var ip [4]byte
		if _, err = io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom4(ip).String()
	case 0x01: // IPv6
		var ip [16]byte
		if _, err = io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom16(ip).String()
	case 0x02: // Domain
		var dlen [1]byte
		if _, err = io.ReadFull(r, dlen[:]); err != nil {
			return "", 0, err
		}
		if dlen[0] == 0 {
			return "", 0, errBadAddr
		}
		domain := make([]byte, dlen[0])
		if _, err = io.ReadFull(r, domain); err != nil {
			return "", 0, err
		}
		host = string(domain)
	default:
		return "", 0, errBadAddr
	}
	var portBuf [2]byte
	if _, err = io.ReadFull(r, portBuf[:]); err != nil {
		return "", 0, err
	}
	port = int(binary.BigEndian.Uint16(portBuf[:]))
	return host, port, nil
}

// appendUoTAddr encodes host:port using SagerNet UoT ATYP (0x00 IPv4, 0x01 IPv6, 0x02 Domain) + 2B Port BE.
func appendUoTAddr(buf []byte, host string, port int) ([]byte, error) {
	if port < 0 || port > 65535 {
		return nil, errBadAddr
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			b := ip.As4()
			buf = append(buf, 0x00)
			buf = append(buf, b[:]...)
		} else {
			b := ip.As16()
			buf = append(buf, 0x01)
			buf = append(buf, b[:]...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, errBadAddr
		}
		buf = append(buf, 0x02, byte(len(host)))
		buf = append(buf, host...)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(port))
	buf = append(buf, p[:]...)
	return buf, nil
}

func (s *anytlsSession) handleUoTStream(st *anytlsStream, isV2 bool) {
	clientKey := fmt.Sprintf("anytls:%d:%d", s.seq, st.id)
	defer s.h.udpMgr.RemoveSession(clientKey)

	isConnect := byte(0)
	if isV2 {
		var flag [1]byte
		if _, err := io.ReadFull(st, flag[:]); err != nil {
			return
		}
		isConnect = flag[0]
	}

	if isV2 && isConnect == 1 {
		tHost, tPort, err := readUoTAddr(st)
		if err != nil {
			return
		}

		respCb := func(_ string, _ int, respPayload []byte) error {
			if len(respPayload) > anytlsMaxPayloadLen {
				return nil
			}
			pkt := make([]byte, 2+len(respPayload))
			binary.BigEndian.PutUint16(pkt[0:2], uint16(len(respPayload)))
			copy(pkt[2:], respPayload)
			_, werr := st.Write(pkt)
			return werr
		}

		var lenBuf [2]byte
		for {
			_ = st.SetReadDeadline(time.Now().Add(s.idleTimeout))
			if _, err := io.ReadFull(st, lenBuf[:]); err != nil {
				return
			}
			pktLen := int(binary.BigEndian.Uint16(lenBuf[:]))
			payload := make([]byte, pktLen)
			if pktLen > 0 {
				if _, err := io.ReadFull(st, payload); err != nil {
					return
				}
			}
			if err := s.h.udpMgr.SendPacket(clientKey, tHost, tPort, payload, respCb); err != nil {
				// Fast HTTP/2 fallback when QUIC (UDP:443) is blocked over TCP tunnel
				if tPort == 443 {
					return
				}
			}
		}
	}

	// Non-connect packet mode (v2 isConnect==0 or v1)
	respCb := func(respHost string, respPort int, respPayload []byte) error {
		if len(respPayload) > anytlsMaxPayloadLen {
			return nil
		}
		pkt := make([]byte, 0, 24+len(respPayload))
		var err error
		pkt, err = appendUoTAddr(pkt, respHost, respPort)
		if err != nil {
			return err
		}
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(respPayload)))
		pkt = append(pkt, l[0], l[1])
		pkt = append(pkt, respPayload...)
		_, werr := st.Write(pkt)
		return werr
	}

	firstPacket := isV2
	var lenBuf [2]byte
	for {
		_ = st.SetReadDeadline(time.Now().Add(s.idleTimeout))
		tHost, tPort, err := readUoTAddr(st)
		if err != nil {
			return
		}
		// Compatibility with sing/common/uot Request{IsConnect: false, Destination: 0.0.0.0:0} header prefix
		if firstPacket {
			firstPacket = false
			if tPort == 0 && (tHost == "0.0.0.0" || tHost == "::") {
				continue
			}
		}
		if _, err := io.ReadFull(st, lenBuf[:]); err != nil {
			return
		}
		pktLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		payload := make([]byte, pktLen)
		if pktLen > 0 {
			if _, err := io.ReadFull(st, payload); err != nil {
				return
			}
		}
		if err := s.h.udpMgr.SendPacket(clientKey, tHost, tPort, payload, respCb); err != nil {
			if tPort == 443 {
				continue
			}
		}
	}
}

// anytlsStream implements net.Conn, closeWriter, and lastActiveProvider over a multiplexed AnyTLS session.
type anytlsStream struct {
	sess          *anytlsSession
	id            uint32
	usedGlobalSem bool
	releaseOnce   sync.Once

	mu          sync.Mutex
	chunks      [][]byte
	headOff     int
	buffered    int
	remoteEOF   bool
	localClosed bool

	finSent            atomic.Bool
	remoteFINNano      atomic.Int64
	postRemoteFINBytes atomic.Int64
	lastActive         atomic.Int64
	readDeadline       atomic.Int64
	writeDeadline      atomic.Int64

	dataReady    chan struct{}
	spaceReady   chan struct{}
	deadlineWake chan struct{}
	closedCh     chan struct{}
}

func newAnyTLSStream(sess *anytlsSession, id uint32, usedGlobalSem bool) *anytlsStream {
	st := &anytlsStream{
		sess:          sess,
		id:            id,
		usedGlobalSem: usedGlobalSem,
		dataReady:     make(chan struct{}, 1),
		spaceReady:    make(chan struct{}, 1),
		deadlineWake:  make(chan struct{}, 1),
		closedCh:      make(chan struct{}),
	}
	st.lastActive.Store(time.Now().UnixNano())
	return st
}

func (st *anytlsStream) releaseSlots() {
	st.releaseOnce.Do(func() {
		st.sess.releaseStreamSlots(st.usedGlobalSem)
	})
}

func (st *anytlsStream) LastActiveNano() int64 {
	return st.lastActive.Load()
}

func (st *anytlsStream) HalfCloseGrace() time.Duration {
	return 2 * time.Second
}

func (st *anytlsStream) touch() {
	now := time.Now().UnixNano()
	st.lastActive.Store(now)
	st.sess.lastActive.Store(now)
}

func (st *anytlsStream) pushData(chunk []byte) error {
	if len(chunk) == 0 {
		return nil
	}

	for {
		st.mu.Lock()
		if st.localClosed || st.remoteEOF {
			st.mu.Unlock()
			return nil
		}
		if st.buffered < anytlsMaxStreamReadBuf {
			st.chunks = append(st.chunks, chunk)
			st.buffered += len(chunk)
			st.mu.Unlock()
			select {
			case st.dataReady <- struct{}{}:
			default:
			}
			return nil
		}
		st.mu.Unlock()

		// Backpressure: cap per-stream stall wait to <=5s so a single stalled consumer never freezes s.serve(br)
		stallWait := anytlsMaxStreamStallWait
		if st.sess.idleTimeout > 0 && st.sess.idleTimeout < stallWait {
			stallWait = st.sess.idleTimeout
		}
		timer := time.NewTimer(stallWait)
		select {
		case <-st.spaceReady:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		case <-st.closedCh:
			timer.Stop()
			return nil
		case <-st.sess.done:
			timer.Stop()
			return net.ErrClosed
		case <-timer.C:
			st.mu.Lock()
			stillFull := !st.localClosed && !st.remoteEOF && st.buffered >= anytlsMaxStreamReadBuf
			st.mu.Unlock()
			if stillFull {
				_ = st.Close()
				return nil
			}
		}
	}
}

func (st *anytlsStream) markRemoteFIN() {
	st.remoteFINNano.CompareAndSwap(0, time.Now().UnixNano())
	st.mu.Lock()
	st.remoteEOF = true
	st.mu.Unlock()
	select {
	case st.dataReady <- struct{}{}:
	default:
	}
	if st.finSent.Load() {
		_ = st.Close()
	}
}

func (st *anytlsStream) abortFromSession() {
	st.mu.Lock()
	wasClosed := st.localClosed
	st.localClosed = true
	st.chunks = nil
	st.headOff = 0
	st.buffered = 0
	st.mu.Unlock()

	if !wasClosed {
		close(st.closedCh)
		select {
		case st.dataReady <- struct{}{}:
		default:
		}
		select {
		case st.spaceReady <- struct{}{}:
		default:
		}
	}
	st.releaseSlots()
}

func (st *anytlsStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	for {
		st.mu.Lock()
		if st.localClosed {
			st.mu.Unlock()
			return 0, net.ErrClosed
		}
		if st.buffered > 0 {
			n := 0
			for n < len(p) && len(st.chunks) > 0 {
				front := st.chunks[0][st.headOff:]
				copied := copy(p[n:], front)
				n += copied
				st.headOff += copied
				st.buffered -= copied
				if st.headOff >= len(st.chunks[0]) {
					st.chunks[0] = nil
					st.chunks = st.chunks[1:]
					st.headOff = 0
					if len(st.chunks) == 0 {
						st.chunks = nil
					}
				}
			}
			hasSpace := st.buffered < anytlsMaxStreamReadBuf
			hasMore := st.buffered > 0 || st.remoteEOF
			st.mu.Unlock()

			if hasSpace {
				select {
				case st.spaceReady <- struct{}{}:
				default:
				}
			}
			if hasMore {
				select {
				case st.dataReady <- struct{}{}:
				default:
				}
			}
			st.touch()
			return n, nil
		}
		if st.remoteEOF {
			st.mu.Unlock()
			return 0, io.EOF
		}
		st.mu.Unlock()

		dl := st.readDeadline.Load()
		if dl != 0 {
			wait := time.Until(time.Unix(0, dl))
			if wait <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer := time.NewTimer(wait)
			select {
			case <-st.dataReady:
				timer.Stop()
			case <-st.deadlineWake:
				timer.Stop()
			case <-st.closedCh:
				timer.Stop()
				return 0, net.ErrClosed
			case <-st.sess.done:
				timer.Stop()
				return 0, net.ErrClosed
			case <-timer.C:
				return 0, os.ErrDeadlineExceeded
			}
		} else {
			select {
			case <-st.dataReady:
			case <-st.deadlineWake:
			case <-st.closedCh:
				return 0, net.ErrClosed
			case <-st.sess.done:
				return 0, net.ErrClosed
			}
		}
	}
}

func (st *anytlsStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	st.mu.Lock()
	closed := st.localClosed
	st.mu.Unlock()
	if closed || st.finSent.Load() || st.sess.isClosed() {
		return 0, net.ErrClosed
	}

	dl := st.writeDeadline.Load()
	if dl != 0 && time.Now().UnixNano() >= dl {
		return 0, os.ErrDeadlineExceeded
	}

	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > anytlsMaxWriteChunk {
			chunk = p[:anytlsMaxWriteChunk]
		}
		if finNano := st.remoteFINNano.Load(); finNano != 0 {
			if time.Since(time.Unix(0, finNano)) > anytlsPostRemoteFINMaxGrace ||
				st.postRemoteFINBytes.Add(int64(len(chunk))) > anytlsPostRemoteFINMaxBytes {
				_ = st.Close()
				return total, net.ErrClosed
			}
		}
		if dl != 0 && time.Now().UnixNano() >= dl {
			return total, os.ErrDeadlineExceeded
		}
		if err := st.sess.writeDataFrame(st.id, chunk, dl); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	st.touch()
	return total, nil
}

func (st *anytlsStream) CloseWrite() error {
	if st.finSent.CompareAndSwap(false, true) && !st.sess.isClosed() {
		_ = st.sess.writeControlFrame(cmdFIN, st.id, nil)
	}
	if st.remoteFINNano.Load() != 0 {
		_ = st.Close()
	}
	return nil
}

func (st *anytlsStream) Close() error {
	st.mu.Lock()
	wasClosed := st.localClosed
	st.localClosed = true
	st.chunks = nil
	st.headOff = 0
	st.buffered = 0
	st.mu.Unlock()

	if !wasClosed {
		close(st.closedCh)
		select {
		case st.dataReady <- struct{}{}:
		default:
		}
		select {
		case st.spaceReady <- struct{}{}:
		default:
		}
	}

	st.sess.streamsMu.Lock()
	if cur, ok := st.sess.streams[st.id]; ok && cur == st {
		delete(st.sess.streams, st.id)
	}
	st.sess.streamsMu.Unlock()

	st.releaseSlots()

	if st.finSent.CompareAndSwap(false, true) && !st.sess.isClosed() {
		_ = st.sess.writeControlFrame(cmdFIN, st.id, nil)
	}
	return nil
}

func (st *anytlsStream) LocalAddr() net.Addr  { return st.sess.conn.LocalAddr() }
func (st *anytlsStream) RemoteAddr() net.Addr { return st.sess.conn.RemoteAddr() }

func (st *anytlsStream) SetDeadline(t time.Time) error {
	_ = st.SetReadDeadline(t)
	_ = st.SetWriteDeadline(t)
	return nil
}

func (st *anytlsStream) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		st.readDeadline.Store(0)
	} else {
		n := t.UnixNano()
		if n == 0 {
			n = 1
		}
		st.readDeadline.Store(n)
	}
	select {
	case st.deadlineWake <- struct{}{}:
	default:
	}
	return nil
}

func (st *anytlsStream) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		st.writeDeadline.Store(0)
	} else {
		n := t.UnixNano()
		if n == 0 {
			n = 1
		}
		st.writeDeadline.Store(n)
	}
	return nil
}
