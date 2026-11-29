package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

const (
	visionFlow = "xtls-rprx-vision"

	visionCmdContinue byte = 0x00
	visionCmdEnd      byte = 0x01
	visionCmdDirect   byte = 0x02

	maxVisionChunkSize     = 16384
	maxVisionDirectRecSize = 5 + 18432 // Max valid TLS 1.3 ciphertext record accepted by scanner
	visionDirectCapSize    = 8192
	visionWriteBufSize     = 64 * 1024
)

var (
	errVisionInvalidUUID = errors.New("vision: invalid user uuid")
	errVisionInvalidCmd  = errors.New("vision: invalid padding command")

	visionWritePool = sync.Pool{
		New: func() any {
			b := make([]byte, visionWriteBufSize)
			return &b
		},
	}
)

// parseVLESSAddonsFlow 解码 VLESS Request Addons protobuf (message Addons { string Flow = 1; string Seed = 2; })。
// 安全遍历 protobuf tag/wire-type，遇到任何截断或畸形字节立即返回 ""，绝不 panic。
func parseVLESSAddonsFlow(addon []byte) string {
	if len(addon) == 0 {
		return ""
	}
	var flow string
	idx := 0
	for idx < len(addon) {
		tag, n := readProtoVarint(addon[idx:])
		if n <= 0 {
			return ""
		}
		idx += n

		fieldNum := tag >> 3
		wireType := tag & 0x07
		if fieldNum == 0 {
			return ""
		}

		switch wireType {
		case 0: // Varint
			_, vn := readProtoVarint(addon[idx:])
			if vn <= 0 {
				return ""
			}
			idx += vn

		case 1: // 64-bit
			if len(addon)-idx < 8 {
				return ""
			}
			idx += 8

		case 2: // Length-delimited (string / bytes)
			uLen, ln := readProtoVarint(addon[idx:])
			if ln <= 0 {
				return ""
			}
			idx += ln
			if uLen > uint64(len(addon)-idx) {
				return ""
			}
			val := addon[idx : idx+int(uLen)]
			idx += int(uLen)
			if fieldNum == 1 {
				flow = string(val)
			}

		case 5: // 32-bit
			if len(addon)-idx < 4 {
				return ""
			}
			idx += 4

		default: // Wire types 3, 4, 6, 7 are unsupported/invalid here
			return ""
		}
	}
	return flow
}

func readProtoVarint(b []byte) (uint64, int) {
	var x uint64
	var s uint
	for i := 0; i < len(b) && i < 10; i++ {
		c := b[i]
		if c < 0x80 {
			if i == 9 && c > 1 {
				return 0, 0
			}
			return x | uint64(c)<<s, i + 1
		}
		x |= uint64(c&0x7f) << s
		s += 7
	}
	return 0, 0
}

// extractOuterTLSBuffers 提取外层 *tls.Conn 的底层原始连接与内部缓冲指针，
// 用于在 TLS 1.3 Direct (0x02) 切换后与 Xray / sing-box / Mihomo 客户端实现零双重加密直通拼接。
func extractOuterTLSBuffers(c net.Conn) (tc *tls.Conn, rawConn net.Conn, br *bufio.Reader, tlsInput *bytes.Reader, tlsRawInput *bytes.Buffer, canSplice bool) {
	cur := c
	if bc, ok := cur.(*bufConn); ok {
		br = bc.r
		cur = bc.Conn
	}
	tlsConn, ok := cur.(*tls.Conn)
	if !ok || tlsConn == nil {
		// 非 *tls.Conn 外层（如单元测试直连 TCP/Pipe）：无需剥离外层 TLS 即可直接发送/接收 Direct 帧及后续裸流
		return nil, nil, br, nil, nil, cur != nil && !isWSConn(cur)
	}

	nc := tlsConn.NetConn()
	if nc == nil {
		return tlsConn, nil, br, nil, nil, false
	}
	if tlsConn.ConnectionState().Version != tls.VersionTLS13 {
		// 外层为 TLS 1.2 时遵循 Xray 规范仅降级使用 CommandPaddingEnd (0x01)，不剥离外层 TLS
		return tlsConn, nil, br, nil, nil, false
	}

	v := reflect.ValueOf(tlsConn).Elem()
	fInput := v.FieldByName("input")
	fRawInput := v.FieldByName("rawInput")
	if !fInput.IsValid() || !fRawInput.IsValid() || !fInput.CanAddr() || !fRawInput.CanAddr() {
		return tlsConn, nil, br, nil, nil, false
	}
	if fInput.Type() != reflect.TypeOf(bytes.Reader{}) || fRawInput.Type() != reflect.TypeOf(bytes.Buffer{}) {
		return tlsConn, nil, br, nil, nil, false
	}

	inPtr := reflect.NewAt(fInput.Type(), unsafe.Pointer(fInput.UnsafeAddr())).Interface().(*bytes.Reader)
	rawPtr := reflect.NewAt(fRawInput.Type(), unsafe.Pointer(fRawInput.UnsafeAddr())).Interface().(*bytes.Buffer)
	return tlsConn, nc, br, inPtr, rawPtr, true
}

func isWSConn(c net.Conn) bool {
	_, ok := c.(*wsConn)
	return ok
}

// visionConn 实现 Xray / sing-box / Mihomo 兼容的 XTLS-Vision (xtls-rprx-vision) 流控协议。
type visionConn struct {
	net.Conn
	userUUID [16]byte

	// 外层 TLS 1.3 零拷贝裸流直通状态（当外层为 *tls.Conn 且协商为 TLS 1.3 时启用）
	outerTLS        *tls.Conn
	rawNetConn      net.Conn
	outerBR         *bufio.Reader
	tlsInput        *bytes.Reader
	tlsRawInput     *bytes.Buffer
	canDirectSplice bool

	// 共享原子状态（供读写两侧与 Close/LastActiveNano 无锁协同）
	isTLS             atomic.Bool
	seenClientPayload atomic.Bool
	readDirectAtomic  atomic.Bool
	writeDirectAtomic atomic.Bool
	lastActive        atomic.Int64

	// Read 侧状态 (XtlsUnpadding，单读协程访问)
	withinPadding  bool
	expectReadUUID bool
	readDirect     bool
	pendingCmd     byte
	contentRemain  int
	paddingRemain  int
	uuidBuf        [16]byte
	uuidOff        int
	hdrBuf         [5]byte
	hdrOff         int
	clientSniff    [6]byte
	clientSniffLen int
	clientSniffed  bool

	// Write 侧状态 (XtlsPadding，由 wmu 串行保护)
	wmu            sync.Mutex
	prependRespHdr bool
	writePadding   bool
	writeFirst     bool
	writeDirect    bool
	closedWrite    bool
	packetsWritten int
	isTLS13        bool

	// 服务端 -> 客户端 TLS 记录边界跟踪器（杜绝随机载荷字节误匹配 0x17 0x03 0x03，并确保裸流切换严格对齐记录边界）
	srvCheckedStart     bool
	srvValidTLS         bool
	srvHdrBuf           [5]byte
	srvHdrLen           int
	srvRecType          byte
	srvRecRemain        int
	srvHelloBuf         []byte
	srvHelloCap         int
	pendingDirectRemain int
}

func newVisionConn(c net.Conn, userUUID [16]byte, prependRespHdr bool) *visionConn {
	enableTCPNoDelay(c)
	tc, rawConn, br, tlsIn, tlsRawIn, canSplice := extractOuterTLSBuffers(c)
	vc := &visionConn{
		Conn:            c,
		userUUID:        userUUID,
		outerTLS:        tc,
		rawNetConn:      rawConn,
		outerBR:         br,
		tlsInput:        tlsIn,
		tlsRawInput:     tlsRawIn,
		canDirectSplice: canSplice,
		withinPadding:   true,
		expectReadUUID:  true,
		prependRespHdr:  prependRespHdr,
		writePadding:    true,
		writeFirst:      true,
	}
	vc.lastActive.Store(time.Now().UnixNano())
	return vc
}

func (c *visionConn) LastActiveNano() int64 {
	return max(c.lastActive.Load(), connLastActive(c.Conn))
}

func (c *visionConn) inspectClientBytes(b []byte) {
	if c.clientSniffed || len(b) == 0 {
		return
	}
	n := copy(c.clientSniff[c.clientSniffLen:], b)
	c.clientSniffLen += n

	// 首字节若非 0x16 (TLS Handshake)，可立即判定非内层 TLS ClientHello
	if c.clientSniff[0] != 0x16 {
		c.clientSniffed = true
		c.seenClientPayload.Store(true)
		return
	}
	if c.clientSniffLen >= 3 {
		if c.clientSniff[1] == 0x03 && c.clientSniff[2] >= 0x01 && c.clientSniff[2] <= 0x03 {
			c.isTLS.Store(true)
		}
		c.clientSniffed = true
		c.seenClientPayload.Store(true)
	}
}

func (c *visionConn) applyPendingCmd() {
	switch c.pendingCmd {
	case visionCmdEnd:
		c.withinPadding = false
	case visionCmdDirect:
		c.withinPadding = false
		c.readDirect = true
		c.readDirectAtomic.Store(true)
	}
}

func (c *visionConn) readRaw(p []byte) (int, error) {
	if c.readDirect && c.rawNetConn != nil {
		if c.outerBR != nil && c.outerBR.Buffered() > 0 {
			toRead := min(len(p), c.outerBR.Buffered())
			n, err := c.outerBR.Read(p[:toRead])
			if n > 0 {
				c.inspectClientBytes(p[:n])
				c.lastActive.Store(time.Now().UnixNano())
			}
			return n, err
		}
		if c.tlsInput != nil && c.tlsInput.Len() > 0 {
			n, err := c.tlsInput.Read(p)
			if n > 0 {
				c.inspectClientBytes(p[:n])
				c.lastActive.Store(time.Now().UnixNano())
			}
			return n, err
		}
		if c.tlsRawInput != nil && c.tlsRawInput.Len() > 0 {
			n, err := c.tlsRawInput.Read(p)
			if c.tlsRawInput.Len() == 0 {
				*c.tlsRawInput = bytes.Buffer{}
			}
			if n > 0 {
				c.inspectClientBytes(p[:n])
				c.lastActive.Store(time.Now().UnixNano())
			}
			return n, err
		}
		n, err := c.rawNetConn.Read(p)
		if n > 0 {
			c.inspectClientBytes(p[:n])
			c.lastActive.Store(time.Now().UnixNano())
		}
		return n, err
	}

	n, err := c.Conn.Read(p)
	if n > 0 {
		c.inspectClientBytes(p[:n])
		c.lastActive.Store(time.Now().UnixNano())
	}
	return n, err
}

func (c *visionConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	for c.withinPadding && !c.readDirect {
		// 1. 消费当前 Vision 帧尚未读完的有效载荷
		if c.contentRemain > 0 {
			toRead := min(len(p), c.contentRemain)
			n, err := c.Conn.Read(p[:toRead])
			if n > 0 {
				c.contentRemain -= n
				c.inspectClientBytes(p[:n])
				c.lastActive.Store(time.Now().UnixNano())
			}
			if err != nil {
				return n, err
			}
			if c.contentRemain > 0 {
				return n, nil
			}
			// contentRemain 已归零，立即丢弃尾部填充并执行状态切换
			if c.paddingRemain > 0 {
				discarded, dErr := io.CopyN(io.Discard, c.Conn, int64(c.paddingRemain))
				c.paddingRemain -= int(discarded)
				if discarded > 0 {
					c.lastActive.Store(time.Now().UnixNano())
				}
				if dErr != nil {
					return n, dErr
				}
			}
			c.applyPendingCmd()
			if n > 0 {
				return n, nil
			}
			continue
		}

		// 2. 处理上次因超时中断遗留或空内容帧的尾部填充
		if c.paddingRemain > 0 {
			discarded, dErr := io.CopyN(io.Discard, c.Conn, int64(c.paddingRemain))
			c.paddingRemain -= int(discarded)
			if discarded > 0 {
				c.lastActive.Store(time.Now().UnixNano())
			}
			if dErr != nil {
				return 0, dErr
			}
			c.applyPendingCmd()
			continue
		}

		// 3. 首帧校验 16 字节用户 UUID（支持跨 SetReadDeadline 轮询续读）
		if c.expectReadUUID {
			for c.uuidOff < 16 {
				nr, err := c.Conn.Read(c.uuidBuf[c.uuidOff:])
				c.uuidOff += nr
				if nr > 0 {
					c.lastActive.Store(time.Now().UnixNano())
				}
				if err != nil {
					return 0, err
				}
			}
			if subtle.ConstantTimeCompare(c.uuidBuf[:], c.userUUID[:]) != 1 {
				return 0, errVisionInvalidUUID
			}
			c.expectReadUUID = false
		}

		// 4. 读取 5 字节 Vision 帧头: [cmd(1B), contentLen(2B BE), paddingLen(2B BE)]
		for c.hdrOff < 5 {
			nr, err := c.Conn.Read(c.hdrBuf[c.hdrOff:])
			c.hdrOff += nr
			if nr > 0 {
				c.lastActive.Store(time.Now().UnixNano())
			}
			if err != nil {
				return 0, err
			}
		}
		c.hdrOff = 0

		cmd := c.hdrBuf[0]
		if cmd > visionCmdDirect {
			return 0, fmt.Errorf("%w: 0x%02x", errVisionInvalidCmd, cmd)
		}
		contentLen := int(binary.BigEndian.Uint16(c.hdrBuf[1:3]))
		paddingLen := int(binary.BigEndian.Uint16(c.hdrBuf[3:5]))

		c.pendingCmd = cmd
		c.contentRemain = contentLen
		c.paddingRemain = paddingLen

		// 空内容帧 (contentLen == 0)：立即丢弃填充并切换状态，继续循环而绝不返回 (0, nil)
		if c.contentRemain == 0 {
			if c.paddingRemain > 0 {
				discarded, dErr := io.CopyN(io.Discard, c.Conn, int64(c.paddingRemain))
				c.paddingRemain -= int(discarded)
				if discarded > 0 {
					c.lastActive.Store(time.Now().UnixNano())
				}
				if dErr != nil {
					return 0, dErr
				}
			}
			c.applyPendingCmd()
			continue
		}
	}

	return c.readRaw(p)
}

// scanServerTLSRecords 在服务端向客户端写出的字节流中推进 TLS 记录状态机，
// 识别内层 ServerHello 的 TLS 1.3 (supported_versions 0x0304)，并返回首个 TLS 1.3 ApplicationData (0x17 0x03 0x03)
// 记录在 p 中的精确起始偏移与记录结束偏移（未命中返回 -1, -1）。
func (c *visionConn) scanServerTLSRecords(p []byte) (appStart int, recEnd int) {
	if len(p) == 0 {
		return -1, -1
	}
	if !c.srvCheckedStart {
		c.srvCheckedStart = true
		c.srvValidTLS = p[0] == 0x16 || p[0] == 0x14 || p[0] == 0x17
	}
	if !c.srvValidTLS {
		return -1, -1
	}

	off := 0
	for off < len(p) {
		if c.srvRecRemain > 0 {
			take := min(len(p)-off, c.srvRecRemain)
			if c.srvHelloCap > 0 && len(c.srvHelloBuf) < c.srvHelloCap {
				need := min(take, c.srvHelloCap-len(c.srvHelloBuf))
				c.srvHelloBuf = append(c.srvHelloBuf, p[off:off+need]...)
				if len(c.srvHelloBuf) == c.srvHelloCap {
					if detectTLS13InHandshakeRecord(c.srvHelloBuf) {
						c.isTLS13 = true
					}
					c.srvHelloBuf = nil
					c.srvHelloCap = 0
				}
			}
			off += take
			c.srvRecRemain -= take
			continue
		}

		// 当前位于 TLS 记录边界
		recStartInP := off - c.srvHdrLen
		needHdr := 5 - c.srvHdrLen
		avail := len(p) - off
		if avail < needHdr {
			copy(c.srvHdrBuf[c.srvHdrLen:], p[off:])
			c.srvHdrLen += avail
			return -1, -1
		}
		copy(c.srvHdrBuf[c.srvHdrLen:], p[off:off+needHdr])
		off += needHdr
		c.srvHdrLen = 0

		recType := c.srvHdrBuf[0]
		verMaj := c.srvHdrBuf[1]
		verMin := c.srvHdrBuf[2]
		recLen := int(binary.BigEndian.Uint16(c.srvHdrBuf[3:5]))

		if recType < 0x14 || recType > 0x18 || verMaj != 0x03 || verMin > 0x04 || recLen > 18432 {
			c.srvValidTLS = false
			return -1, -1
		}

		if recType == 0x17 && verMaj == 0x03 && verMin == 0x03 && c.isTLS13 {
			if recStartInP < 0 {
				return 0, off + recLen
			}
			return recStartInP, off + recLen
		}

		c.srvRecType = recType
		c.srvRecRemain = recLen
		if recType == 0x16 && !c.isTLS13 && recLen > 0 {
			capLen := min(recLen, 4096)
			c.srvHelloBuf = make([]byte, 0, capLen)
			c.srvHelloCap = capLen
		} else {
			c.srvHelloBuf = nil
			c.srvHelloCap = 0
		}
	}
	return -1, -1
}

func detectTLS13InHandshakeRecord(recBody []byte) bool {
	off := 0
	for off+4 <= len(recBody) {
		hsType := recBody[off]
		hsLen := int(recBody[off+1])<<16 | int(recBody[off+2])<<8 | int(recBody[off+3])
		off += 4
		if hsLen < 0 || off+hsLen > len(recBody) {
			break
		}
		hsBody := recBody[off : off+hsLen]
		off += hsLen
		if hsType == 0x02 && isServerHelloTLS13(hsBody) {
			return true
		}
	}
	return false
}

var tls13HelloRetryRequestRandom = [32]byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
	0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
	0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

func isServerHelloTLS13(body []byte) bool {
	// LegacyVersion(2B) + Random(32B) + SessionIDLen(1B) = 35B
	if len(body) < 38 {
		return false
	}
	// RFC 8446 §4.1.3: 拒绝 HelloRetryRequest 魔数 Random，避免在第二轮握手完成前过早切换 Vision Direct 模式
	if bytes.Equal(body[2:34], tls13HelloRetryRequestRandom[:]) {
		return false
	}
	sessIDLen := int(body[34])
	idx := 35 + sessIDLen
	// CipherSuite(2B) + CompressionMethod(1B) = 3B
	if idx+3 > len(body) {
		return false
	}
	idx += 3
	if idx+2 > len(body) {
		return false
	}
	extTotal := int(binary.BigEndian.Uint16(body[idx : idx+2]))
	idx += 2
	end := idx + extTotal
	if end > len(body) {
		end = len(body)
	}
	for idx+4 <= end {
		extType := binary.BigEndian.Uint16(body[idx : idx+2])
		extLen := int(binary.BigEndian.Uint16(body[idx+2 : idx+4]))
		idx += 4
		if idx+extLen > end {
			break
		}
		extData := body[idx : idx+extLen]
		if extType == 0x002b && extLen == 2 && extData[0] == 0x03 && extData[1] == 0x04 {
			return true
		}
		idx += extLen
	}
	return false
}

// splitDirectChunk 为过渡帧挑选首个完整 TLS 1.3 记录（或不超过上限的前缀），确保后续裸流在记录边界对齐。
func splitDirectChunk(b []byte, startedDirectly bool) (directChunk, rawTail []byte) {
	if len(b) == 0 {
		return nil, nil
	}
	capLimit := maxVisionChunkSize
	if startedDirectly {
		capLimit = visionDirectCapSize
	}

	// 若完整对齐一个或多个 <= capLimit 的 TLS 1.3 记录，优先按记录边界切分，避免外层裸 TCP 首包落在记录中间
	if len(b) >= 5 && b[0] == 0x17 && b[1] == 0x03 && b[2] == 0x03 {
		firstTotal := 5 + int(binary.BigEndian.Uint16(b[3:5]))
		if firstTotal <= len(b) && firstTotal <= maxVisionDirectRecSize {
			end := firstTotal
			for end+5 <= len(b) {
				if b[end] != 0x17 || b[end+1] != 0x03 || b[end+2] != 0x03 {
					break
				}
				nextTotal := 5 + int(binary.BigEndian.Uint16(b[end+3:end+5]))
				if end+nextTotal > len(b) || end+nextTotal > capLimit {
					break
				}
				end += nextTotal
			}
			return b[:end], b[end:]
		}
	}

	if len(b) <= capLimit {
		return b, nil
	}
	return b[:capLimit], b[capLimit:]
}

func visionRandInt(minVal, maxVal int) int {
	if maxVal <= minVal {
		return minVal
	}
	var b [2]byte
	_, _ = rand.Read(b[:])
	return minVal + int(binary.BigEndian.Uint16(b[:]))%(maxVal-minVal+1)
}

func visionPaddingLen(cmd byte, contentLen int) int {
	if cmd == visionCmdContinue && contentLen < 900 {
		return (900 - contentLen) + visionRandInt(0, 500)
	}
	return visionRandInt(1, 256)
}

func (c *visionConn) writeVisionFrameLocked(cmd byte, content []byte, padLen int) error {
	bp := visionWritePool.Get().(*[]byte)
	defer visionWritePool.Put(bp)
	buf := *bp

	off := 0
	if c.prependRespHdr {
		buf[0] = 0x00
		buf[1] = 0x00
		off += 2
		c.prependRespHdr = false
	}
	if c.writeFirst {
		copy(buf[off:off+16], c.userUUID[:])
		off += 16
		c.writeFirst = false
	}

	buf[off] = cmd
	binary.BigEndian.PutUint16(buf[off+1:off+3], uint16(len(content)))
	binary.BigEndian.PutUint16(buf[off+3:off+5], uint16(padLen))
	off += 5

	copy(buf[off:off+len(content)], content)
	off += len(content)

	if padLen > 0 {
		_, _ = rand.Read(buf[off : off+padLen])
		off += padLen
	}

	if _, err := c.writeAllTo(c.Conn, buf[:off]); err != nil {
		return err
	}
	c.lastActive.Store(time.Now().UnixNano())
	return nil
}

func (c *visionConn) writeAllTo(w io.Writer, b []byte) (int, error) {
	total := 0
	for total < len(b) {
		nw, err := w.Write(b[total:])
		if nw > 0 {
			total += nw
		}
		if err != nil {
			return total, err
		}
		if nw == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func (c *visionConn) writeRawLocked(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	dst := c.Conn
	if c.writeDirect && c.rawNetConn != nil {
		dst = c.rawNetConn
	}
	nw, err := c.writeAllTo(dst, b)
	if nw > 0 {
		c.lastActive.Store(time.Now().UnixNano())
	}
	return nw, err
}

func (c *visionConn) emitDirectTransitionLocked(b []byte, initialBoundary int, startedDirectly bool, alreadyConsumed int) (int, error) {
	capLimit := maxVisionChunkSize
	if startedDirectly {
		capLimit = visionDirectCapSize
	}

	var directChunk, rawTail []byte
	if initialBoundary > 0 && initialBoundary <= len(b) && initialBoundary <= maxVisionDirectRecSize {
		end := initialBoundary
		for end+5 <= len(b) {
			if b[end] != 0x17 || b[end+1] != 0x03 || b[end+2] != 0x03 {
				break
			}
			nextTotal := 5 + int(binary.BigEndian.Uint16(b[end+3:end+5]))
			if end+nextTotal > len(b) || end+nextTotal > capLimit {
				break
			}
			end += nextTotal
		}
		directChunk, rawTail = b[:end], b[end:]
	} else {
		directChunk, rawTail = splitDirectChunk(b, startedDirectly)
	}

	transCmd := visionCmdEnd
	if c.canDirectSplice {
		transCmd = visionCmdDirect
	}
	padLen := visionPaddingLen(transCmd, len(directChunk))
	if err := c.writeVisionFrameLocked(transCmd, directChunk, padLen); err != nil {
		return alreadyConsumed, err
	}
	consumed := alreadyConsumed + len(directChunk)
	c.writePadding = false
	if transCmd == visionCmdDirect && c.rawNetConn != nil {
		c.writeDirect = true
		c.writeDirectAtomic.Store(true)
	}

	if len(rawTail) > 0 {
		nw, err := c.writeRawLocked(rawTail)
		consumed += nw
		if err != nil {
			return consumed, err
		}
	}
	return alreadyConsumed + len(b), nil
}

func (c *visionConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	c.wmu.Lock()
	defer c.wmu.Unlock()

	if !c.writePadding {
		return c.writeRawLocked(p)
	}

	// 0. 若首个 TLS 1.3 0x17 记录跨 TCP 分片到达，继续以 Continue 零延迟转发，并在记录精确结束处发出 Direct(0x02)
	if c.pendingDirectRemain > 0 {
		if len(p) < c.pendingDirectRemain {
			c.pendingDirectRemain -= len(p)
			consumed := 0
			rem := p
			for len(rem) > 0 {
				chunk := rem
				if len(chunk) > maxVisionChunkSize {
					chunk = rem[:maxVisionChunkSize]
				}
				rem = rem[len(chunk):]
				padLen := visionPaddingLen(visionCmdContinue, len(chunk))
				if err := c.writeVisionFrameLocked(visionCmdContinue, chunk, padLen); err != nil {
					return consumed, err
				}
				consumed += len(chunk)
				c.packetsWritten++
			}
			return len(p), nil
		}
		boundary := c.pendingDirectRemain
		c.pendingDirectRemain = 0
		return c.emitDirectTransitionLocked(p, boundary, true, 0)
	}

	// 1. 推进服务端 TLS 1.3 记录扫描，检查当前 p 是否包含或起始于 0x17 0x03 0x03 ApplicationData
	appOff, recEnd := c.scanServerTLSRecords(p)
	if c.isTLS13 && appOff >= 0 {
		consumed := 0
		if appOff > 0 {
			hsPrefix := p[:appOff]
			for len(hsPrefix) > 0 {
				chunk := hsPrefix
				if len(chunk) > maxVisionChunkSize {
					chunk = hsPrefix[:maxVisionChunkSize]
				}
				hsPrefix = hsPrefix[len(chunk):]
				padLen := visionPaddingLen(visionCmdContinue, len(chunk))
				if err := c.writeVisionFrameLocked(visionCmdContinue, chunk, padLen); err != nil {
					return consumed, err
				}
				consumed += len(chunk)
				c.packetsWritten++
			}
		}

		appSlice := p[appOff:]
		if recEnd > len(p) {
			// 当前 0x17 记录尚未收齐（跨 MSS 分片），立即作为 Continue 发出且不阻塞，待完整记录边界到达时切换 Direct
			c.pendingDirectRemain = recEnd - len(p)
			rem := appSlice
			for len(rem) > 0 {
				chunk := rem
				if len(chunk) > maxVisionChunkSize {
					chunk = rem[:maxVisionChunkSize]
				}
				rem = rem[len(chunk):]
				padLen := visionPaddingLen(visionCmdContinue, len(chunk))
				if err := c.writeVisionFrameLocked(visionCmdContinue, chunk, padLen); err != nil {
					return consumed, err
				}
				consumed += len(chunk)
				c.packetsWritten++
			}
			return len(p), nil
		}

		return c.emitDirectTransitionLocked(appSlice, recEnd-appOff, appOff == 0, consumed)
	}

	// 2. 非 TLS 1.3 应用数据阶段：按 <=16384B 分块封装 Continue (0x00) 或降级 End (0x01)
	consumed := 0
	rem := p
	for len(rem) > 0 {
		chunk := rem
		if len(chunk) > maxVisionChunkSize {
			chunk = rem[:maxVisionChunkSize]
		}
		rem = rem[len(chunk):]

		nonTLSConfirmed := c.seenClientPayload.Load() && !c.isTLS.Load()
		if nonTLSConfirmed || (!c.isTLS13 && c.packetsWritten >= 6) {
			padLen := visionPaddingLen(visionCmdEnd, len(chunk))
			if err := c.writeVisionFrameLocked(visionCmdEnd, chunk, padLen); err != nil {
				return consumed, err
			}
			consumed += len(chunk)
			c.writePadding = false
			if len(rem) > 0 {
				nw, err := c.writeRawLocked(rem)
				consumed += nw
				if err != nil {
					return consumed, err
				}
			}
			return len(p), nil
		}

		padLen := visionPaddingLen(visionCmdContinue, len(chunk))
		if err := c.writeVisionFrameLocked(visionCmdContinue, chunk, padLen); err != nil {
			return consumed, err
		}
		consumed += len(chunk)
		c.packetsWritten++
	}

	return len(p), nil
}

func (c *visionConn) CloseWrite() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closedWrite {
		return nil
	}
	c.closedWrite = true

	if c.writePadding {
		padLen := visionRandInt(1, 256)
		_ = c.writeVisionFrameLocked(visionCmdEnd, nil, padLen)
		c.writePadding = false
	}
	if c.writeDirect && c.rawNetConn != nil {
		closeWrite(c.rawNetConn)
		return nil
	}
	closeWrite(c.Conn)
	return nil
}

func (c *visionConn) Close() error {
	if (c.writeDirectAtomic.Load() || c.readDirectAtomic.Load()) && c.rawNetConn != nil {
		return c.rawNetConn.Close()
	}
	return c.Conn.Close()
}
