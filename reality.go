package main

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	realityReaderBufSize      = 16384 + 16
	defaultRealityMaxTimeDiff = 120 * time.Second
	realityReplayTTLSlack     = 30 * time.Second
	maxRealityReplayEntries   = 65536
)

// realityReplayCache 双代有界 SessionID 重放防护缓存（防止在 max_time_diff 窗口内重放合法 ClientHello）
type realityReplayCache struct {
	mu   sync.Mutex
	cur  map[[32]byte]int64
	prev map[[32]byte]int64
	max  int
	ttl  time.Duration
}

func newRealityReplayCache(maxEntries int, ttl time.Duration) *realityReplayCache {
	if maxEntries <= 0 {
		maxEntries = maxRealityReplayEntries
	}
	if ttl <= 0 {
		ttl = defaultRealityMaxTimeDiff + realityReplayTTLSlack
	}
	return &realityReplayCache{
		cur:  make(map[[32]byte]int64),
		prev: make(map[[32]byte]int64),
		max:  maxEntries,
		ttl:  ttl,
	}
}

func (c *realityReplayCache) seenOrAdd(sid [32]byte, now time.Time) bool {
	nowNano := now.UnixNano()
	expNano := now.Add(c.ttl).UnixNano()

	c.mu.Lock()
	defer c.mu.Unlock()

	if exp, ok := c.cur[sid]; ok && nowNano < exp {
		return true
	}
	if exp, ok := c.prev[sid]; ok && nowNano < exp {
		return true
	}
	if len(c.cur) >= c.max {
		c.prev = c.cur
		c.cur = make(map[[32]byte]int64)
	}
	c.cur[sid] = expNano
	return false
}

var realityReaderPool = sync.Pool{
	New: func() any {
		return bufio.NewReaderSize(nil, realityReaderBufSize)
	},
}

func acquireRealityReader(r io.Reader) *bufio.Reader {
	br := realityReaderPool.Get().(*bufio.Reader)
	br.Reset(r)
	return br
}

func releaseRealityReader(br *bufio.Reader) {
	if br != nil {
		br.Reset(nil)
		realityReaderPool.Put(br)
	}
}

// RealityConfig Reality 伪装配置：借用真实海外大站证书，消除服务端 TLS 特征并反弹主动探测
type RealityConfig struct {
	Dest        string   `json:"dest"`                    // 真实伪装目标地址，例如 "www.microsoft.com:443" 或 "gateway.icloud.com:443"
	ServerNames []string `json:"server_names"`            // 允许的 SNI 列表
	PrivateKey  string   `json:"private_key"`             // X25519 服务端私钥 (Base64URL)
	PublicKey   string   `json:"public_key"`              // X25519 客户端连接公钥 (Base64URL)
	ShortIDs    []string `json:"short_ids"`               // 客户端鉴权短 ID 列表（十六进制，0..8 字节）
	MaxTimeDiff Duration `json:"max_time_diff,omitempty"` // 允许的最大客户端时钟偏差（默认 120s）
}

// GenerateX25519Keypair 使用标准库 crypto/ecdh 生成合法的 X25519 密钥对
func GenerateX25519Keypair() (string, string, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate x25519: %w", err)
	}
	privStr := base64.RawURLEncoding.EncodeToString(priv.Bytes())
	pubStr := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	return privStr, pubStr, nil
}

// GenerateShortID 生成 8 字节 (16 字符 hex) 随机鉴权 ShortID
func GenerateShortID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func decodeRealityKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty reality key")
	}
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if raw, err := enc.DecodeString(s); err == nil && len(raw) == 32 {
			return raw, nil
		}
	}
	return nil, errors.New("invalid reality x25519 key (expected 32-byte base64url/base64)")
}

func parseRealityShortID(s string) ([8]byte, error) {
	var sid [8]byte
	s = strings.TrimSpace(s)
	if s == "" {
		return sid, nil
	}
	if len(s) > 16 || len(s)%2 != 0 {
		return sid, fmt.Errorf("invalid reality short_id %q: expected even-length hex up to 16 chars", s)
	}
	raw, err := hex.DecodeString(s)
	if err != nil {
		return sid, fmt.Errorf("invalid reality short_id %q: %w", s, err)
	}
	copy(sid[:], raw)
	return sid, nil
}

// hkdfSHA256 实现 RFC 5869 HKDF-SHA256，供 REALITY authKey 派生使用
func hkdfSHA256(secret, salt, info []byte, n int) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	ext := hmac.New(sha256.New, salt)
	ext.Write(secret)
	prk := ext.Sum(nil)

	out := make([]byte, 0, n)
	var prev []byte
	for i := byte(1); len(out) < n; i++ {
		m := hmac.New(sha256.New, prk)
		m.Write(prev)
		m.Write(info)
		m.Write([]byte{i})
		prev = m.Sum(nil)
		out = append(out, prev...)
	}
	return out[:n]
}

type realityCertASN1 struct {
	TBSCertificate     asn1.RawValue
	SignatureAlgorithm asn1.RawValue
	SignatureValue     asn1.BitString
}

// generateRealityTempCert 按 XTLS/REALITY 规范签发单连接临时 Ed25519 证书，
// 将 X.509 证书的 SignatureValue 设为 HMAC-SHA512(authKey, ed25519Pub)，供客户端用服务端 pbk 校验身份。
// 先用真实 tmpPriv 通过 x509.CreateCertificate 构造标准 DER（兼容 Go 1.25+ 的 signTBS 自检），
// 再通过 ASN.1 精确替换 SignatureValue 为 64 字节 HMAC-SHA512。
func generateRealityTempCert(authKey []byte, sni string) (tls.Certificate, error) {
	tmpPub, tmpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	snLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	sn, err := rand.Int(rand.Reader, snLimit)
	if err != nil {
		return tls.Certificate{}, err
	}
	cn := sni
	if cn == "" {
		cn = "www.microsoft.com"
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		DNSNames:              []string{cn},
		SignatureAlgorithm:    x509.PureEd25519,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	rawDER, err := x509.CreateCertificate(rand.Reader, tpl, tpl, tmpPub, tmpPriv)
	if err != nil {
		return tls.Certificate{}, err
	}
	var certASN1 realityCertASN1
	if rest, err := asn1.Unmarshal(rawDER, &certASN1); err != nil || len(rest) != 0 {
		return tls.Certificate{}, fmt.Errorf("unmarshal reality temp cert: %w", err)
	}
	mac := hmac.New(sha512.New, authKey)
	mac.Write(tmpPub)
	sig := mac.Sum(nil)
	certASN1.SignatureValue = asn1.BitString{Bytes: sig, BitLength: len(sig) * 8}

	der, err := asn1.Marshal(certASN1)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("marshal reality temp cert: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  tmpPriv,
		Leaf:        leaf,
	}, nil
}

type realityHandler struct {
	dest        string
	serverNames map[string]struct{}
	privKey     *ecdh.PrivateKey
	shortIDs    [][8]byte
	maxTimeDiff time.Duration
	nextProtos  []string
	replay      *realityReplayCache
	inner       Handler
	guard       *Guard
	lim         Limits
}

func newRealityHandler(cfg *RealityConfig, inner Handler, g *Guard, lim Limits, customTLS *tls.Config) (*realityHandler, error) {
	if cfg == nil || cfg.Dest == "" {
		return nil, errors.New("reality requires dest (e.g. www.microsoft.com:443)")
	}

	var privKey *ecdh.PrivateKey
	if strings.TrimSpace(cfg.PrivateKey) == "" {
		priv, pub, err := GenerateX25519Keypair()
		if err != nil {
			return nil, fmt.Errorf("reality keygen: %w", err)
		}
		rawPriv, err := decodeRealityKey(priv)
		if err != nil {
			return nil, fmt.Errorf("reality decode generated key: %w", err)
		}
		privKey, err = ecdh.X25519().NewPrivateKey(rawPriv)
		if err != nil {
			return nil, fmt.Errorf("reality init generated key: %w", err)
		}
		cfg.PrivateKey = priv
		cfg.PublicKey = pub
		slog.Info("auto-generated reality x25519 keypair", "pub", pub)
	} else {
		rawPriv, err := decodeRealityKey(cfg.PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("reality private_key: %w", err)
		}
		privKey, err = ecdh.X25519().NewPrivateKey(rawPriv)
		if err != nil {
			return nil, fmt.Errorf("reality x25519 private_key: %w", err)
		}
		if strings.TrimSpace(cfg.PublicKey) == "" {
			cfg.PublicKey = base64.RawURLEncoding.EncodeToString(privKey.PublicKey().Bytes())
		}
	}

	if len(cfg.ShortIDs) == 0 {
		cfg.ShortIDs = []string{GenerateShortID()}
	}

	shortIDs := make([][8]byte, 0, len(cfg.ShortIDs))
	for _, s := range cfg.ShortIDs {
		sid, err := parseRealityShortID(s)
		if err != nil {
			return nil, err
		}
		shortIDs = append(shortIDs, sid)
	}

	maxTimeDiff := cfg.MaxTimeDiff.Duration
	if maxTimeDiff <= 0 {
		maxTimeDiff = defaultRealityMaxTimeDiff
	}

	nextProtos := []string{"http/1.1"}
	if customTLS != nil && len(customTLS.NextProtos) > 0 {
		nextProtos = append([]string(nil), customTLS.NextProtos...)
	}

	h := &realityHandler{
		dest:        cfg.Dest,
		serverNames: make(map[string]struct{}, len(cfg.ServerNames)),
		privKey:     privKey,
		shortIDs:    shortIDs,
		maxTimeDiff: maxTimeDiff,
		nextProtos:  nextProtos,
		replay:      newRealityReplayCache(maxRealityReplayEntries, maxTimeDiff+realityReplayTTLSlack),
		inner:       inner,
		guard:       g,
		lim:         lim,
	}
	for _, sn := range cfg.ServerNames {
		if trimmed := strings.ToLower(strings.TrimSpace(sn)); trimmed != "" {
			h.serverNames[trimmed] = struct{}{}
		}
	}
	return h, nil
}

type clientHelloInfo struct {
	sni             string
	clientRandom    []byte
	sessionID       []byte
	clientX25519Pub []byte
	aad             []byte // 原始 ClientHello Handshake 报文（从 0x01 起）并将 32B SessionID 置零
}

// sniffClientHello 嗅探并解析 TLS ClientHello，提取 SNI、ClientRandom、SessionID、X25519 KeyShare 与零化 SessionID 的 AAD，同时保留已读字节
func sniffClientHello(r *bufio.Reader) (*clientHelloInfo, error) {
	// TLS Record Header: 5 字节 [0x16, 0x03, 0x01/0x03, Length 2B]
	header, err := r.Peek(5)
	if err != nil {
		return nil, err
	}
	if header[0] != 0x16 { // 不是 TLS Handshake
		return nil, errors.New("not a tls handshake")
	}
	recordLen := int(header[3])<<8 | int(header[4])
	if recordLen < 4 || recordLen > 16384 {
		return nil, errors.New("invalid tls record length")
	}

	totalLen := 5 + recordLen
	rawRecord, err := r.Peek(totalLen)
	if err != nil {
		return nil, err
	}

	// Handshake Header: Type(1B=0x01) + Length(3B)
	if rawRecord[5] != 0x01 {
		return nil, errors.New("not a client hello")
	}
	hsBodyLen := int(rawRecord[6])<<16 | int(rawRecord[7])<<8 | int(rawRecord[8])
	hsTotalLen := 4 + hsBodyLen
	if hsTotalLen > recordLen {
		return nil, errors.New("fragmented or truncated client hello")
	}
	hsMsg := rawRecord[5 : 5+hsTotalLen]

	// Handshake Header(4B) + LegacyVersion(2B) + Random(32B) + SessionIDLen(1B) = 39B
	if len(hsMsg) < 39 {
		return nil, errors.New("truncated client hello")
	}

	info := &clientHelloInfo{
		clientRandom: append([]byte(nil), hsMsg[6:38]...),
	}

	sessIDLen := int(hsMsg[38])
	idx := 39
	if idx+sessIDLen > len(hsMsg) {
		return nil, errors.New("truncated session id")
	}
	if sessIDLen > 0 {
		info.sessionID = append([]byte(nil), hsMsg[idx:idx+sessIDLen]...)
	}
	if sessIDLen == 32 {
		// 构造用于 AES-GCM 验签的 AAD：复制完整 ClientHello Handshake 报文并将 32B SessionID 置零
		aad := make([]byte, len(hsMsg))
		copy(aad, hsMsg)
		clear(aad[39 : 39+32])
		info.aad = aad
	}
	idx += sessIDLen

	// Cipher Suites
	if idx+2 > len(hsMsg) {
		return nil, errors.New("truncated cipher suites")
	}
	csLen := int(hsMsg[idx])<<8 | int(hsMsg[idx+1])
	idx += 2 + csLen
	if idx > len(hsMsg) {
		return nil, errors.New("truncated cipher suites body")
	}

	// Compression Methods
	if idx+1 > len(hsMsg) {
		return nil, errors.New("truncated compression")
	}
	compLen := int(hsMsg[idx])
	idx += 1 + compLen
	if idx > len(hsMsg) {
		return nil, errors.New("truncated compression body")
	}

	// Extensions
	if idx+2 > len(hsMsg) {
		return info, nil
	}
	extTotalLen := int(hsMsg[idx])<<8 | int(hsMsg[idx+1])
	idx += 2
	end := idx + extTotalLen
	if end > len(hsMsg) {
		end = len(hsMsg)
	}

	for idx+4 <= end {
		extType := uint16(hsMsg[idx])<<8 | uint16(hsMsg[idx+1])
		extLen := int(hsMsg[idx+2])<<8 | int(hsMsg[idx+3])
		idx += 4
		if idx+extLen > end {
			break
		}
		extData := hsMsg[idx : idx+extLen]
		switch extType {
		case 0x0000: // Server Name Indication (SNI)
			if len(extData) >= 2 {
				listLen := int(extData[0])<<8 | int(extData[1])
				listEnd := 2 + listLen
				if listEnd > len(extData) {
					listEnd = len(extData)
				}
				for p := 2; p+3 <= listEnd; {
					nameType := extData[p]
					nameLen := int(extData[p+1])<<8 | int(extData[p+2])
					p += 3
					if p+nameLen > listEnd {
						break
					}
					if nameType == 0x00 {
						info.sni = strings.ToLower(string(extData[p : p+nameLen]))
						break
					}
					p += nameLen
				}
			}

		case 0x0033: // TLS 1.3 key_share
			if len(extData) >= 2 {
				sharesLen := int(extData[0])<<8 | int(extData[1])
				sharesEnd := 2 + sharesLen
				if sharesEnd > len(extData) {
					sharesEnd = len(extData)
				}
				for p := 2; p+4 <= sharesEnd; {
					group := uint16(extData[p])<<8 | uint16(extData[p+1])
					keyLen := int(extData[p+2])<<8 | int(extData[p+3])
					p += 4
					if p+keyLen > sharesEnd {
						break
					}
					if group == 0x001d && keyLen == 32 && len(info.clientX25519Pub) == 0 {
						info.clientX25519Pub = append([]byte(nil), extData[p:p+32]...)
						break
					}
					p += keyLen
				}
			}
		}
		idx += extLen
	}

	return info, nil
}

// authenticate 执行标准 XTLS/REALITY 客户端握手鉴权，成功时返回 16 字节 authKey
func (h *realityHandler) authenticate(info *clientHelloInfo, now time.Time) ([]byte, bool) {
	if h.privKey == nil || info == nil {
		return nil, false
	}
	if len(info.clientRandom) != 32 || len(info.sessionID) != 32 || len(info.clientX25519Pub) != 32 || len(info.aad) < 71 {
		return nil, false
	}
	clientPub, err := ecdh.X25519().NewPublicKey(info.clientX25519Pub)
	if err != nil {
		return nil, false
	}
	sharedKey, err := h.privKey.ECDH(clientPub)
	if err != nil {
		return nil, false
	}

	authKey := hkdfSHA256(sharedKey, info.clientRandom[:20], []byte("REALITY"), 16)
	block, err := aes.NewCipher(authKey)
	if err != nil {
		return nil, false
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, false
	}
	plain, err := aead.Open(nil, info.clientRandom[20:32], info.sessionID, info.aad)
	if err != nil || len(plain) != 16 {
		return nil, false
	}

	// 校验客户端时间戳偏差
	clientTS := int64(binary.BigEndian.Uint32(plain[4:8]))
	diff := now.Unix() - clientTS
	if diff < 0 {
		diff = -diff
	}
	if h.maxTimeDiff > 0 && time.Duration(diff)*time.Second > h.maxTimeDiff {
		return nil, false
	}

	// 校验 ShortID 是否匹配服务端白名单（常量时间比对）
	if len(h.shortIDs) > 0 {
		matched := false
		for i := range h.shortIDs {
			if subtle.ConstantTimeCompare(h.shortIDs[i][:], plain[8:16]) == 1 {
				matched = true
				break
			}
		}
		if !matched {
			return nil, false
		}
	}

	if h.replay != nil {
		var sidKey [32]byte
		copy(sidKey[:], info.sessionID)
		if h.replay.seenOrAdd(sidKey, now) {
			return nil, false
		}
	}

	return authKey, true
}

func (h *realityHandler) handle(ctx context.Context, c net.Conn) {
	ip := addrOf(c)
	hsTimeout := h.lim.HandshakeTimeout.Duration
	if hsTimeout <= 0 {
		hsTimeout = 10 * time.Second
	}
	_ = c.SetDeadline(time.Now().Add(hsTimeout))
	br := acquireRealityReader(c)
	defer releaseRealityReader(br)

	info, err := sniffClientHello(br)
	if err != nil {
		if br.Buffered() == 0 {
			return
		}
		// 非 TLS 请求或截断首包，直接回落透传到真实目标站
		h.fallbackToDest(ctx, c, br)
		return
	}

	// 校验 SNI 是否在允许列表（如果配置了 server_names）
	if len(h.serverNames) > 0 {
		if _, ok := h.serverNames[info.sni]; !ok {
			h.fallbackToDest(ctx, c, br)
			return
		}
	}

	// 执行标准 XTLS/REALITY 密码学鉴权；未通过鉴权的任何请求（包括同 SNI 主动探测）一律透明回落至真实 dest，
	// 绝不向探测方下发本地自签名证书，也不触发 guard.Fail 避免自封。
	authKey, ok := h.authenticate(info, time.Now())
	if !ok {
		slog.Debug("reality auth failed, falling back to dest", "remote", ip, "sni", info.sni)
		h.fallbackToDest(ctx, c, br)
		return
	}

	cert, err := generateRealityTempCert(authKey, info.sni)
	if err != nil {
		slog.Debug("reality temp cert generation failed", "remote", ip, "err", err)
		h.fallbackToDest(ctx, c, br)
		return
	}

	connTLSCfg := &tls.Config{
		Certificates:           []tls.Certificate{cert},
		MinVersion:             tls.VersionTLS13,
		NextProtos:             h.nextProtos,
		SessionTicketsDisabled: true,
	}

	// 保持 HandshakeTimeout 截止时间覆盖 tc.Handshake() 全过程，仅在握手成功后清除
	client := &bufConn{Conn: c, r: br}
	tc := tls.Server(client, connTLSCfg)
	if err := tc.Handshake(); err != nil {
		slog.Debug("reality tls handshake failed", "remote", ip, "err", err)
		return
	}
	_ = tc.SetDeadline(time.Time{})
	h.inner(ctx, tc)
}

// fallbackToDest 将探测流量零篡改重定向给真实海外大站，完全伪装目标站行为
func (h *realityHandler) fallbackToDest(ctx context.Context, c net.Conn, br *bufio.Reader) {
	d := net.Dialer{Timeout: 5 * time.Second}
	target, err := d.DialContext(ctx, "tcp", h.dest)
	if err != nil {
		slog.Debug("reality fallback connect failed", "dest", h.dest, "err", err)
		return
	}
	_ = c.SetDeadline(time.Time{})
	relay(&bufConn{Conn: c, r: br}, target, clampFallbackIdleTimeout(h.lim.IdleTimeout.Duration))
}
