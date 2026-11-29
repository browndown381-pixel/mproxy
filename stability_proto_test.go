package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// captureRealClientHello captures an authentic TLS ClientHello emitted by crypto/tls.Client.
func captureRealClientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		tc := tls.Client(c1, &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: true,
		})
		_ = tc.Handshake()
	}()

	buf := make([]byte, 8192)
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := c2.Read(buf)
	if err != nil {
		t.Fatalf("failed to capture ClientHello: %v", err)
	}
	return append([]byte(nil), buf[:n]...)
}

// buildRealityClientHello constructs an authentic TLS 1.3 + XTLS/REALITY ClientHello record
// with a real X25519 key_share (0x001d), AES-128-GCM encrypted SessionID, and optional RFC 7685 padding.
func buildRealityClientHello(t *testing.T, serverPubB64, sni, shortIDHex string, ts time.Time, padSize int) (record []byte, hsMsg []byte, clientEphPriv *ecdh.PrivateKey, authKey []byte) {
	t.Helper()

	rawSrvPub, err := decodeRealityKey(serverPubB64)
	if err != nil {
		t.Fatalf("decode server pubkey: %v", err)
	}
	srvPub, err := ecdh.X25519().NewPublicKey(rawSrvPub)
	if err != nil {
		t.Fatalf("parse server pubkey: %v", err)
	}
	clientEphPriv, err = ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate client x25519: %v", err)
	}
	clientPubBytes := clientEphPriv.PublicKey().Bytes()

	var clientRandom [32]byte
	if _, err := rand.Read(clientRandom[:]); err != nil {
		t.Fatalf("rand clientRandom: %v", err)
	}

	var exts bytes.Buffer
	// 1. SNI (0x0000)
	if sni != "" {
		sniBytes := []byte(sni)
		var sniExt bytes.Buffer
		_ = binary.Write(&sniExt, binary.BigEndian, uint16(len(sniBytes)+3))
		sniExt.WriteByte(0x00)
		_ = binary.Write(&sniExt, binary.BigEndian, uint16(len(sniBytes)))
		sniExt.Write(sniBytes)
		_ = binary.Write(&exts, binary.BigEndian, uint16(0x0000))
		_ = binary.Write(&exts, binary.BigEndian, uint16(sniExt.Len()))
		exts.Write(sniExt.Bytes())
	}
	// 2. supported_groups (0x000a): X25519 (0x001d)
	exts.Write([]byte{0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d})
	// 3. signature_algorithms (0x000d): Ed25519 (0x0807), ECDSA-P256-SHA256 (0x0403)
	exts.Write([]byte{0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x08, 0x07, 0x04, 0x03})
	// 4. ALPN (0x0010): "http/1.1"
	alpn := []byte("http/1.1")
	var alpnExt bytes.Buffer
	_ = binary.Write(&alpnExt, binary.BigEndian, uint16(1+len(alpn)))
	alpnExt.WriteByte(byte(len(alpn)))
	alpnExt.Write(alpn)
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0010))
	_ = binary.Write(&exts, binary.BigEndian, uint16(alpnExt.Len()))
	exts.Write(alpnExt.Bytes())
	// 5. supported_versions (0x002b): TLS 1.3 (0x0304)
	exts.Write([]byte{0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04})
	// 6. key_share (0x0033): prepend GREASE entry (0x2a2a) before X25519 (0x001d) + 32B pubkey
	// to verify multi-entry key_share parsing (as emitted by Chrome/uTLS/post-quantum clients).
	var ksEntries bytes.Buffer
	_ = binary.Write(&ksEntries, binary.BigEndian, uint16(0x2a2a))
	_ = binary.Write(&ksEntries, binary.BigEndian, uint16(1))
	ksEntries.WriteByte(0x00)
	_ = binary.Write(&ksEntries, binary.BigEndian, uint16(0x001d))
	_ = binary.Write(&ksEntries, binary.BigEndian, uint16(len(clientPubBytes)))
	ksEntries.Write(clientPubBytes)

	var ksExt bytes.Buffer
	_ = binary.Write(&ksExt, binary.BigEndian, uint16(ksEntries.Len()))
	ksExt.Write(ksEntries.Bytes())
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0033))
	_ = binary.Write(&exts, binary.BigEndian, uint16(ksExt.Len()))
	exts.Write(ksExt.Bytes())
	// 7. Optional RFC 7685 Padding (0x0015) for >8KB post-quantum size testing
	if padSize > 0 {
		_ = binary.Write(&exts, binary.BigEndian, uint16(0x0015))
		_ = binary.Write(&exts, binary.BigEndian, uint16(padSize))
		exts.Write(make([]byte, padSize))
	}

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})             // legacy_version TLS 1.2
	body.Write(clientRandom[:])                // Random (32B)
	body.WriteByte(32)                         // SessionID len = 32
	body.Write(make([]byte, 32))               // Zeroed SessionID placeholder for AAD
	body.Write([]byte{0x00, 0x02, 0x13, 0x01}) // TLS_AES_128_GCM_SHA256
	body.Write([]byte{0x01, 0x00})             // legacy_compression_methods: null
	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	hsBody := body.Bytes()
	hsMsg = make([]byte, 4+len(hsBody))
	hsMsg[0] = 0x01 // ClientHello
	hsMsg[1] = byte(len(hsBody) >> 16)
	hsMsg[2] = byte(len(hsBody) >> 8)
	hsMsg[3] = byte(len(hsBody))
	copy(hsMsg[4:], hsBody)

	// Derive REALITY authKey and encrypt 16-byte plaintext into hsMsg[39:71] using zeroed hsMsg as AAD
	sharedKey, err := clientEphPriv.ECDH(srvPub)
	if err != nil {
		t.Fatalf("client x25519 ecdh: %v", err)
	}
	authKey = hkdfSHA256(sharedKey, clientRandom[:20], []byte("REALITY"), 16)
	block, err := aes.NewCipher(authKey)
	if err != nil {
		t.Fatalf("aes cipher: %v", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("gcm: %v", err)
	}

	sid, err := parseRealityShortID(shortIDHex)
	if err != nil {
		t.Fatalf("parse shortID: %v", err)
	}
	var plain [16]byte
	plain[0], plain[1], plain[2], plain[3] = 1, 8, 24, 0
	binary.BigEndian.PutUint32(plain[4:8], uint32(ts.Unix()))
	copy(plain[8:16], sid[:])

	aad := append([]byte(nil), hsMsg...)
	sealed := aead.Seal(nil, clientRandom[20:32], plain[:], aad)
	copy(hsMsg[39:71], sealed)

	record = make([]byte, 5+len(hsMsg))
	record[0] = 0x16
	record[1], record[2] = 0x03, 0x01
	binary.BigEndian.PutUint16(record[3:5], uint16(len(hsMsg)))
	copy(record[5:], hsMsg)
	return record, hsMsg, clientEphPriv, authKey
}

// --- Minimal RFC 8446 TLS 1.3 client helper for verifying REALITY end-to-end ---

func tls13HKDFExtract(salt, ikm []byte) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	m := hmac.New(sha256.New, salt)
	m.Write(ikm)
	return m.Sum(nil)
}

func tls13HKDFExpandLabel(secret []byte, label string, ctx []byte, length int) []byte {
	fullLabel := "tls13 " + label
	var info bytes.Buffer
	_ = binary.Write(&info, binary.BigEndian, uint16(length))
	info.WriteByte(byte(len(fullLabel)))
	info.WriteString(fullLabel)
	info.WriteByte(byte(len(ctx)))
	info.Write(ctx)

	out := make([]byte, 0, length)
	var prev []byte
	for i := byte(1); len(out) < length; i++ {
		m := hmac.New(sha256.New, secret)
		m.Write(prev)
		m.Write(info.Bytes())
		m.Write([]byte{i})
		prev = m.Sum(nil)
		out = append(out, prev...)
	}
	return out[:length]
}

func tls13DeriveSecret(secret []byte, label string, transcriptHash []byte) []byte {
	return tls13HKDFExpandLabel(secret, label, transcriptHash, sha256.Size)
}

func tls13RecordNonce(iv []byte, seq uint64) []byte {
	nonce := append([]byte(nil), iv...)
	var seqBytes [8]byte
	binary.BigEndian.PutUint64(seqBytes[:], seq)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= seqBytes[i]
	}
	return nonce
}

func tls13WriteRecord(w io.Writer, aead cipher.AEAD, iv []byte, seq *uint64, innerType byte, payload []byte) error {
	inner := make([]byte, len(payload)+1)
	copy(inner, payload)
	inner[len(payload)] = innerType
	ctLen := len(inner) + aead.Overhead()
	hdr := []byte{0x17, 0x03, 0x03, byte(ctLen >> 8), byte(ctLen)}
	nonce := tls13RecordNonce(iv, *seq)
	*seq++
	ct := aead.Seal(nil, nonce, inner, hdr)
	_, err := w.Write(append(hdr, ct...))
	return err
}

func tls13ReadEncryptedRecord(r io.Reader, aead cipher.AEAD, iv []byte, seq *uint64) (byte, []byte, error) {
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return 0, nil, err
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		body := make([]byte, recLen)
		if _, err := io.ReadFull(r, body); err != nil {
			return 0, nil, err
		}
		if hdr[0] == 0x14 { // ChangeCipherSpec middlebox compat
			continue
		}
		if hdr[0] != 0x17 {
			return 0, nil, fmt.Errorf("unexpected tls record type 0x%02x", hdr[0])
		}
		nonce := tls13RecordNonce(iv, *seq)
		*seq++
		plain, err := aead.Open(nil, nonce, body, hdr[:])
		if err != nil {
			return 0, nil, fmt.Errorf("decrypt tls13 record: %w", err)
		}
		end := len(plain) - 1
		for end >= 0 && plain[end] == 0 {
			end--
		}
		if end < 0 {
			return 0, nil, fmt.Errorf("empty tls13 inner plaintext")
		}
		return plain[end], plain[:end], nil
	}
}

type realityTLS13Client struct {
	conn     net.Conn
	cAPAEAD  cipher.AEAD
	cAPIV    []byte
	cAPSeq   uint64
	sAPAEAD  cipher.AEAD
	sAPIV    []byte
	sAPSeq   uint64
	peerCert *x509.Certificate
	authKey  []byte
}

func dialRealityTLS13(t *testing.T, addr, serverPubB64, sni, shortIDHex string, padSize int) *realityTLS13Client {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial reality server: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	chRecord, chHS, clientPriv, authKey := buildRealityClientHello(t, serverPubB64, sni, shortIDHex, time.Now(), padSize)
	if _, err := conn.Write(chRecord); err != nil {
		conn.Close()
		t.Fatalf("write ClientHello: %v", err)
	}

	// Read ServerHello record (plaintext 0x16)
	var shHdr [5]byte
	if _, err := io.ReadFull(conn, shHdr[:]); err != nil {
		conn.Close()
		t.Fatalf("read ServerHello header: %v", err)
	}
	if shHdr[0] != 0x16 {
		conn.Close()
		t.Fatalf("expected Handshake record 0x16 for ServerHello, got 0x%02x", shHdr[0])
	}
	shRecLen := int(binary.BigEndian.Uint16(shHdr[3:5]))
	shHS := make([]byte, shRecLen)
	if _, err := io.ReadFull(conn, shHS); err != nil {
		conn.Close()
		t.Fatalf("read ServerHello body: %v", err)
	}
	if len(shHS) < 42 || shHS[0] != 0x02 {
		conn.Close()
		t.Fatalf("expected ServerHello (0x02), got len=%d type=0x%02x", len(shHS), shHS[0])
	}

	// Parse ServerHello key_share (0x0033 -> group 0x001d)
	idx := 4 + 2 + 32 // header + version + random
	sessLen := int(shHS[idx])
	idx += 1 + sessLen + 2 + 1 // sessID + cipherSuite(2B) + compression(1B)
	extLen := int(binary.BigEndian.Uint16(shHS[idx : idx+2]))
	idx += 2
	extEnd := idx + extLen
	var srvX25519Bytes []byte
	for idx+4 <= extEnd {
		et := binary.BigEndian.Uint16(shHS[idx : idx+2])
		el := int(binary.BigEndian.Uint16(shHS[idx+2 : idx+4]))
		idx += 4
		if et == 0x0033 && el >= 4 {
			grp := binary.BigEndian.Uint16(shHS[idx : idx+2])
			kl := int(binary.BigEndian.Uint16(shHS[idx+2 : idx+4]))
			if grp == 0x001d && kl == 32 && 4+kl <= el {
				srvX25519Bytes = append([]byte(nil), shHS[idx+4:idx+4+32]...)
			}
		}
		idx += el
	}
	if len(srvX25519Bytes) != 32 {
		conn.Close()
		t.Fatalf("missing X25519 key_share in ServerHello")
	}

	srvEphPub, err := ecdh.X25519().NewPublicKey(srvX25519Bytes)
	if err != nil {
		conn.Close()
		t.Fatalf("parse server ephemeral key: %v", err)
	}
	tlsShared, err := clientPriv.ECDH(srvEphPub)
	if err != nil {
		conn.Close()
		t.Fatalf("tls13 ecdh: %v", err)
	}

	// TLS 1.3 handshake key schedule
	emptyHash := sha256.Sum256(nil)
	earlySecret := tls13HKDFExtract(make([]byte, 32), make([]byte, 32))
	derived1 := tls13DeriveSecret(earlySecret, "derived", emptyHash[:])
	handshakeSecret := tls13HKDFExtract(derived1, tlsShared)

	transcript := sha256.New()
	transcript.Write(chHS)
	transcript.Write(shHS)
	thCHSH := transcript.Sum(nil)

	clientHS := tls13DeriveSecret(handshakeSecret, "c hs traffic", thCHSH)
	serverHS := tls13DeriveSecret(handshakeSecret, "s hs traffic", thCHSH)

	sHSBlock, _ := aes.NewCipher(tls13HKDFExpandLabel(serverHS, "key", nil, 16))
	sHSAEAD, _ := cipher.NewGCM(sHSBlock)
	sHSIV := tls13HKDFExpandLabel(serverHS, "iv", nil, 12)
	var sHSSeq uint64

	cHSBlock, _ := aes.NewCipher(tls13HKDFExpandLabel(clientHS, "key", nil, 16))
	cHSAEAD, _ := cipher.NewGCM(cHSBlock)
	cHSIV := tls13HKDFExpandLabel(clientHS, "iv", nil, 12)
	var cHSSeq uint64

	// Read encrypted handshake messages: EncryptedExtensions(8), Certificate(11), CertificateVerify(15), Finished(20)
	var hsBuf []byte
	var peerCert *x509.Certificate
	var gotFinished bool
	for !gotFinished {
		if len(hsBuf) < 4 {
			ct, data, err := tls13ReadEncryptedRecord(conn, sHSAEAD, sHSIV, &sHSSeq)
			if err != nil {
				conn.Close()
				t.Fatalf("read server handshake record: %v", err)
			}
			if ct != 0x16 {
				conn.Close()
				t.Fatalf("expected inner handshake 0x16, got 0x%02x", ct)
			}
			hsBuf = append(hsBuf, data...)
			continue
		}
		mType := hsBuf[0]
		mLen := int(hsBuf[1])<<16 | int(hsBuf[2])<<8 | int(hsBuf[3])
		if len(hsBuf) < 4+mLen {
			ct, data, err := tls13ReadEncryptedRecord(conn, sHSAEAD, sHSIV, &sHSSeq)
			if err != nil {
				conn.Close()
				t.Fatalf("read continuation handshake record: %v", err)
			}
			if ct != 0x16 {
				conn.Close()
				t.Fatalf("expected inner handshake 0x16, got 0x%02x", ct)
			}
			hsBuf = append(hsBuf, data...)
			continue
		}
		msg := hsBuf[:4+mLen]
		hsBuf = hsBuf[4+mLen:]
		mBody := msg[4:]

		switch mType {
		case 0x08: // EncryptedExtensions
			transcript.Write(msg)

		case 0x0b: // Certificate
			// request_context_len(1B) + cert_list_len(3B) + cert_data_len(3B) + cert_der
			ctxLen := int(mBody[0])
			off := 1 + ctxLen + 3
			certLen := int(mBody[off])<<16 | int(mBody[off+1])<<8 | int(mBody[off+2])
			certDER := mBody[off+3 : off+3+certLen]
			cert, err := x509.ParseCertificate(certDER)
			if err != nil {
				conn.Close()
				t.Fatalf("parse server cert: %v", err)
			}
			peerCert = cert
			// Verify authentic XTLS/REALITY HMAC-SHA512(authKey, ed25519Pub) == cert.Signature!
			edPub, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok {
				conn.Close()
				t.Fatalf("expected Ed25519 public key in REALITY cert, got %T", cert.PublicKey)
			}
			mac := hmac.New(sha512.New, authKey)
			mac.Write(edPub)
			wantSig := mac.Sum(nil)
			if !bytes.Equal(cert.Signature, wantSig) {
				conn.Close()
				t.Fatalf("REALITY cert signature mismatch:\ngot  %x\nwant %x", cert.Signature, wantSig)
			}
			transcript.Write(msg)

		case 0x0f: // CertificateVerify
			if peerCert == nil {
				conn.Close()
				t.Fatal("CertificateVerify received before Certificate")
			}
			sigScheme := binary.BigEndian.Uint16(mBody[0:2])
			sigLen := int(binary.BigEndian.Uint16(mBody[2:4]))
			sig := mBody[4 : 4+sigLen]
			if sigScheme != 0x0807 {
				conn.Close()
				t.Fatalf("expected Ed25519 CertificateVerify (0x0807), got 0x%04x", sigScheme)
			}
			var verifyInput bytes.Buffer
			verifyInput.Write(bytes.Repeat([]byte{0x20}, 64))
			verifyInput.WriteString("TLS 1.3, server CertificateVerify")
			verifyInput.WriteByte(0x00)
			verifyInput.Write(transcript.Sum(nil))
			edPub := peerCert.PublicKey.(ed25519.PublicKey)
			if !ed25519.Verify(edPub, verifyInput.Bytes(), sig) {
				conn.Close()
				t.Fatal("TLS 1.3 CertificateVerify Ed25519 signature verification failed")
			}
			transcript.Write(msg)

		case 0x14: // Server Finished
			sfKey := tls13HKDFExpandLabel(serverHS, "finished", nil, sha256.Size)
			mac := hmac.New(sha256.New, sfKey)
			mac.Write(transcript.Sum(nil))
			if !bytes.Equal(mBody, mac.Sum(nil)) {
				conn.Close()
				t.Fatal("server Finished verify_data mismatch")
			}
			transcript.Write(msg)
			gotFinished = true
		}
	}

	thAfterSF := transcript.Sum(nil)
	// Derive application traffic secrets
	derived2 := tls13DeriveSecret(handshakeSecret, "derived", emptyHash[:])
	masterSecret := tls13HKDFExtract(derived2, make([]byte, 32))
	clientAP := tls13DeriveSecret(masterSecret, "c ap traffic", thAfterSF)
	serverAP := tls13DeriveSecret(masterSecret, "s ap traffic", thAfterSF)

	// Send Client Finished
	cfKey := tls13HKDFExpandLabel(clientHS, "finished", nil, sha256.Size)
	cfMac := hmac.New(sha256.New, cfKey)
	cfMac.Write(thAfterSF)
	cfVerify := cfMac.Sum(nil)
	cfMsg := append([]byte{0x14, 0x00, 0x00, byte(len(cfVerify))}, cfVerify...)
	if err := tls13WriteRecord(conn, cHSAEAD, cHSIV, &cHSSeq, 0x16, cfMsg); err != nil {
		conn.Close()
		t.Fatalf("write Client Finished: %v", err)
	}

	cAPBlock, _ := aes.NewCipher(tls13HKDFExpandLabel(clientAP, "key", nil, 16))
	cAPAEAD, _ := cipher.NewGCM(cAPBlock)
	sAPBlock, _ := aes.NewCipher(tls13HKDFExpandLabel(serverAP, "key", nil, 16))
	sAPAEAD, _ := cipher.NewGCM(sAPBlock)

	return &realityTLS13Client{
		conn:     conn,
		cAPAEAD:  cAPAEAD,
		cAPIV:    tls13HKDFExpandLabel(clientAP, "iv", nil, 12),
		sAPAEAD:  sAPAEAD,
		sAPIV:    tls13HKDFExpandLabel(serverAP, "iv", nil, 12),
		peerCert: peerCert,
		authKey:  authKey,
	}
}

func (c *realityTLS13Client) WriteApp(p []byte) error {
	return tls13WriteRecord(c.conn, c.cAPAEAD, c.cAPIV, &c.cAPSeq, 0x17, p)
}

func (c *realityTLS13Client) ReadApp() ([]byte, error) {
	for {
		ct, data, err := tls13ReadEncryptedRecord(c.conn, c.sAPAEAD, c.sAPIV, &c.sAPSeq)
		if err != nil {
			return nil, err
		}
		if ct == 0x16 { // skip post-handshake messages (e.g., NewSessionTicket if any)
			continue
		}
		if ct != 0x17 {
			return nil, fmt.Errorf("unexpected app record inner type 0x%02x", ct)
		}
		return data, nil
	}
}

func (c *realityTLS13Client) Close() error { return c.conn.Close() }

type fakeRemoteAddrConn struct {
	net.Conn
	raddr net.Addr
}

func (f *fakeRemoteAddrConn) RemoteAddr() net.Addr { return f.raddr }

func startFakeDestTLSServer(t *testing.T, commonName string) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(999),
		Subject:      pkix.Name{CommonName: commonName},
		DNSNames:     []string{commonName, "www.microsoft.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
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
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestEmbeddedFallbackSlowConnDoesNotBlock(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	actualAddr := ln.Addr().String()
	_ = ln.Close()

	if err := StartEmbeddedFallback(ctx, actualAddr); err != nil {
		t.Fatalf("StartEmbeddedFallback failed: %v", err)
	}

	// 1. Open an idle TCP connection that sends 0 bytes and stays open.
	slowIdle, err := net.DialTimeout("tcp", actualAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial slowIdle failed: %v", err)
	}
	defer slowIdle.Close()

	// 2. Also open a stalled partial PROXY protocol v1 connection without '\n'.
	slowProxy, err := net.DialTimeout("tcp", actualAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial slowProxy failed: %v", err)
	}
	defer slowProxy.Close()
	_, _ = slowProxy.Write([]byte("PROXY TCP4 1.2.3.4 "))

	// Give the server loop a brief moment so Accept() would have wedged under the old bug.
	time.Sleep(30 * time.Millisecond)

	// 3. Concurrent legitimate HTTP client must immediately receive 200 OK without waiting for ReadHeaderTimeout.
	start := time.Now()
	client := &http.Client{Timeout: 1500 * time.Millisecond}
	resp, err := client.Get("http://" + actualAddr + "/")
	if err != nil {
		t.Fatalf("concurrent HTTP GET blocked or failed while idle connections were open: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read fallback body: %v", err)
	}
	elapsed := time.Since(start)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Edge Node Gateway") {
		t.Fatalf("unexpected fallback HTTP response: status=%d body=%q", resp.StatusCode, string(body))
	}
	if elapsed >= time.Second {
		t.Fatalf("expected immediate 200 OK (<1s), took %v", elapsed)
	}

	// 4. Malformed PROXY v1 line > 108 bytes without '\n' must be bounded and rejected immediately.
	badProxy, err := net.DialTimeout("tcp", actualAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial badProxy failed: %v", err)
	}
	defer badProxy.Close()
	_ = badProxy.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = badProxy.Write([]byte("PROXY " + strings.Repeat("X", 256)))
	_, _ = io.ReadAll(badProxy) // server closes connection without unbounded memory consumption
}

func TestRealityAuthenticHandshakeEndToEnd(t *testing.T) {
	destTLS := startFakeDestTLSServer(t, "real-dest.microsoft.test")
	lim := testLimits()
	guard := NewGuard(lim)
	t.Cleanup(func() { guard.Close() })

	priv, pub, err := GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}

	// Support full 8-byte hex shortID, short 2-byte zero-padded hex shortID ("abcd"), and empty shortID ("").
	rh, err := newRealityHandler(&RealityConfig{
		Dest:        destTLS,
		ServerNames: []string{"www.microsoft.com"},
		PrivateKey:  priv,
		PublicKey:   pub,
		ShortIDs:    []string{"0123456789abcdef", "abcd", ""},
	}, func(ctx context.Context, c net.Conn) {
		defer c.Close()
		_, _ = io.Copy(c, c)
	}, guard, lim, nil)
	if err != nil {
		t.Fatalf("newRealityHandler failed: %v", err)
	}

	srv := startServer(t, rh.handle, lim)

	for _, tc := range []struct {
		name    string
		shortID string
		padSize int
	}{
		{"full_8B_shortID", "0123456789abcdef", 0},
		{"short_2B_zero_padded_shortID", "abcd", 0},
		{"empty_shortID", "", 0},
		{"large_12KB_post_quantum_ClientHello", "0123456789abcdef", 11000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := dialRealityTLS13(t, srv, pub, "www.microsoft.com", tc.shortID, tc.padSize)
			defer client.Close()

			msg := []byte("hello authentic reality: " + tc.name)
			if err := client.WriteApp(msg); err != nil {
				t.Fatalf("WriteApp failed: %v", err)
			}
			got, err := client.ReadApp()
			if err != nil {
				t.Fatalf("ReadApp failed: %v", err)
			}
			if !bytes.Equal(got, msg) {
				t.Fatalf("inner echo mismatch: got %q, want %q", got, msg)
			}
		})
	}
}

func TestRealityUnauthenticatedSameSNIProbeFallsBackToDest(t *testing.T) {
	const destCN = "authentic-dest.microsoft.test"
	destTLS := startFakeDestTLSServer(t, destCN)
	lim := testLimits()
	lim.BanAfterFailures = 2
	guard := NewGuard(lim)
	t.Cleanup(func() { guard.Close() })

	priv, pub, err := GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}

	rh, err := newRealityHandler(&RealityConfig{
		Dest:        destTLS,
		ServerNames: []string{"www.microsoft.com"},
		PrivateKey:  priv,
		PublicKey:   pub,
		ShortIDs:    []string{"0123456789abcdef"},
	}, func(ctx context.Context, c net.Conn) {
		t.Errorf("inner handler MUST NOT be invoked for unauthenticated/invalid REALITY probes")
		_ = c.Close()
	}, guard, lim, nil)
	if err != nil {
		t.Fatalf("newRealityHandler failed: %v", err)
	}

	// 1. Real crypto/tls.Client probing with matching SNI="www.microsoft.com" (no REALITY auth)
	// MUST transparently receive dest's real certificate (CN=destCN), NOT a local cert, and MUST NOT trigger guard.Fail.
	testPublicIP := netip.MustParseAddr("203.0.113.88")
	authFailBefore := stats.AuthFail.Load()
	for i := 0; i < 4; i++ {
		c1, c2 := net.Pipe()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		wrapped := &fakeRemoteAddrConn{
			Conn:  c2,
			raddr: &net.TCPAddr{IP: net.ParseIP("203.0.113.88"), Port: 50000 + i},
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer wrapped.Close()
			rh.handle(ctx, wrapped)
		}()

		probe := tls.Client(c1, &tls.Config{
			ServerName:         "www.microsoft.com",
			InsecureSkipVerify: true,
		})
		_ = probe.SetDeadline(time.Now().Add(2 * time.Second))
		if err := probe.Handshake(); err != nil {
			_ = c1.Close()
			cancel()
			t.Fatalf("iter %d: probe fallback handshake to real dest failed: %v", i, err)
		}
		certs := probe.ConnectionState().PeerCertificates
		if len(certs) == 0 || certs[0].Subject.CommonName != destCN {
			_ = probe.Close()
			cancel()
			t.Fatalf("iter %d: expected probe to receive dest cert CN=%q, got %+v", i, destCN, certs)
		}
		_ = probe.Close()
		<-done
		cancel()
	}
	if got := stats.AuthFail.Load() - authFailBefore; got != 0 {
		t.Fatalf("same-SNI REALITY probe incremented stats.AuthFail by %d (expected 0)", got)
	}
	if !guard.Acquire(testPublicIP) {
		t.Fatal("public IP was wrongly banned after same-SNI REALITY probes")
	}
	guard.Release(testPublicIP)

	// 2. Wrong ShortID and expired timestamp (>120s skew) must also fall back to dest (never reach inner).
	echoDest := startEchoTCP(t)
	rhEcho, err := newRealityHandler(&RealityConfig{
		Dest:        echoDest,
		ServerNames: []string{"www.microsoft.com"},
		PrivateKey:  priv,
		PublicKey:   pub,
		ShortIDs:    []string{"0123456789abcdef"},
	}, func(ctx context.Context, c net.Conn) {
		t.Errorf("inner handler MUST NOT be invoked for wrong shortID or expired timestamp")
		_ = c.Close()
	}, guard, lim, nil)
	if err != nil {
		t.Fatal(err)
	}
	srvEcho := startServer(t, rhEcho.handle, lim)

	cases := []struct {
		name string
		sid  string
		ts   time.Time
	}{
		{"wrong_short_id", "deadbeefcafebabe", time.Now()},
		{"expired_timestamp", "0123456789abcdef", time.Now().Add(-5 * time.Minute)},
		{"future_timestamp", "0123456789abcdef", time.Now().Add(5 * time.Minute)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec, _, _, _ := buildRealityClientHello(t, pub, "www.microsoft.com", tc.sid, tc.ts, 0)
			conn, err := net.DialTimeout("tcp", srvEcho, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := conn.Write(rec); err != nil {
				t.Fatal(err)
			}
			echoed := make([]byte, len(rec))
			if _, err := io.ReadFull(conn, echoed); err != nil || !bytes.Equal(echoed, rec) {
				t.Fatalf("%s: expected exact fallback echo to dest, err=%v", tc.name, err)
			}
		})
	}
}

func TestRealityHandshakeTimeoutLargeHelloAndNoSelfBan(t *testing.T) {
	echoTCP := startEchoTCP(t)
	lim := testLimits()
	lim.HandshakeTimeout.Duration = 200 * time.Millisecond
	lim.BanAfterFailures = 2
	guard := NewGuard(lim)
	t.Cleanup(func() { guard.Close() })

	priv, pub, err := GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}

	rh, err := newRealityHandler(&RealityConfig{
		Dest:        echoTCP,
		ServerNames: []string{"www.microsoft.com"},
		PrivateKey:  priv,
		PublicKey:   pub,
		ShortIDs:    []string{"0123456789abcdef"},
	}, func(ctx context.Context, c net.Conn) {
		_ = c.Close()
	}, guard, lim, nil)
	if err != nil {
		t.Fatalf("newRealityHandler failed: %v", err)
	}

	// Verify default NextProtos is strictly ["http/1.1"] to avoid breaking HTTP/1.1 fallbacks.
	if len(rh.nextProtos) != 1 || rh.nextProtos[0] != "http/1.1" {
		t.Fatalf("expected nextProtos=[\"http/1.1\"], got %v", rh.nextProtos)
	}

	srv := startServer(t, rh.handle, lim)

	// 1. Stalled AUTHENTICATED REALITY client sending valid ClientHello and stalling before Client Finished
	// must time out and close within HandshakeTimeout (~200ms) instead of hanging forever.
	authHello, _, _, _ := buildRealityClientHello(t, pub, "www.microsoft.com", "0123456789abcdef", time.Now(), 0)
	stalledConn, err := net.DialTimeout("tcp", srv, 2*time.Second)
	if err != nil {
		t.Fatalf("dial reality server: %v", err)
	}
	defer stalledConn.Close()

	start := time.Now()
	if _, err := stalledConn.Write(authHello); err != nil {
		t.Fatalf("write authenticated ClientHello: %v", err)
	}
	_ = stalledConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	firstResp := make([]byte, 5)
	if _, err := io.ReadFull(stalledConn, firstResp); err != nil {
		t.Fatalf("expected TLS ServerHello record from REALITY server, err=%v", err)
	}
	if firstResp[0] != 0x16 {
		t.Fatalf("expected ServerHello record type 0x16, got 0x%02x", firstResp[0])
	}
	// Do NOT send Client Finished; wait for server HandshakeTimeout to close connection.
	_, _ = io.Copy(io.Discard, stalledConn)
	elapsed := time.Since(start)
	if elapsed >= 1500*time.Millisecond {
		t.Fatalf("stalled authenticated reality TLS handshake hung too long (%v), expected ~200ms timeout", elapsed)
	}

	// 2. Post-quantum >8KB (~12KB) REALITY ClientHello must parse cleanly without bufio.ErrBufferFull.
	largeHello, _, _, _ := buildRealityClientHello(t, pub, "www.microsoft.com", "0123456789abcdef", time.Now(), 11000)
	if len(largeHello) <= 8192 {
		t.Fatalf("expected >8KB ClientHello, got %d bytes", len(largeHello))
	}
	info, err := sniffClientHello(bufio.NewReaderSize(bytes.NewReader(largeHello), realityReaderBufSize))
	if err != nil || info.sni != "www.microsoft.com" || len(info.sessionID) != 32 || len(info.clientX25519Pub) != 32 {
		t.Fatalf("12KB ClientHello sniff failed: err=%v info=%+v", err, info)
	}
	if _, ok := rh.authenticate(info, time.Now()); !ok {
		t.Fatal("12KB REALITY ClientHello failed cryptographic authentication")
	}

	// 3. Non-matching SNI must fall back cleanly WITHOUT calling guard.Fail(ip) (no self-ban).
	testPublicIP := netip.MustParseAddr("203.0.113.77")
	wrongHello := captureRealClientHello(t, "unmatched.example.org")
	authFailBefore := stats.AuthFail.Load()
	for i := 0; i < 5; i++ {
		c1, c2 := net.Pipe()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		wrappedServerSide := &fakeRemoteAddrConn{
			Conn:  c2,
			raddr: &net.TCPAddr{IP: net.ParseIP("203.0.113.77"), Port: 40000 + i},
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer wrappedServerSide.Close()
			rh.handle(ctx, wrappedServerSide)
		}()

		_ = c1.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c1.Write(wrongHello)
		echoed := make([]byte, len(wrongHello))
		if _, err := io.ReadFull(c1, echoed); err != nil || !bytes.Equal(echoed, wrongHello) {
			c1.Close()
			cancel()
			t.Fatalf("iter %d: expected clean fallback echo on SNI mismatch, err=%v", i, err)
		}
		_ = c1.Close()
		<-done
		cancel()
	}
	if got := stats.AuthFail.Load() - authFailBefore; got != 0 {
		t.Fatalf("SNI mismatch incremented stats.AuthFail by %d (expected 0)", got)
	}
	if !guard.Acquire(testPublicIP) {
		t.Fatal("public client IP was banned after non-matching SNI fallbacks")
	}
	guard.Release(testPublicIP)
}

func TestVLESSSlowPOSTFallbackDoesNotHang(t *testing.T) {
	// Start a fallback TCP server that reads incoming request bytes until closed.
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
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	lim := testLimits()
	lim.HandshakeTimeout.Duration = 200 * time.Millisecond
	lim.IdleTimeout.Duration = 5 * time.Second
	out := newOut(t)
	guard := NewGuard(lim)
	t.Cleanup(func() { guard.Close() })

	vh, err := newVLESSHandler(ListenerConfig{
		Passwords: []string{"a5e18239-6523-446f-b258-2e06180632a7"},
		Fallback:  fbLn.Addr().String(),
	}, out, guard, lim, nil)
	if err != nil {
		t.Fatal(err)
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	done := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(done)
		defer c2.Close()
		vh.handle(context.Background(), c2)
	}()

	// Send HTTP POST headers declaring a 64KB body, then stall forever without sending the body.
	_, err = c1.Write([]byte("POST /slow HTTP/1.1\r\nHost: example.com\r\nContent-Length: 65536\r\n\r\n"))
	if err != nil {
		t.Fatalf("write slow POST headers: %v", err)
	}

	select {
	case <-done:
		elapsed := time.Since(start)
		if elapsed >= 1500*time.Millisecond {
			t.Fatalf("VLESS slow-POST fallback took too long (%v), expected ~200ms HandshakeTimeout", elapsed)
		}
	case <-time.After(2 * time.Second):
		_ = c1.Close()
		t.Fatal("VLESS slow-POST fallback hung forever instead of timing out within HandshakeTimeout")
	}
}

func TestShadowsocksConcurrentUDPBurstAndConnPoolCleanup(t *testing.T) {
	_, echoUDP := startEchoUDP(t)
	lim := testLimits()
	lim.IdleTimeout.Duration = 2 * time.Second
	out := newOut(t)
	guard := NewGuard(lim)
	t.Cleanup(func() { guard.Close() })
	udpMgr := NewUDPManager(out, 5*time.Second)
	t.Cleanup(func() { udpMgr.Close() })

	sh := newSSHandler(ListenerConfig{
		Type:     "shadowsocks",
		Method:   "aes-256-gcm",
		Password: "burst-test-password-2026",
	}, out, guard, lim, udpMgr)

	// 1. Test ssConn buffer pool cleanup, double-Close safety, and concurrent Close while Read is blocked.
	p1, p2 := net.Pipe()
	sc := newSSConn(p1, sh.key, newReplayFilter(128))
	if sc.rbuf == nil || sc.wbuf == nil {
		t.Fatal("expected newSSConn to acquire pooled rbuf and wbuf")
	}
	readDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		_, rerr := sc.Read(buf)
		readDone <- rerr
	}()
	time.Sleep(15 * time.Millisecond)
	_ = sc.Close()
	_ = sc.Close() // double Close must be a safe no-op without double-Put
	_ = p2.Close()
	select {
	case rerr := <-readDone:
		if rerr == nil {
			t.Fatal("expected blocked Read to fail after concurrent Close")
		}
	case <-time.After(time.Second):
		t.Fatal("blocked ssConn.Read did not unblock after Close")
	}
	if sc.rbuf != nil || sc.wbuf != nil {
		t.Fatal("expected ssConn rbuf and wbuf to be nil after Close returns them to pool")
	}

	// 1b. Test SS TCP auth-failure bounded 64KB drain (no unbounded bandwidth amplification).
	{
		c1, c2 := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer c2.Close()
			sh.handle(context.Background(), c2)
		}()
		_ = c1.SetDeadline(time.Now().Add(2 * time.Second))
		// Send 128KB of invalid ciphertext; server must stop draining after ~64KB and close c2.
		garbage := bytes.Repeat([]byte{0x5a}, 128*1024)
		written, werr := c1.Write(garbage)
		_ = c1.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("ss auth-failure handler did not exit after bounded drain")
		}
		// Header read consumes keyLen+2+ssTag (50B) + LimitReader caps drain at 64KB -> total < 128KB.
		if werr == nil && written == len(garbage) {
			t.Fatalf("expected bounded 64KB drain to close connection before consuming all %d bytes", len(garbage))
		}
	}

	// 2. Test ssIsBanned does not alter Guard's connection counter or global sem.
	bannedIP := netip.MustParseAddr("198.51.100.55")
	limBan := testLimits()
	limBan.MaxConns = 1
	limBan.MaxConnsPerIP = 1
	limBan.BanAfterFailures = 1
	gBan := NewGuard(limBan)
	defer gBan.Close()
	if ssIsBanned(gBan, bannedIP) {
		t.Fatal("clean IP should not be banned")
	}
	gBan.Fail(bannedIP)
	if !ssIsBanned(gBan, bannedIP) {
		t.Fatal("failed IP should be reported banned by ssIsBanned")
	}
	if len(gBan.sem) != 0 || len(gBan.conns) != 0 {
		t.Fatalf("ssIsBanned must not mutate sem (%d) or conns (%d)", len(gBan.sem), len(gBan.conns))
	}

	// 3. Test ServeUDP concurrent burst across multiple clients and clean worker shutdown on ctx.Done().
	uLn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	srvAddr := uLn.LocalAddr().(*net.UDPAddr)
	ctx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		sh.ServeUDP(ctx, uLn)
	}()

	const numClients = 8
	const pktsPerClient = 8
	dstHdr := addrBytes(t, echoUDP)
	var wg sync.WaitGroup
	errCh := make(chan error, numClients)

	for ci := 0; ci < numClients; ci++ {
		wg.Add(1)
		go func(clientIdx int) {
			defer wg.Done()
			cUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
			if err != nil {
				errCh <- err
				return
			}
			defer cUDP.Close()

			wantMsgs := make(map[string]bool, pktsPerClient)
			for pi := 0; pi < pktsPerClient; pi++ {
				msg := fmt.Sprintf("ss-burst-c%d-p%d", clientIdx, pi)
				wantMsgs[msg] = true
				salt := make([]byte, len(sh.key))
				_, _ = rand.Read(salt)
				aead := newGCM(sh.key, salt)
				var nonce [12]byte
				plain := append(append([]byte(nil), dstHdr...), msg...)
				pkt := aead.Seal(salt, nonce[:], plain, nil)
				if _, err := cUDP.WriteToUDP(pkt, srvAddr); err != nil {
					errCh <- err
					return
				}
			}

			rbuf := make([]byte, 2048)
			for len(wantMsgs) > 0 {
				_ = cUDP.SetReadDeadline(time.Now().Add(3 * time.Second))
				n, _, err := cUDP.ReadFromUDP(rbuf)
				if err != nil {
					errCh <- fmt.Errorf("client %d missing %d replies: %w", clientIdx, len(wantMsgs), err)
					return
				}
				if n <= len(sh.key)+ssTag {
					errCh <- fmt.Errorf("client %d short packet: %d", clientIdx, n)
					return
				}
				respAead := newGCM(sh.key, rbuf[:len(sh.key)])
				var respNonce [12]byte
				dec, err := respAead.Open(nil, respNonce[:], rbuf[len(sh.key):n], nil)
				if err != nil {
					errCh <- fmt.Errorf("client %d decrypt failed: %w", clientIdx, err)
					return
				}
				_, _, off, err := parseAddrBytes(dec)
				if err != nil {
					errCh <- err
					return
				}
				delete(wantMsgs, string(dec[off:]))
			}
		}(ci)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent SS UDP burst failed: %v", err)
	}

	// Cancel context WITHOUT closing uLn first — ServeUDP watcher must interrupt ReadFromUDP and exit cleanly.
	cancel()
	select {
	case <-serveDone:
	case <-time.After(2 * time.Second):
		_ = uLn.Close()
		t.Fatal("ServeUDP did not shut down cleanly after ctx cancellation")
	}
	_ = uLn.Close()
}

func TestSocks5UDPAssociateNonTCPConnNoPanic(t *testing.T) {
	lim := testLimits()
	out := newOut(t)
	guard := NewGuard(lim)
	t.Cleanup(func() { guard.Close() })
	udpMgr := NewUDPManager(out, 5*time.Second)
	t.Cleanup(func() { udpMgr.Close() })

	h := &socks5Handler{
		out:    out,
		guard:  guard,
		lim:    lim,
		udpMgr: udpMgr,
	}

	// net.Pipe() has LocalAddr() of type net.pipeAddr (NOT *net.TCPAddr)
	c1, c2 := net.Pipe()
	defer c1.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer c2.Close()
		h.handle(context.Background(), c2)
	}()

	_ = c1.SetDeadline(time.Now().Add(2 * time.Second))
	// SOCKS5 no-auth greeting
	if _, err := c1.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	methodResp := make([]byte, 2)
	if _, err := io.ReadFull(c1, methodResp); err != nil || methodResp[1] != 0 {
		t.Fatalf("unexpected method reply: %v, err=%v", methodResp, err)
	}
	// UDP ASSOCIATE (cmd 0x03)
	if _, err := c1.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c1, rep); err != nil {
		t.Fatalf("expected SOCKS5 error reply instead of panic/EOF: %v", err)
	}
	if rep[0] != 5 || rep[1] != 0x01 {
		t.Fatalf("expected SOCKS5 general failure 0x01, got %v", rep)
	}
	<-done
}

func TestGenerateClientConfigsRealityKeysAndNoFakeTLS(t *testing.T) {
	// 1. Missing both PublicKey and PrivateKey MUST NOT generate a throwaway random pbk link.
	cfgMissing := &Config{
		Listeners: []ListenerConfig{
			{
				Type:      "vless",
				Listen:    ":443",
				Passwords: []string{"a5e18239-6523-446f-b258-2e06180632a7"},
				Reality: &RealityConfig{
					Dest:        "www.microsoft.com:443",
					ServerNames: []string{"www.microsoft.com"},
					ShortIDs:    []string{"0123456789abcdef"},
				},
			},
		},
	}
	outMissing := GenerateClientConfigs(cfgMissing, ExportOptions{PublicHost: "198.51.100.10"})
	if strings.Contains(outMissing, "security=reality") {
		t.Fatalf("must not export throwaway Reality link when no key is configured:\n%s", outMissing)
	}
	if strings.Contains(outMissing, "allowInsecure=1") {
		t.Fatalf("must not export fake allowInsecure TLS link for Reality listener:\n%s", outMissing)
	}

	// 2. Valid PrivateKey derives exact PublicKey and emits ONLY valid Reality link (no bogus VLESS-TLS duplicate).
	priv, pub, err := GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	cfgValid := &Config{
		Listeners: []ListenerConfig{
			{
				Type:      "vless",
				Listen:    ":443",
				Passwords: []string{"a5e18239-6523-446f-b258-2e06180632a7"},
				Reality: &RealityConfig{
					Dest:        "www.microsoft.com:443",
					ServerNames: []string{"www.microsoft.com"},
					PrivateKey:  priv,
					ShortIDs:    []string{"0123456789abcdef"},
				},
			},
		},
	}
	outValid := GenerateClientConfigs(cfgValid, ExportOptions{PublicHost: "198.51.100.10"})
	wantParam := "security=reality&sni=www.microsoft.com&fp=chrome&pbk=" + pub + "&sid=0123456789abcdef"
	if !strings.Contains(outValid, wantParam) {
		t.Fatalf("missing expected derived pbk reality URI (%q) in:\n%s", wantParam, outValid)
	}
	if strings.Contains(outValid, "#mproxy-VLESS-TLS") || strings.Contains(outValid, "allowInsecure=1") {
		t.Fatalf("must not emit misleading allowInsecure TLS duplicate for Reality listener:\n%s", outValid)
	}
}

func TestGenerateClientConfigsClashHy2DirectAndPortHop(t *testing.T) {
	certFile, keyFile := selfSigned(t)
	cfg := &Config{
		Listeners: []ListenerConfig{
			{
				Type:     "hysteria2",
				Listen:   ":8443",
				Password: "hy2-stability-pw",
				TLS:      &TLSConfig{Cert: certFile, Key: keyFile},
			},
		},
	}

	out := GenerateClientConfigs(cfg, ExportOptions{
		PublicHost: "node.example.com",
		PublicIP:   "198.51.100.42",
	})

	const clashHeader = "----------------- [2] Clash.Meta (Mihomo) 配置片段 -----------------"
	const singboxHeader = "----------------- [3] sing-box 客户端配置片段 -----------------"
	sIdx := strings.Index(out, clashHeader)
	eIdx := strings.Index(out, singboxHeader)
	if sIdx < 0 || eIdx <= sIdx {
		t.Fatalf("failed to locate Clash.Meta section in output:\n%s", out)
	}
	section := out[sIdx+len(clashHeader) : eIdx]
	jsonStart := strings.Index(section, "{")
	jsonEnd := strings.LastIndex(section, "}")
	if jsonStart < 0 || jsonEnd <= jsonStart {
		t.Fatalf("failed to locate JSON object in Clash.Meta section:\n%s", section)
	}

	var parsed struct {
		Proxies []map[string]any `json:"proxies"`
	}
	if err := json.Unmarshal([]byte(section[jsonStart:jsonEnd+1]), &parsed); err != nil {
		t.Fatalf("unmarshal Clash.Meta JSON failed: %v", err)
	}

	var directNode, portHopNode map[string]any
	for _, p := range parsed.Proxies {
		switch p["name"] {
		case "Hy2-Node-1":
			directNode = p
		case "Hy2-PortHop-1":
			portHopNode = p
		}
	}

	if directNode == nil {
		t.Fatalf("missing direct Clash.Meta node Hy2-Node-1 in %+v", parsed.Proxies)
	}
	if _, hasPorts := directNode["ports"]; hasPorts {
		t.Fatalf("Hy2-Node-1 must NOT contain \"ports\" field, got %+v", directNode)
	}
	if directNode["server"] != "198.51.100.42" || int(directNode["port"].(float64)) != 8443 {
		t.Fatalf("unexpected Hy2-Node-1 endpoint: %+v", directNode)
	}

	if portHopNode == nil {
		t.Fatalf("missing port-hopping Clash.Meta node Hy2-PortHop-1 in %+v", parsed.Proxies)
	}
	if portHopNode["ports"] != "20000-50000" {
		t.Fatalf("expected Hy2-PortHop-1 ports=\"20000-50000\", got %+v", portHopNode)
	}
	if portHopNode["server"] != "198.51.100.42" || int(portHopNode["port"].(float64)) != 8443 {
		t.Fatalf("unexpected Hy2-PortHop-1 endpoint: %+v", portHopNode)
	}
}

// P0-4 回归测试：阻断预认证嵌套 WS-in-WS 递归炸弹，并禁止 Reality / 已配 WS 传输层的 VLESS 接受宽松内联 WS 升级
func TestVLESSStopRecursiveWSInWSBombAndRealityDisallowsWS(t *testing.T) {
	lim := testLimits()
	lim.HandshakeTimeout.Duration = time.Second
	out := newOut(t)
	guard := NewGuard(lim)
	t.Cleanup(guard.Close)

	const testUUID = "a5e18239-6523-446f-b258-2e06180632a7"
	wsUpgradeReq := "GET /ws HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"

	// (a) 单端口 VLESS-TLS 允许外层 1 次升级，但在 WS 帧内部再次发送 HTTP Upgrade: websocket 必须立即断开（绝不返回第二个 101 或递归）
	vhSingle, err := newVLESSHandler(ListenerConfig{
		Type:      "vless",
		Passwords: []string{testUUID},
	}, out, guard, lim, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !vhSingle.allowWSUpgrade {
		t.Fatal("expected single-port non-Reality non-WS VLESS handler to have allowWSUpgrade=true")
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer c2.Close()
		vhSingle.handle(context.Background(), c2)
	}()

	_ = c1.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c1.Write([]byte(wsUpgradeReq)); err != nil {
		t.Fatalf("write outer WS upgrade: %v", err)
	}
	br := bufio.NewReaderSize(c1, 4096)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("outer WS upgrade failed: err=%v resp=%v", err, resp)
	}

	// 在 WS 帧内部注入第二个 HTTP Upgrade: websocket 请求（WS-in-WS 炸弹）
	nestedFrame := buildMaskedWSFrame(0x02, []byte(wsUpgradeReq), [4]byte{0xde, 0xad, 0xbe, 0xef})
	if _, err := c1.Write(nestedFrame); err != nil {
		t.Fatalf("write nested WS-in-WS frame: %v", err)
	}

	select {
	case <-done:
	case <-time.After(time.Second):
		_ = c1.Close()
		t.Fatal("handler did not terminate promptly on pre-auth nested WS-in-WS frame")
	}
	// 客户端不应收到嵌套的 101 响应帧
	op, payload, rErr := readServerWSFrame(br)
	if rErr == nil && op == 0x02 && bytes.Contains(payload, []byte("101 Switching Protocols")) {
		t.Fatalf("server accepted nested WS-in-WS upgrade! payload=%q", payload)
	}

	// (b) Reality 监听器与已配 WS 传输层的 VLESS 处理器必须关闭内联 allowWSUpgrade
	vhReality, err := newVLESSHandler(ListenerConfig{
		Type:      "vless",
		Passwords: []string{testUUID},
		Reality:   &RealityConfig{Dest: "www.microsoft.com:443"},
	}, out, guard, lim, nil)
	if err != nil {
		t.Fatal(err)
	}
	if vhReality.allowWSUpgrade {
		t.Fatal("Reality VLESS handler must have allowWSUpgrade=false")
	}
	vhWS, err := newVLESSHandler(ListenerConfig{
		Type:      "vless",
		Passwords: []string{testUUID},
		Transport: &TransportConfig{Type: "ws", WS: &WSConfig{Path: "/secret"}},
	}, out, guard, lim, nil)
	if err != nil {
		t.Fatal(err)
	}
	if vhWS.allowWSUpgrade {
		t.Fatal("WS-transport VLESS handler must have allowWSUpgrade=false")
	}

	// 向 Reality VLESS 发送 HTTP Upgrade: websocket 绝不可回复 101 Switching Protocols
	r1, r2 := net.Pipe()
	defer r1.Close()
	rDone := make(chan struct{})
	go func() {
		defer close(rDone)
		defer r2.Close()
		vhReality.handle(context.Background(), r2)
	}()
	_ = r1.SetDeadline(time.Now().Add(time.Second))
	_, _ = r1.Write([]byte(wsUpgradeReq))
	got, _ := io.ReadAll(r1)
	<-rDone
	if bytes.Contains(got, []byte("101 Switching Protocols")) {
		t.Fatalf("Reality VLESS unexpectedly upgraded permissive WS: %q", got)
	}
}

// P2-6 回归测试：VLESS XUDP 对不支持的 Mux.Cool TCP (netType=0x01) 回发 SessionStatusEnd+OptionError (0x03/0x02) 并保持帧同步，
// 且多路会话表上限 4096 自动 LRU 驱逐并回收 UDPManager 会话
func TestVLESSXUDPSessionCapAndUnsupportedTCPError(t *testing.T) {
	_, echoUDP := startEchoUDP(t)
	lim := testLimits()
	out := newOut(t)
	guard := NewGuard(lim)
	t.Cleanup(guard.Close)
	udpMgr := NewUDPManager(out, 30*time.Second)
	t.Cleanup(udpMgr.Close)

	const testUUID = "a5e18239-6523-446f-b258-2e06180632a7"
	uBytes, _ := parseUUID(testUUID)
	vh, err := newVLESSHandler(ListenerConfig{Passwords: []string{testUUID}}, out, guard, lim, udpMgr)
	if err != nil {
		t.Fatal(err)
	}
	srv := startServer(t, vh.handle, lim)

	h, pStr, _ := net.SplitHostPort(echoUDP)
	var pn int
	for _, ch := range pStr {
		pn = pn*10 + int(ch-'0')
	}

	// (a) 发送 Mux.Cool TCP New 帧（含 OptionData 载荷）紧接正常 UDP 帧：验证收到 0x03+0x02 错误终止帧且后续 UDP 正常回显
	{
		c, err := net.DialTimeout("tcp", srv, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))

		var req bytes.Buffer
		req.WriteByte(0x00)
		req.Write(uBytes[:])
		req.Write([]byte{0x00, 0x03}) // addonLen=0, cmd=XUDP

		// Frame 1: Unsupported TCP (netType=0x01, sessID=0x0042) with OptionData payload
		tcpMeta := []byte{0x00, 0x42, 0x01, 0x01, 0x01}
		tcpMeta = appendVLESSAddr(tcpMeta, "127.0.0.1", 80)
		tcpPayload := []byte("unsupported-mux-tcp-data")
		_ = binary.Write(&req, binary.BigEndian, uint16(len(tcpMeta)))
		req.Write(tcpMeta)
		_ = binary.Write(&req, binary.BigEndian, uint16(len(tcpPayload)))
		req.Write(tcpPayload)

		// Frame 2: Valid UDP (netType=0x02, sessID=0x0043) immediately following on same stream
		udpMeta := []byte{0x00, 0x43, 0x01, 0x01, 0x02}
		udpMeta = appendVLESSAddr(udpMeta, h, pn)
		udpPayload := []byte("still-synced-udp")
		_ = binary.Write(&req, binary.BigEndian, uint16(len(udpMeta)))
		req.Write(udpMeta)
		_ = binary.Write(&req, binary.BigEndian, uint16(len(udpPayload)))
		req.Write(udpPayload)

		if _, err := c.Write(req.Bytes()); err != nil {
			t.Fatal(err)
		}

		var vResp [2]byte
		if _, err := io.ReadFull(c, vResp[:]); err != nil || vResp != [2]byte{0, 0} {
			t.Fatalf("vless xudp resp err=%v resp=%v", err, vResp)
		}
		var endFrame [6]byte
		if _, err := io.ReadFull(c, endFrame[:]); err != nil {
			t.Fatalf("read TCP error endFrame failed: %v", err)
		}
		wantEnd := [6]byte{0x00, 0x04, 0x00, 0x42, 0x03, 0x02}
		if endFrame != wantEnd {
			t.Fatalf("expected SessionStatusEnd+OptionError %x, got %x", wantEnd, endFrame)
		}

		// 验证紧随其后的 UDP 帧依然帧同步并正常回显
		var rMetaLen uint16
		if err := binary.Read(c, binary.BigEndian, &rMetaLen); err != nil {
			t.Fatalf("read udp resp meta len: %v", err)
		}
		rMeta := make([]byte, rMetaLen)
		if _, err := io.ReadFull(c, rMeta); err != nil {
			t.Fatal(err)
		}
		var rPayLen uint16
		if err := binary.Read(c, binary.BigEndian, &rPayLen); err != nil {
			t.Fatal(err)
		}
		rPay := make([]byte, rPayLen)
		if _, err := io.ReadFull(c, rPay); err != nil {
			t.Fatal(err)
		}
		if string(rPay) != string(udpPayload) {
			t.Fatalf("subsequent UDP echo mismatch: got %q, want %q", rPay, udpPayload)
		}
		_ = c.Close()
		deadlineA := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadlineA) && udpMgr.activeSess.Load() > 0 {
			time.Sleep(10 * time.Millisecond)
		}
		if rem := udpMgr.activeSess.Load(); rem != 0 {
			t.Fatalf("expected 0 active UDP sessions after part (a) close, got %d", rem)
		}
	}

	// (b) 超过 vlessXUDPMaxSessions (4096) 个不同 sessID 必须触发有界 LRU 驱逐且不泄漏 UDPManager 会话
	{
		c, err := net.DialTimeout("tcp", srv, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(15 * time.Second))

		// 启动读端排空回显帧避免 TCP 写阻塞
		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			_, _ = io.Copy(io.Discard, c)
		}()

		var hdr []byte
		hdr = append(hdr, 0x00)
		hdr = append(hdr, uBytes[:]...)
		hdr = append(hdr, 0x00, 0x03)
		if _, err := c.Write(hdr); err != nil {
			t.Fatal(err)
		}

		const totalSessions = vlessXUDPMaxSessions + 64
		var batch bytes.Buffer
		for i := 1; i <= totalSessions; i++ {
			id := uint16(i)
			meta := []byte{byte(id >> 8), byte(id), 0x01, 0x01, 0x02}
			meta = appendVLESSAddr(meta, h, pn)
			msg := []byte("x")
			_ = binary.Write(&batch, binary.BigEndian, uint16(len(meta)))
			batch.Write(meta)
			_ = binary.Write(&batch, binary.BigEndian, uint16(len(msg)))
			batch.Write(msg)
			if batch.Len() >= 32*1024 || i == totalSessions {
				if _, err := c.Write(batch.Bytes()); err != nil {
					t.Fatalf("write xudp batch at %d: %v", i, err)
				}
				batch.Reset()
			}
		}

		// 等待最后一个 sessID 处理完成（短轮询 activeSess 达到稳态），校验始终 <= vlessXUDPMaxSessions
		time.Sleep(150 * time.Millisecond)
		if active := udpMgr.activeSess.Load(); active > vlessXUDPMaxSessions {
			t.Fatalf("XUDP active sessions exceeded cap %d: got %d", vlessXUDPMaxSessions, active)
		}

		_ = c.Close()
		<-readDone
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && udpMgr.activeSess.Load() > 0 {
			time.Sleep(10 * time.Millisecond)
		}
		if rem := udpMgr.activeSess.Load(); rem != 0 {
			t.Fatalf("expected 0 active UDP sessions after XUDP close, got %d", rem)
		}
	}
}

// P1-5 回归测试：Shadowsocks 重放表仅在 AEAD 解密成功后写入（伪造包洪泛绝不驱逐合法盐值），且 TCP 认证失败立即归还缓冲并在短窗口内退出
func TestShadowsocksPostAEADReplayNotPollutedAndShortAuthFailDrain(t *testing.T) {
	_, echoUDP := startEchoUDP(t)
	lim := testLimits()
	lim.IdleTimeout.Duration = 5 * time.Minute // 故意设长空闲超时验证不会傻等 5 分钟
	lim.HandshakeTimeout.Duration = 2 * time.Second
	out := newOut(t)
	guard := NewGuard(lim)
	t.Cleanup(guard.Close)
	udpMgr := NewUDPManager(out, 5*time.Second)
	t.Cleanup(udpMgr.Close)

	sh := newSSHandler(ListenerConfig{
		Type:     "shadowsocks",
		Method:   "aes-256-gcm",
		Password: "replay-hardening-pw",
	}, out, guard, lim, udpMgr)
	// 使用小容量重放表 (max=16) 放大测试伪造包污染驱逐场景
	sh.replay = newReplayFilter(16)

	uLn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer uLn.Close()

	// (a) UDP：先投递 1 个合法认证包记录 validSalt，再洪泛 100 个 (> 2*16) 伪造盐值坏包，验证 validSalt 未被驱逐且重放仍被拦截
	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer clientUDP.Close()
	cAddr := *clientUDP.LocalAddr().(*net.UDPAddr)

	validSalt := make([]byte, len(sh.key))
	_, _ = rand.Read(validSalt)
	aead := newGCM(sh.key, validSalt)
	var nonce [12]byte
	validPlain := append(addrBytes(t, echoUDP), []byte("valid-ss-udp")...)
	validPkt := aead.Seal(append([]byte(nil), validSalt...), nonce[:], validPlain, nil)

	sendToHandler := func(raw []byte) {
		bp := udpBufPool.Get().(*[]byte)
		copy(*bp, raw)
		pkt := ssUDPPacketPool.Get().(*ssUDPPacket)
		pkt.buf = bp
		pkt.n = len(raw)
		pkt.clientAddr = cAddr
		sh.handleUDPPacket(context.Background(), uLn, pkt)
	}

	sendToHandler(validPkt)
	rbuf := make([]byte, 2048)
	_ = clientUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := clientUDP.ReadFromUDP(rbuf); err != nil {
		t.Fatalf("expected valid SS UDP echo before spoof flood: %v", err)
	}
	if !sh.replay.contains(validSalt) {
		t.Fatal("expected validSalt to be recorded in replayFilter after AEAD Open succeeded")
	}

	// 洪泛 100 个随机盐值伪造包（若解密前就插入，16*2=32 个即可清空双代重放表！）
	for i := 0; i < 100; i++ {
		spoof := make([]byte, len(sh.key)+ssTag+16)
		_, _ = rand.Read(spoof)
		sendToHandler(spoof)
	}
	if !sh.replay.contains(validSalt) {
		t.Fatal("spoofed unauthenticated UDP packets polluted and evicted validSalt from replayFilter!")
	}

	// 重放 validPkt 必须被静默丢弃（收不到回显）
	sendToHandler(validPkt)
	_ = clientUDP.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if n, _, err := clientUDP.ReadFromUDP(rbuf); err == nil {
		t.Fatalf("replayed valid SS UDP packet was NOT rejected after spoof flood (got %d bytes)", n)
	}

	// (b) TCP：伪造坏包不得写入 TCP ssConn 重放表，且认证失败后短窗口 (<=2s) 退出而不是挂起 5 分钟
	tcpRF := newReplayFilter(16)
	badSalt := make([]byte, len(sh.key))
	_, _ = rand.Read(badSalt)
	p1, p2 := net.Pipe()
	sc := newSSConn(p1, sh.key, tcpRF)
	go func() {
		badChunk := make([]byte, len(sh.key)+2+ssTag)
		copy(badChunk, badSalt)
		_, _ = p2.Write(badChunk)
	}()
	if _, err := sc.Read(make([]byte, 64)); !errors.Is(err, errSSAuth) {
		t.Fatalf("expected errSSAuth on forged TCP chunk, got %v", err)
	}
	if tcpRF.contains(badSalt) {
		t.Fatal("forged TCP packet must NOT pollute replayFilter before AEAD verification")
	}
	sc.releaseBuffers()
	if sc.rbuf != nil || sc.wbuf != nil {
		t.Fatal("releaseBuffers() must immediately nil rbuf and wbuf")
	}
	_ = sc.Close()
	_ = p2.Close()

	// 验证 ssHandler.handle 在 5m IdleTimeout 下遇到静默停顿的非法连接时于 ~2s 内退出
	s1, s2 := net.Pipe()
	defer s1.Close()
	done := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(done)
		defer s2.Close()
		sh.handle(context.Background(), s2)
	}()
	badInit := make([]byte, len(sh.key)+2+ssTag)
	_, _ = rand.Read(badInit)
	if _, err := s1.Write(badInit); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
		if elapsed := time.Since(start); elapsed > 4*time.Second {
			t.Fatalf("SS auth-fail drain took too long (%v), expected <=2s cap", elapsed)
		}
	case <-time.After(4500 * time.Millisecond):
		_ = s1.Close()
		t.Fatal("SS auth-fail drain hung instead of capping at <=2s")
	}
}

// P1-8 & P0-4 回归测试：HTTP 代理禁止把后续管线化请求里的 Proxy-Authorization 泄露给上游、保持 req.Write 截止时间防慢速 POST 挂死、拒绝 >32 KiB 头部，并验证 CONNECT 正常
func TestHTTPProxyNoPipelinedCredentialLeakAndSlowPostDeadline(t *testing.T) {
	// 捕获上游收到的所有原始字节，直到收到客户端写端关闭 (EOF)
	var upMu sync.Mutex
	var captured bytes.Buffer
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = upLn.Close() })
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				data, _ := io.ReadAll(conn) // 依赖代理调用 closeWrite(up) 才能立即返回 EOF
				upMu.Lock()
				captured.Reset()
				captured.Write(data)
				upMu.Unlock()
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\norigin-ok"))
			}(c)
		}
	}()

	lim := testLimits()
	lim.HandshakeTimeout.Duration = 250 * time.Millisecond
	lim.IdleTimeout.Duration = 5 * time.Second
	out := newOut(t)
	guard := NewGuard(lim)
	t.Cleanup(guard.Close)

	hh := &httpHandler{
		users: map[string]string{"alice": "supersecret"},
		out:   out,
		guard: guard,
		lim:   lim,
	}
	srv := startServer(t, hh.handle, lim)
	authVal := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:supersecret"))

	// (a) 管线化明文 HTTP 请求：第一条 POST 后紧跟携带 Proxy-Authorization 的第二条请求，上游绝不可收到任何第二条请求或凭据
	{
		c, err := net.DialTimeout("tcp", srv, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))

		upAddr := upLn.Addr().String()
		pipelined := "POST http://" + upAddr + "/first HTTP/1.1\r\n" +
			"Host: " + upAddr + "\r\n" +
			"Proxy-Authorization: " + authVal + "\r\n" +
			"Content-Length: 10\r\n\r\n" +
			"first-body" +
			"GET http://" + upAddr + "/second HTTP/1.1\r\n" +
			"Host: " + upAddr + "\r\n" +
			"Proxy-Authorization: " + authVal + "\r\n\r\n"
		if _, err := c.Write([]byte(pipelined)); err != nil {
			t.Fatal(err)
		}
		respBytes, err := io.ReadAll(c)
		if err != nil {
			t.Fatalf("read proxy HTTP response failed: %v", err)
		}
		if !strings.Contains(string(respBytes), "200 OK") || !strings.Contains(string(respBytes), "origin-ok") {
			t.Fatalf("unexpected HTTP proxy response: %q", string(respBytes))
		}

		upMu.Lock()
		gotUp := captured.String()
		upMu.Unlock()
		if !strings.Contains(gotUp, "POST /first HTTP/1.1") || !strings.Contains(gotUp, "first-body") {
			t.Fatalf("upstream did not receive expected first POST request: %q", gotUp)
		}
		if strings.Contains(strings.ToLower(gotUp), "proxy-authorization") || strings.Contains(gotUp, "supersecret") || strings.Contains(gotUp, "/second") {
			t.Fatalf("CREDENTIAL LEAK! Upstream received pipelined request or Proxy-Authorization: %q", gotUp)
		}
	}

	// (b) 慢速 POST Body 攻击：声明 Content-Length: 65536 后停顿，必须在 HandshakeTimeout (~250ms) 内超时退出而不挂死
	{
		c, err := net.DialTimeout("tcp", srv, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		upAddr := upLn.Addr().String()
		slowPost := "POST http://" + upAddr + "/slow HTTP/1.1\r\n" +
			"Host: " + upAddr + "\r\n" +
			"Proxy-Authorization: " + authVal + "\r\n" +
			"Content-Length: 65536\r\n\r\n"
		start := time.Now()
		if _, err := c.Write([]byte(slowPost)); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.ReadAll(c)
		if elapsed := time.Since(start); elapsed >= 1500*time.Millisecond {
			t.Fatalf("HTTP proxy slow-POST hung too long (%v), expected ~250ms HandshakeTimeout", elapsed)
		}
	}

	// (c) 超大 >32 KiB 请求头立即关闭拒绝
	{
		c, err := net.DialTimeout("tcp", srv, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		var huge strings.Builder
		huge.WriteString("GET http://" + upLn.Addr().String() + "/ HTTP/1.1\r\nHost: example.com\r\n")
		for i := 0; i < 400; i++ {
			huge.WriteString("X-Pad: " + strings.Repeat("H", 100) + "\r\n")
		}
		huge.WriteString("\r\n")
		_, _ = c.Write([]byte(huge.String()))
		resp, _ := io.ReadAll(c)
		if len(resp) != 0 {
			t.Fatalf("expected immediate close on >32KiB HTTP proxy header, got %q", resp)
		}
	}

	// (d) CONNECT 隧道正常互通
	{
		echoTCP := startEchoTCP(t)
		c, err := net.DialTimeout("tcp", srv, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		connReq := "CONNECT " + echoTCP + " HTTP/1.1\r\n" +
			"Host: " + echoTCP + "\r\n" +
			"Proxy-Authorization: " + authVal + "\r\n\r\n"
		if _, err := c.Write([]byte(connReq)); err != nil {
			t.Fatal(err)
		}
		cbr := bufio.NewReader(c)
		line, err := cbr.ReadString('\n')
		if err != nil || !strings.Contains(line, "200") {
			t.Fatalf("CONNECT failed: line=%q err=%v", line, err)
		}
		for {
			l, err := cbr.ReadString('\n')
			if err != nil || l == "\r\n" {
				break
			}
		}
		expectEcho(t, c, "hello-http-connect")
	}
}

// P2-6 回归测试：Trojan doFallback 开启 PROXY protocol v1 时以有界写截止时间发送有效头并完成回落
func TestTrojanDoFallbackProxyProtocolWriteDeadline(t *testing.T) {
	fbLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fbLn.Close() })
	gotCh := make(chan string, 1)
	go func() {
		c, err := fbLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		b, _ := io.ReadAll(c)
		gotCh <- string(b)
	}()

	lim := testLimits()
	lim.HandshakeTimeout.Duration = time.Second
	out := newOut(t)
	guard := NewGuard(lim)
	t.Cleanup(guard.Close)

	th, err := newTrojanHandler(ListenerConfig{
		Type:                  "trojan",
		Passwords:             []string{"trojan-fb-pw"},
		Fallback:              fbLn.Addr().String(),
		FallbackProxyProtocol: true,
	}, out, guard, lim, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := startServer(t, th.handle, lim)

	c, err := net.DialTimeout("tcp", srv, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("GET /probe HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	_ = c.Close()

	select {
	case got := <-gotCh:
		if !strings.HasPrefix(got, "PROXY TCP4 127.0.0.1 127.0.0.1 ") || !strings.Contains(got, "GET /probe HTTP/1.1") {
			t.Fatalf("unexpected Trojan fallback PROXY v1 payload: %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Trojan fallback PROXY v1 payload")
	}
}

// P2-6 回归测试：SOCKS5 UDP ASSOCIATE 遇到客户端 NAT 重绑时立即清除旧会话，且控制连接关闭时按先关 udpLn 再 RemoveSession 干净回收零残留
func TestSocks5UDPAssociateNATRebindAndCleanSessionRemoval(t *testing.T) {
	_, echoUDP := startEchoUDP(t)
	lim := testLimits()
	out := newOut(t)
	guard := NewGuard(lim)
	t.Cleanup(guard.Close)
	udpMgr := NewUDPManager(out, 30*time.Second)
	t.Cleanup(udpMgr.Close)

	h := &socks5Handler{
		out:    out,
		guard:  guard,
		lim:    lim,
		udpMgr: udpMgr,
	}
	srv := startServer(t, h.handle, lim)

	ctrl, err := net.DialTimeout("tcp", srv, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = ctrl.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = ctrl.Write([]byte{5, 1, 0})
	mRep := make([]byte, 2)
	if _, err := io.ReadFull(ctrl, mRep); err != nil || mRep[1] != 0 {
		t.Fatalf("socks5 method neg failed: %v %v", mRep, err)
	}
	_, _ = ctrl.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	uRep := make([]byte, 10)
	if _, err := io.ReadFull(ctrl, uRep); err != nil || uRep[1] != 0 {
		t.Fatalf("socks5 udp associate failed: %v %v", uRep, err)
	}
	bndIP := net.IP(uRep[4:8]).String()
	bndPort := int(binary.BigEndian.Uint16(uRep[8:10]))
	srvUDPAddr, _ := net.ResolveUDPAddr("udp", hostPort(bndIP, bndPort))

	sendAndExpect := func(u *net.UDPConn, msg string) {
		t.Helper()
		pkt := append(append([]byte{0, 0, 0}, addrBytes(t, echoUDP)...), []byte(msg)...)
		if _, err := u.WriteToUDP(pkt, srvUDPAddr); err != nil {
			t.Fatalf("WriteToUDP: %v", err)
		}
		rb := make([]byte, 2048)
		_ = u.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := u.ReadFromUDP(rb)
		if err != nil || n < 10 || string(rb[10:n]) != msg {
			t.Fatalf("UDP echo mismatch: n=%d got=%q want=%q err=%v", n, rb[min(10, n):n], msg, err)
		}
	}

	u1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer u1.Close()
	sendAndExpect(u1, "before-nat-rebind")
	if got := udpMgr.activeSess.Load(); got != 1 {
		t.Fatalf("expected 1 active UDP session after u1, got %d", got)
	}

	// 模拟 NAT 源端口重绑：使用不同本地 UDP 端口 u2 发送数据，旧会话 socks5:<u1> 必须被立即清除，活跃会话数仍为 1
	u2, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer u2.Close()
	sendAndExpect(u2, "after-nat-rebind")
	if got := udpMgr.activeSess.Load(); got != 1 {
		t.Fatalf("expected old NAT session evicted so activeSess==1, got %d", got)
	}

	// 关闭 TCP 控制连接后，先关闭 udpLn 并等读协程退出，再移除 u2 会话，活跃会话数必须彻底归零
	_ = ctrl.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && udpMgr.activeSess.Load() > 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if got := udpMgr.activeSess.Load(); got != 0 {
		t.Fatalf("expected 0 active UDP sessions after TCP control close, got %d", got)
	}
}
