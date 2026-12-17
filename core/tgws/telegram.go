package tgws

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// MTProto obfuscated2 protocol tags (bytes 56..60 after AES-CTR decrypt)
var (
	protoTagAbridged     = [4]byte{0xef, 0xef, 0xef, 0xef}
	protoTagIntermediate = [4]byte{0xee, 0xee, 0xee, 0xee}
	protoTagSecure       = [4]byte{0xdd, 0xdd, 0xdd, 0xdd}
)

var (
	telegramCIDRs   []*net.IPNet
	cfDefaultPool   []string
	cfPoolMu        sync.RWMutex
	activeCFDomains = map[int]string{}
)

// Encoded built-in Cloudflare proxy domains from Flowseal/tg-ws-proxy
var cfProxyEncoded = []string{
	"virkgj.com",
	"vmmzovy.com",
	"mkuosckvso.com",
	"zaewayzmplad.com",
	"twdmbzcm.com",
	"awzwsldi.com",
	"clngqrflngqin.com",
	"tjacxbqtj.com",
	"bxaxtxmrw.com",
	"dmohrsgmohcrwb.com",
	"vwbmtmoi.com",
	"khgrre.com",
	"ulihssf.com",
	"tmhqsdqmfpmk.com",
	"xwuwoqbm.com",
	"orgcnunpj.com",
	"zhkuldz.com",
	"zypoljnslxa.com",
	"efabnxaowuzs.com",
	"zaftuzsftqdq.com",
}

func decodeCFDomain(s string) string {
	if !strings.HasSuffix(s, ".com") {
		return s
	}
	p := s[:len(s)-4]
	n := 0
	for i := 0; i < len(p); i++ {
		c := p[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			n++
		}
	}
	out := make([]byte, len(p))
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c >= 'a' && c <= 'z' {
			out[i] = byte(((int(c)-97-n)%26+26)%26 + 97)
		} else if c >= 'A' && c <= 'Z' {
			out[i] = byte(((int(c)-65-n)%26+26)%26 + 65)
		} else {
			out[i] = c
		}
	}
	return string(out) + ".co.uk"
}

func init() {
	cidrs := []string{
		"91.108.4.0/22",
		"91.108.8.0/22",
		"91.108.12.0/22",
		"91.108.16.0/22",
		"91.108.20.0/22",
		"91.108.56.0/22",
		"91.105.192.0/23",
		"149.154.160.0/20",
		"185.76.151.0/24",
		"2001:b28:f23d::/48",
		"2001:b28:f23f::/48",
		"2001:67c:4e8::/48",
		"2001:b28:f23c::/48",
		"2a0a:f280::/32",
	}
	for _, c := range cidrs {
		_, ipNet, err := net.ParseCIDR(c)
		if err == nil {
			telegramCIDRs = append(telegramCIDRs, ipNet)
		}
	}
	for _, enc := range cfProxyEncoded {
		cfDefaultPool = append(cfDefaultPool, decodeCFDomain(enc))
	}
}

func getCFDomainsForDC(dcID int) []string {
	cfPoolMu.RLock()
	defer cfPoolMu.RUnlock()
	var res []string
	if fav, ok := activeCFDomains[dcID]; ok && fav != "" {
		res = append(res, fav)
	}
	for _, d := range cfDefaultPool {
		if len(res) > 0 && d == res[0] {
			continue
		}
		res = append(res, d)
	}
	return res
}

func setPreferredCFDomain(dcID int, domain string) {
	cfPoolMu.Lock()
	activeCFDomains[dcID] = domain
	cfPoolMu.Unlock()
}

// IsTelegramIP returns true if ip belongs to official Telegram DC subnets.
func IsTelegramIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, cidr := range telegramCIDRs {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}

// GuessDCFromIP maps official Telegram DC IP ranges to DC ID (1..5).
func GuessDCFromIP(ip net.IP) int {
	v4 := ip.To4()
	if v4 == nil {
		return 2
	}
	// 149.154.160.0/20 breakdown:
	if v4[0] == 149 && v4[1] == 154 {
		switch {
		case v4[2] == 175 && v4[3] < 100:
			return 1
		case v4[2] == 175 && v4[3] >= 100:
			return 3
		case v4[2] == 167 && v4[3] >= 80:
			return 4
		case v4[2] >= 164 && v4[2] <= 166:
			return 4
		case v4[2] >= 168 && v4[2] <= 171:
			return 5
		default:
			return 2
		}
	}
	// 91.108.* breakdown:
	if v4[0] == 91 && v4[1] == 108 {
		switch {
		case v4[2] >= 56 && v4[2] <= 59, v4[2] >= 16 && v4[2] <= 19:
			return 5
		case v4[2] >= 4 && v4[2] <= 7, v4[2] >= 12 && v4[2] <= 15:
			return 4
		case v4[2] >= 20 && v4[2] <= 23:
			return 1
		default:
			return 2
		}
	}
	return 2
}

type handshakeInfo struct {
	dcID       int
	isMedia    bool
	protoTag   [4]byte
	prekeyIV   [48]byte
}

func parseObfuscated2(handshake []byte) (*handshakeInfo, bool) {
	if len(handshake) < 64 {
		return nil, false
	}
	var prekeyIV [48]byte
	copy(prekeyIV[:], handshake[8:56])
	key := prekeyIV[:32]
	iv := prekeyIV[32:48]

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, false
	}
	decrypted := make([]byte, 64)
	cipher.NewCTR(block, iv).XORKeyStream(decrypted, handshake[:64])

	var tag [4]byte
	copy(tag[:], decrypted[56:60])
	if tag != protoTagAbridged && tag != protoTagIntermediate && tag != protoTagSecure {
		return nil, false
	}

	rawDC := int16(binary.LittleEndian.Uint16(decrypted[60:62]))
	isMedia := rawDC < 0
	dcID := int(rawDC)
	if dcID < 0 {
		dcID = -dcID
	}
	if dcID == 203 {
		dcID = 2
	}
	if dcID < 1 || dcID > 5 {
		dcID = 0
	}
	return &handshakeInfo{
		dcID:     dcID,
		isMedia:  isMedia,
		protoTag: tag,
		prekeyIV: prekeyIV,
	}, true
}

func reverse48(b [48]byte) [48]byte {
	var out [48]byte
	for i := 0; i < 48; i++ {
		out[i] = b[47-i]
	}
	return out
}

// generateRelayInit creates a valid 64-byte MTProto obfuscated2 handshake
// with explicit signed dc_idx (matching Flowseal/tg-ws-proxy _generate_relay_init).
func generateRelayInit(protoTag [4]byte, signedDC int16) ([]byte, cipher.Stream, cipher.Stream, error) {
	rnd := make([]byte, 64)
	for {
		if _, err := rand.Read(rnd); err != nil {
			return nil, nil, nil, err
		}
		if rnd[0] == 0xef {
			continue
		}
		first4 := rnd[:4]
		if bytes.Equal(first4, []byte("HEAD")) ||
			bytes.Equal(first4, []byte("POST")) ||
			bytes.Equal(first4, []byte("GET ")) ||
			bytes.Equal(first4, []byte("OPTI")) ||
			bytes.Equal(first4, protoTagIntermediate[:]) ||
			bytes.Equal(first4, protoTagSecure[:]) ||
			bytes.Equal(first4, []byte{0x16, 0x03, 0x01, 0x02}) {
			continue
		}
		if bytes.Equal(rnd[4:8], []byte{0, 0, 0, 0}) {
			continue
		}
		break
	}

	var prekeyIV [48]byte
	copy(prekeyIV[:], rnd[8:56])
	encBlock, err := aes.NewCipher(prekeyIV[:32])
	if err != nil {
		return nil, nil, nil, err
	}
	encStream := cipher.NewCTR(encBlock, prekeyIV[32:48])

	var dcBytes [2]byte
	binary.LittleEndian.PutUint16(dcBytes[:], uint16(signedDC))
	var pad [2]byte
	_, _ = rand.Read(pad[:])

	var tailPlain [8]byte
	copy(tailPlain[0:4], protoTag[:])
	copy(tailPlain[4:6], dcBytes[:])
	copy(tailPlain[6:8], pad[:])

	encFull := make([]byte, 64)
	encStream.XORKeyStream(encFull, rnd)
	for i := 0; i < 8; i++ {
		keystreamByte := encFull[56+i] ^ rnd[56+i]
		rnd[56+i] = tailPlain[i] ^ keystreamByte
	}

	// Re-create clean relay streams positioned right after the 64-byte header
	relayEncStream := cipher.NewCTR(encBlock, prekeyIV[32:48])
	zero64 := make([]byte, 64)
	relayEncStream.XORKeyStream(zero64, zero64)

	rev := reverse48(prekeyIV)
	decBlock, err := aes.NewCipher(rev[:32])
	if err != nil {
		return nil, nil, nil, err
	}
	relayDecStream := cipher.NewCTR(decBlock, rev[32:48])

	return rnd, relayEncStream, relayDecStream, nil
}

// msgSplitter splits TCP stream data into individual MTProto transport packets
// so each packet is sent as its own WebSocket binary frame (required by Telegram /apiws).
type msgSplitter struct {
	proto     [4]byte
	cipherBuf []byte
	plainBuf  []byte
	disabled  bool
}

func newMsgSplitter(proto [4]byte) *msgSplitter {
	return &msgSplitter{proto: proto}
}

func (m *msgSplitter) split(cipherChunk, plainChunk []byte) [][]byte {
	if len(cipherChunk) == 0 {
		return nil
	}
	if m.disabled {
		cp := make([]byte, len(cipherChunk))
		copy(cp, cipherChunk)
		return [][]byte{cp}
	}
	m.cipherBuf = append(m.cipherBuf, cipherChunk...)
	m.plainBuf = append(m.plainBuf, plainChunk...)

	var parts [][]byte
	offset := 0
	total := len(m.cipherBuf)
	for offset < total {
		pktLen, ok := m.nextPacketLen(offset, total-offset)
		if !ok {
			break
		}
		if pktLen <= 0 {
			rest := make([]byte, total-offset)
			copy(rest, m.cipherBuf[offset:])
			parts = append(parts, rest)
			offset = total
			m.disabled = true
			break
		}
		part := make([]byte, pktLen)
		copy(part, m.cipherBuf[offset:offset+pktLen])
		parts = append(parts, part)
		offset += pktLen
	}
	if offset > 0 {
		m.cipherBuf = append(m.cipherBuf[:0], m.cipherBuf[offset:]...)
		m.plainBuf = append(m.plainBuf[:0], m.plainBuf[offset:]...)
	}
	return parts
}

func (m *msgSplitter) nextPacketLen(offset, avail int) (int, bool) {
	if avail <= 0 {
		return 0, false
	}
	if m.proto == protoTagAbridged {
		first := m.plainBuf[offset]
		var payloadLen, hdrLen int
		if first == 0x7f || first == 0xff {
			if avail < 4 {
				return 0, false
			}
			payloadLen = (int(m.plainBuf[offset+1]) | int(m.plainBuf[offset+2])<<8 | int(m.plainBuf[offset+3])<<16) * 4
			hdrLen = 4
		} else {
			payloadLen = int(first&0x7f) * 4
			hdrLen = 1
		}
		if payloadLen <= 0 || payloadLen > 16*1024*1024 {
			return 0, true
		}
		pktLen := hdrLen + payloadLen
		if avail < pktLen {
			return 0, false
		}
		return pktLen, true
	}
	// Intermediate / Padded Intermediate
	if avail < 4 {
		return 0, false
	}
	rawLen := binary.LittleEndian.Uint32(m.plainBuf[offset:offset+4]) & 0x7fffffff
	if rawLen == 0 || rawLen > 16*1024*1024 {
		return 0, true
	}
	pktLen := 4 + int(rawLen)
	if avail < pktLen {
		return 0, false
	}
	return pktLen, true
}

// Config configures the embedded tg-ws-proxy engine.
type Config struct {
	CFWorkerURL string
	AllowDirect bool
}

// DialFunc dials an outbound protected TCP connection.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Bridge handles a transparent Telegram TCP connection intercepted from TUN,
// re-encrypting & framing MTProto over WebSocket (direct fronted IP -> CF Worker -> built-in CF proxy -> TCP).
func Bridge(ctx context.Context, client net.Conn, dstIP net.IP, dstPort uint16, cfg Config, dial DialFunc, logFn func(string)) {
	defer client.Close()

	_ = client.SetReadDeadline(time.Now().Add(8 * time.Second))
	initBuf := make([]byte, 64)
	n, err := io.ReadFull(client, initBuf)
	_ = client.SetReadDeadline(time.Time{})
	if err != nil && n == 0 {
		return
	}
	initial := initBuf[:n]

	info, isMTProto := parseObfuscated2(initial)
	if !isMTProto {
		bridgeDirect(ctx, client, initial, net.JoinHostPort(dstIP.String(), fmt.Sprintf("%d", dstPort)), dial)
		return
	}

	dcID := info.dcID
	if dcID == 0 {
		dcID = GuessDCFromIP(dstIP)
	}
	signedDC := int16(dcID)
	if info.isMedia {
		signedDC = -signedDC
	}

	// Build client AES-CTR streams (fast-forwarded past initial 64 bytes)
	cltDecBlock, err := aes.NewCipher(info.prekeyIV[:32])
	if err != nil {
		return
	}
	cltDec := cipher.NewCTR(cltDecBlock, info.prekeyIV[32:48])
	zero64 := make([]byte, 64)
	cltDec.XORKeyStream(zero64, zero64)

	rev := reverse48(info.prekeyIV)
	cltEncBlock, err := aes.NewCipher(rev[:32])
	if err != nil {
		return
	}
	cltEnc := cipher.NewCTR(cltEncBlock, rev[32:48])

	relayInit, tgEnc, tgDec, err := generateRelayInit(info.protoTag, signedDC)
	if err != nil {
		return
	}

	wsConn, routeDesc, err := dialTelegramWS(ctx, dcID, info.isMedia, cfg.CFWorkerURL, dial)
	if err != nil {
		if logFn != nil {
			logFn(fmt.Sprintf("tg-ws DC%d failed (%v), direct=%v", dcID, err, cfg.AllowDirect))
		}
		if cfg.AllowDirect {
			bridgeDirect(ctx, client, initial, net.JoinHostPort(dstIP.String(), fmt.Sprintf("%d", dstPort)), dial)
		}
		return
	}
	defer wsConn.Close()

	if logFn != nil {
		logFn(fmt.Sprintf("tg-ws DC%d (media=%v) -> %s", dcID, info.isMedia, routeDesc))
	}

	if err := wsConn.WriteMessage(websocket.BinaryMessage, relayInit); err != nil {
		return
	}

	splitter := newMsgSplitter(info.protoTag)
	pumpReencryptedWS(ctx, client, wsConn, cltDec, cltEnc, tgEnc, tgDec, splitter)
}

// dialTelegramWS connects using the same 3-tier cascade as Flowseal/tg-ws-proxy:
// 1. Direct IP 149.154.167.220:443 for DC2/DC4 (both standard SNI and sprinthost.ru SNI fronting)
// 2. User-configured Cloudflare Worker URL (if set)
// 3. Built-in 20-domain Cloudflare proxy pool (kws{dc}.<cfdomain>/apiws over TLS 443 and WS 80)
func dialTelegramWS(ctx context.Context, dcID int, isMedia bool, cfWorkerURL string, dial DialFunc) (*websocket.Conn, string, error) {
	var lastErr error

	// Tier 1: Direct IP 149.154.167.220:443 for DC2 & DC4 (zero DNS needed!)
	if dcID == 2 || dcID == 4 {
		hostHdr := fmt.Sprintf("kws%d.web.telegram.org", dcID)
		if isMedia {
			hostHdr = fmt.Sprintf("kws%d-1.web.telegram.org", dcID)
		}
		// Try SNI fronting ("sprinthost.ru") first (bypasses TSPU SNI block on web.telegram.org), then normal SNI
		for _, sni := range []string{"sprinthost.ru", hostHdr} {
			fronted := sni != hostHdr
			conn, err := dialWSRaw(ctx, "149.154.167.220:443", hostHdr, "/apiws", sni, true, fronted, 5*time.Second, dial)
			if err == nil {
				return conn, fmt.Sprintf("direct-ip(%s,front=%v)", hostHdr, fronted), nil
			}
			lastErr = err
		}
	}

	// Tier 2: Optional user Cloudflare Worker
	worker := strings.TrimSpace(cfWorkerURL)
	if worker != "" {
		u := worker
		if !strings.HasPrefix(u, "ws://") && !strings.HasPrefix(u, "wss://") {
			u = "wss://" + strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
		}
		sep := "?"
		if strings.Contains(u, "?") {
			sep = "&"
		}
		mFlag := 0
		if isMedia {
			mFlag = 1
		}
		fullURL := fmt.Sprintf("%s%sdc=%d&media=%d", u, sep, dcID, mFlag)
		d := websocket.Dialer{
			NetDialContext:   dial,
			HandshakeTimeout: 6 * time.Second,
			Subprotocols:     []string{"binary"},
			TLSClientConfig:  &tls.Config{MinVersion: tls.VersionTLS12},
		}
		hdr := http.Header{"Origin": []string{"https://web.telegram.org"}}
		conn, _, err := d.DialContext(ctx, fullURL, hdr)
		if err == nil {
			return conn, "cf-worker", nil
		}
		lastErr = err
	}

	// Tier 3: Built-in Flowseal CF-Proxy pool (kws{dc}.<domain>/apiws)
	cfDomains := getCFDomainsForDC(dcID)
	maxTry := 5
	if len(cfDomains) < maxTry {
		maxTry = len(cfDomains)
	}
	for i := 0; i < maxTry; i++ {
		baseDomain := cfDomains[i]
		wsHost := fmt.Sprintf("kws%d.%s", dcID, baseDomain)
		// Try wss:// (443) then ws:// (80)
		for _, useTLS := range []bool{true, false} {
			port := "80"
			if useTLS {
				port = "443"
			}
			conn, err := dialWSRaw(ctx, net.JoinHostPort(wsHost, port), wsHost, "/apiws", wsHost, useTLS, false, 4*time.Second, dial)
			if err == nil {
				setPreferredCFDomain(dcID, baseDomain)
				return conn, fmt.Sprintf("cf-pool(%s,tls=%v)", baseDomain, useTLS), nil
			}
			lastErr = err
		}
	}

	return nil, "", lastErr
}

func dialWSRaw(
	ctx context.Context,
	tcpTarget string,
	hostHeader string,
	path string,
	sni string,
	useTLS bool,
	skipVerify bool,
	timeout time.Duration,
	dial DialFunc,
) (*websocket.Conn, error) {
	dCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	scheme := "ws"
	if useTLS {
		scheme = "wss"
	}
	wsURL := fmt.Sprintf("%s://%s%s", scheme, hostHeader, path)

	d := websocket.Dialer{
		NetDialContext: func(c context.Context, network, _ string) (net.Conn, error) {
			return dial(c, "tcp", tcpTarget)
		},
		HandshakeTimeout: timeout,
		Subprotocols:     []string{"binary"},
		TLSClientConfig: &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: skipVerify,
			MinVersion:         tls.VersionTLS12,
		},
		ReadBufferSize:  64 * 1024,
		WriteBufferSize: 64 * 1024,
	}
	hdr := http.Header{
		"Origin":     []string{"https://web.telegram.org"},
		"User-Agent": []string{"Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0.0.0"},
	}
	conn, _, err := d.DialContext(dCtx, wsURL, hdr)
	return conn, err
}

func pumpReencryptedWS(
	ctx context.Context,
	client net.Conn,
	wsConn *websocket.Conn,
	cltDec, cltEnc, tgEnc, tgDec cipher.Stream,
	splitter *msgSplitter,
) {
	var wg sync.WaitGroup
	wg.Add(2)

	// client TCP -> decrypt(cltDec) -> encrypt(tgEnc) -> MsgSplitter -> WS frames
	go func() {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		plain := make([]byte, 32*1024)
		reenc := make([]byte, 32*1024)
		for {
			select {
			case <-ctx.Done():
				_ = wsConn.Close()
				return
			default:
			}
			n, err := client.Read(buf)
			if n > 0 {
				cltDec.XORKeyStream(plain[:n], buf[:n])
				tgEnc.XORKeyStream(reenc[:n], plain[:n])
				parts := splitter.split(reenc[:n], plain[:n])
				for _, part := range parts {
					if wErr := wsConn.WriteMessage(websocket.BinaryMessage, part); wErr != nil {
						_ = client.Close()
						return
					}
				}
			}
			if err != nil {
				_ = wsConn.WriteControl(
					websocket.CloseMessage,
					websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
					time.Now().Add(time.Second),
				)
				_ = wsConn.Close()
				return
			}
		}
	}()

	// WS frames -> decrypt(tgDec) -> encrypt(cltEnc) -> client TCP
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ctx.Done():
				_ = client.Close()
				return
			default:
			}
			msgType, data, err := wsConn.ReadMessage()
			if err != nil {
				_ = client.Close()
				return
			}
			if (msgType == websocket.BinaryMessage || msgType == websocket.TextMessage) && len(data) > 0 {
				out := make([]byte, len(data))
				tgDec.XORKeyStream(out, data)
				cltEnc.XORKeyStream(out, out)
				if _, wErr := client.Write(out); wErr != nil {
					_ = wsConn.Close()
					return
				}
			}
		}
	}()

	wg.Wait()
}

func bridgeDirect(ctx context.Context, client net.Conn, initial []byte, target string, dial DialFunc) {
	remote, err := dial(ctx, "tcp", target)
	if err != nil {
		return
	}
	defer remote.Close()

	if len(initial) > 0 {
		if _, err := remote.Write(initial); err != nil {
			return
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(remote, client)
		if tc, ok := remote.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, remote)
	}()
	wg.Wait()
}

// Probe tests live Telegram WebSocket connectivity across DC2 (fronted IP / CF Worker / CF Pool).
func Probe(ctx context.Context, cfWorkerURL string, dial DialFunc) (latencyMs int64, usedFallback bool, err error) {
	start := time.Now()
	pCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	conn, route, dErr := dialTelegramWS(pCtx, 2, false, cfWorkerURL, dial)
	if dErr == nil {
		_ = conn.Close()
		isFallback := !strings.HasPrefix(route, "direct-ip")
		return time.Since(start).Milliseconds(), isFallback, nil
	}
	return 0, false, dErr
}
