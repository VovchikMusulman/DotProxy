package tgws

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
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

var telegramCIDRs []*net.IPNet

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

// GuessDCFromIP maps known Telegram DC IP ranges to DC ID (1..5) as a fallback
// when dc_idx is not explicitly encoded in the obfuscated2 handshake.
func GuessDCFromIP(ip net.IP) int {
	v4 := ip.To4()
	if v4 == nil {
		return 2
	}
	s := v4.String()
	switch {
	case strings.HasPrefix(s, "149.154.175.5"), strings.HasPrefix(s, "149.154.175.4"):
		return 1
	case strings.HasPrefix(s, "149.154.175.10"):
		return 3
	case strings.HasPrefix(s, "149.154.167.9"), strings.HasPrefix(s, "149.154.164."), strings.HasPrefix(s, "149.154.165."), strings.HasPrefix(s, "149.154.166."), strings.HasPrefix(s, "91.108.4."):
		return 4
	case strings.HasPrefix(s, "91.108.56."):
		return 5
	case strings.HasPrefix(s, "149.154.167."), strings.HasPrefix(s, "149.154.160."), strings.HasPrefix(s, "149.154.161."), strings.HasPrefix(s, "149.154.162."), strings.HasPrefix(s, "149.154.163."):
		return 2
	default:
		return 2
	}
}

// ParseObfuscated2Handshake inspects the first 64 bytes of a direct MTProto
// obfuscated2 connection and extracts DC ID and media flag.
func ParseObfuscated2Handshake(handshake []byte) (dcID int, isMedia bool, ok bool) {
	if len(handshake) < 64 {
		return 0, false, false
	}
	key := handshake[8:40]
	iv := handshake[40:56]

	block, err := aes.NewCipher(key)
	if err != nil {
		return 0, false, false
	}
	decrypted := make([]byte, 64)
	stream := cipher.NewCTR(block, iv)
	stream.XORKeyStream(decrypted, handshake[:64])

	var tag [4]byte
	copy(tag[:], decrypted[56:60])
	if tag != protoTagAbridged && tag != protoTagIntermediate && tag != protoTagSecure {
		return 0, false, false
	}

	rawDC := int16(binary.LittleEndian.Uint16(decrypted[60:62]))
	if rawDC == 0 {
		return 0, false, true
	}
	if rawDC < 0 {
		isMedia = true
		dcID = int(-rawDC)
	} else {
		dcID = int(rawDC)
	}
	if dcID < 1 || dcID > 5 {
		return 0, false, true
	}
	return dcID, isMedia, true
}

// Config configures the embedded tg-ws-proxy engine.
type Config struct {
	CFWorkerURL string // Optional Cloudflare Worker wss:// URL for fallback
	AllowDirect bool   // Allow direct TCP fallback if all WS paths fail
}

// DialFunc dials an outbound protected TCP connection.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Bridge handles a transparent Telegram TCP connection intercepted from TUN,
// tunneling MTProto over wss://kws{dc}.web.telegram.org/apiws (with optional CF Worker fallback).
func Bridge(ctx context.Context, client net.Conn, dstIP net.IP, dstPort uint16, cfg Config, dial DialFunc, logFn func(string)) {
	defer client.Close()

	// Read the initial 64-byte MTProto obfuscated2 handshake (with short deadline).
	_ = client.SetReadDeadline(time.Now().Add(8 * time.Second))
	initBuf := make([]byte, 64)
	n, err := io.ReadFull(client, initBuf)
	_ = client.SetReadDeadline(time.Time{})
	if err != nil && n == 0 {
		return
	}
	initial := initBuf[:n]

	dcID, isMedia, isMTProto := ParseObfuscated2Handshake(initial)
	if !isMTProto {
		// Non-MTProto (e.g. HTTPS/CDN on Telegram IP): forward directly via protected TCP.
		bridgeDirect(ctx, client, initial, net.JoinHostPort(dstIP.String(), fmt.Sprintf("%d", dstPort)), dial)
		return
	}
	if dcID == 0 {
		dcID = GuessDCFromIP(dstIP)
	}

	wsConn, usedURL, err := dialTelegramWS(ctx, dcID, isMedia, cfg.CFWorkerURL, dial)
	if err != nil {
		if logFn != nil {
			logFn(fmt.Sprintf("tg-ws DC%d failed (%v), fallback direct=%v", dcID, err, cfg.AllowDirect))
		}
		if cfg.AllowDirect {
			bridgeDirect(ctx, client, initial, net.JoinHostPort(dstIP.String(), fmt.Sprintf("%d", dstPort)), dial)
		}
		return
	}
	defer wsConn.Close()

	if logFn != nil {
		logFn(fmt.Sprintf("tg-ws DC%d (media=%v) -> %s", dcID, isMedia, usedURL))
	}

	// Send the original 64-byte obfuscated2 handshake as first WS binary frame.
	if err := wsConn.WriteMessage(websocket.BinaryMessage, initial); err != nil {
		return
	}

	pumpWS(ctx, client, wsConn)
}

func buildWSURLs(dcID int, isMedia bool, cfWorkerURL string) []string {
	var urls []string
	if isMedia {
		urls = append(urls, fmt.Sprintf("wss://kws%d-1.web.telegram.org/apiws", dcID))
	}
	urls = append(urls, fmt.Sprintf("wss://kws%d.web.telegram.org/apiws", dcID))

	worker := strings.TrimSpace(cfWorkerURL)
	if worker != "" {
		if !strings.HasPrefix(worker, "ws://") && !strings.HasPrefix(worker, "wss://") {
			worker = "wss://" + strings.TrimPrefix(strings.TrimPrefix(worker, "https://"), "http://")
		}
		sep := "?"
		if strings.Contains(worker, "?") {
			sep = "&"
		}
		mediaFlag := 0
		if isMedia {
			mediaFlag = 1
		}
		urls = append(urls, fmt.Sprintf("%s%sdc=%d&media=%d", worker, sep, dcID, mediaFlag))
	}
	return urls
}

func dialTelegramWS(ctx context.Context, dcID int, isMedia bool, cfWorkerURL string, dial DialFunc) (*websocket.Conn, string, error) {
	urls := buildWSURLs(dcID, isMedia, cfWorkerURL)
	var lastErr error
	for _, u := range urls {
		d := websocket.Dialer{
			NetDialContext:   dial,
			HandshakeTimeout: 8 * time.Second,
			Subprotocols:     []string{"binary"},
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
			ReadBufferSize:  64 * 1024,
			WriteBufferSize: 64 * 1024,
		}
		headers := http.Header{
			"Origin":     []string{"https://web.telegram.org"},
			"User-Agent": []string{"Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"},
		}
		conn, _, err := d.DialContext(ctx, u, headers)
		if err == nil {
			return conn, u, nil
		}
		lastErr = err
	}
	return nil, "", lastErr
}

func pumpWS(ctx context.Context, client net.Conn, wsConn *websocket.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	// client -> ws
	go func() {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			select {
			case <-ctx.Done():
				_ = wsConn.Close()
				return
			default:
			}
			n, err := client.Read(buf)
			if n > 0 {
				if wErr := wsConn.WriteMessage(websocket.BinaryMessage, buf[:n]); wErr != nil {
					_ = client.Close()
					return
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

	// ws -> client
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
			if msgType == websocket.BinaryMessage || msgType == websocket.TextMessage {
				if len(data) > 0 {
					if _, wErr := client.Write(data); wErr != nil {
						_ = wsConn.Close()
						return
					}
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

// Probe tests live Telegram WebSocket connectivity (DC2 & DC4, plus optional CF Worker).
func Probe(ctx context.Context, cfWorkerURL string, dial DialFunc) (latencyMs int64, usedWorker bool, err error) {
	start := time.Now()
	pCtx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()

	// Try primary Telegram WS (DC2 then DC4)
	for _, dc := range []int{2, 4} {
		conn, _, dErr := dialTelegramWS(pCtx, dc, false, "", dial)
		if dErr == nil {
			_ = conn.Close()
			return time.Since(start).Milliseconds(), false, nil
		}
		err = dErr
	}

	// Fallback to CF Worker if provided
	if strings.TrimSpace(cfWorkerURL) != "" {
		conn, _, wErr := dialTelegramWS(pCtx, 2, false, cfWorkerURL, dial)
		if wErr == nil {
			_ = conn.Close()
			return time.Since(start).Milliseconds(), true, nil
		}
		err = wErr
	}
	return 0, false, err
}
