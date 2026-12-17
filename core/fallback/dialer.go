package fallback

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	xproxy "golang.org/x/net/proxy"
)

// DialFunc dials a raw protected TCP connection.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Dialer abstracts an optional external fallback proxy (SOCKS5 / HTTP(S) / VLESS-WS).
type Dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	Scheme() string
}

// Parse parses a proxy URI:
// - socks5://[user:pass@]host:port
// - http://[user:pass@]host:port
// - https://[user:pass@]host:port
// - vless://uuid@host:port?type=ws&security=tls&path=/ws&host=example.com&sni=example.com
func Parse(rawURI string, baseDial DialFunc) (Dialer, error) {
	rawURI = strings.TrimSpace(rawURI)
	if rawURI == "" {
		return nil, nil
	}
	u, err := url.Parse(rawURI)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URI: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "socks5", "socks5h":
		return newSocks5Dialer(u, baseDial)
	case "http", "https":
		return &httpConnectDialer{
			u:        u,
			useTLS:   strings.EqualFold(u.Scheme, "https"),
			baseDial: baseDial,
		}, nil
	case "vless":
		return newVlessWSDialer(u, baseDial)
	default:
		return nil, fmt.Errorf("unsupported fallback scheme: %s", u.Scheme)
	}
}

// --- SOCKS5 ---

type socks5Dialer struct {
	addr     string
	auth     *xproxy.Auth
	baseDial DialFunc
}

func newSocks5Dialer(u *url.URL, baseDial DialFunc) (*socks5Dialer, error) {
	if u.Host == "" {
		return nil, errors.New("socks5: missing host:port")
	}
	var auth *xproxy.Auth
	if u.User != nil {
		pw, _ := u.User.Password()
		auth = &xproxy.Auth{User: u.User.Username(), Password: pw}
	}
	return &socks5Dialer{addr: u.Host, auth: auth, baseDial: baseDial}, nil
}

func (s *socks5Dialer) Scheme() string { return "socks5" }

func (s *socks5Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	fwd := &contextDialerAdapter{fn: s.baseDial}
	d, err := xproxy.SOCKS5("tcp", s.addr, s.auth, fwd)
	if err != nil {
		return nil, err
	}
	if cd, ok := d.(xproxy.ContextDialer); ok {
		return cd.DialContext(ctx, network, addr)
	}
	return d.Dial(network, addr)
}

type contextDialerAdapter struct {
	fn DialFunc
}

func (c *contextDialerAdapter) Dial(network, addr string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return c.fn(ctx, network, addr)
}

func (c *contextDialerAdapter) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return c.fn(ctx, network, addr)
}

// --- HTTP / HTTPS CONNECT ---

type httpConnectDialer struct {
	u        *url.URL
	useTLS   bool
	baseDial DialFunc
}

func (h *httpConnectDialer) Scheme() string { return h.u.Scheme }

func (h *httpConnectDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	proxyAddr := h.u.Host
	if !strings.Contains(proxyAddr, ":") {
		if h.useTLS {
			proxyAddr += ":443"
		} else {
			proxyAddr += ":8080"
		}
	}
	conn, err := h.baseDial(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	if h.useTLS {
		host, _, _ := net.SplitHostPort(proxyAddr)
		tlsConn := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = tlsConn
	}

	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", addr, addr)
	if h.u.User != nil {
		pw, _ := h.u.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(h.u.User.Username() + ":" + pw))
		req += "Proxy-Authorization: Basic " + cred + "\r\n"
	}
	req += "\r\n"

	if _, err := io.WriteString(conn, req); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy CONNECT status: %s", resp.Status)
	}
	return conn, nil
}

// --- VLESS over WebSocket (TLS) ---

type vlessWSDialer struct {
	uuid     [16]byte
	wsURL    string
	hostHdr  string
	sni      string
	insecure bool
	baseDial DialFunc
}

func newVlessWSDialer(u *url.URL, baseDial DialFunc) (*vlessWSDialer, error) {
	if u.User == nil {
		return nil, errors.New("vless: missing UUID")
	}
	rawUUID := strings.ReplaceAll(u.User.Username(), "-", "")
	b, err := hex.DecodeString(rawUUID)
	if err != nil || len(b) != 16 {
		return nil, errors.New("vless: invalid UUID")
	}
	var uuid [16]byte
	copy(uuid[:], b)

	q := u.Query()
	path := q.Get("path")
	if path == "" {
		path = "/"
	}
	security := strings.ToLower(q.Get("security"))
	scheme := "wss"
	if security == "none" {
		scheme = "ws"
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if scheme == "wss" {
			port = "443"
		} else {
			port = "80"
		}
	}
	sni := q.Get("sni")
	if sni == "" {
		sni = q.Get("host")
	}
	if sni == "" {
		sni = host
	}
	hostHdr := q.Get("host")
	if hostHdr == "" {
		hostHdr = sni
	}
	insecure := q.Get("allowInsecure") == "1" || strings.EqualFold(q.Get("allowInsecure"), "true")

	return &vlessWSDialer{
		uuid:     uuid,
		wsURL:    fmt.Sprintf("%s://%s:%s%s", scheme, host, port, path),
		hostHdr:  hostHdr,
		sni:      sni,
		insecure: insecure,
		baseDial: baseDial,
	}, nil
}

func (v *vlessWSDialer) Scheme() string { return "vless-ws" }

func (v *vlessWSDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	dstHost, dstPortStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	dstPort, err := strconv.Atoi(dstPortStr)
	if err != nil || dstPort <= 0 || dstPort > 65535 {
		return nil, fmt.Errorf("vless: invalid port %s", dstPortStr)
	}

	d := websocket.Dialer{
		NetDialContext:   v.baseDial,
		HandshakeTimeout: 10 * time.Second,
		TLSClientConfig: &tls.Config{
			ServerName:         v.sni,
			InsecureSkipVerify: v.insecure,
			MinVersion:         tls.VersionTLS12,
		},
	}
	hdr := http.Header{
		"Host":       []string{v.hostHdr},
		"User-Agent": []string{"Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0.0.0"},
	}
	wsConn, _, err := d.DialContext(ctx, v.wsURL, hdr)
	if err != nil {
		return nil, err
	}

	// Build VLESS request header:
	// [ver=0][16-byte UUID][addonLen=0][cmd=1 TCP][port uint16 BE][addrType][addr]
	header := make([]byte, 0, 64)
	header = append(header, 0x00)
	header = append(header, v.uuid[:]...)
	header = append(header, 0x00) // addon len
	header = append(header, 0x01) // TCP
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(dstPort))
	header = append(header, portBuf[:]...)

	if ip := net.ParseIP(dstHost); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			header = append(header, 0x01)
			header = append(header, v4...)
		} else {
			header = append(header, 0x03)
			header = append(header, ip.To16()...)
		}
	} else {
		header = append(header, 0x02, byte(len(dstHost)))
		header = append(header, []byte(dstHost)...)
	}

	return &vlessWSConn{
		ws:           wsConn,
		pendingHdr:   header,
		respReadDone: false,
	}, nil
}

type vlessWSConn struct {
	ws           *websocket.Conn
	mu           sync.Mutex
	pendingHdr   []byte
	respReadDone bool
	readBuf      []byte
}

func (c *vlessWSConn) Read(p []byte) (int, error) {
	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		c.readBuf = c.readBuf[n:]
		return n, nil
	}
	for {
		_, data, err := c.ws.ReadMessage()
		if err != nil {
			return 0, err
		}
		if !c.respReadDone {
			if len(data) < 2 {
				continue
			}
			addonLen := int(data[1])
			if len(data) < 2+addonLen {
				continue
			}
			c.respReadDone = true
			data = data[2+addonLen:]
			if len(data) == 0 {
				continue
			}
		}
		n := copy(p, data)
		if n < len(data) {
			c.readBuf = append(c.readBuf[:0], data[n:]...)
		}
		return n, nil
	}
}

func (c *vlessWSConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.pendingHdr) > 0 {
		combined := make([]byte, len(c.pendingHdr)+len(p))
		copy(combined, c.pendingHdr)
		copy(combined[len(c.pendingHdr):], p)
		c.pendingHdr = nil
		if err := c.ws.WriteMessage(websocket.BinaryMessage, combined); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	if err := c.ws.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *vlessWSConn) Close() error                       { return c.ws.Close() }
func (c *vlessWSConn) LocalAddr() net.Addr                { return c.ws.LocalAddr() }
func (c *vlessWSConn) RemoteAddr() net.Addr               { return c.ws.RemoteAddr() }
func (c *vlessWSConn) SetDeadline(t time.Time) error      { _ = c.ws.SetReadDeadline(t); return c.ws.SetWriteDeadline(t) }
func (c *vlessWSConn) SetReadDeadline(t time.Time) error  { return c.ws.SetReadDeadline(t) }
func (c *vlessWSConn) SetWriteDeadline(t time.Time) error { return c.ws.SetWriteDeadline(t) }
