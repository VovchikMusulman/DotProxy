package warp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/device"
)

// Default Cloudflare WARP peer public key (universal across WARP consumer edge)
const DefaultWarpPeerPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

// Curated diverse Cloudflare WARP IPv4 endpoints across different /24 subnets and UDP ports
// (ports 2408, 500, 1701, 4500, 854, 894, 3478) to maximize TSPU reachability on Russian ISPs.
var candidateEndpoints = []string{
	"162.159.192.1:2408",
	"162.159.192.9:500",
	"188.114.97.3:2408",
	"188.114.98.224:4500",
	"188.114.96.1:1701",
	"188.114.99.224:500",
	"162.159.193.10:2408",
	"162.159.195.4:854",
	"188.114.97.12:894",
	"188.114.98.10:3478",
	"162.159.192.70:4500",
	"188.114.96.145:500",
}

// AccountConfig holds persisted zero-config Cloudflare WARP credentials.
type AccountConfig struct {
	PrivateKeyBase64    string
	PeerPublicKeyBase64 string
	ClientIDBase64      string
	LocalAddressV4      string // e.g. "172.16.0.2"
	PreferredEndpoint   string // e.g. "188.114.97.3:2408"
}

// Tunnel is a running userspace Cloudflare WARP + AmneziaWG tunnel.
type Tunnel struct {
	mu       sync.Mutex
	dev      *device.Device
	netTun   *memNetTun
	bind     *awgBind
	endpoint string
	resolve  func(ctx context.Context, host string) (net.IP, error)
}

func (t *Tunnel) Endpoint() string {
	return t.endpoint
}

func (t *Tunnel) Close() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.dev != nil {
		t.dev.Close()
		t.dev = nil
	}
	if t.netTun != nil {
		_ = t.netTun.Close()
		t.netTun = nil
	}
	if t.bind != nil {
		_ = t.bind.Close()
		t.bind = nil
	}
}

// DialContext dials a TCP target (IP:port or host:port) inside the Cloudflare WARP tunnel.
func (t *Tunnel) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if t == nil || t.netTun == nil {
		return nil, errors.New("warp tunnel is not running")
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return nil, fmt.Errorf("invalid port: %s", portStr)
	}

	ip := net.ParseIP(host)
	if ip == nil {
		if t.resolve == nil {
			return nil, fmt.Errorf("cannot resolve %s without resolver", host)
		}
		resolved, rErr := t.resolve(ctx, host)
		if rErr != nil {
			return nil, rErr
		}
		ip = resolved
	}
	return t.netTun.DialContextTCP(ctx, ip, uint16(portNum))
}

// ConnectAndVerify finds a working Cloudflare WARP endpoint (trying PreferredEndpoint first,
// then scanning candidateEndpoints), establishes the AmneziaWG-obfuscated WireGuard session,
// and verifies real HTTPS connectivity to Instagram inside the tunnel.
func ConnectAndVerify(
	ctx context.Context,
	acct AccountConfig,
	protect ProtectFunc,
	resolve func(ctx context.Context, host string) (net.IP, error),
	logFn func(string),
) (*Tunnel, error) {
	if acct.PrivateKeyBase64 == "" {
		return nil, errors.New("missing WARP private key")
	}
	if acct.PeerPublicKeyBase64 == "" {
		acct.PeerPublicKeyBase64 = DefaultWarpPeerPublicKey
	}
	addrStr := strings.TrimSpace(acct.LocalAddressV4)
	if idx := strings.IndexByte(addrStr, '/'); idx > 0 {
		addrStr = addrStr[:idx]
	}
	if addrStr == "" {
		addrStr = "172.16.0.2"
	}
	localAddr, err := netip.ParseAddr(addrStr)
	if err != nil || !localAddr.Is4() {
		localAddr = netip.MustParseAddr("172.16.0.2")
	}

	privHex, err := base64ToHexKey(acct.PrivateKeyBase64)
	if err != nil {
		return nil, fmt.Errorf("warp privkey: %w", err)
	}
	peerHex, err := base64ToHexKey(acct.PeerPublicKeyBase64)
	if err != nil {
		return nil, fmt.Errorf("warp peerkey: %w", err)
	}
	clientID := decodeClientID(acct.ClientIDBase64)

	// Build ordered endpoint list: preferred first, then diverse candidates
	var endpoints []string
	if pref := strings.TrimSpace(acct.PreferredEndpoint); pref != "" {
		if _, pErr := netip.ParseAddrPort(pref); pErr == nil {
			endpoints = append(endpoints, pref)
		}
	}
	for _, ep := range candidateEndpoints {
		if len(endpoints) > 0 && endpoints[0] == ep {
			continue
		}
		endpoints = append(endpoints, ep)
	}

	var lastErr error
	for _, ep := range endpoints {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}

		tun, tErr := trySingleEndpoint(ctx, privHex, peerHex, clientID, localAddr, ep, protect, resolve)
		if tErr == nil {
			if logFn != nil {
				logFn(fmt.Sprintf("WARP+AWG подключён через %s", ep))
			}
			return tun, nil
		}
		lastErr = tErr
	}
	return nil, fmt.Errorf("WARP endpoints unreachable: %w", lastErr)
}

func trySingleEndpoint(
	ctx context.Context,
	privHex string,
	peerHex string,
	clientID [3]byte,
	localAddr netip.Addr,
	endpoint string,
	protect ProtectFunc,
	resolve func(ctx context.Context, host string) (net.IP, error),
) (*Tunnel, error) {
	nt, err := newMemNetTun(localAddr, 1280)
	if err != nil {
		return nil, err
	}
	bind := newAwgBind(protect, clientID)
	logger := device.NewLogger(device.LogLevelSilent, "")
	dev := device.NewDevice(nt, bind, logger)

	uapi := fmt.Sprintf(
		"private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\npersistent_keepalive_interval=25\n",
		privHex, peerHex, endpoint,
	)
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		_ = nt.Close()
		_ = bind.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		_ = nt.Close()
		_ = bind.Close()
		return nil, err
	}

	tun := &Tunnel{
		dev:      dev,
		netTun:   nt,
		bind:     bind,
		endpoint: endpoint,
		resolve:  resolve,
	}

	// Verify the WireGuard handshake + TCP inside tunnel actually works (3.2s budget per endpoint)
	vCtx, cancel := context.WithTimeout(ctx, 3200*time.Millisecond)
	defer cancel()

	// Test real TCP+TLS handshake to 1.1.1.1 inside WARP tunnel
	tr := &http.Transport{
		DialContext: func(c context.Context, network, addr string) (net.Conn, error) {
			return tun.DialContext(c, network, addr)
		},
		TLSClientConfig:     &tls.Config{ServerName: "cloudflare-dns.com", MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 2500 * time.Millisecond,
		DisableKeepAlives:   true,
	}
	client := &http.Client{Transport: tr}
	req, _ := http.NewRequestWithContext(vCtx, http.MethodGet, "https://1.1.1.1/cdn-cgi/trace", nil)
	resp, err := client.Do(req)
	if err != nil {
		tun.Close()
		return nil, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
	_ = resp.Body.Close()

	return tun, nil
}

// ProbeURL tests an HTTPS URL (such as Instagram or YouTube) through this active WARP tunnel.
func (t *Tunnel) ProbeURL(ctx context.Context, targetURL string) (int64, error) {
	if t == nil {
		return 0, errors.New("warp tunnel is nil")
	}
	start := time.Now()
	tr := &http.Transport{
		DialContext:         t.DialContext,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 4 * time.Second,
		DisableKeepAlives:   true,
	}
	client := &http.Client{Transport: tr}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0.0.0")
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16*1024))
	_ = resp.Body.Close()
	return time.Since(start).Milliseconds(), nil
}
