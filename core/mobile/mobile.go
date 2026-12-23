package mobile

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"dotproxy/core/diag"
	"dotproxy/core/doh"
	"dotproxy/core/fallback"
	"dotproxy/core/router"
	"dotproxy/core/tgws"
	"dotproxy/core/tun"
	"dotproxy/core/warp"

	xproxy "golang.org/x/net/proxy"
)

// Protector bridges Android VpnService.protect(fd) into Go.
type Protector interface {
	Protect(fd int32) bool
}

// EventListener receives log lines from the Go core.
type EventListener interface {
	OnLog(message string)
}

// ProbeResult is returned to Kotlin after live connectivity checks.
type ProbeResult struct {
	Success      bool
	LatencyMs    int64
	BytesRead    int64
	UsedFallback bool
	Error        string
}

var (
	mu         sync.Mutex
	engine     *tun.Engine
	curRouter  *router.Router
	protectSrv *router.ProtectServer
	warpTun    *warp.Tunnel
)

// DiagResult is returned to Kotlin with exact ISP/TSPU diagnostics and calibrated Fake TTLs.
type DiagResult struct {
	YoutubeIP          string
	TcpReachable       bool
	TcpLatencyMs       int64
	DirectTlsWorks     bool
	WhiteSniWorks      bool
	WhiteSniDomain     string
	ServerHops         int32
	RecommendedFakeTTL int32
	SecondaryFakeTTL   int32
	Summary            string
}

// DiagnoseYouTube runs a fast (~1.5s) TSPU diagnostic & TCP hop-count TTL calibration.
func DiagnoseYouTube(protector Protector) *DiagResult {
	r := router.New(router.Config{}, protector, nil)
	protectFn := func(fd int32) bool {
		if protector == nil {
			return true
		}
		return protector.Protect(fd)
	}
	rep := diag.Run(context.Background(), protectFn, r.ProtectedDial)
	return &DiagResult{
		YoutubeIP:          rep.YoutubeIP,
		TcpReachable:       rep.TcpReachable,
		TcpLatencyMs:       rep.TcpLatencyMs,
		DirectTlsWorks:     rep.DirectTlsWorks,
		WhiteSniWorks:      rep.WhiteSniWorks,
		WhiteSniDomain:     rep.WhiteSniDomain,
		ServerHops:         int32(rep.ServerHops),
		RecommendedFakeTTL: int32(rep.RecommendedFakeTTL),
		SecondaryFakeTTL:   int32(rep.SecondaryFakeTTL),
		Summary:            rep.Summary,
	}
}

// GenerateWarpKeyPairJson returns {"private_key":"...","public_key":"..."} in base64.
func GenerateWarpKeyPairJson() (string, error) {
	return warp.GenerateKeyPairJSON()
}

// ConnectWarp establishes or reuses an embedded Cloudflare WARP + AmneziaWG tunnel
// and returns the active endpoint ("ip:port") on success.
func ConnectWarp(
	privateKeyBase64 string,
	peerPublicKeyBase64 string,
	clientIDBase64 string,
	localAddressV4 string,
	preferredEndpoint string,
	protector Protector,
	listener EventListener,
) (string, error) {
	mu.Lock()
	if warpTun != nil {
		ep := warpTun.Endpoint()
		mu.Unlock()
		return ep, nil
	}
	mu.Unlock()

	r := router.New(router.Config{}, protector, nil)
	resolveFn := func(ctx context.Context, host string) (net.IP, error) {
		csv, err := doh.LookupIPv4(ctx, host, r.ProtectedDial)
		if err != nil || csv == "" {
			return nil, fmt.Errorf("doh resolve %s: %w", host, err)
		}
		first := csv
		for i := 0; i < len(csv); i++ {
			if csv[i] == ',' {
				first = csv[:i]
				break
			}
		}
		ip := net.ParseIP(first)
		if ip == nil {
			return nil, fmt.Errorf("invalid ip %s", first)
		}
		return ip, nil
	}
	protectFn := func(fd int32) bool {
		if protector == nil {
			return true
		}
		return protector.Protect(fd)
	}
	logFn := func(msg string) {
		if listener != nil {
			listener.OnLog(msg)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 28*time.Second)
	defer cancel()

	tun, err := warp.ConnectAndVerify(ctx, warp.AccountConfig{
		PrivateKeyBase64:    privateKeyBase64,
		PeerPublicKeyBase64: peerPublicKeyBase64,
		ClientIDBase64:      clientIDBase64,
		LocalAddressV4:      localAddressV4,
		PreferredEndpoint:   preferredEndpoint,
	}, protectFn, resolveFn, logFn)
	if err != nil {
		return "", err
	}

	mu.Lock()
	if warpTun != nil {
		warpTun.Close()
	}
	warpTun = tun
	if curRouter != nil {
		cfg := curRouter.GetConfig()
		cfg.WarpTunnel = tun
		curRouter.UpdateConfig(cfg)
	}
	mu.Unlock()

	return tun.Endpoint(), nil
}

// ProbeURLThroughWarp tests reachability of a specific HTTPS URL (e.g. Instagram/YouTube)
// through the currently connected embedded Cloudflare WARP tunnel.
func ProbeURLThroughWarp(targetURL string, timeoutMs int32) *ProbeResult {
	mu.Lock()
	wt := warpTun
	mu.Unlock()
	if wt == nil {
		return &ProbeResult{Success: false, Error: "WARP tunnel not connected"}
	}
	if timeoutMs <= 0 {
		timeoutMs = 7000
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()

	latency, err := wt.ProbeURL(ctx, targetURL)
	if err != nil {
		return &ProbeResult{Success: false, Error: err.Error()}
	}
	return &ProbeResult{
		Success:      true,
		LatencyMs:    latency,
		UsedFallback: true,
	}
}

// DisconnectWarp closes any active embedded Cloudflare WARP tunnel.
func DisconnectWarp() {
	mu.Lock()
	wt := warpTun
	warpTun = nil
	mu.Unlock()
	if wt != nil {
		wt.Close()
	}
}

// StartProtectServer starts the Unix domain socket server for ByeDPI `--protect-path` (-P).
func StartProtectServer(sockPath string, protector Protector) error {
	mu.Lock()
	defer mu.Unlock()
	if protectSrv != nil {
		protectSrv.Close()
		protectSrv = nil
	}
	srv, err := router.StartProtectServer(sockPath, protector)
	if err != nil {
		return err
	}
	protectSrv = srv
	return nil
}

// StopProtectServer stops the Unix domain socket protector server.
func StopProtectServer() {
	mu.Lock()
	defer mu.Unlock()
	if protectSrv != nil {
		protectSrv.Close()
		protectSrv = nil
	}
}

// Start launches the gVisor TUN stack + router + embedded tg-ws-proxy + DoH + optional WARP.
func Start(
	tunFD int32,
	mtu int32,
	byedpiSocksAddr string,
	dropQUIC bool,
	tgCFWorkerURL string,
	fallbackURI string,
	useFallback bool,
	metaUseFallback bool,
	useWarp bool,
	metaUseWarp bool,
	protector Protector,
	listener EventListener,
) error {
	mu.Lock()
	defer mu.Unlock()

	if engine != nil {
		engine.Close()
		engine = nil
	}

	logFn := func(msg string) {
		if listener != nil {
			listener.OnLog(msg)
		}
	}

	r := router.New(router.Config{
		ByeDpiSocksAddr: byedpiSocksAddr,
		DropQUIC:        dropQUIC,
		TgCFWorkerURL:   tgCFWorkerURL,
		FallbackURI:     fallbackURI,
		UseFallback:     useFallback,
		MetaUseFallback: metaUseFallback,
		WarpTunnel:      warpTun,
		UseWarp:         useWarp,
		MetaUseWarp:     metaUseWarp,
	}, protector, logFn)

	eng, err := tun.Start(int(tunFD), int(mtu), r)
	if err != nil {
		return err
	}
	engine = eng
	curRouter = r
	logFn("DotProxy Go core started")
	return nil
}

// UpdateConfig hot-swaps ByeDPI address, QUIC drop, CF Worker, WARP, or fallback mode without restarting VPN.
func UpdateConfig(
	byedpiSocksAddr string,
	dropQUIC bool,
	tgCFWorkerURL string,
	fallbackURI string,
	useFallback bool,
	metaUseFallback bool,
	useWarp bool,
	metaUseWarp bool,
) {
	mu.Lock()
	r := curRouter
	wt := warpTun
	mu.Unlock()
	if r != nil {
		r.UpdateConfig(router.Config{
			ByeDpiSocksAddr: byedpiSocksAddr,
			DropQUIC:        dropQUIC,
			TgCFWorkerURL:   tgCFWorkerURL,
			FallbackURI:     fallbackURI,
			UseFallback:     useFallback,
			MetaUseFallback: metaUseFallback,
			WarpTunnel:      wt,
			UseWarp:         useWarp,
			MetaUseWarp:     metaUseWarp,
		})
	}
}

// Stop terminates the TUN engine and any active WARP tunnel cleanly.
func Stop() {
	mu.Lock()
	eng := engine
	wt := warpTun
	engine = nil
	curRouter = nil
	warpTun = nil
	mu.Unlock()
	if eng != nil {
		eng.Close()
	}
	if wt != nil {
		wt.Close()
	}
}

// IsRunning returns whether the Go TUN engine is active.
func IsRunning() bool {
	mu.Lock()
	defer mu.Unlock()
	return engine != nil
}

// GetStatsJson returns a JSON snapshot of active connection counters.
func GetStatsJson() string {
	mu.Lock()
	r := curRouter
	mu.Unlock()
	if r == nil {
		return "{}"
	}
	payload := map[string]int64{
		"tg_connections":       r.Stats.TgConnections.Load(),
		"dpi_connections":      r.Stats.DpiConnections.Load(),
		"warp_connections":     r.Stats.WarpConnections.Load(),
		"fallback_connections": r.Stats.FallbackConnections.Load(),
		"quic_dropped":         r.Stats.QuicDropped.Load(),
		"active_connections":   r.Stats.ActiveConnections.Load(),
	}
	b, _ := json.Marshal(payload)
	return string(b)
}

// ProbeTelegram tests live Telegram WebSocket connectivity (DC2/DC4 + optional CF Worker).
func ProbeTelegram(cfWorkerURL string, protector Protector) *ProbeResult {
	r := router.New(router.Config{}, protector, nil)
	latency, usedWorker, err := tgws.Probe(context.Background(), cfWorkerURL, r.ProtectedDial)
	if err != nil {
		return &ProbeResult{Success: false, Error: err.Error()}
	}
	return &ProbeResult{
		Success:      true,
		LatencyMs:    latency,
		UsedFallback: usedWorker,
	}
}

// ProbeYouTubeThroughSocks tests real YouTube + media thumbnail/video CDN download
// through a local ByeDPI SOCKS5 port (e.g. "127.0.0.1:10809").
func ProbeYouTubeThroughSocks(socksAddr string, timeoutMs int32) *ProbeResult {
	if timeoutMs <= 0 {
		timeoutMs = 6000
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()

	base := &net.Dialer{Timeout: 4 * time.Second}
	socksDialer, err := xproxy.SOCKS5("tcp", socksAddr, nil, base)
	if err != nil {
		return &ProbeResult{Success: false, Error: err.Error()}
	}
	dialCtx := func(c context.Context, network, addr string) (net.Conn, error) {
		if cd, ok := socksDialer.(xproxy.ContextDialer); ok {
			return cd.DialContext(c, network, addr)
		}
		return socksDialer.Dial(network, addr)
	}
	return probeYouTubeWithDialer(ctx, dialCtx)
}

// ProbeYouTubeThroughFallback tests real YouTube connectivity through an external fallback URI.
func ProbeYouTubeThroughFallback(fallbackURI string, protector Protector, timeoutMs int32) *ProbeResult {
	if timeoutMs <= 0 {
		timeoutMs = 8000
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()

	r := router.New(router.Config{}, protector, nil)
	fb, err := fallback.Parse(fallbackURI, r.ProtectedDial)
	if err != nil || fb == nil {
		if err == nil {
			err = errors.New("empty fallback URI")
		}
		return &ProbeResult{Success: false, Error: err.Error()}
	}
	res := probeYouTubeWithDialer(ctx, fb.DialContext)
	res.UsedFallback = true
	return res
}

// ProbeURLThroughFallback tests reachability of a specific HTTPS URL (e.g. Instagram/WhatsApp)
// through the configured external fallback proxy URI.
func ProbeURLThroughFallback(targetURL string, fallbackURI string, protector Protector, timeoutMs int32) *ProbeResult {
	if timeoutMs <= 0 {
		timeoutMs = 7000
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()

	r := router.New(router.Config{}, protector, nil)
	fb, err := fallback.Parse(fallbackURI, r.ProtectedDial)
	if err != nil || fb == nil {
		if err == nil {
			err = errors.New("empty fallback URI")
		}
		return &ProbeResult{Success: false, Error: err.Error()}
	}

	start := time.Now()
	client := &http.Client{
		Transport: &http.Transport{
			DialContext:         fb.DialContext,
			TLSHandshakeTimeout: 4 * time.Second,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			DisableKeepAlives:   true,
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return &ProbeResult{Success: false, Error: err.Error()}
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0.0.0")
	resp, err := client.Do(req)
	if err != nil {
		return &ProbeResult{Success: false, Error: err.Error()}
	}
	n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, 16*1024))
	_ = resp.Body.Close()

	return &ProbeResult{
		Success:      true,
		LatencyMs:    time.Since(start).Milliseconds(),
		BytesRead:    n,
		UsedFallback: true,
	}
}

// ResolveIPv4DoH resolves a hostname to a comma-separated list of IPv4 addresses via RFC 8484 DoH
// (1.1.1.1 / 8.8.8.8), immune to ISP DNS spoofing.
func ResolveIPv4DoH(hostname string, protector Protector) string {
	r := router.New(router.Config{}, protector, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := doh.LookupIPv4(ctx, hostname, r.ProtectedDial)
	if err != nil || len(ips) == 0 {
		return ""
	}
	return ips
}

func probeYouTubeWithDialer(ctx context.Context, dialCtx func(context.Context, string, string) (net.Conn, error)) *ProbeResult {
	start := time.Now()
	client := &http.Client{
		Transport: &http.Transport{
			DialContext:         dialCtx,
			TLSHandshakeTimeout: 4 * time.Second,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			DisableKeepAlives:   true,
		},
	}

	doGet := func(url string) (*http.Response, error) {
		var lastErr error
		for attempt := 0; attempt < 2; attempt++ {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
			req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0.0.0")
			resp, err := client.Do(req)
			if err == nil {
				return resp, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}

	// 1. Control check: youtube.com/generate_204
	resp1, err := doGet("https://www.youtube.com/generate_204")
	if err != nil {
		return &ProbeResult{Success: false, Error: fmt.Sprintf("youtube.com: %v", err)}
	}
	_ = resp1.Body.Close()

	// 2. Media CDN check: i.ytimg.com
	resp2, err := doGet("https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg")
	if err != nil {
		return &ProbeResult{Success: false, Error: fmt.Sprintf("ytimg: %v", err)}
	}
	n, _ := io.Copy(io.Discard, io.LimitReader(resp2.Body, 32*1024))
	_ = resp2.Body.Close()
	if n < 1024 {
		return &ProbeResult{Success: false, BytesRead: n, Error: fmt.Sprintf("ytimg short (%dB)", n)}
	}

	// 3. googlevideo.com TLS & HTTP reachability check
	resp3, err := doGet("https://manifest.googlevideo.com/api/manifest/dash/")
	if err != nil {
		return &ProbeResult{Success: false, BytesRead: n, Error: fmt.Sprintf("googlevideo: %v", err)}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp3.Body, 4*1024))
	_ = resp3.Body.Close()

	return &ProbeResult{
		Success:   true,
		LatencyMs: time.Since(start).Milliseconds(),
		BytesRead: n,
	}
}
