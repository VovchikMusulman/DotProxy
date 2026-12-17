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

	"dotproxy/core/fallback"
	"dotproxy/core/router"
	"dotproxy/core/tgws"
	"dotproxy/core/tun"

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
	mu        sync.Mutex
	engine    *tun.Engine
	curRouter *router.Router
)

// Start launches the gVisor TUN stack + router + embedded tg-ws-proxy.
func Start(
	tunFD int32,
	mtu int32,
	byedpiSocksAddr string,
	dropQUIC bool,
	tgCFWorkerURL string,
	fallbackURI string,
	useFallback bool,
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

// UpdateConfig hot-swaps ByeDPI address, QUIC drop, CF Worker, or fallback mode without restarting VPN.
func UpdateConfig(
	byedpiSocksAddr string,
	dropQUIC bool,
	tgCFWorkerURL string,
	fallbackURI string,
	useFallback bool,
) {
	mu.Lock()
	r := curRouter
	mu.Unlock()
	if r != nil {
		r.UpdateConfig(router.Config{
			ByeDpiSocksAddr: byedpiSocksAddr,
			DropQUIC:        dropQUIC,
			TgCFWorkerURL:   tgCFWorkerURL,
			FallbackURI:     fallbackURI,
			UseFallback:     useFallback,
		})
	}
}

// Stop terminates the TUN engine cleanly.
func Stop() {
	mu.Lock()
	defer mu.Unlock()
	if engine != nil {
		engine.Close()
		engine = nil
		curRouter = nil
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

	// 1. Control check: youtube.com/generate_204
	req1, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.youtube.com/generate_204", nil)
	req1.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0.0.0")
	resp1, err := client.Do(req1)
	if err != nil {
		return &ProbeResult{Success: false, Error: fmt.Sprintf("youtube.com: %v", err)}
	}
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusNoContent && resp1.StatusCode != http.StatusOK {
		return &ProbeResult{Success: false, Error: fmt.Sprintf("youtube.com status %d", resp1.StatusCode)}
	}

	// 2. Media CDN check: i.ytimg.com + googlevideo TLS/response check
	req2, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg", nil)
	req2.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0.0.0")
	resp2, err := client.Do(req2)
	if err != nil {
		return &ProbeResult{Success: false, Error: fmt.Sprintf("ytimg: %v", err)}
	}
	n, readErr := io.Copy(io.Discard, io.LimitReader(resp2.Body, 64*1024))
	_ = resp2.Body.Close()
	if readErr != nil || n < 2048 {
		return &ProbeResult{Success: false, BytesRead: n, Error: fmt.Sprintf("ytimg incomplete (%d bytes)", n)}
	}

	// 3. googlevideo.com TLS handshake check (catches TSPU googlevideo-only throttling/RST)
	req3, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://redirector.googlevideo.com/report_mapping", nil)
	req3.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0.0.0")
	resp3, err := client.Do(req3)
	if err != nil {
		return &ProbeResult{Success: false, BytesRead: n, Error: fmt.Sprintf("googlevideo: %v", err)}
	}
	n3, _ := io.Copy(io.Discard, io.LimitReader(resp3.Body, 16*1024))
	_ = resp3.Body.Close()

	return &ProbeResult{
		Success:   true,
		LatencyMs: time.Since(start).Milliseconds(),
		BytesRead: n + n3,
	}
}
