package router

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"dotproxy/core/doh"
	"dotproxy/core/fallback"
	"dotproxy/core/meta"
	"dotproxy/core/tgws"
	"dotproxy/core/warp"

	xproxy "golang.org/x/net/proxy"
)

var publicDNSServers = []string{
	"1.1.1.1:53",
	"8.8.8.8:53",
	"77.88.8.8:53",
}

// Protector is implemented by Android VpnService.protect(fd).
type Protector interface {
	Protect(fd int32) bool
}

// Config holds live routing parameters that can be hot-swapped without restarting TUN.
type Config struct {
	ByeDpiSocksAddr string       // e.g. "127.0.0.1:10808"
	DropQUIC        bool         // Drop UDP/443 so YouTube/Instagram/WhatsApp fall back to TCP/TLS
	TgCFWorkerURL   string       // Optional Cloudflare Worker wss:// URL for Telegram
	FallbackURI     string       // Optional SOCKS5/HTTP(S)/VLESS-WS fallback URI
	UseFallback     bool         // Route all non-Telegram TCP via FallbackURI
	MetaUseFallback bool         // Route Meta (Instagram/WhatsApp) subnets via FallbackURI when IP-blocked
	WarpTunnel      *warp.Tunnel // Optional active embedded Cloudflare WARP + AmneziaWG tunnel
	UseWarp         bool         // Route all non-Telegram TCP via WarpTunnel
	MetaUseWarp     bool         // Route Meta (Instagram/WhatsApp) subnets via WarpTunnel when IP-blocked
}

// Stats tracks live counters for diagnostics and UI.
type Stats struct {
	TgConnections       atomic.Int64
	DpiConnections      atomic.Int64
	WarpConnections     atomic.Int64
	FallbackConnections atomic.Int64
	QuicDropped         atomic.Int64
	ActiveConnections   atomic.Int64
}

// Router dispatches intercepted TUN TCP & UDP flows to tg-ws-proxy, ByeDPI, DoH, or fallback.
type Router struct {
	mu             sync.RWMutex
	cfg            Config
	fallbackDialer fallback.Dialer
	protector      Protector
	resolver       *net.Resolver
	dohResolver    *doh.Resolver
	dnsIdx         atomic.Uint32
	logFn          func(string)
	Stats          Stats
}

func New(cfg Config, protector Protector, logFn func(string)) *Router {
	r := &Router{
		protector: protector,
		logFn:     logFn,
	}
	r.dohResolver = doh.New(r.rawProtectedDial)
	r.resolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			idx := int(r.dnsIdx.Add(1)) % len(publicDNSServers)
			dnsAddr := publicDNSServers[idx]
			return r.rawProtectedDial(ctx, "udp", dnsAddr)
		},
	}
	// Also fix net.DefaultResolver on Android where /etc/resolv.conf does not exist.
	net.DefaultResolver = r.resolver

	r.UpdateConfig(cfg)
	return r
}

func (r *Router) UpdateConfig(cfg Config) {
	var fb fallback.Dialer
	if cfg.FallbackURI != "" {
		d, err := fallback.Parse(cfg.FallbackURI, r.ProtectedDial)
		if err != nil {
			r.log(fmt.Sprintf("fallback parse error: %v", err))
		} else {
			fb = d
		}
	}
	r.mu.Lock()
	r.cfg = cfg
	r.fallbackDialer = fb
	r.mu.Unlock()
}

func (r *Router) GetConfig() Config {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cfg
}

func (r *Router) log(msg string) {
	if r.logFn != nil {
		r.logFn(msg)
	}
}

// rawProtectedDial dials an IP:port socket directly without DNS resolution,
// applying best-effort VpnService.protect(fd).
func (r *Router) rawProtectedDial(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{
		Timeout:   8 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			if r.protector == nil {
				return nil
			}
			// Best-effort protect: before VpnService.establish() Android returns false,
			// and DotProxy's own UID is already excluded from TUN via addAllowedApplication.
			_ = c.Control(func(fd uintptr) {
				_ = r.protector.Protect(int32(fd))
			})
			return nil
		},
	}
	return d.DialContext(ctx, network, addr)
}

// ProtectedDial resolves hostnames via our Android-safe DNS resolver (1.1.1.1 / 8.8.8.8 / 77.88.8.8)
// and dials the socket with VpnService.protect().
func (r *Router) ProtectedDial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return r.rawProtectedDial(ctx, network, addr)
	}
	if net.ParseIP(host) != nil {
		return r.rawProtectedDial(ctx, network, addr)
	}

	ips, err := r.resolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("dns lookup %s: %w", host, err)
	}

	var lastErr error
	for _, ipAddr := range ips {
		target := net.JoinHostPort(ipAddr.IP.String(), port)
		conn, dErr := r.rawProtectedDial(ctx, network, target)
		if dErr == nil {
			return conn, nil
		}
		lastErr = dErr
	}
	return nil, lastErr
}

// HandleTCP routes a single intercepted TCP connection from TUN.
func (r *Router) HandleTCP(ctx context.Context, client net.Conn, dstIP net.IP, dstPort uint16) {
	r.Stats.ActiveConnections.Add(1)
	defer r.Stats.ActiveConnections.Add(-1)

	r.mu.RLock()
	cfg := r.cfg
	fb := r.fallbackDialer
	r.mu.RUnlock()

	// 1. Transparent Telegram DC interception -> embedded tg-ws-proxy
	if tgws.IsTelegramIP(dstIP) {
		r.Stats.TgConnections.Add(1)
		tgws.Bridge(ctx, client, dstIP, dstPort, tgws.Config{
			CFWorkerURL: cfg.TgCFWorkerURL,
			AllowDirect: true,
		}, r.ProtectedDial, r.logFn)
		return
	}

	defer client.Close()
	target := net.JoinHostPort(dstIP.String(), fmt.Sprintf("%d", dstPort))
	isMeta := meta.IsMetaIP(dstIP)

	// 2. Manual external fallback proxy mode (either global fallback, or selective Meta IP-ban fallback)
	shouldUseFallback := cfg.UseFallback || (cfg.MetaUseFallback && isMeta)
	if shouldUseFallback && fb != nil {
		r.Stats.FallbackConnections.Add(1)
		remote, err := fb.DialContext(ctx, "tcp", target)
		if err != nil {
			r.log(fmt.Sprintf("fallback dial %s failed: %v", target, err))
			return
		}
		pipeBiDirectional(client, remote)
		return
	}

	// 3. Embedded free Cloudflare WARP + AmneziaWG tunnel (for IP-blocked Instagram/Meta or YouTube fallback)
	shouldUseWarp := cfg.UseWarp || (cfg.MetaUseWarp && isMeta)
	if shouldUseWarp && cfg.WarpTunnel != nil {
		r.Stats.WarpConnections.Add(1)
		remote, err := cfg.WarpTunnel.DialContext(ctx, "tcp", target)
		if err == nil {
			pipeBiDirectional(client, remote)
			return
		}
		r.log(fmt.Sprintf("warp dial %s failed (%v), local fallback", target, err))
	}

	// 3. Local ByeDPI SOCKS5 engine (runs in :dpi process; local loopback needs no protect)
	if cfg.ByeDpiSocksAddr != "" {
		r.Stats.DpiConnections.Add(1)
		remote, err := dialLocalSocks5(ctx, cfg.ByeDpiSocksAddr, target)
		if err == nil {
			pipeBiDirectional(client, remote)
			return
		}
		r.log(fmt.Sprintf("byedpi socks5 %s failed (%v), direct fallback", target, err))
	}

	// 4. Direct protected TCP fallback
	remote, err := r.ProtectedDial(ctx, "tcp", target)
	if err != nil {
		return
	}
	pipeBiDirectional(client, remote)
}

// HandleUDP routes a single intercepted UDP flow from TUN.
func (r *Router) HandleUDP(ctx context.Context, client net.Conn, dstIP net.IP, dstPort uint16) {
	defer client.Close()

	r.mu.RLock()
	dropQuic := r.cfg.DropQUIC
	r.mu.RUnlock()

	// Drop QUIC (UDP/443) for non-Telegram traffic so YouTube/IG/WA use TCP/TLS through ByeDPI.
	if dstPort == 443 && dropQuic && !tgws.IsTelegramIP(dstIP) {
		r.Stats.QuicDropped.Add(1)
		return
	}

	// Transparent DNS-over-HTTPS (UDP/53) interception to defeat ISP DNS poisoning
	// of Instagram, WhatsApp, and YouTube, and strip unreachable AAAA records.
	if dstPort == 53 && r.dohResolver != nil {
		_ = client.SetDeadline(time.Now().Add(6 * time.Second))
		buf := make([]byte, 4096)
		n, err := client.Read(buf)
		if err != nil || n < 12 {
			return
		}
		resp, dohErr := r.dohResolver.Exchange(ctx, buf[:n], true)
		if dohErr == nil && len(resp) >= 12 {
			_, _ = client.Write(resp)
			return
		}
		// Fall through to protected UDP DNS if DoH endpoint was unreachable
		target := net.JoinHostPort(dstIP.String(), "53")
		remote, rErr := r.ProtectedDial(ctx, "udp", target)
		if rErr != nil {
			return
		}
		defer remote.Close()
		_ = remote.SetDeadline(time.Now().Add(4 * time.Second))
		_, _ = remote.Write(buf[:n])
		rn, rErr := remote.Read(buf)
		if rErr == nil && rn > 0 {
			_, _ = client.Write(buf[:rn])
		}
		return
	}

	target := net.JoinHostPort(dstIP.String(), fmt.Sprintf("%d", dstPort))
	remote, err := r.ProtectedDial(ctx, "udp", target)
	if err != nil {
		return
	}
	defer remote.Close()

	_ = client.SetDeadline(time.Now().Add(30 * time.Second))
	_ = remote.SetDeadline(time.Now().Add(30 * time.Second))

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, 4096)
		for {
			n, err := client.Read(buf)
			if n > 0 {
				_, _ = remote.Write(buf[:n])
				_ = remote.SetDeadline(time.Now().Add(30 * time.Second))
			}
			if err != nil {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 4096)
		for {
			n, err := remote.Read(buf)
			if n > 0 {
				_, _ = client.Write(buf[:n])
				_ = client.SetDeadline(time.Now().Add(30 * time.Second))
			}
			if err != nil {
				return
			}
		}
	}()
	wg.Wait()
}

func dialLocalSocks5(ctx context.Context, socksAddr, target string) (net.Conn, error) {
	base := &net.Dialer{Timeout: 5 * time.Second}
	d, err := xproxy.SOCKS5("tcp", socksAddr, nil, base)
	if err != nil {
		return nil, err
	}
	if cd, ok := d.(xproxy.ContextDialer); ok {
		return cd.DialContext(ctx, "tcp", target)
	}
	return d.Dial("tcp", target)
}

func pipeBiDirectional(a, b net.Conn) {
	defer b.Close()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		if tc, ok := b.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		if tc, ok := a.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}
