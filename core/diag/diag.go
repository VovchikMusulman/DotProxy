package diag

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"dotproxy/core/doh"
)

type ProtectFunc func(fd int32) bool

type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

type Report struct {
	YoutubeIP          string
	TcpReachable       bool
	TcpLatencyMs       int64
	DirectTlsWorks     bool
	WhiteSniWorks      bool
	WhiteSniDomain     string
	ServerHops         int
	RecommendedFakeTTL int
	SecondaryFakeTTL   int
	Summary            string
}

// Run performs a fast (~1.5s) automated diagnosis of how the current ISP / home router
// treats YouTube traffic, and measures exact TCP hop count via IP_TTL for fake-packet calibration.
func Run(ctx context.Context, protect ProtectFunc, protectedDial DialFunc) *Report {
	rep := &Report{
		RecommendedFakeTTL: 4,
		SecondaryFakeTTL:   3,
	}

	dCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	// 1. Resolve www.youtube.com via encrypted RFC 8484 DoH
	csv, err := doh.LookupIPv4(dCtx, "www.youtube.com", protectedDial)
	if err != nil || csv == "" {
		rep.Summary = fmt.Sprintf("Диагноз: ошибка DoH DNS (%v)", err)
		return rep
	}
	ytIP := strings.Split(csv, ",")[0]
	rep.YoutubeIP = ytIP
	target := net.JoinHostPort(ytIP, "443")

	// 2. Raw TCP reachability to YouTube IP:443
	t0 := time.Now()
	tcpConn, err := dialWithTTL(ctx, target, 0, 2200*time.Millisecond, protect)
	if err != nil {
		rep.Summary = fmt.Sprintf("Диагноз: IP YouTube (%s:443) заблокирован на уровне TCP (%v) — поможет только туннель (WARP/VLESS)", ytIP, err)
		return rep
	}
	_ = tcpConn.Close()
	rep.TcpReachable = true
	rep.TcpLatencyMs = time.Since(t0).Milliseconds()

	// 3. Measure exact TCP hop distance (TTL 2..12 in parallel) + test Direct TLS & White-SNI TLS concurrently!
	var wg sync.WaitGroup

	// 3a. Parallel TCP IP_TTL hop measurement
	minTTL := 0
	var ttlMu sync.Mutex
	for ttl := 2; ttl <= 12; ttl++ {
		ttlVal := ttl
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, tErr := dialWithTTL(ctx, target, ttlVal, 1100*time.Millisecond, protect)
			if tErr == nil {
				_ = c.Close()
				ttlMu.Lock()
				if minTTL == 0 || ttlVal < minTTL {
					minTTL = ttlVal
				}
				ttlMu.Unlock()
			}
		}()
	}

	// 3b. Direct TLS handshake with real SNI = www.youtube.com
	wg.Add(1)
	go func() {
		defer wg.Done()
		rep.DirectTlsWorks = testTLSHandshake(ctx, target, "www.youtube.com", 1800*time.Millisecond, protect)
	}()

	// 3c. White-SNI TLS handshake to YouTube's IP (proves whether ISP blocks by SNI or blocks Google IP TLS entirely)
	whiteCandidates := []string{"max.ru", "vk.com"}
	var wsMu sync.Mutex
	for _, sni := range whiteCandidates {
		sniCopy := sni
		wg.Add(1)
		go func() {
			defer wg.Done()
			if testTLSHandshake(ctx, target, sniCopy, 1800*time.Millisecond, protect) {
				wsMu.Lock()
				if !rep.WhiteSniWorks {
					rep.WhiteSniWorks = true
					rep.WhiteSniDomain = sniCopy
				}
				wsMu.Unlock()
			}
		}()
	}

	wg.Wait()

	rep.ServerHops = minTTL
	if minTTL > 0 {
		// Fake packet must pass router (hop 1) and TSPU, but expire BEFORE reaching Google at minTTL!
		rec := minTTL - 1
		if rec < 2 {
			rec = 2
		}
		if rec > 9 {
			rec = 8
		}
		sec := minTTL - 2
		if sec < 1 {
			sec = 1
		}
		if sec >= rec {
			sec = rec - 1
		}
		if sec < 1 {
			sec = 1
		}
		rep.RecommendedFakeTTL = rec
		rep.SecondaryFakeTTL = sec
	}

	switch {
	case rep.DirectTlsWorks:
		rep.Summary = fmt.Sprintf(
			"Диагноз: IP=%s TCP=%dмс Хопов=%d | Прямой TLS к youtube.com открыт (проверяем googlevideo)",
			ytIP, rep.TcpLatencyMs, rep.ServerHops,
		)
	case rep.WhiteSniWorks:
		rep.Summary = fmt.Sprintf(
			"Диагноз: IP=%s TCP=%dмс Хопов=%d -> FakeTTL=%d/%d | Блок по SNI (%s к IP YouTube проходит!)",
			ytIP, rep.TcpLatencyMs, rep.ServerHops, rep.RecommendedFakeTTL, rep.SecondaryFakeTTL, rep.WhiteSniDomain,
		)
	default:
		rep.Summary = fmt.Sprintf(
			"Диагноз: IP=%s TCP=%dмс Хопов=%d | ТСПУ/роутер режет любой TLS к IP Google даже с белым SNI (нужен WARP/VLESS)",
			ytIP, rep.TcpLatencyMs, rep.ServerHops,
		)
	}

	return rep
}

func dialWithTTL(ctx context.Context, addr string, ttl int, timeout time.Duration, protect ProtectFunc) (net.Conn, error) {
	dCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	d := &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, c syscall.RawConn) error {
			_ = c.Control(func(fd uintptr) {
				if protect != nil {
					_ = protect(int32(fd))
				}
				if ttl > 0 {
					_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, ttl)
				}
			})
			return nil
		},
	}
	return d.DialContext(dCtx, "tcp4", addr)
}

func testTLSHandshake(ctx context.Context, addr string, sni string, timeout time.Duration, protect ProtectFunc) bool {
	raw, err := dialWithTTL(ctx, addr, 0, timeout, protect)
	if err != nil {
		return false
	}
	defer raw.Close()

	_ = raw.SetDeadline(time.Now().Add(timeout))
	tlsConn := tls.Client(raw, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	})
	err = tlsConn.Handshake()
	_ = tlsConn.Close()
	return err == nil
}
