package doh

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

type endpoint struct {
	ipPort string
	sni    string
	url    string
}

var dohEndpoints = []endpoint{
	{ipPort: "1.1.1.1:443", sni: "cloudflare-dns.com", url: "https://cloudflare-dns.com/dns-query"},
	{ipPort: "1.0.0.1:443", sni: "cloudflare-dns.com", url: "https://cloudflare-dns.com/dns-query"},
	{ipPort: "8.8.8.8:443", sni: "dns.google", url: "https://dns.google/dns-query"},
}

// Resolver performs RFC 8484 DNS-over-HTTPS queries directly to 1.1.1.1 / 8.8.8.8
// (zero plaintext DNS needed, immune to ISP DNS spoofing of Instagram/WhatsApp/YouTube)
// and strips AAAA (IPv6) queries with an empty NOERROR response so apps on IPv4-only
// networks never stall trying unreachable IPv6 addresses.
type Resolver struct {
	rawDial DialFunc
}

func New(rawDial DialFunc) *Resolver {
	return &Resolver{rawDial: rawDial}
}

// Exchange handles a raw wire-format DNS packet and returns the wire-format DNS response.
func (r *Resolver) Exchange(ctx context.Context, query []byte, stripAAAA bool) ([]byte, error) {
	if len(query) < 12 {
		return nil, fmt.Errorf("dns packet too short (%d)", len(query))
	}

	if stripAAAA && isAAAAQuery(query) {
		return buildEmptyNoErrorResponse(query), nil
	}

	var lastErr error
	for _, ep := range dohEndpoints {
		respBytes, err := r.queryEndpoint(ctx, ep, query)
		if err == nil && len(respBytes) >= 12 {
			// Ensure DNS transaction ID matches query[0:2]
			respBytes[0] = query[0]
			respBytes[1] = query[1]
			return respBytes, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (r *Resolver) queryEndpoint(ctx context.Context, ep endpoint, query []byte) ([]byte, error) {
	qCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	tr := &http.Transport{
		DialContext: func(c context.Context, network, _ string) (net.Conn, error) {
			return r.rawDial(c, "tcp", ep.ipPort)
		},
		TLSClientConfig: &tls.Config{
			ServerName: ep.sni,
			MinVersion: tls.VersionTLS12,
		},
		TLSHandshakeTimeout: 3 * time.Second,
		DisableKeepAlives:   true,
	}
	client := &http.Client{Transport: tr}

	req, err := http.NewRequestWithContext(qCtx, http.MethodPost, ep.url, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh %s status %d", ep.sni, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64*1024))
}

// isAAAAQuery inspects the first question in a standard DNS packet and returns true if QTYPE == 28 (AAAA).
func isAAAAQuery(pkt []byte) bool {
	if len(pkt) < 17 {
		return false
	}
	qdCount := binary.BigEndian.Uint16(pkt[4:6])
	if qdCount == 0 {
		return false
	}
	pos := 12
	for pos < len(pkt) {
		l := int(pkt[pos])
		if l == 0 {
			pos++
			break
		}
		if (l & 0xC0) == 0xC0 {
			pos += 2
			break
		}
		pos += 1 + l
	}
	if pos+4 > len(pkt) {
		return false
	}
	qtype := binary.BigEndian.Uint16(pkt[pos : pos+2])
	return qtype == 28 // AAAA
}

// buildEmptyNoErrorResponse returns a valid DNS NOERROR response with 0 answers for stripped AAAA queries.
func buildEmptyNoErrorResponse(query []byte) []byte {
	// Keep header + question section intact, set QR=1, RA=1, RCODE=0, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
	pos := 12
	for pos < len(query) {
		l := int(query[pos])
		if l == 0 {
			pos++
			break
		}
		if (l & 0xC0) == 0xC0 {
			pos += 2
			break
		}
		pos += 1 + l
	}
	end := pos + 4
	if end > len(query) {
		end = len(query)
	}
	resp := make([]byte, end)
	copy(resp, query[:end])
	resp[2] = 0x81 | (query[2] & 0x01) // QR=1, Opcode=0, copy RD
	resp[3] = 0x80                     // RA=1, RCODE=0 (NOERROR)
	// QDCOUNT stays 1 (bytes 4..5), zero out ANCOUNT, NSCOUNT, ARCOUNT
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}

// LookupIPv4 resolves an A record over RFC 8484 DoH and returns comma-separated IPv4 strings.
func LookupIPv4(ctx context.Context, hostname string, rawDial DialFunc) (string, error) {
	fqdn := strings.TrimSuffix(strings.TrimSpace(hostname), ".") + "."
	name, err := dnsmessage.NewName(fqdn)
	if err != nil {
		return "", err
	}
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x1234, RecursionDesired: true},
		Questions: []dnsmessage.Question{
			{
				Name:  name,
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
			},
		},
	}
	wireQuery, err := msg.Pack()
	if err != nil {
		return "", err
	}

	r := New(rawDial)
	wireResp, err := r.Exchange(ctx, wireQuery, false)
	if err != nil {
		return "", err
	}

	var p dnsmessage.Parser
	if _, err := p.Start(wireResp); err != nil {
		return "", err
	}
	_ = p.SkipAllQuestions()
	var ips []string
	for {
		h, err := p.AnswerHeader()
		if err != nil {
			break
		}
		if h.Type == dnsmessage.TypeA {
			rec, err := p.AResource()
			if err == nil {
				ip := net.IP(rec.A[:]).String()
				ips = append(ips, ip)
			}
		} else {
			_ = p.SkipAnswer()
		}
	}
	if len(ips) == 0 {
		return "", fmt.Errorf("no A records for %s", hostname)
	}
	return strings.Join(ips, ","), nil
}
