package warp

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

// ProtectFunc calls Android VpnService.protect(fd).
type ProtectFunc func(fd int32) bool

type udpEndpoint struct {
	dst netip.AddrPort
}

func (e *udpEndpoint) ClearSrc()           {}
func (e *udpEndpoint) SrcToString() string { return "" }
func (e *udpEndpoint) DstToString() string { return e.dst.String() }
func (e *udpEndpoint) DstToBytes() []byte  { b, _ := e.dst.MarshalBinary(); return b }
func (e *udpEndpoint) DstIP() netip.Addr   { return e.dst.Addr() }
func (e *udpEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

// awgBind implements wireguard-go's conn.Bind with:
// 1. Android VpnService.protect(fd) on the underlying IPv4 UDP socket.
// 2. Cloudflare WARP 3-byte client_id stamping on outbound WG frames & zeroing on inbound frames.
// 3. AmneziaWG-compatible UDP junk train (Jc=5, Jmin=54, Jmax=380 + QUIC-like decoy header)
//    before every WireGuard Type-1 Handshake Initiation packet to bypass TSPU WireGuard DPI.
type awgBind struct {
	mu       sync.Mutex
	udpConn  *net.UDPConn
	protect  ProtectFunc
	clientID [3]byte
	jc       int
	jmin     int
	jmax     int
}

func newAwgBind(protect ProtectFunc, clientID [3]byte) *awgBind {
	return &awgBind{
		protect:  protect,
		clientID: clientID,
		jc:       5,
		jmin:     54,
		jmax:     380,
	}
}

func (b *awgBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.udpConn != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}

	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			if b.protect != nil {
				_ = c.Control(func(fd uintptr) {
					_ = b.protect(int32(fd))
				})
			}
			return nil
		},
	}

	pc, err := lc.ListenPacket(context.Background(), "udp4", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return nil, 0, err
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, 0, errors.New("not a UDPConn")
	}
	_ = uc.SetReadBuffer(512 * 1024)
	_ = uc.SetWriteBuffer(512 * 1024)

	b.udpConn = uc
	localAddr := uc.LocalAddr().(*net.UDPAddr)

	recvFn := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, addr, err := uc.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			return 0, err
		}
		// Zero out Cloudflare WARP 3 reserved client_id bytes so wireguard-go accepts the frame.
		if n >= 4 && packets[0][0] >= 1 && packets[0][0] <= 4 {
			packets[0][1] = 0
			packets[0][2] = 0
			packets[0][3] = 0
		}
		sizes[0] = n
		eps[0] = &udpEndpoint{dst: addr}
		return 1, nil
	}

	return []conn.ReceiveFunc{recvFn}, uint16(localAddr.Port), nil
}

func (b *awgBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.udpConn == nil {
		return nil
	}
	err := b.udpConn.Close()
	b.udpConn = nil
	return err
}

func (b *awgBind) SetMark(mark uint32) error { return nil }

func (b *awgBind) BatchSize() int { return 1 }

func (b *awgBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &udpEndpoint{dst: ap}, nil
}

func (b *awgBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	uc := b.udpConn
	b.mu.Unlock()
	if uc == nil {
		return net.ErrClosed
	}
	uep, ok := ep.(*udpEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	dstAddr := net.UDPAddrFromAddrPort(uep.dst)

	for _, pkt := range bufs {
		if len(pkt) == 0 {
			continue
		}

		// Before every WireGuard Type-1 Handshake Initiation (148 bytes), send AmneziaWG UDP obfuscation train
		if len(pkt) == 148 && pkt[0] == 1 {
			b.sendAmneziaJunkTrain(uc, dstAddr)
		}

		// Stamp Cloudflare WARP 3-byte client_id into reserved header bytes [1..3]
		if len(pkt) >= 4 && pkt[0] >= 1 && pkt[0] <= 4 {
			out := make([]byte, len(pkt))
			copy(out, pkt)
			out[1] = b.clientID[0]
			out[2] = b.clientID[1]
			out[3] = b.clientID[2]
			if _, err := uc.WriteToUDP(out, dstAddr); err != nil {
				return err
			}
			continue
		}

		if _, err := uc.WriteToUDP(pkt, dstAddr); err != nil {
			return err
		}
	}
	return nil
}

func (b *awgBind) sendAmneziaJunkTrain(uc *net.UDPConn, dst *net.UDPAddr) {
	span := b.jmax - b.jmin
	if span <= 0 {
		span = 200
	}
	for i := 0; i < b.jc; i++ {
		nBig, _ := rand.Int(rand.Reader, big.NewInt(int64(span)))
		sz := b.jmin + int(nBig.Int64())
		junk := make([]byte, sz)
		_, _ = rand.Read(junk)
		if i == 0 && sz > 16 {
			// First packet mimics a QUIC long-header frame so TSPU flow classifiers ignore subsequent UDP
			junk[0] = 0xc3
			junk[1] = 0x00
			junk[2] = 0x00
			junk[3] = 0x00
			junk[4] = 0x01
		} else if junk[0] >= 1 && junk[0] <= 4 {
			// Avoid accidentally matching WireGuard message types 1..4
			junk[0] |= 0x80
		}
		_, _ = uc.WriteToUDP(junk, dst)
		time.Sleep(2 * time.Millisecond)
	}
}
