package warp

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/curve25519"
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
// 2. Cloudflare WARP 3-byte client_id stamping WITH cryptographic BLAKE2s mac1 recomputation
//    on BOTH outbound (peerMac1Key) and inbound (localMac1Key) handshake packets.
// 3. AmneziaWG-compatible UDP junk train (Jc=4, Jmin=50, Jmax=320 + QUIC decoy header)
//    before every WireGuard Type-1 Handshake Initiation packet to bypass TSPU WireGuard DPI.
type awgBind struct {
	mu           sync.Mutex
	udpConn      *net.UDPConn
	protect      ProtectFunc
	clientID     [3]byte
	hasClientID  bool
	peerMac1Key  [blake2s.Size]byte
	hasPeerMac1  bool
	localMac1Key [blake2s.Size]byte
	hasLocalMac1 bool
	useJunk      bool
	jc           int
	jmin         int
	jmax         int
}

func computeMac1Key(pubKey []byte) ([blake2s.Size]byte, bool) {
	var out [blake2s.Size]byte
	if len(pubKey) != 32 {
		return out, false
	}
	h, err := blake2s.New256(nil)
	if err != nil {
		return out, false
	}
	_, _ = h.Write([]byte("mac1----"))
	_, _ = h.Write(pubKey)
	h.Sum(out[:0])
	return out, true
}

func recomputePacketMac1(pkt []byte, mac1Key [blake2s.Size]byte) {
	if (pkt[0] == 1 && len(pkt) == 148) || (pkt[0] == 2 && len(pkt) == 92) {
		smac2 := len(pkt) - blake2s.Size128
		smac1 := smac2 - blake2s.Size128
		if mac, err := blake2s.New128(mac1Key[:]); err == nil {
			_, _ = mac.Write(pkt[:smac1])
			mac.Sum(pkt[smac1:smac1])
		}
	}
}

func newAwgBind(protect ProtectFunc, clientID [3]byte, privKeyBase64 string, peerPubKeyBase64 string, useJunk bool) *awgBind {
	b := &awgBind{
		protect:     protect,
		clientID:    clientID,
		hasClientID: clientID != [3]byte{0, 0, 0},
		useJunk:     useJunk,
		jc:          4,
		jmin:        50,
		jmax:        320,
	}
	if rawPeer, err := base64.StdEncoding.DecodeString(peerPubKeyBase64); err == nil && len(rawPeer) == 32 {
		b.peerMac1Key, b.hasPeerMac1 = computeMac1Key(rawPeer)
	}
	if rawPriv, err := base64.StdEncoding.DecodeString(privKeyBase64); err == nil && len(rawPriv) == 32 {
		if localPub, err := curve25519.X25519(rawPriv, curve25519.Basepoint); err == nil {
			b.localMac1Key, b.hasLocalMac1 = computeMac1Key(localPub)
		}
	}
	return b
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
		pkt := packets[0][:n]
		// Zero out Cloudflare WARP 3 reserved client_id bytes and update mac1 so wireguard-go accepts Type 1/2/4 frames.
		if n >= 4 && pkt[0] >= 1 && pkt[0] <= 4 && (pkt[1] != 0 || pkt[2] != 0 || pkt[3] != 0) {
			pkt[1] = 0
			pkt[2] = 0
			pkt[3] = 0
			if b.hasLocalMac1 {
				recomputePacketMac1(pkt, b.localMac1Key)
			}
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
		if b.useJunk && len(pkt) == 148 && pkt[0] == 1 {
			b.sendAmneziaJunkTrain(uc, dstAddr)
		}

		if b.hasClientID && b.hasPeerMac1 && len(pkt) >= 4 && pkt[0] >= 1 && pkt[0] <= 4 {
			out := make([]byte, len(pkt))
			copy(out, pkt)
			out[1] = b.clientID[0]
			out[2] = b.clientID[1]
			out[3] = b.clientID[2]
			recomputePacketMac1(out, b.peerMac1Key)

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
			junk[0] = 0xc3
			junk[1] = 0x00
			junk[2] = 0x00
			junk[3] = 0x00
			junk[4] = 0x01
		} else if junk[0] >= 1 && junk[0] <= 4 {
			junk[0] |= 0x80
		}
		_, _ = uc.WriteToUDP(junk, dst)
		time.Sleep(2 * time.Millisecond)
	}
}
