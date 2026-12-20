package warp

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"

	wgTun "golang.zx2c4.com/wireguard/tun"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const warpNIC = tcpip.NICID(1)

// memNetTun bridges wireguard-go's tun.Device interface to a gVisor userspace TCP/IP stack
// so DotProxy can dial outbound TCP sockets inside the Cloudflare WARP tunnel in pure memory.
type memNetTun struct {
	ep         *channel.Endpoint
	stk        *stack.Stack
	events     chan wgTun.Event
	incoming   chan []byte
	closeOnce  sync.Once
	closedCh   chan struct{}
	mtu        int
}

func newMemNetTun(localIPv4 netip.Addr, mtu int) (*memNetTun, error) {
	if mtu <= 0 {
		mtu = 1280
	}
	ep := channel.New(512, uint32(mtu), "")
	stk := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
		},
		HandleLocal: true,
	})

	sack := tcpip.TCPSACKEnabled(true)
	_ = stk.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)

	if tcpipErr := stk.CreateNIC(warpNIC, ep); tcpipErr != nil {
		return nil, fmt.Errorf("warp CreateNIC: %v", tcpipErr)
	}

	protoAddr := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFromSlice(localIPv4.AsSlice()).WithPrefix(),
	}
	if tcpipErr := stk.AddProtocolAddress(warpNIC, protoAddr, stack.AddressProperties{}); tcpipErr != nil {
		return nil, fmt.Errorf("warp AddProtocolAddress: %v", tcpipErr)
	}

	stk.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: warpNIC},
	})

	t := &memNetTun{
		ep:       ep,
		stk:      stk,
		events:   make(chan wgTun.Event, 4),
		incoming: make(chan []byte, 512),
		closedCh: make(chan struct{}),
		mtu:      mtu,
	}

	// Drain outbound IP packets from gVisor into wireguard-go's Read() channel
	go t.pumpOutbound()

	t.events <- wgTun.EventUp
	return t, nil
}

func (t *memNetTun) pumpOutbound() {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-t.closedCh
		cancel()
	}()
	for {
		pkt := t.ep.ReadContext(ctx)
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		pkt.DecRef()
		if view == nil {
			continue
		}
		raw := append([]byte(nil), view.AsSlice()...)
		view.Release()
		select {
		case t.incoming <- raw:
		case <-t.closedCh:
			return
		}
	}
}

func (t *memNetTun) File() *os.File              { return nil }
func (t *memNetTun) Name() (string, error)       { return "warp0", nil }
func (t *memNetTun) MTU() (int, error)           { return t.mtu, nil }
func (t *memNetTun) Events() <-chan wgTun.Event  { return t.events }
func (t *memNetTun) BatchSize() int              { return 1 }

func (t *memNetTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case pkt, ok := <-t.incoming:
		if !ok {
			return 0, os.ErrClosed
		}
		n := copy(bufs[0][offset:], pkt)
		sizes[0] = n
		return 1, nil
	case <-t.closedCh:
		return 0, os.ErrClosed
	}
}

func (t *memNetTun) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		pkt := b[offset:]
		if len(pkt) == 0 {
			continue
		}
		if (pkt[0] >> 4) != 4 {
			continue
		}
		pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(pkt),
		})
		t.ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
		pkb.DecRef()
	}
	return len(bufs), nil
}

func (t *memNetTun) Close() error {
	t.closeOnce.Do(func() {
		close(t.closedCh)
		t.ep.Close()
		t.stk.RemoveNIC(warpNIC)
		t.stk.Close()
		close(t.events)
	})
	return nil
}

func (t *memNetTun) DialContextTCP(ctx context.Context, ip net.IP, port uint16) (net.Conn, error) {
	v4 := ip.To4()
	if v4 == nil {
		return nil, syscall.EAFNOSUPPORT
	}
	fullAddr := tcpip.FullAddress{
		NIC:  warpNIC,
		Addr: tcpip.AddrFromSlice(v4),
		Port: port,
	}
	return gonet.DialContextTCP(ctx, t.stk, fullAddr, ipv4.ProtocolNumber)
}
