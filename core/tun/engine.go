package tun

import (
	"context"
	"fmt"
	"net"
	"os"
	"sync"
	"syscall"

	"dotproxy/core/router"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const nicID = tcpip.NICID(1)

// Engine wraps gVisor netstack attached to an Android VpnService TUN file descriptor.
type Engine struct {
	tunFile *os.File
	ep      *channel.Endpoint
	stk     *stack.Stack
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

// Start creates a userspace TCP/IP stack over tunFD and forwards flows to r.
func Start(tunFD int, mtu int, r *router.Router) (*Engine, error) {
	if mtu <= 0 {
		mtu = 1500
	}
	dupFD, err := syscall.Dup(tunFD)
	if err != nil {
		return nil, fmt.Errorf("dup tun fd: %w", err)
	}
	tunFile := os.NewFile(uintptr(dupFD), "dotproxy-tun")

	ep := channel.New(512, uint32(mtu), "")

	stk := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
		},
	})

	if tcpipErr := stk.CreateNIC(nicID, ep); tcpipErr != nil {
		_ = tunFile.Close()
		return nil, fmt.Errorf("create NIC: %v", tcpipErr)
	}

	// Accept all destination IPs & enable spoofing so netstack acts as transparent proxy.
	if tcpipErr := stk.SetPromiscuousMode(nicID, true); tcpipErr != nil {
		_ = tunFile.Close()
		return nil, fmt.Errorf("promiscuous mode: %v", tcpipErr)
	}
	if tcpipErr := stk.SetSpoofing(nicID, true); tcpipErr != nil {
		_ = tunFile.Close()
		return nil, fmt.Errorf("spoofing mode: %v", tcpipErr)
	}

	stk.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})

	ctx, cancel := context.WithCancel(context.Background())

	// TCP Forwarder
	tcpFwd := tcp.NewForwarder(stk, 0, 2048, func(req *tcp.ForwarderRequest) {
		id := req.ID()
		var wq waiter.Queue
		epTCP, tcpipErr := req.CreateEndpoint(&wq)
		if tcpipErr != nil {
			req.Complete(true)
			return
		}
		req.Complete(false)

		conn := gonet.NewTCPConn(&wq, epTCP)
		dstIP := net.IP(id.Local.Addr().AsSlice())
		dstPort := id.Local.Port()
		go r.HandleTCP(ctx, conn, dstIP, dstPort)
	})
	stk.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	// UDP Forwarder
	udpFwd := udp.NewForwarder(stk, func(req *udp.ForwarderRequest) bool {
		id := req.ID()
		var wq waiter.Queue
		epUDP, tcpipErr := req.CreateEndpoint(&wq)
		if tcpipErr != nil {
			return false
		}
		conn := gonet.NewUDPConn(&wq, epUDP)
		dstIP := net.IP(id.Local.Addr().AsSlice())
		dstPort := id.Local.Port()
		go r.HandleUDP(ctx, conn, dstIP, dstPort)
		return true
	})
	stk.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	eng := &Engine{
		tunFile: tunFile,
		ep:      ep,
		stk:     stk,
		cancel:  cancel,
	}

	// TUN -> gVisor
	eng.wg.Add(1)
	go func() {
		defer eng.wg.Done()
		buf := make([]byte, mtu+64)
		for {
			n, err := tunFile.Read(buf)
			if err != nil {
				return
			}
			if n < 1 {
				continue
			}
			version := buf[0] >> 4
			var proto tcpip.NetworkProtocolNumber
			switch version {
			case 4:
				proto = header.IPv4ProtocolNumber
			case 6:
				proto = header.IPv6ProtocolNumber
			default:
				continue
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(buf[:n]),
			})
			ep.InjectInbound(proto, pkt)
			pkt.DecRef()
		}
	}()

	// gVisor -> TUN
	eng.wg.Add(1)
	go func() {
		defer eng.wg.Done()
		for {
			pkt := ep.ReadContext(ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			pkt.DecRef()
			if view == nil {
				continue
			}
			_, err := tunFile.Write(view.AsSlice())
			view.Release()
			if err != nil {
				return
			}
		}
	}()

	return eng, nil
}

// Close shuts down the TUN engine and releases resources.
func (e *Engine) Close() {
	if e == nil {
		return
	}
	e.cancel()
	e.ep.Close()
	_ = e.tunFile.Close()
	e.stk.Close()
	e.wg.Wait()
}
