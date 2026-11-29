package tun2socks

import (
	"os"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func Pump(f *os.File, ep *channel.Endpoint, mtu int) {
	go inbound(f, ep, mtu)
	go outbound(f, ep)
}

func inbound(f *os.File, ep *channel.Endpoint, mtu int) {
	buf := make([]byte, mtu+128)
	for {
		n, err := f.Read(buf)
		if err != nil {
			return
		}
		if n < 20 {
			continue
		}
		p := make([]byte, n)
		copy(p, buf[:n])
		var proto tcpip.NetworkProtocolNumber
		switch p[0] >> 4 {
		case 4:
			proto = header.IPv4Protocol
		case 6:
			proto = header.IPv6Protocol
		default:
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(p),
		})
		ep.InjectInbound(proto, pkt)
		pkt.DecRef()
	}
}

func outbound(f *os.File, ep *channel.Endpoint) {
	for {
		pkt, ok := ep.Read()
		if !ok {
			return
		}
		buf := make([]byte, pkt.Size())
		n := 0
		for _, s := range pkt.AsSlices() {
			n += copy(buf[n:], s)
		}
		pkt.DecRef()
		if n == 0 {
			continue
		}
		if _, err := f.Write(buf[:n]); err != nil {
			return
		}
	}
}
