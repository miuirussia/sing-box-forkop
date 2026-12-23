package tun

import (
	"errors"
	"sync"
	"syscall"

	"github.com/sagernet/sing-tun/gtcpip/header"
)

// Keep only enough of the first packet to quote an ICMP error. The TUN read
// buffer is reused while routing may still be assembling a QUIC ClientHello.
type systemUDPHandshake struct {
	access    sync.Mutex
	packet    []byte
	writeback ForwardWriteback
}

func newSystemUDPHandshake(device Tun, frontHeadroom int, packet []byte) *systemUDPHandshake {
	return &systemUDPHandshake{
		packet:    append([]byte(nil), packet[:min(len(packet), header.IPv6MinimumMTU)]...),
		writeback: newSystemWriteback(device, frontHeadroom),
	}
}

func (w *systemUDPHandshake) HandshakeSuccess() error {
	w.access.Lock()
	w.packet = nil
	w.access.Unlock()
	return nil
}

func (w *systemUDPHandshake) HandshakeFailure(err error) error {
	w.access.Lock()
	packet := w.packet
	w.packet = nil
	w.access.Unlock()
	// Cancellation, sniff timeouts and unrelated routing errors do not establish
	// that the destination port is unreachable.
	if packet == nil || !errors.Is(err, syscall.ECONNREFUSED) {
		return nil
	}
	var (
		reply []byte
		ok    bool
	)
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		ip := header.IPv4(packet)
		reply = buildICMPv4Error(ip, ICMPErrorPortUnreachable, ip.DestinationAddr(), 0, w.writeback.ReturnHeadroom())
		ok = true
	case header.IPv6Version:
		ip := header.IPv6(packet)
		reply = buildICMPv6Error(ip, ICMPErrorPortUnreachable, ip.DestinationAddr(), 0, w.writeback.ReturnHeadroom())
		ok = true
	}
	if !ok {
		return nil
	}
	return w.writeback.WriteReturnPackets([][]byte{reply})
}
