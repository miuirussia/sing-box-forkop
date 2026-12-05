//go:build integration

package route

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type fragmentSystemDevice struct {
	input, output chan []byte
	done          chan struct{}
	once          sync.Once
}

func (d *fragmentSystemDevice) Read(b []byte) (int, error) {
	select {
	case packet := <-d.input:
		if len(b) < len(packet) {
			return 0, io.ErrShortBuffer
		}
		return copy(b, packet), nil
	case <-d.done:
		return 0, io.EOF
	}
}

func (d *fragmentSystemDevice) Write(b []byte) (int, error) {
	select {
	case d.output <- bytes.Clone(b):
		return len(b), nil
	case <-d.done:
		return 0, io.ErrClosedPipe
	}
}

func (*fragmentSystemDevice) Name() (string, error)                { return "fragment-test", nil }
func (*fragmentSystemDevice) Start() error                         { return nil }
func (*fragmentSystemDevice) UpdateRouteOptions(tun.Options) error { return nil }
func (d *fragmentSystemDevice) Close() error {
	d.once.Do(func() { close(d.done) })
	return nil
}

type fragmentSystemHandler struct {
	tun.Handler
	router  *Router
	done    chan struct{}
	failure error
}

func (h *fragmentSystemHandler) JudgeFlow(network uint8, source, destination netip.AddrPort, packet []byte) tun.FlowVerdict {
	return adapter.JudgeFlow(h.router, adapter.InboundContext{InboundType: "tun"}, network, source, destination, packet)
}

func (h *fragmentSystemHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if h.failure != nil {
		N.ReportHandshakeFailure(conn, h.failure)
		// A second refusal must not resurrect a consumed first packet.
		N.CloseOnHandshakeFailure(conn, onClose, syscall.ECONNREFUSED)
		close(h.done)
		return
	}
	h.router.RoutePacketConnectionEx(ctx, conn, adapter.InboundContext{InboundType: "tun", Source: source, Destination: destination}, onClose)
	// The test connection manager has no copy loops. Complete allowed flows and
	// check that a later refusal cannot reject an established session.
	N.ReportHandshakeSuccess(conn)
	N.ReportHandshakeFailure(conn, syscall.ECONNREFUSED)
	conn.Close()
	close(h.done)
}

func TestFragmentedQUICSystemReturnsICMP(t *testing.T) {
	testFragmentedQUICStack(t, "System", tun.NewSystem)
}

func testFragmentedQUICStack(t *testing.T, name string, create func(tun.StackOptions) (tun.Stack, error)) {
	t.Helper()
	for _, family := range []string{"IPv4", "IPv6"} {
		for _, port := range []uint16{443, 8443} {
			for _, outcome := range []string{"rejected", "allowed", "refused", "wrapped_refusal", "cancelled", "wrapped_cancellation", "timed_out", "wrapped_deadline", "routing_failure", "socket_timeout"} {
				t.Run(fmt.Sprintf("%s/%d/%s", family, port, outcome), func(t *testing.T) {
					source, destination := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1")
					prefix := netip.MustParsePrefix("127.0.0.1/8")
					options := tun.Options{MTU: 8192, Inet4Address: []netip.Prefix{prefix}}
					iplen := header.IPv4MinimumSize
					if family == "IPv6" {
						source, destination = netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")
						options.Inet4Address = nil
						options.Inet6Address = []netip.Prefix{netip.MustParsePrefix("::1/126")}
						iplen = header.IPv6MinimumSize
					}
					allow := outcome == "allowed"
					out := &fragmentRejectOutbound{groupTestOutbound: newGroupTestOutbound("desync", "dpi"), allow: allow}
					router := fragmentRouter(out)
					handler := &fragmentSystemHandler{router: router, done: make(chan struct{})}
					switch outcome {
					case "refused":
						handler.failure = syscall.ECONNREFUSED
					case "wrapped_refusal":
						handler.failure = fmt.Errorf("routing: %w", syscall.ECONNREFUSED)
					case "wrapped_cancellation":
						handler.failure = fmt.Errorf("routing: %w", context.Canceled)
					case "wrapped_deadline":
						handler.failure = fmt.Errorf("routing: %w", context.DeadlineExceeded)
					case "routing_failure":
						handler.failure = fmt.Errorf("route unavailable")
					case "socket_timeout":
						handler.failure = os.ErrDeadlineExceeded
					case "cancelled":
						handler.failure = context.Canceled
					case "timed_out":
						handler.failure = context.DeadlineExceeded
					}
					device := &fragmentSystemDevice{input: make(chan []byte, 8), output: make(chan []byte, 8), done: make(chan struct{})}
					wantReply := outcome == "rejected" || outcome == "refused" || outcome == "wrapped_refusal" || ((outcome == "routing_failure" || outcome == "socket_timeout") && name != "System")
					system, err := create(tun.StackOptions{Context: context.Background(), Tun: device, TunOptions: options,
						Handler: handler, Logger: log.NewNOPFactory().NewLogger("test"), UDPTimeout: time.Minute})
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { device.Close(); system.Close() })
					if err := system.Start(); err != nil {
						t.Fatal(err)
					}
					var original []byte
					for _, payload := range fragmentedInitials(t) {
						packet := fragmentIPPacket(source, destination, port, payload)
						if original == nil {
							original = bytes.Clone(packet)
						}
						device.input <- packet
						if handler.failure != nil {
							break
						}
					}
					select {
					case <-handler.done:
					case <-time.After(3 * time.Second):
						t.Fatal("fragmented QUIC routing did not finish")
					}
					if router.connection.(*fragmentConnections).dispatched != allow {
						t.Fatal("fragmented QUIC dispatch did not match rejection")
					}
					select {
					case wire := <-device.output:
						if !wantReply {
							t.Fatalf("%s flow emitted ICMP", outcome)
						}
						if len(wire) < iplen+8+iplen+8 {
							t.Fatalf("short ICMP: %x", wire)
						}
						if family == "IPv4" {
							icmp := header.ICMPv4(wire[iplen:])
							if wire[9] != 1 || icmp.Type() != header.ICMPv4DstUnreachable || icmp.Code() != header.ICMPv4PortUnreachable || checksum.Checksum(wire[:iplen], 0) != 0xffff || checksum.Checksum(wire[iplen:], 0) != 0xffff {
								t.Fatalf("invalid ICMP: %x", wire)
							}
						} else {
							icmp := header.ICMPv6(wire[iplen:])
							pseudo := header.PseudoHeaderChecksum(header.ICMPv6ProtocolNumber, wire[8:24], wire[24:40], uint16(len(wire)-iplen))
							if wire[6] != 58 || icmp.Type() != header.ICMPv6DstUnreachable || icmp.Code() != header.ICMPv6PortUnreachable || checksum.Checksum(wire[iplen:], pseudo) != 0xffff {
								t.Fatalf("invalid ICMPv6: %x", wire)
							}
						}
						if quote := wire[iplen+8:]; len(quote) > len(original) || !bytes.Equal(quote, original[:len(quote)]) {
							t.Fatal("ICMP did not quote the original Initial packet")
						}
						select {
						case <-device.output:
							t.Fatal("duplicate ICMP")
						default:
						}
					case <-time.After(100 * time.Millisecond):
						if wantReply {
							t.Fatalf("%s TUN did not emit ICMP for fragmented QUIC", name)
						}
					}
				})
			}
		}
	}
}
func fragmentIPPacket(source, destination netip.Addr, port uint16, payload []byte) []byte {
	iplen := 20
	if source.Is6() {
		iplen = 40
	}
	packet := make([]byte, iplen+8+len(payload))
	udp := packet[iplen:]
	binary.BigEndian.PutUint16(udp, 53000)
	binary.BigEndian.PutUint16(udp[2:], port)
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	copy(udp[8:], payload)
	if source.Is4() {
		packet[0], packet[8], packet[9] = 0x45, 64, 17
		binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
		copy(packet[12:], source.AsSlice())
		copy(packet[16:], destination.AsSlice())
		ip := header.IPv4(packet)
		ip.SetChecksum(^ip.CalculateChecksum())
	} else {
		packet[0], packet[6], packet[7] = 0x60, 17, 64
		binary.BigEndian.PutUint16(packet[4:], uint16(len(udp)))
		copy(packet[8:], source.AsSlice())
		copy(packet[24:], destination.AsSlice())
	}
	sum := ^checksum.Checksum(udp, header.PseudoHeaderChecksum(header.UDPProtocolNumber, source.AsSlice(), destination.AsSlice(), uint16(len(udp))))
	if sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:], sum)
	return packet
}
