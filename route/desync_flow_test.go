package route

import (
	"context"
	"encoding/binary"
	"github.com/sagernet/sing-box/log"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

type rejectingDesyncFlow struct {
	groupTestOutbound
	seen []byte
}

func (o *rejectingDesyncFlow) RejectFlow(metadata *adapter.InboundContext, packet []byte) bool {
	o.seen = append([]byte(nil), packet...)
	return metadata.Network == "udp" && metadata.Destination.Port == 443 && len(packet) > 0
}

func TestDesyncRejectsBeforeFlowOutboundDispatch(t *testing.T) {
	out := &rejectingDesyncFlow{groupTestOutbound: newGroupTestOutbound("desync", "dpi")}
	router := &Router{outbound: &referenceOutboundManager{outbounds: []adapter.Outbound{out}}}
	metadata := adapter.InboundContext{Network: "udp", Destination: M.ParseSocksaddr("192.0.2.1:443")}
	result := router.preMatchFlow(context.Background(), &metadata, metadata.Destination, nil, "dpi", []byte{0xc0, 1, 2})
	if result.Action != adapter.PreMatchReject || len(out.seen) != 3 {
		t.Fatal("dynamic UDP rejection did not reach the packet stack")
	}
	metadata.Network = "tcp"
	result = router.preMatchFlow(context.Background(), &metadata, metadata.Destination, nil, "dpi", []byte{0xc0})
	if result.Action != adapter.PreMatchContinue {
		t.Fatal("UDP fallback changed TCP routing")
	}
}

type dynamicRejectRouter struct {
	adapter.Router
	router *Router
}

func (r *dynamicRejectRouter) PreMatch(metadata adapter.InboundContext, packet []byte) adapter.PreMatchResult {
	return r.router.preMatchFlow(context.Background(), &metadata, metadata.Destination, nil, "dpi", packet)
}

type rejectPacketHandler struct {
	tun.Handler
	router adapter.Router
}

func (h *rejectPacketHandler) JudgeFlow(network uint8, source, destination netip.AddrPort, packet []byte) tun.FlowVerdict {
	return adapter.JudgeFlow(h.router, adapter.InboundContext{}, network, source, destination, packet)
}

type rejectWriteback struct{ packets [][]byte }

func (w *rejectWriteback) ReturnHeadroom() int { return 0 }
func (w *rejectWriteback) WriteReturnPackets(packets [][]byte) error {
	for _, packet := range packets {
		w.packets = append(w.packets, append([]byte(nil), packet...))
	}
	return nil
}

func TestDynamicUDPRejectProducesICMPPortUnreachable(t *testing.T) {
	for _, family := range []string{"IPv4", "IPv6"} {
		t.Run(family, func(t *testing.T) {
			source, destination := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1")
			iplen := 20
			if family == "IPv6" {
				source, destination = netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")
				iplen = 40
			}
			packet := make([]byte, iplen+8+3)
			udp := packet[iplen:]
			binary.BigEndian.PutUint16(udp, 53000)
			binary.BigEndian.PutUint16(udp[2:], 443)
			binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
			copy(udp[8:], []byte{0xc0, 1, 2})
			if family == "IPv4" {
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
			pseudo := header.PseudoHeaderChecksum(header.UDPProtocolNumber, source.AsSlice(), destination.AsSlice(), uint16(len(udp)))
			sum := ^checksum.Checksum(udp, pseudo)
			if sum == 0 {
				sum = 0xffff
			}
			binary.BigEndian.PutUint16(udp[6:], sum)
			out := &rejectingDesyncFlow{groupTestOutbound: newGroupTestOutbound("desync", "dpi")}
			router := &Router{outbound: &referenceOutboundManager{outbounds: []adapter.Outbound{out}}}
			handler := &rejectPacketHandler{router: &dynamicRejectRouter{router: router}}
			writer := new(rejectWriteback)
			dispatcher := tun.NewForwardDispatcher(handler, writer, log.NewNOPFactory().NewLogger("test"), 1500, tun.UDPNatOptions{Timeout: time.Second}, time.Second)
			defer dispatcher.Close()
			judged := make(chan struct{}, 1)
			stage := dispatcher.NewStage(writer, func() { judged <- struct{}{} })
			if !stage.Dispatch(packet) {
				t.Fatal("UDP rejection was not handled")
			}
			select {
			case <-judged:
			case <-time.After(time.Second):
				t.Fatal("flow judgement did not finish")
			}
			stage.ResumeJudged(func([]byte, tun.ForwardFrameMeta) { t.Fatal("rejected packet bypassed the dispatcher") })
			stage.Flush()
			if len(writer.packets) != 1 {
				t.Fatalf("ICMP replies=%d", len(writer.packets))
			}
			reply := writer.packets[0]
			if family == "IPv4" {
				icmp := header.ICMPv4(reply[20:])
				if icmp.Type() != header.ICMPv4DstUnreachable || icmp.Code() != header.ICMPv4PortUnreachable {
					t.Fatalf("wrong ICMP response: %x", reply)
				}
			} else {
				icmp := header.ICMPv6(reply[40:])
				if icmp.Type() != header.ICMPv6DstUnreachable || icmp.Code() != header.ICMPv6PortUnreachable {
					t.Fatalf("wrong ICMPv6 response: %x", reply)
				}
			}
		})
	}
}
