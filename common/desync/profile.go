package desync

import (
	"bytes"
	"encoding/binary"
	"net"
	"slices"
	"strconv"

	"github.com/sagernet/sing-box/option"
)

func payloadType(b []byte) string {
	if initialTLSRecord(b) {
		if _, complete, err := clientHello(b); complete && err == nil {
			return "tls_client_hello"
		}
	}
	for _, method := range []string{"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "CONNECT ", "PATCH ", "TRACE "} {
		if bytes.HasPrefix(b, []byte(method)) && bytes.Contains(b, []byte("\r\n\r\n")) {
			return "http_req"
		}
	}
	return "unknown"
}

func udpPayloadType(b []byte) string {
	if quicInitial(b) {
		return "quic_initial"
	}
	if len(b) >= 20 && b[0]&0xc0 == 0 && binary.BigEndian.Uint32(b[4:8]) == 0x2112a442 && int(binary.BigEndian.Uint16(b[2:4]))+20 == len(b) {
		return "stun"
	}
	// Discord's 74-byte discovery request: type=1, length=70, SSRC,
	// a 64-byte address field and two-byte port.
	if len(b) == 74 && binary.BigEndian.Uint16(b) == 1 && binary.BigEndian.Uint16(b[2:]) == 70 {
		return "discord_ip_discovery"
	}
	return "unknown"
}

func payloadMatches(filter []string, kind string) bool {
	return len(filter) == 0 || slices.Contains(filter, "all") || slices.Contains(filter, kind)
}
func selectProfile(o option.DesyncOptions, network string, addr net.Addr, kind string) *option.DesyncProfile {
	var port int
	switch a := addr.(type) {
	case *net.TCPAddr:
		port = a.Port
	case *net.UDPAddr:
		port = a.Port
	default:
		if addr != nil {
			_, text, err := net.SplitHostPort(addr.String())
			if err == nil {
				port, _ = strconv.Atoi(text)
			}
		}
	}
	for i := range o.Profiles {
		p := &o.Profiles[i]
		if p.Network != network || kind != "" && !payloadMatches(p.Payload, kind) {
			continue
		}
		matches := len(p.Ports) == 0
		for _, spec := range p.Ports {
			first, last, _ := option.ParseDesyncPorts(spec)
			matches = matches || port >= first && port <= last
		}
		if matches {
			return p
		}
	}
	return nil
}

func matchingStages(stages []option.DesyncStage, kind string) []option.DesyncStage {
	result := make([]option.DesyncStage, 0, len(stages))
	for _, stage := range stages {
		if payloadMatches(stage.Payload, kind) {
			result = append(result, stage)
		}
	}
	return result
}

// UDPExpectsReply restricts timeout learning to recognizable request protocols.
// One-way voice packets, STUN indications and arbitrary UDP are inconclusive.
func UDPExpectsReply(b []byte) bool {
	switch udpPayloadType(b) {
	case "quic_initial", "discord_ip_discovery":
		return true
	case "stun":
		return binary.BigEndian.Uint16(b)&0x0110 == 0
	default:
		return false
	}
}
