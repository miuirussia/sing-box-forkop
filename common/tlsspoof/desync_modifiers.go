//go:build linux || darwin || (windows && (amd64 || 386))

package tlsspoof

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"strings"

	"github.com/sagernet/sing-tun/gtcpip/header"
)

func resolveDesyncPacketInfo(p DesyncPacket, sendNext, receiveNext, timestamp uint32, timestamps bool) (spoofPacketInfo, error) {
	info := spoofPacketInfo{seqNum: sendNext + uint32(p.Offset), ackNum: receiveNext}
	if p.Decoy {
		if p.Fake || p.Offset < 0 {
			return info, fmt.Errorf("desync: invalid host decoy sequence range")
		}
		info.corrupt = true
	}
	if timestamps {
		info.options = make([]byte, 12)
		info.options[0], info.options[1] = header.TCPOptionNOP, header.TCPOptionNOP
		header.EncodeTSOption(timestamp, 0, info.options[2:])
	}
	// Enforce this independently of every configurable fooling method. Even a
	// peer ignoring MD5, ACK or timestamp checks cannot consume fake stream data.
	if p.Fake {
		if p.FakeLength == 0 {
			p.FakeLength = len(p.Payload)
		}
		if p.FakeLength > 60000 || p.Offset < 0 || p.FakeLength < len(p.Payload) || p.Offset > p.FakeLength-len(p.Payload) {
			return info, fmt.Errorf("desync: fake sequence range would overlap server stream")
		}
		if p.Modifiers != nil && p.Modifiers.Sequence != 0 {
			return info, fmt.Errorf("desync: exact sequence modifiers require Fake=false")
		}
		info.seqNum = sendNext - uint32(p.FakeLength) + uint32(p.Offset)
	}
	for _, f := range strings.FieldsFunc(p.Fooling, func(r rune) bool { return r == '_' || r == ',' || r == '+' }) {
		switch f {
		case "", "none", "badseq":
		case "badsum":
			info.corrupt = true
		case "badack":
			info.ackNum -= 0x7fffffff
		case "md5":
			info.options = append(info.options, buildMD5SignatureOptions()...)
		case "ts", "badtimestamp":
			if !timestamps {
				return info, fmt.Errorf("desync: timestamp fooling requires negotiated TCP timestamps")
			}
			rewriteTCPOptionTimestamp(info.options, 0)
		case "datanoack", "hopbyhop", "destopt", "ipfrag":
		default:
			return info, fmt.Errorf("desync: unknown fooling %q", f)
		}
	}
	if p.Modifiers != nil {
		applyDesyncPacketModifiers(&info, *p.Modifiers)
		if p.Modifiers.MD5 {
			i := desyncTCPOption(info.options, tcpOptionMD5Signature)
			if _, err := io.ReadFull(rand.Reader, info.options[i+2:i+tcpOptionMD5SignatureLength]); err != nil {
				return info, fmt.Errorf("desync: random TCP MD5 signature: %w", err)
			}
		}
	}
	if len(info.options) > 40 {
		return info, fmt.Errorf("desync: combined TCP options exceed 40 bytes")
	}
	return info, nil
}

func applyDesyncPacketModifiers(info *spoofPacketInfo, m DesyncPacketModifiers) {
	info.seqNum += uint32(m.Sequence)
	info.ackNum += uint32(m.Ack)
	info.corrupt = info.corrupt || m.BadSum
	if i := desyncTCPOption(info.options, header.TCPOptionTS); i >= 0 && info.options[i+1] == header.TCPOptionTSLength {
		ts := binary.BigEndian.Uint32(info.options[i+2:])
		binary.BigEndian.PutUint32(info.options[i+2:], ts+uint32(m.Timestamp))
		if m.TimestampFirst && i > 0 {
			// Move the TS option itself, leaving NOP padding behind it.
			var tsOption [header.TCPOptionTSLength]byte
			copy(tsOption[:], info.options[i:i+len(tsOption)])
			copy(info.options[len(tsOption):i+len(tsOption)], info.options[:i])
			copy(info.options, tsOption[:])
		}
	}
	if m.MD5 && desyncTCPOption(info.options, tcpOptionMD5Signature) < 0 {
		info.options = append(info.options, buildMD5SignatureOptions()...)
	}
}

// desyncTCPOption returns the offset of a well-formed option, or -1.
func desyncTCPOption(options []byte, kind byte) int {
	for i := 0; i < len(options); {
		switch options[i] {
		case header.TCPOptionEOL:
			return -1
		case header.TCPOptionNOP:
			i++
			continue
		}
		if i+1 >= len(options) {
			return -1
		}
		n := int(options[i+1])
		if n < 2 || i+n > len(options) {
			return -1
		}
		if options[i] == kind {
			return i
		}
		i += n
	}
	return -1
}

func buildDesyncFrame(src, dst netip.AddrPort, info spoofPacketInfo, p DesyncPacket) ([]byte, error) {
	frame := buildTCPSegment(src, dst, info, p.Payload)
	iplen := 20
	if src.Addr().Is6() {
		iplen = 40
	}
	if p.TTL > 0 {
		if iplen == 20 {
			frame[8] = byte(p.TTL)
		} else {
			frame[7] = byte(p.TTL)
		}
	}
	tcp := header.TCP(frame[iplen:])
	if p.Window > 0 {
		tcp.SetWindowSize(uint16(p.Window))
	}
	if strings.Contains(p.Fooling, "datanoack") {
		frame[iplen+13] &^= 0x10
	}
	if p.Urgent {
		frame[iplen+13] |= 0x20
		pointer := p.UrgentPointer
		if pointer == 0 {
			pointer = len(p.Payload)
		}
		binary.BigEndian.PutUint16(frame[iplen+18:], uint16(pointer))
	}
	if m := p.Modifiers; m != nil {
		frame[iplen+13] &^= m.FlagsUnset
		frame[iplen+13] |= m.FlagsSet
		if m.ZeroIPID && iplen == 20 {
			// Linux fills a zero ID under IP_HDRINCL unless DF is set.
			// The raw sender already segments to path MTU; explicit IP
			// fragmentation clears DF and assigns its own shared nonzero ID.
			binary.BigEndian.PutUint16(frame[6:], 0x4000)
		}
		if m.RandomIPID && iplen == 20 {
			// Linux replaces a zero IP ID under IP_HDRINCL. Match upstream's
			// nonzero random ID policy and encode the value in network order.
			var id [2]byte
			for binary.BigEndian.Uint16(id[:]) == 0 {
				if _, err := io.ReadFull(rand.Reader, id[:]); err != nil {
					return nil, fmt.Errorf("desync: random IPv4 ID: %w", err)
				}
			}
			binary.BigEndian.PutUint16(frame[4:], binary.BigEndian.Uint16(id[:]))
		}
	}
	tcp.SetChecksum(0)
	applyTCPChecksum(tcp, src.Addr(), dst.Addr(), p.Payload, info.corrupt)
	if iplen == 20 {
		ip := header.IPv4(frame[:iplen])
		ip.SetChecksum(0)
		ip.SetChecksum(^ip.CalculateChecksum())
	}
	return frame, nil
}

func addIPv6Extension(frame []byte, kind string) ([]byte, error) {
	if len(frame) < 40 || frame[0]>>4 != 6 {
		return nil, fmt.Errorf("desync: IPv6 extensions require an IPv6 destination")
	}
	proto, count := byte(0), 1
	switch kind {
	case "hopbyhop":
	case "hopbyhop2":
		count = 2
	case "destopt":
		proto = 60
	case "destopt2":
		proto, count = 60, 2
	case "ah":
		proto = 51
	default:
		return nil, fmt.Errorf("desync: unknown IPv6 extension %q", kind)
	}
	next := frame[6]
	ext := []byte{next, 0, 1, 4, 0, 0, 0, 0}
	if proto == 51 {
		// A deliberately unauthenticated AH decoy: the peer cannot accept it.
		ext = make([]byte, 24)
		ext[0], ext[1] = next, 4
	} else if count == 2 {
		ext = append([]byte{proto, 0, 1, 4, 0, 0, 0, 0}, ext...)
	}
	if len(frame)-40+len(ext) > 65535 {
		return nil, fmt.Errorf("desync: IPv6 extensions exceed payload length limit")
	}
	out := make([]byte, 0, len(frame)+len(ext))
	out = append(out, frame[:40]...)
	out = append(out, ext...)
	out = append(out, frame[40:]...)
	out[6] = proto
	binary.BigEndian.PutUint16(out[4:], uint16(len(out)-40))
	return out, nil
}
