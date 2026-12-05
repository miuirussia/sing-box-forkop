//go:build linux || darwin || (windows && (amd64 || 386))

package tlsspoof

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
)

func TestDesyncExactModifiersWire(t *testing.T) {
	families := []struct {
		name, src, dst string
		iplen          int
	}{
		{"IPv4", "192.0.2.1:1234", "192.0.2.2:443", 20},
		{"IPv6", "[2001:db8::1]:1234", "[2001:db8::2]:443", 40},
	}
	cases := []struct {
		name         string
		offset       int
		seq, ack, ts uint32
		m            DesyncPacketModifiers
		wantSeq      uint32
		wantAck      uint32
		wantTS       uint32
		timestamps   bool
		wantFlags    byte
	}{
		{
			name:   "exact negative increments and negative offset",
			offset: -10, seq: 100, ack: 200, ts: 300, timestamps: true,
			m:       DesyncPacketModifiers{Sequence: -20, Ack: -30, Timestamp: -40},
			wantSeq: 70, wantAck: 170, wantTS: 260, wantFlags: 0x18,
		},
		{
			name:   "positive increments and wrap",
			offset: 20, seq: 0xfffffff0, ack: 0xfffffffe, ts: 0xfffffffd, timestamps: true,
			m:       DesyncPacketModifiers{Sequence: 3, Ack: 5, Timestamp: 5, TimestampFirst: true, MD5: true},
			wantSeq: 7, wantAck: 3, wantTS: 2, wantFlags: 0x18,
		},
		{
			name:   "negative increments wrap",
			offset: -5, seq: 3, ack: 2, ts: 1, timestamps: true,
			m:       DesyncPacketModifiers{Sequence: -10, Ack: -4, Timestamp: -3, MD5: true},
			wantSeq: 0xfffffff4, wantAck: 0xfffffffe, wantTS: 0xfffffffe, wantFlags: 0x18,
		},
		{
			name:   "absent timestamp skipped and flags set wins",
			offset: 4096, seq: 100, ack: 200,
			m: DesyncPacketModifiers{
				Timestamp: -1000, TimestampFirst: true, MD5: true,
				FlagsUnset: 0x18, FlagsSet: 0x12,
			},
			wantSeq: 4196, wantAck: 200, wantFlags: 0x12,
		},
		{
			name: "exact packet need not be corrupted",
			seq:  100, ack: 200,
			wantSeq: 100, wantAck: 200, wantFlags: 0x18,
		},
		{
			name: "bad checksum and all flag bits",
			seq:  100, ack: 200,
			m:       DesyncPacketModifiers{BadSum: true, FlagsUnset: 0xff, FlagsSet: 0xff},
			wantSeq: 100, wantAck: 200, wantFlags: 0xff,
		},
	}
	for _, family := range families {
		t.Run(family.name, func(t *testing.T) {
			src := netip.MustParseAddrPort(family.src)
			dst := netip.MustParseAddrPort(family.dst)
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					p := DesyncPacket{Payload: []byte("stage-payload"), Offset: tc.offset, TTL: 31, Modifiers: &tc.m}
					info, err := resolveDesyncPacketInfo(p, tc.seq, tc.ack, tc.ts, tc.timestamps)
					if err != nil {
						t.Fatal(err)
					}
					frame, err := buildDesyncFrame(src, dst, info, p)
					if err != nil {
						t.Fatal(err)
					}
					tcp := frame[family.iplen:]
					if got := binary.BigEndian.Uint32(tcp[4:]); got != tc.wantSeq {
						t.Errorf("seq = %08x, want %08x", got, tc.wantSeq)
					}
					if got := binary.BigEndian.Uint32(tcp[8:]); got != tc.wantAck {
						t.Errorf("ACK = %08x, want %08x", got, tc.wantAck)
					}
					if tcp[13] != tc.wantFlags {
						t.Errorf("flags = %02x, want %02x", tcp[13], tc.wantFlags)
					}
					headerLen := int(tcp[12]>>4) * 4
					options := tcp[20:headerLen]
					if tc.timestamps {
						tsAt := 2
						if tc.m.TimestampFirst {
							tsAt = 0
							if !bytes.Equal(options[10:12], []byte{1, 1}) {
								t.Errorf("padding after moved TS = %x", options[10:12])
							}
						} else if !bytes.Equal(options[:2], []byte{1, 1}) {
							t.Errorf("padding before TS = %x", options[:2])
						}
						if !bytes.Equal(options[tsAt:tsAt+2], []byte{8, 10}) {
							t.Fatalf("TS option missing at %d: %x", tsAt, options)
						}
						if got := binary.BigEndian.Uint32(options[tsAt+2:]); got != tc.wantTS {
							t.Errorf("TSVal = %08x, want %08x", got, tc.wantTS)
						}
						if got := binary.BigEndian.Uint32(options[tsAt+6:]); got != 0 {
							t.Errorf("TSEcr changed: %x", got)
						}
					} else if desyncTCPOption(options, 8) >= 0 {
						t.Fatal("synthesized an unnegotiated TS option")
					}
					if tc.m.MD5 {
						md5At := 0
						if tc.timestamps {
							md5At = 12
						}
						if got := desyncTCPOption(options, 19); got != md5At {
							t.Fatalf("MD5 offset = %d, want %d; options %x", got, md5At, options)
						}
						if !bytes.Equal(options[md5At:md5At+2], []byte{19, 18}) || bytes.Equal(options[md5At+2:md5At+18], make([]byte, 16)) {
							t.Errorf("MD5 option lacks a random signature: %x", options[md5At:])
						}
					} else if desyncTCPOption(options, 19) >= 0 {
						t.Fatal("unexpected MD5 option")
					}
					if !bytes.Equal(tcp[headerLen:], p.Payload) {
						t.Fatal("payload changed")
					}
					assertDesyncChecksums(t, frame, src, dst, family.iplen, tc.m.BadSum)
					if family.iplen == 20 {
						if frame[8] != 31 || binary.BigEndian.Uint16(frame[2:]) != uint16(len(frame)) {
							t.Fatal("wrong IPv4 TTL or length")
						}
					} else if frame[7] != 31 || binary.BigEndian.Uint16(frame[4:]) != uint16(len(frame)-40) {
						t.Fatal("wrong IPv6 hop limit or length")
					}
				})
			}
		})
	}
}

func TestDesyncLegacyFakeAndDecoy(t *testing.T) {
	cases := []struct {
		name    string
		p       DesyncPacket
		wantSeq uint32
		wantErr bool
		corrupt bool
	}{
		{name: "default fake stays before snd_nxt", p: DesyncPacket{Fake: true}, wantSeq: 96},
		{name: "fake segmented range", p: DesyncPacket{Fake: true, FakeLength: 20, Offset: 16}, wantSeq: 96},
		{name: "fake range wrap", p: DesyncPacket{Fake: true, FakeLength: 200}, wantSeq: 0xffffff9c},
		{name: "negative fake offset", p: DesyncPacket{Fake: true, Offset: -1}, wantErr: true},
		{name: "fake range overlap", p: DesyncPacket{Fake: true, FakeLength: 20, Offset: 17}, wantErr: true},
		{name: "fake too short", p: DesyncPacket{Fake: true, FakeLength: 3}, wantErr: true},
		{name: "fake too long", p: DesyncPacket{Fake: true, FakeLength: 60001}, wantErr: true},
		{
			name: "exact sequence cannot move legacy fake into stream",
			p:    DesyncPacket{Fake: true, Modifiers: &DesyncPacketModifiers{Sequence: 4}}, wantErr: true,
		},
		{
			name:    "other modifiers keep fake sequence protected",
			p:       DesyncPacket{Fake: true, Modifiers: &DesyncPacketModifiers{Ack: 10, Timestamp: 100, MD5: true}},
			wantSeq: 96,
		},
		{name: "decoy always corrupt", p: DesyncPacket{Decoy: true, Modifiers: &DesyncPacketModifiers{}}, wantSeq: 100, corrupt: true},
		{name: "negative decoy offset", p: DesyncPacket{Decoy: true, Offset: -1}, wantErr: true},
		{name: "decoy cannot be fake", p: DesyncPacket{Decoy: true, Fake: true}, wantErr: true},
		{name: "legacy timestamp requires negotiation", p: DesyncPacket{Fooling: "ts"}, wantErr: true},
		{name: "unknown legacy fooling", p: DesyncPacket{Fooling: "unknown"}, wantErr: true},
		{name: "legacy checksum stays corrupt", p: DesyncPacket{Fooling: "badsum", Modifiers: &DesyncPacketModifiers{}}, wantSeq: 100, corrupt: true},
	}
	src := netip.MustParseAddrPort("192.0.2.1:1234")
	dst := netip.MustParseAddrPort("192.0.2.2:443")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.p.Payload = []byte("data")
			info, err := resolveDesyncPacketInfo(tc.p, 100, 200, 300, false)
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, want error %v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			frame, err := buildDesyncFrame(src, dst, info, tc.p)
			if err != nil {
				t.Fatal(err)
			}
			if got := binary.BigEndian.Uint32(frame[24:]); got != tc.wantSeq {
				t.Errorf("seq = %08x, want %08x", got, tc.wantSeq)
			}
			assertDesyncChecksums(t, frame, src, dst, 20, tc.corrupt)
		})
	}
}

func TestDesyncTimestampOptions(t *testing.T) {
	cases := []struct {
		name    string
		options []byte
		want    []byte
	}{
		{name: "absent"},
		{name: "EOL stops search", options: []byte{0, 8, 10, 0}, want: []byte{0, 8, 10, 0}},
		{name: "truncated", options: []byte{1, 8}, want: []byte{1, 8}},
		{name: "short TS", options: []byte{8, 4, 0, 1}, want: []byte{8, 4, 0, 1}},
		{name: "invalid length", options: []byte{8, 1, 0, 1}, want: []byte{8, 1, 0, 1}},
		{
			name:    "move actual TS and preserve echo and other options",
			options: []byte{2, 4, 5, 180, 1, 1, 8, 10, 0, 0, 0, 2, 0x12, 0x34, 0x56, 0x78},
			want:    []byte{8, 10, 0xff, 0xff, 0xff, 0xff, 0x12, 0x34, 0x56, 0x78, 2, 4, 5, 180, 1, 1},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			info := spoofPacketInfo{options: bytes.Clone(tc.options)}
			applyDesyncPacketModifiers(&info, DesyncPacketModifiers{Timestamp: -3, TimestampFirst: true})
			if !bytes.Equal(info.options, tc.want) {
				t.Errorf("options = %x, want %x", info.options, tc.want)
			}
		})
	}
	p := DesyncPacket{Payload: []byte("data"), Fooling: "md5", Modifiers: &DesyncPacketModifiers{MD5: true}}
	info, err := resolveDesyncPacketInfo(p, 1, 2, 3, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(info.options) != 32 || desyncTCPOption(info.options, 19) != 12 {
		t.Fatalf("MD5 duplicated or hidden behind EOL: %x", info.options)
	}
}

func TestDesyncRandomIPID(t *testing.T) {
	src := netip.MustParseAddrPort("192.0.2.1:1234")
	dst := netip.MustParseAddrPort("192.0.2.2:443")
	p := DesyncPacket{Payload: []byte("data"), Modifiers: &DesyncPacketModifiers{RandomIPID: true}}
	// A deterministic entropy source proves zero is skipped, network byte order,
	// and a fresh ID is read for each resulting TCP segment.
	previous := rand.Reader
	rand.Reader = bytes.NewReader([]byte{0, 0, 0x12, 0x34, 0x56, 0x78})
	defer func() { rand.Reader = previous }()
	for _, want := range []uint16{0x1234, 0x5678} {
		frame, err := buildDesyncFrame(src, dst, spoofPacketInfo{}, p)
		if err != nil {
			t.Fatal(err)
		}
		if got := binary.BigEndian.Uint16(frame[4:]); got != want {
			t.Errorf("IP ID = %04x, want %04x", got, want)
		}
		assertDesyncChecksums(t, frame, src, dst, 20, false)
	}
	entropyErr := errors.New("entropy unavailable")
	rand.Reader = desyncFailingReader{entropyErr}
	if _, err := buildDesyncFrame(src, dst, spoofPacketInfo{}, p); !errors.Is(err, entropyErr) {
		t.Fatalf("random ID error = %v", err)
	}
	// IPv6 must neither consume randomness nor alter its flow label.
	src = netip.MustParseAddrPort("[2001:db8::1]:1234")
	dst = netip.MustParseAddrPort("[2001:db8::2]:443")
	frame, err := buildDesyncFrame(src, dst, spoofPacketInfo{}, p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(frame[:4], []byte{0x60, 0, 0, 0}) {
		t.Errorf("IPv6 flow changed: %x", frame[:4])
	}
	assertDesyncChecksums(t, frame, src, dst, 40, false)
}

type desyncFailingReader struct{ err error }

func (r desyncFailingReader) Read([]byte) (int, error) { return 0, r.err }

func assertDesyncChecksums(t *testing.T, frame []byte, src, dst netip.AddrPort, iplen int, corrupt bool) {
	t.Helper()
	if iplen == 20 && checksum.Checksum(frame[:iplen], 0) != 0xffff {
		t.Error("IPv4 checksum does not validate")
	}
	pseudo := header.PseudoHeaderChecksum(header.TCPProtocolNumber, src.Addr().AsSlice(), dst.Addr().AsSlice(), uint16(len(frame)-iplen))
	valid := checksum.Checksum(frame[iplen:], pseudo) == 0xffff
	if valid == corrupt {
		t.Errorf("TCP checksum valid = %v, want %v", valid, !corrupt)
	}
}

func TestIPv6ExtensionChainPreservesTCP(t *testing.T) {
	source := netip.MustParseAddrPort("[2001:db8::1]:1234")
	destination := netip.MustParseAddrPort("[2001:db8::2]:443")
	frame, err := buildDesyncFrame(source, destination, spoofPacketInfo{}, DesyncPacket{Payload: []byte("original")})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name     string
		protocol byte
		size     int
	}{
		{name: "hopbyhop", protocol: 0, size: 8}, {name: "hopbyhop2", protocol: 0, size: 16},
		{name: "destopt", protocol: 60, size: 8}, {name: "destopt2", protocol: 60, size: 16},
		{name: "ah", protocol: 51, size: 24},
	} {
		t.Run(test.name, func(t *testing.T) {
			wire, err := addIPv6Extension(frame, test.name)
			if err != nil {
				t.Fatal(err)
			}
			if wire[6] != test.protocol || len(wire) != len(frame)+test.size || int(binary.BigEndian.Uint16(wire[4:])) != len(wire)-40 {
				t.Fatal("invalid extension framing")
			}
			if !bytes.Equal(wire[40+test.size:], frame[40:]) {
				t.Fatal("extension changed TCP checksum or payload")
			}
			if test.size == 16 && (wire[40] != test.protocol || wire[48] != 6) {
				t.Fatal("duplicate headers are not linked")
			}
		})
	}
}
