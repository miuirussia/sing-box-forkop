package desync

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
)

func stunForPadding(attributes ...[]byte) []byte {
	b := append([]byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42}, []byte("padding-test")...)
	for _, attribute := range attributes {
		b = append(b, attribute...)
	}
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)-20))
	return b
}

func TestSTUNPaddingPreservesMessageAndFingerprint(t *testing.T) {
	for _, fingerprint := range []bool{false, true} {
		name := "plain"
		if fingerprint {
			name = "fingerprint"
		}
		t.Run(name, func(t *testing.T) {
			// An existing SOFTWARE attribute with nonzero alignment padding.
			original := stunForPadding([]byte{0x80, 0x22, 0, 1, 'x', 1, 2, 3})
			if fingerprint {
				original = append(original, 0x80, 0x28, 0, 4, 0, 0, 0, 0)
				binary.BigEndian.PutUint16(original[2:], uint16(len(original)-20))
				at := len(original) - 8
				binary.BigEndian.PutUint32(original[at+4:], crc32.ChecksumIEEE(original[:at])^0x5354554e)
			}
			saved := append([]byte(nil), original...)
			actions, wire, err := planUDP(original, []option.DesyncStage{{Kind: "stunpad", Increment: 5, Pattern: "hex:6162"}})
			if err != nil {
				t.Fatal(err)
			}
			if len(actions) != 0 || !bytes.Equal(original, saved) || len(wire) != len(original)+12 {
				t.Fatal("padding changed the original or produced incorrect wire length")
			}
			if binary.BigEndian.Uint16(wire[2:]) != uint16(len(wire)-20) || !bytes.Equal(wire[4:28], original[4:28]) {
				t.Fatal("STUN header, transaction ID or original attributes changed")
			}
			want := []byte{0, 0x26, 0, 5, 'a', 'b', 'a', 'b', 'a', 0, 0, 0}
			if !bytes.Equal(wire[28:40], want) {
				t.Fatalf("incorrect PADDING attribute: %x", wire[28:40])
			}
			if fingerprint {
				at := len(wire) - 8
				if !bytes.Equal(wire[at:at+4], []byte{0x80, 0x28, 0, 4}) || binary.BigEndian.Uint32(wire[at+4:]) != crc32.ChecksumIEEE(wire[:at])^0x5354554e {
					t.Fatal("FINGERPRINT was not kept last and recomputed")
				}
			}
		})
	}
}

func TestSTUNPaddingPassesProtectedAndMalformedTraffic(t *testing.T) {
	for name, original := range map[string][]byte{
		"opaque":        []byte("opaque UDP"),
		"short":         {0, 1, 0, 0, 0x21},
		"integrity":     stunForPadding(append([]byte{0, 8, 0, 20}, make([]byte, 20)...)),
		"sha256":        stunForPadding(append([]byte{0, 0x1c, 0, 32}, make([]byte, 32)...)),
		"response port": stunForPadding([]byte{0, 0x27, 0, 4, 0x12, 0x34, 0, 0}),
		"truncated TLV": stunForPadding([]byte{0x80, 0x22, 0, 8}),
		"bad CRC":       stunForPadding([]byte{0x80, 0x28, 0, 4, 0, 0, 0, 0}),
		"misplaced CRC": stunForPadding([]byte{0x80, 0x28, 0, 4, 0, 0, 0, 0}, []byte{0x80, 0x22, 0, 0}),
	} {
		t.Run(name, func(t *testing.T) {
			saved := append([]byte(nil), original...)
			_, wire, err := planUDP(original, []option.DesyncStage{{Kind: "stunpad", Increment: 32}})
			if err != nil || !bytes.Equal(wire, saved) || !bytes.Equal(original, saved) {
				t.Fatalf("protected or malformed traffic changed: %x, %v", wire, err)
			}
		})
	}
	for _, kind := range []uint16{3, 0x0011} {
		original := stunForPadding()
		binary.BigEndian.PutUint16(original, kind)
		_, wire, err := planUDP(original, []option.DesyncStage{{Kind: "stunpad", Increment: 32}})
		if err != nil || !bytes.Equal(wire, original) {
			t.Fatalf("non-Binding message or indication changed: %x, %v", wire, err)
		}
	}
}

func TestSTUNPaddingBoundsAndAtomicPlanning(t *testing.T) {
	original := stunForPadding()
	_, wire, err := planUDP(original, []option.DesyncStage{{Kind: "stunpad", Increment: 32, Min: 21}})
	if err != nil || !bytes.Equal(wire, original) {
		t.Fatal("STUN size filter was ignored")
	}
	large := stunForPadding(append([]byte{0x80, 0x22, 0xfa, 0}, make([]byte, 64000)...))
	actions, wire, err := planUDP(large, []option.DesyncStage{{Kind: "fake", Blob: "zero4"}, {Kind: "stunpad", Increment: 2000}})
	if err == nil || actions != nil || wire != nil {
		t.Fatal("oversized STUN plan may partially execute")
	}
	_, wire, err = planUDP(original, []option.DesyncStage{{Kind: "udplen", Increment: 3, Pattern: "hex:6162"}})
	if err != nil || !bytes.Equal(wire, append(append([]byte(nil), original...), 'a', 'b', 'a')) {
		t.Fatal("raw udplen semantics changed")
	}
}

func TestSTUNPaddingSocketAPIs(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		for _, packet := range []bool{false, true} {
			t.Run(network+"/packet="+strconv.FormatBool(packet), func(t *testing.T) {
				address := "127.0.0.1:0"
				if network == "udp6" {
					address = "[::1]:0"
				}
				target, err := net.ListenPacket(network, address)
				if err != nil {
					t.Skip(err)
				}
				defer target.Close()
				options := option.DesyncOptions{Profiles: []option.DesyncProfile{{
					Network: "udp", Payload: []string{"stun"}, OutRange: "2:2",
					Stages: []option.DesyncStage{{Kind: "stunpad", Increment: 5}},
				}}}
				var send func([]byte) (int, error)
				if packet {
					socket, err := net.ListenPacket(network, address)
					if err != nil {
						t.Fatal(err)
					}
					wrapped, err := NewPacketConn(context.Background(), socket, options)
					if err != nil {
						socket.Close()
						t.Fatal(err)
					}
					defer wrapped.Close()
					send = func(b []byte) (int, error) { return wrapped.WriteTo(b, target.LocalAddr()) }
				} else {
					socket, err := net.Dial(network, target.LocalAddr().String())
					if err != nil {
						t.Fatal(err)
					}
					wrapped, err := NewUDPConn(context.Background(), socket, options)
					if err != nil {
						socket.Close()
						t.Fatal(err)
					}
					defer wrapped.Close()
					send = wrapped.Write
				}
				original := stunForPadding()
				_ = target.SetReadDeadline(time.Now().Add(2 * time.Second))
				var source string
				for i := 1; i <= 3; i++ {
					if n, err := send(original); err != nil || n != len(original) {
						t.Fatalf("caller write changed: %d %v", n, err)
					}
					buffer := make([]byte, 128)
					n, addr, err := target.ReadFrom(buffer)
					if err != nil {
						t.Fatal(err)
					}
					if source == "" {
						source = addr.String()
					}
					if source != addr.String() {
						t.Fatal("padding changed the session source port")
					}
					if i == 2 {
						if n != len(original)+12 || binary.BigEndian.Uint16(buffer[2:]) != 12 || !bytes.Equal(buffer[20:24], []byte{0, 0x26, 0, 5}) {
							t.Fatalf("incorrect on-wire STUN padding: %x", buffer[:n])
						}
					} else if !bytes.Equal(buffer[:n], original) {
						t.Fatal("padding escaped its datagram range")
					}
				}
			})
		}
	}
}
