package tlsspoof

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-tun/gtcpip/checksum"
)

func TestDesyncIPv4IDFragmentation(t *testing.T) {
	src := netip.MustParseAddrPort("192.0.2.1:1234")
	dst := netip.MustParseAddrPort("192.0.2.2:443")
	for _, policy := range []string{"zero", "rnd"} {
		t.Run(policy, func(t *testing.T) {
			packet := DesyncPacket{Payload: bytes.Repeat([]byte("data"), 32), Modifiers: &DesyncPacketModifiers{ZeroIPID: policy == "zero", RandomIPID: policy == "rnd"}}
			frame, err := buildDesyncFrame(src, dst, spoofPacketInfo{}, packet)
			if err != nil {
				t.Fatal(err)
			}
			if df := binary.BigEndian.Uint16(frame[6:])&0x4000 != 0; df != (policy == "zero") {
				t.Fatalf("DF=%v for %s policy", df, policy)
			}
			assertDesyncChecksums(t, frame, src, dst, 20, false)
			fragments, err := fragmentFrames(frame, 32)
			if err != nil || len(fragments) < 2 {
				t.Fatalf("fragmentation: %d pieces, %v", len(fragments), err)
			}
			id := binary.BigEndian.Uint16(fragments[0][4:])
			if id == 0 || policy == "rnd" && id != binary.BigEndian.Uint16(frame[4:]) {
				t.Fatalf("invalid shared fragment ID %d", id)
			}
			var restored []byte
			for i, fragment := range fragments {
				flags := binary.BigEndian.Uint16(fragment[6:])
				if binary.BigEndian.Uint16(fragment[4:]) != id || flags&0x4000 != 0 || int(flags&0x1fff)*8 != len(restored) || (flags&0x2000 != 0) != (i < len(fragments)-1) {
					t.Fatalf("invalid fragment %d: %x", i, fragment[:20])
				}
				if checksum.Checksum(fragment[:20], 0) != 0xffff {
					t.Fatalf("invalid fragment %d IPv4 checksum", i)
				}
				restored = append(restored, fragment[20:]...)
			}
			if !bytes.Equal(restored, frame[20:]) {
				t.Fatal("fragmentation changed TCP headers or payload")
			}
		})
	}
}
