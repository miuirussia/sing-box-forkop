package desync

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"testing"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

// Exercise the existing feedback tests with correlated protocol replies rather
// than anonymous byte counts. Short QUIC packets still carry a full tag and PN.
func (s *udpLearning) receive(n int, addr net.Addr) {
	s.mu.Lock()
	endpoint := s.flows[udpAddress(addr).String()]
	var key udpReplyKey
	if endpoint != nil {
		for _, flow := range endpoint.protocols {
			if flow != nil && len(flow.requests) > 0 {
				key = flow.requests[0].key
				break
			}
		}
	}
	s.mu.Unlock()
	s.receivePacket(replyForTest(key, n), addr)
}

func (s *udpLearning) selectSentOptions(payload []byte, addr net.Addr) (option.DesyncOptions, error) {
	// These state-level fixtures simulate a continuously waiting receiver.
	if s.readers == 0 {
		s.beginRead()
	}
	o, err := s.selectOptions(payload, addr)
	if err == nil {
		s.sent(payload, addr, true)
	}
	return o, err
}

func initialWithSourceForTest(source string) []byte {
	base := initialForLearning()
	packet := append([]byte(nil), base[:14]...)
	packet = append(packet, byte(len(source)))
	packet = append(packet, source...)
	return append(packet, base[15+int(base[14]):]...)
}

func TestQUICReplyCorrelationRemainsPassive(t *testing.T) {
	for _, source := range []string{"", "client00"} {
		t.Run(fmt.Sprintf("source=%q", source), func(t *testing.T) {
			a := adaptiveForTest(t)
			a.setCatalog(udpCatalog(a.options))
			target := M.ParseSocksaddr("192.0.2.1:443")
			keys := destinationKeys(target, 0)
			s := &udpLearning{adaptive: a, ctx: context.Background(), flows: map[string]*udpLearningEndpoint{}, fallback: true}
			defer s.close()
			request := initialWithSourceForTest(source)
			candidate, err := s.selectSentOptions(request, target.UDPAddr())
			if err != nil {
				t.Fatal(err)
			}
			for _, id := range a.catalogIDs[:3] {
				a.recordProtocol(keys, id, "QUIC timeout", outcomeFailure, 0, true)
			}
			fake := initialWithSourceForTest("decoy000")
			s.fake(fake, target.UDPAddr())
			fakeKey, _ := udpRequestKey(fake)
			for range 5 {
				s.receivePacket(replyForTest(fakeKey, 65500), target.UDPAddr())
			}
			if !a.quicDead(keys) {
				t.Fatal("fake CID replies recovered QUIC")
			}
			realKey, _ := udpRequestKey(request)
			for range 5 {
				s.receivePacket(replyForTest(realKey, 65500), target.UDPAddr())
			}
			if source == "" {
				if !a.quicDead(keys) || a.Stats().Entries[keys[0]].Strategies[strategyID(candidate)].Verified != 0 || a.Stats().Active != 0 {
					t.Fatal("zero-CID traffic changed QUIC health or reserved a probe")
				}
			} else if !a.quicDead(keys) || a.Stats().Entries[keys[0]].Strategies[strategyID(candidate)].Verified != 0 || a.Stats().Entries[keys[0]].Strategies[strategyID(candidate)].Handshakes != 1 {
				t.Fatal("public CID correlation restored unverified QUIC health")
			}
		})
	}
}

func TestUDPReplyIdentifiersAndBounds(t *testing.T) {
	stun := make([]byte, 20)
	stun[1] = 1
	binary.BigEndian.PutUint32(stun[4:], 0x2112a442)
	copy(stun[8:], "application1")
	discord := make([]byte, 74)
	discord[1], discord[3] = 1, 70
	copy(discord[4:8], "SSRC")
	for _, tc := range []struct {
		name    string
		request []byte
	}{{"STUN", stun}, {"Discord", discord}, {"QUIC", initialWithSourceForTest("client00")}} {
		t.Run(tc.name, func(t *testing.T) {
			key, ok := udpRequestKey(tc.request)
			if !ok {
				t.Fatal("unrecognized fixture")
			}
			valid := replyForTest(key, 32)
			if !key.matches(valid) {
				t.Fatal("valid reply rejected")
			}
			minimum := len(valid)
			if key.kind == "quic" {
				minimum = 1 + len(key.id) + 17
			}
			for i := 0; i < minimum; i++ {
				if key.matches(valid[:i]) {
					t.Fatalf("truncated reply %d accepted", i)
				}
			}
			wrong := append([]byte(nil), valid...)
			switch key.kind {
			case "stun":
				wrong[8] ^= 1
			case "discord":
				wrong[4] ^= 1
			case "quic":
				wrong[1] ^= 1
			}
			if key.matches(wrong) {
				t.Fatal("unrelated identifier accepted")
			}
		})
	}
	a := adaptiveForTest(t)
	target := M.ParseSocksaddr("192.0.2.1:443")
	s := &udpLearning{adaptive: a, ctx: context.Background(), flows: map[string]*udpLearningEndpoint{}}
	defer s.close()
	for i := 0; i < 9; i++ {
		request := append([]byte(nil), stun...)
		request[8] = byte(i)
		s.selectSentOptions(request, target.UDPAddr())
	}
	s.expire(target.String())
	if len(a.Stats().Entries) != 0 || a.Stats().Active != 0 || len(s.flows[target.String()].protocols[udpProtocolIndex("stun")].requests) > 8 {
		t.Fatal("request tracking overflow penalized traffic or exceeded bounds")
	}
	// Identical real/fake transactions are ambiguous and must remain neutral.
	s = &udpLearning{adaptive: a, ctx: context.Background(), flows: map[string]*udpLearningEndpoint{}}
	defer s.close()
	s.selectSentOptions(stun, target.UDPAddr())
	s.fake(stun, target.UDPAddr())
	key, _ := udpRequestKey(stun)
	s.receivePacket(replyForTest(key, 20), target.UDPAddr())
	s.expire(target.String())
	if len(a.Stats().Entries) != 0 || a.Stats().Active != 0 {
		t.Fatal("ambiguous fake transaction supplied feedback")
	}
}

func replyForTest(key udpReplyKey, n int) []byte {
	switch key.kind {
	case "quic":
		packet := make([]byte, max(n, 1+len(key.id)+17))
		packet[0] = 0x40
		copy(packet[1:], key.id)
		return packet
	case "stun":
		packet := make([]byte, 20)
		binary.BigEndian.PutUint16(packet, key.method|0x0100)
		binary.BigEndian.PutUint32(packet[4:], 0x2112a442)
		copy(packet[8:], key.id)
		return packet
	case "discord":
		packet := make([]byte, 74)
		binary.BigEndian.PutUint16(packet, 2)
		binary.BigEndian.PutUint16(packet[2:], 70)
		copy(packet[4:], key.id)
		return packet
	default:
		return make([]byte, n)
	}
}

func TestOpaqueFakeQUICAttribution(t *testing.T) {
	for _, scenario := range []string{"no fake", "opaque fake", "recognized ambiguous fake", "nonempty CID after opaque fake", "opaque fake before QUIC", "failed actual send"} {
		t.Run(scenario, func(t *testing.T) {
			a := adaptiveForTest(t)
			target := M.ParseSocksaddr("192.0.2.1:443")
			s := &udpLearning{adaptive: a, ctx: context.Background(), flows: map[string]*udpLearningEndpoint{}}
			defer s.close()
			opaque := []byte("custom fake without a correlatable request ID")
			if scenario == "opaque fake before QUIC" {
				// A fake belonging to another protocol must remain excluded when
				// a zero-CID QUIC request is sent later through this endpoint.
				if _, err := s.selectSentOptions([]byte("opaque application"), target.UDPAddr()); err != nil {
					t.Fatal(err)
				}
				s.fake(opaque, target.UDPAddr())
			}
			request := initialWithSourceForTest("")
			if _, err := s.selectOptions(request, target.UDPAddr()); err != nil {
				t.Fatal(err)
			}
			if scenario == "recognized ambiguous fake" {
				s.fake(initialWithSourceForTest("decoy"), target.UDPAddr())
			} else if scenario != "no fake" {
				s.fake(opaque, target.UDPAddr())
			}
			key, _ := udpRequestKey(request)
			// A fast response beats the actual send's completion. The first
			// recognized-fake case uses the fake CID; the others lack any CID.
			replyKey := key
			if scenario == "recognized ambiguous fake" {
				replyKey.id = "decoy"
			}
			for range 5 {
				s.receivePacket(replyForTest(replyKey, 60000), target.UDPAddr())
			}
			if len(a.Stats().Entries) != 0 {
				t.Fatal("reply became evidence before actual send completed")
			}
			s.sent(request, target.UDPAddr(), scenario != "failed actual send")
			s.expire(target.String())
			if len(a.Stats().Entries) != 0 {
				t.Errorf("ambiguous/unsent reply created evidence: %+v", a.Stats().Entries[destinationKeys(target, 0)[0]])
			}
			if scenario == "nonempty CID after opaque fake" {
				request = initialWithSourceForTest("real-client")
				if _, err := s.selectOptions(request, target.UDPAddr()); err != nil {
					t.Fatal(err)
				}
				key, _ = udpRequestKey(request)
				for range 5 {
					s.receivePacket(replyForTest(key, 60000), target.UDPAddr())
				}
				if len(a.Stats().Entries) != 0 {
					t.Error("earlier zero-CID send credited a later in-flight request")
				}
				s.sent(request, target.UDPAddr(), true)
				if entry := a.Stats().Entries[destinationKeys(target, 0)[0]]; entry == nil || entry.Strategies[a.catalogIDs[0]].Handshakes != 1 || entry.Strategies[a.catalogIDs[0]].Verified != 0 {
					t.Error("nonempty CID observation was lost or promoted to application proof")
				}
			}
			s.close()
			if a.Stats().Active != 0 || len(s.flows[target.String()].fakes) > 16 {
				t.Error("ambiguous replies escaped the state/probe bounds")
			}
		})
	}
}
