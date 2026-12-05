package desync

import (
	"context"
	"encoding/binary"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
)

func TestPassiveQUICCannotEstablishApplicationHealth(t *testing.T) {
	for _, kind := range []string{"Initial", "Handshake", "invalid short ciphertext"} {
		t.Run(kind, func(t *testing.T) {
			a := adaptiveForTest(t)
			a.setCatalog(udpCatalog(a.options))
			target := M.ParseSocksaddr("192.0.2.1:443")
			keys := destinationKeys(target, 0)
			s := &udpLearning{adaptive: a, ctx: context.Background(), flows: map[string]*udpLearningEndpoint{}}
			defer s.close()
			request := initialWithSourceForTest("client00")
			candidate, err := s.selectSentOptions(request, target.UDPAddr())
			if err != nil {
				t.Fatal(err)
			}
			for _, id := range a.catalogIDs {
				for range 2 {
					a.recordUDP(keys, id, "QUIC timeout", outcomeFailure, 0, "quic")
				}
			}
			if !a.quicDead(keys) {
				t.Fatal("fixture did not establish fallback")
			}
			packet := replyForTest(udpReplyKey{kind: "quic", id: "client00"}, 1200)
			if kind != "invalid short ciphertext" {
				packet[0] = 0xc0
				if kind == "Handshake" {
					packet[0] = 0xe0
				}
				binary.BigEndian.PutUint32(packet[1:], 1)
				packet[5] = 8
				copy(packet[6:], "client00")
				packet[14] = 8
				copy(packet[15:], "server00")
			}
			for range 220 {
				s.receivePacket(packet, target.UDPAddr())
			}
			s.expire(target.String())
			score := a.Stats().Entries[keys[0]].Strategies[strategyID(candidate)]
			if score.Verified != 0 || score.Success != 0 || !score.QUICLastSuccess.IsZero() || score.BannedUntil.IsZero() || !a.quicDead(keys) {
				t.Fatalf("public CID/bytes changed authenticated application health: %+v", score)
			}
			if score.Failure != 2 || score.Handshakes > 1 || a.Stats().Active != 0 {
				t.Fatalf("passive observation added failures or leaked a probe: %+v", score)
			}
		})
	}
}
