package desync

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	engine "github.com/sagernet/sing-box/common/desync"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
)

func multiplexRequest(protocol string) []byte {
	switch protocol {
	case "quic":
		return initialWithSourceForTest("client00")
	case "stun":
		b := make([]byte, 20)
		b[1] = 1
		binary.BigEndian.PutUint32(b[4:], 0x2112a442)
		copy(b[8:], "application1")
		return b
	case "discord":
		b := make([]byte, 74)
		b[1], b[3] = 1, 70
		copy(b[4:], "SSRC")
		return b
	default:
		return []byte("opaque keepalive")
	}
}

type multiplexPacketFixture struct {
	conn   net.PacketConn
	peer   *feedbackPacketConn
	target M.Socksaddr
	reply  []byte
	chosen string
}

func multiplexPacketConn(t *testing.T, a *Adaptive) *multiplexPacketFixture {
	return multiplexPacketConnAt(t, a, M.ParseSocksaddr("192.0.2.1:443"))
}

func multiplexPacketConnAt(t *testing.T, a *Adaptive, target M.Socksaddr) *multiplexPacketFixture {
	t.Helper()
	f := &multiplexPacketFixture{target: target}
	f.peer = &feedbackPacketConn{
		write: func(b []byte, _ net.Addr) (int, error) { return len(b), nil },
		read:  func(b []byte) (int, net.Addr, error) { return copy(b, f.reply), f.target.UDPAddr(), nil },
	}
	h := &Outbound{options: a.options, udpAdaptive: a}
	callbacks := h.udpCallbacks(context.Background(), f.target, f.target)
	selectOptions := callbacks.Select
	callbacks.Select = func(payload []byte, addr net.Addr) (option.DesyncOptions, error) {
		opts, err := selectOptions(payload, addr)
		f.chosen = strategyID(opts)
		return opts, err
	}
	var err error
	f.conn, err = engine.NewPacketConnWithCallbacks(context.Background(), f.peer, a.options,
		callbacks)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.conn.Close() })
	// Model the continuously waiting receiver used by a UDP forwarding loop.
	blockUDPRead(t, f.peer, func() ([]byte, error) {
		b := make([]byte, 65535)
		n, _, err := f.conn.ReadFrom(b)
		return b[:n], err
	})
	return f
}

func (f *multiplexPacketFixture) send(t *testing.T, payload []byte) {
	t.Helper()
	if n, err := f.conn.WriteTo(payload, f.target.UDPAddr()); err != nil || n != len(payload) {
		t.Fatalf("send: %d bytes, %v", n, err)
	}
}

func (f *multiplexPacketFixture) receive(t *testing.T, payload []byte) {
	t.Helper()
	f.reply = payload
	if n, _, err := f.conn.ReadFrom(make([]byte, 65535)); err != nil || n != len(payload) {
		t.Fatalf("receive: %d bytes, %v", n, err)
	}
}

func multiplexAdaptive(t *testing.T) *Adaptive {
	t.Helper()
	a := adaptiveForTest(t)
	a.options.Adaptive.Timeout = badoption.Duration(time.Second)
	a.options.Adaptive.MaxConcurrent = 3
	a.setCatalog([]option.DesyncOptions{{Profiles: []option.DesyncProfile{}}})
	return a
}

func multiplexScore(a *Adaptive, target M.Socksaddr) Score {
	entry := a.Stats().Entries[destinationKeys(target, 0)[0]]
	if entry == nil {
		return Score{}
	}
	return entry.Strategies[a.catalogIDs[0]]
}

func TestUDPMultiplexRecognizedAfterOtherTraffic(t *testing.T) {
	for _, first := range []string{"unknown", "stun", "discord"} {
		for _, next := range []string{"quic", "stun", "discord"} {
			if first == next {
				continue
			}
			t.Run(first+"/"+next, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					a := multiplexAdaptive(t)
					f := multiplexPacketConn(t, a)
					initial := multiplexRequest(first)
					f.send(t, initial)
					if key, ok := udpRequestKey(initial); ok {
						f.receive(t, replyForTest(key, 32))
					}
					f.send(t, multiplexRequest(next))
					time.Sleep(1100 * time.Millisecond)
					score := multiplexScore(a, f.target)
					if score.forProtocol(next).Failure != 1 || (next == "quic" && score.QUICLastFailure.IsZero()) {
						t.Fatalf("later %s request supplied no timeout evidence: %+v", next, score)
					}
					if first != "unknown" && score.forProtocol(first).Success != 1 {
						t.Fatal("later protocol overwrote an established successful flow")
					}
					if a.Stats().Active != 0 {
						t.Fatal("multiplexed timeout leaked a probe")
					}
				})
			})
		}
	}
}

func TestUDPMultiplexFastReplyRequiresSend(t *testing.T) {
	for _, outcome := range []string{"success", "error", "short", "success after failed empty CID"} {
		t.Run(outcome, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := multiplexAdaptive(t)
				f := multiplexPacketConn(t, a)
				stun := multiplexRequest("stun")
				f.send(t, stun)
				key, _ := udpRequestKey(stun)
				f.receive(t, replyForTest(key, 32))
				quic := multiplexRequest("quic")
				key, _ = udpRequestKey(quic)
				if outcome == "success after failed empty CID" {
					f.peer.write = func([]byte, net.Addr) (int, error) { return 0, syscall.ENETUNREACH }
					_, _ = f.conn.WriteTo(initialWithSourceForTest(""), f.target.UDPAddr())
				}
				f.peer.write = func(b []byte, _ net.Addr) (int, error) {
					for range 5 {
						f.receive(t, replyForTest(key, 60000))
					}
					if multiplexScore(a, f.target).forProtocol("quic").Success != 0 {
						t.Error("fast reply verified before actual send completed")
					}
					switch outcome {
					case "error":
						return 0, syscall.ENETUNREACH
					case "short":
						return len(b) - 1, nil
					default:
						return len(b), nil
					}
				}
				_, _ = f.conn.WriteTo(quic, f.target.UDPAddr())
				time.Sleep(1100 * time.Millisecond)
				score := multiplexScore(a, f.target)
				want := uint64(0)
				if outcome == "success" || outcome == "success after failed empty CID" {
					want = 1
				}
				if score.Handshakes != want || score.forProtocol("quic").Success != 0 || !score.QUICLastSuccess.IsZero() || score.forProtocol("quic").Failure != 0 || score.forProtocol("stun").Success != 1 || a.Stats().Active != 0 {
					t.Fatalf("multiplexed fast-send attribution: %+v", score)
				}
			})
		})
	}
}

func TestUDPMultiplexCrossProtocolFakes(t *testing.T) {
	for _, real := range []string{"quic", "stun"} {
		t.Run(real, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				other := "stun"
				payload := "quic_initial"
				if real == "stun" {
					other, payload = "quic", "stun"
				}
				fake := multiplexRequest(other)
				a := multiplexAdaptive(t)
				a.setCatalog([]option.DesyncOptions{{Profiles: []option.DesyncProfile{{Network: "udp", Payload: []string{payload}, OutRange: "1:8", Stages: []option.DesyncStage{{Kind: "fake", Blob: "hex:" + hex.EncodeToString(fake)}}}}}})
				f := multiplexPacketConn(t, a)
				f.send(t, fake) // The other protocol's real, still-unanswered request.
				fakeKey, _ := udpRequestKey(fake)
				f.peer.write = func(b []byte, _ net.Addr) (int, error) {
					if bytes.Equal(b, fake) {
						f.receive(t, replyForTest(fakeKey, 32)) // Before the fake send returns.
					}
					return len(b), nil
				}
				request := multiplexRequest(real)
				f.send(t, request)
				key, _ := udpRequestKey(request)
				for range 5 {
					f.receive(t, replyForTest(key, 60000))
				}
				time.Sleep(1100 * time.Millisecond)
				score := multiplexScore(a, f.target)
				wantSuccess := uint64(1)
				if real == "quic" {
					wantSuccess = 0
				}
				if score.forProtocol(real).Success != wantSuccess || (real == "quic" && score.Handshakes != 1) || score.forProtocol(real).Failure != 0 || score.forProtocol(other).Success != 0 || score.forProtocol(other).Failure != 0 || a.Stats().Active != 0 {
					t.Fatalf("fake of %s poisoned actual %s: %+v", other, real, score)
				}
			})
		})
	}
}

func TestUDPMultiplexLateQUICReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := multiplexAdaptive(t)
		f := multiplexPacketConn(t, a)
		for _, protocol := range []string{"stun", "quic", "discord"} {
			f.send(t, multiplexRequest(protocol))
		}
		if a.Stats().Active != 3 {
			t.Fatalf("independent active protocol probes=%d, want 3", a.Stats().Active)
		}
		for _, protocol := range []string{"discord", "stun", "quic"} {
			key, _ := udpRequestKey(multiplexRequest(protocol))
			f.receive(t, replyForTest(key, 1024))
		}
		time.Sleep(1100 * time.Millisecond)
		if score := multiplexScore(a, f.target); score.forProtocol("quic").Failure != 0 || score.forProtocol("quic").Success != 0 || a.Stats().Active != 0 {
			t.Fatalf("short QUIC response was not neutral: %+v", score)
		}
		key, _ := udpRequestKey(multiplexRequest("quic"))
		for range 5 {
			f.receive(t, replyForTest(key, 60000))
		}
		score := multiplexScore(a, f.target)
		for _, protocol := range []string{"quic", "stun", "discord"} {
			want := uint64(1)
			if protocol == "quic" {
				want = 0
			}
			if score.forProtocol(protocol).Success != want || (protocol == "quic" && score.Handshakes != 1) {
				t.Fatalf("late/reordered %s response lost: %+v", protocol, score)
			}
		}
	})
}

func TestUDPMultiplexAmbiguousQUICCIDs(t *testing.T) {
	for _, source := range []string{"", "client"} {
		t.Run(fmt.Sprintf("fake CID=%q", source), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := multiplexAdaptive(t)
				fake := initialWithSourceForTest(source)
				a.setCatalog([]option.DesyncOptions{{Profiles: []option.DesyncProfile{{Network: "udp", Payload: []string{"stun"}, OutRange: "1:8", Stages: []option.DesyncStage{{Kind: "fake", Blob: "hex:" + hex.EncodeToString(fake)}}}}}})
				f := multiplexPacketConn(t, a)
				quic := multiplexRequest("quic")
				f.send(t, quic)
				f.send(t, multiplexRequest("stun"))
				key, _ := udpRequestKey(quic)
				for range 5 {
					f.receive(t, replyForTest(key, 60000))
				}
				time.Sleep(1100 * time.Millisecond)
				p := multiplexScore(a, f.target).forProtocol("quic")
				if p.Success != 0 || p.Failure != 0 || a.Stats().Active != 0 {
					t.Fatalf("ambiguous short-header CID changed QUIC health: %+v", p)
				}
			})
		})
	}
}

func TestUDPMultiplexFakeAfterReportedFlow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := multiplexAdaptive(t)
		quic := multiplexRequest("quic")
		// Only the second STUN send emits the QUIC decoy, after STUN has
		// already verified. A later real QUIC request reuses that decoy's CID.
		a.setCatalog([]option.DesyncOptions{{Profiles: []option.DesyncProfile{{Network: "udp", Payload: []string{"stun"}, OutRange: "2:2", Stages: []option.DesyncStage{{Kind: "fake", Blob: "hex:" + hex.EncodeToString(quic)}}}}}})
		f := multiplexPacketConn(t, a)
		stun := multiplexRequest("stun")
		f.send(t, stun)
		key, _ := udpRequestKey(stun)
		f.receive(t, replyForTest(key, 32))
		f.send(t, stun)
		f.send(t, quic)
		key, _ = udpRequestKey(quic)
		for range 5 {
			f.receive(t, replyForTest(key, 60000))
		}
		time.Sleep(1100 * time.Millisecond)
		score := multiplexScore(a, f.target)
		if score.forProtocol("quic").Success != 0 || score.forProtocol("quic").Failure != 0 || score.forProtocol("stun").Success != 1 || a.Stats().Active != 0 {
			t.Fatalf("reported flow's fake was attributed to a later protocol: %+v", score)
		}
	})
}

func TestUDPMultiplexKeepsEstablishedQUICRecipe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := multiplexAdaptive(t)
		catalog := []option.DesyncOptions{{Profiles: []option.DesyncProfile{}}}
		catalog = append(catalog, option.DesyncOptions{Profiles: []option.DesyncProfile{{Network: "udp", Stages: []option.DesyncStage{{Kind: "udplen", Increment: 1, Min: 65507}}}}})
		a.setCatalog(catalog)
		f := multiplexPacketConn(t, a)
		keys := destinationKeys(f.target, 0)
		a.recordUDP(keys, a.catalogIDs[1], "prior QUIC verification", outcomeVerified, 0, "quic")
		f.send(t, multiplexRequest("stun"))
		f.send(t, multiplexRequest("quic"))
		if f.chosen != a.catalogIDs[1] {
			t.Fatal("new QUIC protocol did not use independent ranking")
		}
		time.Sleep(time.Millisecond)
		a.recordUDP(keys, a.catalogIDs[0], "new preferred recipe", outcomeVerified, 0, "quic")
		// A Handshake packet has the same invariant CID header as Initial,
		// without Initial's token-length field. It is not a new request.
		initial := multiplexRequest("quic")
		handshake := append(append([]byte(nil), initial[:23]...), initial[24:]...)
		handshake[0] = 0xe0
		for _, payload := range [][]byte{
			replyForTest(udpReplyKey{kind: "quic", id: "server00"}, 100),
			handshake,
			multiplexRequest("quic"),
		} {
			f.send(t, payload)
			if f.chosen != a.catalogIDs[1] {
				t.Fatal("established QUIC recipe changed after ranking changed")
			}
		}
		if a.Stats().Active != 2 {
			t.Fatal("short QUIC header created an extra probe")
		}
		f.conn.Close()
		if a.Stats().Active != 0 {
			t.Fatal("closing a multiplexed connection leaked permits")
		}
	})
}

func TestUDPMultiplexEndpointAndFakeBounds(t *testing.T) {
	a := multiplexAdaptive(t)
	s := &udpLearning{adaptive: a, ctx: context.Background(), flows: map[string]*udpLearningEndpoint{}}
	defer s.close()
	s.beginRead() // A continuously waiting caller permits timeout probes.
	for i := 0; i < 1024; i++ {
		target := M.ParseSocksaddrHostPort("192.0.2.1", uint16(i+1))
		for _, protocol := range []string{"unknown", "quic", "stun", "discord"} {
			if _, err := s.selectOptions(multiplexRequest(protocol), target.UDPAddr()); err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(s.flows) != 1024 {
		t.Fatalf("endpoint count=%d, want 1024", len(s.flows))
	}
	if _, err := s.selectOptions(multiplexRequest("quic"), M.ParseSocksaddr("198.51.100.1:443").UDPAddr()); err == nil {
		t.Fatal("endpoint limit was exceeded")
	}
	target := M.ParseSocksaddr("192.0.2.1:443")
	for _, protocol := range []string{"quic", "stun", "discord"} {
		s.sent(multiplexRequest(protocol), target.UDPAddr(), true)
	}
	if a.Stats().Active != 3 {
		t.Fatal("endpoint limit blocked existing protocol probes")
	}
	for i := 0; i < 17; i++ {
		fake := multiplexRequest("stun")
		fake[8] = byte(i)
		s.fake(fake, target.UDPAddr())
	}
	endpoint := s.flows[target.String()]
	if len(endpoint.fakes) != 16 || !endpoint.unverifiable[udpProtocolIndex("stun")] || a.Stats().Active != 2 {
		t.Fatal("fake exclusion overflow exceeded its bound or stopped unrelated protocols")
	}
	s.close()
	s.expire(target.String())
	if len(a.Stats().Entries) != 0 || a.Stats().Active != 0 {
		t.Fatal("bounded ambiguous endpoint supplied learning evidence")
	}
}

func TestUDPMultiplexGlobalProbeBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := multiplexAdaptive(t)
		var fixtures []*multiplexPacketFixture
		for i := 0; i < 20; i++ {
			f := multiplexPacketConnAt(t, a, M.ParseSocksaddrHostPort("192.0.2.1", uint16(443+i)))
			fixtures = append(fixtures, f)
			for _, protocol := range []string{"quic", "stun", "discord"} {
				f.send(t, multiplexRequest(protocol))
			}
		}
		if a.Stats().Active != 16*a.options.Adaptive.MaxConcurrent {
			t.Fatalf("global multiplexed probe budget=%d", a.Stats().Active)
		}
		for _, f := range fixtures {
			f.conn.Close()
		}
		if a.Stats().Active != 0 {
			t.Fatal("multiplexed closes leaked global probe permits")
		}
	})
}

func TestUDPMultiplexFailedSendDiscardsAmbiguity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := multiplexAdaptive(t)
		fake := initialWithSourceForTest("client00")
		a.setCatalog([]option.DesyncOptions{{Profiles: []option.DesyncProfile{{Network: "udp", Payload: []string{"quic_initial"}, OutRange: "2:2", Stages: []option.DesyncStage{{Kind: "fake", Blob: "hex:" + hex.EncodeToString(fake)}}}}}})
		f := multiplexPacketConn(t, a)
		f.send(t, multiplexRequest("stun"))
		key, _ := udpRequestKey(multiplexRequest("stun"))
		f.receive(t, replyForTest(key, 32))
		f.peer.write = func(b []byte, _ net.Addr) (int, error) {
			if bytes.Equal(b, fake) {
				key, _ := udpRequestKey(fake)
				f.receive(t, replyForTest(key, 32))
				return len(b), nil
			}
			return 0, syscall.ENETUNREACH
		}
		quic := initialWithSourceForTest("client")
		if _, err := f.conn.WriteTo(quic, f.target.UDPAddr()); err == nil {
			t.Fatal("expected actual QUIC send failure")
		}
		// The next successfully sent attempt has no ambiguous or real reply.
		f.peer.write = func(b []byte, _ net.Addr) (int, error) { return len(b), nil }
		f.send(t, quic)
		time.Sleep(1100 * time.Millisecond)
		if score := multiplexScore(a, f.target); score.forProtocol("quic").Failure != 1 || a.Stats().Active != 0 {
			t.Fatalf("failed send's ambiguous reply hid the next real timeout: %+v", score)
		}
	})
}

func TestUDPMultiplexProtocolTimers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := multiplexAdaptive(t)
		f := multiplexPacketConn(t, a)
		f.send(t, multiplexRequest("quic"))
		time.Sleep(500 * time.Millisecond)
		f.send(t, multiplexRequest("stun"))
		time.Sleep(600 * time.Millisecond)
		score := multiplexScore(a, f.target)
		if score.forProtocol("quic").Failure != 1 || score.forProtocol("stun").Failure != 0 || a.Stats().Active != 1 {
			t.Fatalf("QUIC timer expired a later STUN probe: %+v", score)
		}
		key, _ := udpRequestKey(multiplexRequest("stun"))
		f.receive(t, replyForTest(key, 32))
		f.send(t, multiplexRequest("discord"))
		time.Sleep(1100 * time.Millisecond)
		score = multiplexScore(a, f.target)
		if score.forProtocol("stun").Success != 1 || score.forProtocol("quic").Failure != 1 || score.forProtocol("discord").Failure != 1 || a.Stats().Active != 0 {
			t.Fatalf("protocol timers/replies were combined: %+v", score)
		}
	})
}

func TestUDPMultiplexConcurrentFastReplies(t *testing.T) {
	a := multiplexAdaptive(t)
	f := multiplexPacketConn(t, a)
	responses := make(chan []byte)
	readDone := make(chan struct{})
	ack := make(chan struct{})
	f.peer.read = func(b []byte) (int, net.Addr, error) {
		return copy(b, <-responses), f.target.UDPAddr(), nil
	}
	go func() {
		defer close(readDone)
		buffer := make([]byte, 65535)
		for range 7 {
			if _, _, err := f.conn.ReadFrom(buffer); err != nil {
				t.Errorf("concurrent read: %v", err)
			}
			ack <- struct{}{}
		}
	}()
	f.peer.write = func(b []byte, _ net.Addr) (int, error) {
		key, _ := udpRequestKey(b)
		packets := 1
		if key.kind == "quic" {
			packets = 5
		}
		for range packets {
			responses <- replyForTest(key, 60000)
			<-ack // The receive callback completes before this send returns.
		}
		if multiplexScore(a, f.target).forProtocol(key.kind).Success != 0 {
			t.Error("concurrent reply promoted a send whose result was unknown")
		}
		return len(b), nil
	}
	for _, protocol := range []string{"stun", "quic", "discord"} {
		f.send(t, multiplexRequest(protocol))
	}
	select {
	case <-readDone:
	case <-time.After(time.Second):
		t.Fatal("concurrent multiplex reader did not finish")
	}
	score := multiplexScore(a, f.target)
	for _, protocol := range []string{"stun", "quic", "discord"} {
		want := uint64(1)
		if protocol == "quic" {
			want = 0
		}
		if p := score.forProtocol(protocol); p.Success != want || p.Failure != 0 || (protocol == "quic" && score.Handshakes != 1) {
			t.Fatalf("concurrent %s result lost: %+v", protocol, p)
		}
	}
	if a.Stats().Active != 0 {
		t.Fatal("concurrent replies leaked probes")
	}
}
