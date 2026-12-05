package desync

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"reflect"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	engine "github.com/sagernet/sing-box/common/desync"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
)

func TestUDPProtocolsExploreIndependently(t *testing.T) {
	for _, protocol := range []string{"stun", "discord"} {
		t.Run(protocol, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				target := M.ParseSocksaddr("192.0.2.1:443")
				request := make([]byte, 20)
				request[1] = 1
				binary.BigEndian.PutUint32(request[4:], 0x2112a442)
				if protocol == "discord" {
					request = make([]byte, 74)
					request[1], request[3] = 1, 70
				}
				store := &partitionStore{data: map[string][]byte{}}
				var catalog []option.DesyncOptions
				for i := 1; i <= 3; i++ {
					// Distinct, valid recipes that leave these small requests intact.
					catalog = append(catalog, option.DesyncOptions{Profiles: []option.DesyncProfile{{Network: "udp", Stages: []option.DesyncStage{{Kind: "udplen", Increment: i, Min: 65507}}}}})
				}
				tcp := adaptiveForTest(t)
				var h *Outbound
				tried := map[string]bool{}
				for round := 0; round < 3; round++ {
					a := adaptiveForTest(t)
					a.options.Adaptive.Timeout = badoption.Duration(time.Second)
					a.options.Adaptive.QUICFallback = true
					a.setCatalog(catalog)
					a.store = store
					if err := a.Load(); err != nil {
						t.Fatal(err)
					}
					h = &Outbound{ctx: context.Background(), options: a.options, adaptive: tcp, udpAdaptive: a}
					newFlow := func(payload []byte) (net.PacketConn, string) {
						id := ""
						ctx := WithAttemptObserver(context.Background(), func(selected string, _ option.DesyncOptions) { id = selected })
						key, _ := udpRequestKey(payload)
						peer := &feedbackPacketConn{
							write: func(b []byte, _ net.Addr) (int, error) { return len(b), nil },
							read:  func(b []byte) (int, net.Addr, error) { return copy(b, replyForTest(key, 32)), target.UDPAddr(), nil },
						}
						conn, err := engine.NewPacketConnWithCallbacks(ctx, peer, a.options, h.udpCallbacks(ctx, target, target))
						if err != nil {
							t.Fatal(err)
						}
						if _, err = conn.WriteTo(payload, target.UDPAddr()); err != nil {
							t.Fatal(err)
						}
						blockUDPRead(t, peer, func() ([]byte, error) {
							b := make([]byte, 128)
							n, _, err := conn.ReadFrom(b)
							return b[:n], err
						})
						return conn, id
					}
					quic, id := newFlow(initialForLearning())
					tried[id] = true
					time.Sleep(500 * time.Millisecond)
					other, _ := newFlow(request)
					time.Sleep(600 * time.Millisecond)
					// QUIC timed out; the later unrelated request still has time to reply.
					if _, _, err := other.ReadFrom(make([]byte, 128)); err != nil {
						t.Fatal(err)
					}
					quic.Close()
					other.Close()
					if err := a.Close(); err != nil {
						t.Fatal(err)
					}
				}
				if len(tried) != 3 {
					t.Errorf("unrelated %s replies stalled QUIC exploration: tried %d/3", protocol, len(tried))
				}
				// Reload the final scores before checking control and route behavior.
				a := adaptiveForTest(t)
				a.setCatalog(catalog)
				a.store = store
				if err := a.Load(); err != nil {
					t.Fatal(err)
				}
				h.udpAdaptive = a
				metadata := &adapter.InboundContext{Network: "udp", Destination: target}
				if !h.RejectFlow(metadata, initialForLearning()) {
					t.Error("persisted QUIC failures did not enable TUN fallback")
				}
				state := &udpLearning{adaptive: a, ctx: context.Background(), flows: map[string]*udpLearningEndpoint{}, fallback: true}
				defer state.close()
				if _, err := state.selectOptions(initialForLearning(), target.UDPAddr()); !errors.Is(err, syscall.ECONNREFUSED) {
					t.Errorf("QUIC fallback returned %v", err)
				}
				if h.RejectFlow(metadata, request) {
					t.Error("QUIC fallback rejected a different UDP protocol")
				}
				control := ControlRequest{Host: target.String(), Network: "udp", Strategy: a.catalogIDs[0]}
				if err := h.ControlDesync("pin", control); err != nil {
					t.Fatal(err)
				}
				if h.RejectFlow(metadata, initialForLearning()) {
					t.Error("QUIC fallback overrode pin")
				}
				if err := h.ControlDesync("unpin", control); err != nil {
					t.Fatal(err)
				}
				if !h.RejectFlow(metadata, initialForLearning()) {
					t.Error("unpin lost QUIC health")
				}
				before := a.Stats().Entries
				h.InterfaceUpdated(context.Background())
				if h.RejectFlow(metadata, initialForLearning()) || !reflect.DeepEqual(before, a.Stats().Entries) {
					t.Error("route change reused or modified prior-route UDP evidence")
				}
				if len(tcp.Stats().Entries) != 0 {
					t.Error("UDP learning changed TCP scores")
				}
			})
		})
	}
}
