//go:build integration

package desync

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	engine "github.com/sagernet/sing-box/common/desync"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

func TestUDPFakeReplyDoesNotVerifyApplication(t *testing.T) {
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	server.SetDeadline(time.Now().Add(2 * time.Second))
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	destination := M.SocksaddrFromNet(server.LocalAddr())
	recipe := option.DesyncOptions{Profiles: []option.DesyncProfile{{Network: "udp", Payload: []string{"stun"}, Stages: []option.DesyncStage{{Kind: "fake", Blob: "stun"}}}}}
	a := adaptiveForTest(t)
	a.setCatalog([]option.DesyncOptions{recipe})
	h := &Outbound{options: a.options, udpAdaptive: a}
	wrapped, err := engine.NewPacketConnWithCallbacks(context.Background(), socket, recipe, h.udpCallbacks(context.Background(), destination, destination))
	if err != nil {
		t.Fatal(err)
	}
	defer wrapped.Close()
	wrapped.SetDeadline(time.Now().Add(2 * time.Second))
	request := make([]byte, 20)
	request[1] = 1
	binary.BigEndian.PutUint32(request[4:], 0x2112a442)
	copy(request[8:], "real-request")
	if _, err = wrapped.WriteTo(request, server.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	var realPeer net.Addr
	for range 2 {
		packet := make([]byte, 2048)
		n, peer, err := server.ReadFrom(packet)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(packet[:n], request) {
			realPeer = peer
			continue
		}
		reply := append([]byte(nil), packet[:20]...)
		reply[0], reply[1], reply[2], reply[3] = 1, 1, 0, 0
		if _, err = server.WriteTo(reply, peer); err != nil {
			t.Fatal(err)
		}
	}
	if realPeer == nil {
		t.Fatal("original datagram not transmitted")
	}
	packet := make([]byte, 2048)
	if _, _, err = wrapped.ReadFrom(packet); err != nil {
		t.Fatal(err)
	}
	key := destinationKeys(destination, 0)[0]
	if entry := a.Stats().Entries[key]; entry != nil && entry.Strategies[a.catalogIDs[0]].Verified != 0 {
		t.Fatal("fake transaction verified the application exchange")
	}
	reply := append([]byte(nil), request...)
	reply[0] = 1
	if _, err = server.WriteTo(reply, realPeer); err != nil {
		t.Fatal(err)
	}
	if _, _, err = wrapped.ReadFrom(packet); err != nil {
		t.Fatal(err)
	}
	entry := a.Stats().Entries[key]
	if entry == nil || entry.Strategies[a.catalogIDs[0]].Verified != 1 {
		t.Fatal("matching application reply did not verify")
	}
}

func TestSTUNPaddingRejectionRemainsUnverified(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			address := "127.0.0.1:0"
			if network == "udp6" {
				address = "[::1]:0"
			}
			server, err := net.ListenPacket(network, address)
			if err != nil {
				t.Skip(err)
			}
			defer server.Close()
			_ = server.SetDeadline(time.Now().Add(2 * time.Second))
			socket, err := net.ListenPacket(network, address)
			if err != nil {
				t.Fatal(err)
			}
			recipe, err := option.NormalizeDesyncOptions(option.DesyncOptions{Preset: "stun-padding"})
			if err != nil {
				t.Fatal(err)
			}
			a := adaptiveForTest(t)
			a.setCatalog([]option.DesyncOptions{recipe})
			a.store = new(memoryStore)
			h := &Outbound{options: a.options, udpAdaptive: a}
			destination := M.SocksaddrFromNet(server.LocalAddr())
			wrapped, err := engine.NewPacketConnWithCallbacks(
				context.Background(), socket, recipe,
				h.udpCallbacks(context.Background(), destination, destination),
			)
			if err != nil {
				socket.Close()
				t.Fatal(err)
			}
			defer wrapped.Close()
			_ = wrapped.SetDeadline(time.Now().Add(2 * time.Second))
			request := append([]byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42}, []byte("real-request")...)
			if n, err := wrapped.WriteTo(request, server.LocalAddr()); err != nil || n != len(request) {
				t.Fatalf("STUN send failed: %d %v", n, err)
			}
			packet := make([]byte, 128)
			n, peer, err := server.ReadFrom(packet)
			if err != nil {
				t.Fatal(err)
			}
			if n != 56 || binary.BigEndian.Uint16(packet[20:]) != 0x0026 {
				t.Fatalf("missing on-wire PADDING: %x", packet[:n])
			}
			// 420 Unknown Attribute, naming PADDING in UNKNOWN-ATTRIBUTES.
			reply := append(append([]byte(nil), request...), 0, 9, 0, 4, 0, 0, 4, 20, 0, 10, 0, 2, 0, 0x26, 0, 0)
			binary.BigEndian.PutUint16(reply, 0x0111)
			binary.BigEndian.PutUint16(reply[2:], 16)
			if _, err := server.WriteTo(reply, peer); err != nil {
				t.Fatal(err)
			}
			n, _, err = wrapped.ReadFrom(packet)
			if err != nil || !bytes.Equal(packet[:n], reply) {
				t.Fatalf("STUN rejection was not forwarded intact: %x %v", packet[:n], err)
			}
			if err := a.Flush(); err != nil {
				t.Fatal(err)
			}
			loaded := adaptiveForTest(t)
			loaded.setCatalog([]option.DesyncOptions{recipe})
			loaded.store = a.store
			if err := loaded.Load(); err != nil {
				t.Fatal(err)
			}
			key := destinationKeys(destination, 0)[0]
			for _, state := range []*Adaptive{a, loaded} {
				score := state.Stats().Entries[key].Strategies[a.catalogIDs[0]]
				if score.Success != 0 || score.Verified != 0 || score.Failure != 0 || score.Handshakes != 1 || state.Stats().Active != 0 {
					t.Fatalf("PADDING rejection changed verification or leaked a probe: %+v", score)
				}
				if score.Diagnostics == nil || score.Diagnostics.Phase != "udp" || score.Diagnostics.Outcome != "observed" {
					t.Fatalf("incorrect STUN rejection diagnostics: %+v", score.Diagnostics)
				}
			}
		})
	}
}
