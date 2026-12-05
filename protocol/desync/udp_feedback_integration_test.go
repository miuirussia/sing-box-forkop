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
