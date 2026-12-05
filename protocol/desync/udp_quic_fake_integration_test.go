//go:build integration && with_quic

package desync

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	quic "github.com/sagernet/quic-go"
	engine "github.com/sagernet/sing-box/common/desync"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
)

func TestOpaqueFakeStatelessResetDoesNotSupplyQUICEvidence(t *testing.T) {
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	certificate := fixture.TLS.Certificates[0]
	fixture.Close()
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	var resetKey quic.StatelessResetKey
	resetKey[0] = 1
	transport := &quic.Transport{Conn: server, StatelessResetKey: &resetKey}
	defer transport.Close()
	listener, err := transport.Listen(&tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h3"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	target := M.SocksaddrFromNet(server.LocalAddr())
	// An unknown short-header CID elicits a genuine stateless reset. There
	// is no public transaction ID by which learning can exclude that reply.
	fake := make([]byte, 64)
	fake[0] = 0x40
	copy(fake[1:], "unknown-cid")
	recipe := option.DesyncOptions{Profiles: []option.DesyncProfile{{Network: "udp", Stages: []option.DesyncStage{{Kind: "fake", Blob: "hex:" + hex.EncodeToString(fake)}}}}}
	a := adaptiveForTest(t)
	a.options.Adaptive.Timeout = badoption.Duration(time.Second)
	a.setCatalog([]option.DesyncOptions{recipe})
	h := &Outbound{options: a.options, udpAdaptive: a}
	conn, err := engine.NewPacketConnWithCallbacks(context.Background(), socket, recipe, h.udpCallbacks(context.Background(), target, target))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	// This header-shaped Initial has no valid ciphertext and is ignored by
	// the server. Its empty SCID must not claim the fake's stateless reset.
	if _, err := conn.WriteTo(initialWithSourceForTest(""), target.UDPAddr()); err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, 2048)
	n, _, err := conn.ReadFrom(packet)
	if err != nil {
		t.Fatal(err)
	}
	if n < 18 || packet[0]&0xc0 != 0x40 {
		t.Fatalf("expected a real short-header stateless reset, got %d bytes", n)
	}
	deadline := time.Now().Add(2 * time.Second)
	for a.Stats().Active != 0 {
		if time.Now().After(deadline) {
			t.Fatal("ambiguous flow leaked its probe")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if entry := a.Stats().Entries[destinationKeys(target, 0)[0]]; entry != nil {
		t.Fatalf("fake's %d-byte stateless reset supplied QUIC evidence: %+v", n, entry.Strategies[a.catalogIDs[0]])
	}
}
