package warpscout

import (
	"context"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

type relayTestDialer struct {
	lock  sync.Mutex
	peers []string
}

func (d *relayTestDialer) DialContext(ctx context.Context, network string, peer M.Socksaddr) (net.Conn, error) {
	d.lock.Lock()
	d.peers = append(d.peers, peer.String())
	d.lock.Unlock()
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, peer.String())
}
func (*relayTestDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	panic("unexpected packet listener")
}

func TestRelayPreservesSampleDestinationsAndJoinsOnClose(t *testing.T) {
	var endpoints []string
	for range 2 {
		server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		endpoints = append(endpoints, server.LocalAddr().String())
		done := make(chan struct{})
		go func() {
			defer close(done)
			var buffer [1024]byte
			for {
				n, peer, err := server.ReadFromUDPAddrPort(buffer[:])
				if err != nil {
					return
				}
				server.WriteToUDPAddrPort(buffer[:n], peer)
			}
		}()
		t.Cleanup(func() { server.Close(); <-done })
	}
	dialer := &relayTestDialer{}
	relay, err := NewRelay(t.Context(), dialer, endpoints)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(relay.Close)
	for _, address := range relay.Addresses() {
		client, err := net.Dial("udp4", address)
		if err != nil {
			t.Fatal(err)
		}
		client.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err = client.Write([]byte("scanner packet")); err != nil {
			t.Fatal(err)
		}
		var buffer [64]byte
		n, err := client.Read(buffer[:])
		client.Close()
		if err != nil || string(buffer[:n]) != "scanner packet" {
			t.Fatalf("relay: %q, %v", buffer[:n], err)
		}
	}
	relay.Close()
	dialer.lock.Lock()
	defer dialer.lock.Unlock()
	if !slices.Equal(dialer.peers, endpoints) {
		t.Fatalf("sample route changed: %v", dialer.peers)
	}
}

func TestRelayCancellationBeforeFirstPacket(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	relay, err := NewRelay(ctx, &relayTestDialer{}, []string{"192.0.2.1:2408"})
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	relay.Close()
}
