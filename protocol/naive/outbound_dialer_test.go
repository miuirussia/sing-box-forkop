//go:build with_naive

package naive

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type cronetTestDialer struct {
	N.Dialer
	group *interrupt.Group
}

func (d *cronetTestDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, network, destination.String())
	if err != nil || d.group == nil {
		return conn, err
	}
	// Nested groups must keep the inner group's retirement fence as well.
	return interrupt.NewGroup().NewConn(d.group.NewConn(conn, false), false), nil
}

func TestCronetDialerRetainsTrackedSockets(t *testing.T) {
	for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
		t.Run(network, func(t *testing.T) {
			var address M.Socksaddr
			if network == N.NetworkTCP {
				listener, err := net.Listen(network, "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				address = M.SocksaddrFromNet(listener.Addr())
			} else {
				listener, err := net.ListenPacket(network, "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				address = M.SocksaddrFromNet(listener.LocalAddr())
			}
			group := interrupt.NewGroup()
			dialer := &cronetDialer{&cronetTestDialer{group: group}}
			conn, err := dialer.DialContext(t.Context(), network, address)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			// These are Cronet's exact checks before duplicating the FD and
			// closing the original tracked connection in NaiveClient.Start.
			if _, ok := N.CastReader[*net.TCPConn](conn); ok {
				t.Fatal("Cronet can detach a tracked TCP socket from its interrupt group")
			}
			if _, ok := N.CastReader[*net.UDPConn](conn); ok {
				t.Fatal("Cronet can detach a tracked UDP socket from its interrupt group")
			}
			group.Interrupt(false)
			if n, err := conn.Write([]byte("stale")); n != 0 || !errors.Is(err, net.ErrClosed) {
				t.Fatalf("retired connection is usable: n=%d err=%v", n, err)
			}
			fresh, err := dialer.DialContext(t.Context(), network, address)
			if err != nil {
				t.Fatal(err)
			}
			defer fresh.Close()
			if _, err := fresh.Write([]byte("fresh")); err != nil {
				t.Fatalf("new path is unusable: %v", err)
			}
			// A plain direct connection should still use Cronet's native path.
			dialer.Dialer = &cronetTestDialer{}
			direct, err := dialer.DialContext(t.Context(), network, address)
			if err != nil {
				t.Fatal(err)
			}
			defer direct.Close()
			if network == N.NetworkTCP {
				if _, ok := N.CastReader[*net.TCPConn](direct); !ok {
					t.Fatal("direct TCP connection lost its native path")
				}
			} else if _, ok := N.CastReader[*net.UDPConn](direct); !ok {
				t.Fatal("direct UDP connection lost its native path")
			}
		})
	}
}

func TestCronetRelayPreservesHalfClose(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dialer := &cronetDialer{&cronetTestDialer{group: interrupt.NewGroup()}}
	conn, err := dialer.DialContext(t.Context(), N.NetworkTCP, M.SocksaddrFromNet(listener.Addr()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	peer, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	_ = peer.SetDeadline(time.Now().Add(3 * time.Second))
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	relay, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	// Exercise Cronet's actual relay copier. The reply is sent after upload EOF.
	done := make(chan error, 1)
	go func() { done <- bufio.CopyConn(t.Context(), conn, relay) }()
	defer func() { client.Close(); conn.Close(); <-done }()
	if _, err := io.WriteString(client, "upload"); err != nil {
		t.Fatal(err)
	}
	if err := client.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	upload, err := io.ReadAll(peer)
	if err != nil || string(upload) != "upload" {
		t.Fatalf("upload after EOF = %q, %v", upload, err)
	}
	if _, err := peer.Write(append([]byte("reply:"), upload...)); err != nil {
		t.Fatal(err)
	}
	peer.Close()
	reply, err := io.ReadAll(client)
	if err != nil || string(reply) != "reply:upload" {
		t.Fatalf("reply after upload EOF = %q, %v", reply, err)
	}
}
