//go:build integration

package desync

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	engine "github.com/sagernet/sing-box/common/desync"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
)

func TestUDPBufferedReplySurvivesPausedConsumer(t *testing.T) {
	for _, mode := range []string{"packet", "sing", "connected"} {
		for _, deadline := range []bool{false, true} {
			name := mode + "/paused"
			if deadline {
				name = mode + "/caller deadline"
			}
			t.Run(name, func(t *testing.T) {
				server, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer server.Close()
				target := M.SocksaddrFromNet(server.LocalAddr())
				a := multiplexAdaptive(t)
				a.options.Adaptive.Timeout = badoption.Duration(100 * time.Millisecond)
				h := &Outbound{options: a.options, udpAdaptive: a}
				var conn net.PacketConn
				if mode == "connected" {
					raw, e := net.Dial("udp4", target.String())
					if e != nil {
						t.Fatal(e)
					}
					stream, e := engine.NewUDPConnWithCallbacks(context.Background(), raw, a.options, h.udpCallbacks(context.Background(), target, target))
					if e != nil {
						raw.Close()
						t.Fatal(e)
					}
					conn = callerIOPacketAdapter{stream, target}
				} else {
					raw, e := net.ListenPacket("udp4", "127.0.0.1:0")
					if e != nil {
						t.Fatal(e)
					}
					conn, err = engine.NewPacketConnWithCallbacks(context.Background(), raw, a.options, h.udpCallbacks(context.Background(), target, target))
					if err != nil {
						raw.Close()
						t.Fatal(err)
					}
				}
				defer conn.Close()
				request := multiplexRequest("stun")
				key, _ := udpRequestKey(request)
				reply := replyForTest(key, 32)
				done := make(chan error, 1)
				go func() {
					b := make([]byte, 1024)
					n, peer, e := server.ReadFrom(b)
					if e == nil && !bytes.Equal(b[:n], request) {
						e = errors.New("original request changed")
					}
					if e == nil {
						if deadline {
							time.Sleep(50 * time.Millisecond)
						}
						_, e = server.WriteTo(reply, peer)
					}
					done <- e
				}()
				read := func() ([]byte, error) {
					if mode == "sing" {
						b := buf.NewPacket()
						defer b.Release()
						_, e := bufio.NewPacketConn(conn).ReadPacket(b)
						return append([]byte(nil), b.Bytes()...), e
					}
					b := make([]byte, 1024)
					n, _, e := conn.ReadFrom(b)
					return b[:n], e
				}
				if deadline {
					if err := conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
						t.Fatal(err)
					}
				}
				if mode == "sing" {
					b := buf.NewSize(len(request))
					_, _ = b.Write(request)
					err = bufio.NewPacketConn(conn).WritePacket(b, target)
				} else {
					_, err = conn.WriteTo(request, target.UDPAddr())
				}
				if err != nil {
					t.Fatal(err)
				}
				if deadline {
					if _, e := read(); !errors.Is(e, os.ErrDeadlineExceeded) {
						t.Fatalf("caller timeout lost: %v", e)
					}
				}
				select {
				case e := <-done:
					if e != nil {
						t.Fatal(e)
					}
				case <-time.After(time.Second):
					t.Fatal("server did not send response")
				}
				// The valid reply is in the socket; no caller Read is in progress.
				time.Sleep(250 * time.Millisecond)
				before := multiplexScore(a, target)
				if before.Failure != 0 || before.Verified != 0 || a.Stats().Active != 0 {
					t.Errorf("buffered reply penalized or leaked a permit: %+v", before)
				}
				if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
					t.Fatal(err)
				}
				if got, e := read(); e != nil || !bytes.Equal(got, reply) {
					t.Fatalf("buffered reply changed: %x %v", got, e)
				}
				if score := multiplexScore(a, target); score.Success != 1 || score.Failure != 0 {
					t.Fatalf("resumed read lost real STUN success: %+v", score)
				}
			})
		}
	}
}
