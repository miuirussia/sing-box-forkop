//go:build integration

package desync

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	engine "github.com/sagernet/sing-box/common/desync"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

type transmissionSocket struct {
	net.Conn
	writes    atomic.Int64
	failAfter int
}

func (c *transmissionSocket) Write(p []byte) (int, error) {
	c.writes.Add(1)
	if c.failAfter > 0 {
		n, err := c.Conn.Write(p[:min(len(p), c.failAfter)])
		if err == nil {
			err = syscall.ECONNRESET
		}
		return n, err
	}
	return c.Conn.Write(p)
}

func transmissionTCPPair(t *testing.T) (*transmissionSocket, *net.TCPConn) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	socket, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	peer, err := listener.Accept()
	if err != nil {
		socket.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close(); peer.Close() })
	if err := socket.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := peer.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return &transmissionSocket{Conn: socket}, peer.(*net.TCPConn)
}

func transmissionFlight(name string) (prefix, suffix []byte) {
	if name == "HTTP headers" {
		return []byte("GET / HTTP/1.1\r\nHost:"), []byte(" example.org\r\n\r\n")
	}
	hello := helloForTest()
	extension := append([]byte{0, 21, 8, 0}, make([]byte, 2048)...)
	binary.BigEndian.PutUint16(hello[len(hello)-2:], uint16(len(extension)))
	hello = append(hello, extension...)
	binary.BigEndian.PutUint16(hello[3:5], uint16(len(hello)-5))
	hello[6], hello[7], hello[8] = byte((len(hello)-9)>>16), byte((len(hello)-9)>>8), byte(len(hello)-9)
	return hello[:len(hello)-128], hello[len(hello)-128:]
}

func transmissionAdaptiveConn(t *testing.T, a *Adaptive, socket net.Conn) *adaptiveConn {
	t.Helper()
	conn, err := a.DialContext(context.Background(), M.ParseSocksaddr("example.org:443"), 0,
		func(_ context.Context, lifetime context.Context, _ M.Socksaddr, options option.DesyncOptions) (net.Conn, error) {
			return engine.NewConn(lifetime, socket, options)
		})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn.(*adaptiveConn)
}

func TestBufferedUnsentTCPDoesNotLearnFailure(t *testing.T) {
	for _, name := range []string{"HTTP headers", "ClientHello over max_buffer"} {
		t.Run(name, func(t *testing.T) {
			a := adaptiveForTest(t)
			a.options.Adaptive.MaxBuffer = 512
			a.setCatalog(a.catalog[:1])
			defer a.Close()
			var relearns atomic.Int64
			a.onFailure = func([]string) { relearns.Add(1) }
			prefix, suffix := transmissionFlight(name)
			if name != "HTTP headers" && (!ReplayableClientHello(append(bytes.Clone(prefix), suffix...)) || len(prefix) <= a.options.Adaptive.MaxBuffer) {
				t.Fatal("fixture must be a valid, incomplete ClientHello over max_buffer")
			}
			for range 2 {
				socket, peer := transmissionTCPPair(t)
				conn := transmissionAdaptiveConn(t, a, socket)
				if err := peer.SetLinger(0); err != nil {
					t.Fatal(err)
				}
				peer.Close()
				if n, err := conn.Write(prefix); n != len(prefix) || err != nil {
					t.Fatalf("buffered Write = %d, %v", n, err)
				}
				if n, err := conn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, syscall.ECONNRESET) {
					t.Fatalf("Read = %d, %v; want peer reset", n, err)
				}
				conn.Close()
				if calls := socket.writes.Load(); calls != 0 {
					t.Fatalf("buffered prefix made %d underlying application Write calls", calls)
				}
			}
			if stats := a.Stats(); len(stats.Entries) != 0 || stats.Active != 0 || relearns.Load() != 0 {
				t.Fatalf("unsent traffic learned failure/ban/relearning: entries=%+v active=%d relearns=%d", stats.Entries, stats.Active, relearns.Load())
			}
		})
	}
}

func TestBufferedTCPFlushRetainsFailureEvidence(t *testing.T) {
	for _, name := range []string{"HTTP headers", "ClientHello over max_buffer", "ClientHello below max_buffer"} {
		for _, flush := range []string{"complete", "assembly timer"} {
			t.Run(name+"/"+flush, func(t *testing.T) {
				a := adaptiveForTest(t)
				a.options.Adaptive.MaxBuffer = 512
				if name == "ClientHello below max_buffer" {
					a.options.Adaptive.MaxBuffer = 65536
				}
				a.setCatalog(a.catalog[:1])
				defer a.Close()
				var relearns atomic.Int64
				a.onFailure = func([]string) { relearns.Add(1) }
				prefix, suffix := transmissionFlight(name)
				for range 2 {
					socket, peer := transmissionTCPPair(t)
					conn := transmissionAdaptiveConn(t, a, socket)
					if n, err := conn.Write(prefix); n != len(prefix) || err != nil {
						t.Fatalf("buffered Write = %d, %v", n, err)
					}
					if calls := socket.writes.Load(); calls != 0 {
						t.Fatalf("prefix sent before completion: %d writes", calls)
					}
					want := bytes.Clone(prefix)
					if flush == "complete" {
						if n, err := conn.Write(suffix); n != len(suffix) || err != nil {
							t.Fatalf("completing Write = %d, %v", n, err)
						}
						want = append(want, suffix...)
					}
					got := make([]byte, len(want))
					if _, err := io.ReadFull(peer, got); err != nil || !bytes.Equal(got, want) {
						t.Fatalf("flushed application stream changed: equal=%v err=%v", bytes.Equal(got, want), err)
					}
					if socket.writes.Load() == 0 {
						t.Fatal("peer received bytes without a socket Write")
					}
					if err := peer.SetLinger(0); err != nil {
						t.Fatal(err)
					}
					peer.Close()
					if n, err := conn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, syscall.ECONNRESET) {
						t.Fatalf("Read = %d, %v; want peer reset", n, err)
					}
					conn.Close()
				}
				keys := destinationKeys(M.ParseSocksaddr("example.org:443"), 0)
				stats := a.Stats()
				entry := stats.Entries[keys[0]]
				if entry == nil {
					t.Fatal("actual flushed traffic lost failure evidence")
				}
				score := entry.Strategies[a.catalogIDs[0]]
				if score.Failure != 2 || score.ConsecutiveFailures != 2 || score.BannedUntil.IsZero() || relearns.Load() != 1 || stats.Active != 0 {
					t.Fatalf("flushed traffic lost failure/ban/relearning: %+v relearns=%d active=%d", score, relearns.Load(), stats.Active)
				}
			})
		}
	}
}

func TestTCPTransmissionPassThroughControls(t *testing.T) {
	request := []byte("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n")
	for _, name := range []string{"no TCP profile", "unmatched profile", "unresolved position", "partial send error", "complete send error"} {
		t.Run(name, func(t *testing.T) {
			a := adaptiveForTest(t)
			defer a.Close()
			program := option.DesyncOptions{Profiles: []option.DesyncProfile{}}
			switch name {
			case "unmatched profile":
				program.Profiles = []option.DesyncProfile{{Network: "tcp", Ports: []string{"1"}, Stages: []option.DesyncStage{{Kind: "split", Pos: "1"}}}}
			case "unresolved position", "partial send error", "complete send error":
				program.Profiles = []option.DesyncProfile{{Network: "tcp", Stages: []option.DesyncStage{{Kind: "tlsrec", Pos: "sniext"}}}}
			}
			a.setCatalog([]option.DesyncOptions{program})
			var relearns atomic.Int64
			a.onFailure = func([]string) { relearns.Add(1) }
			for range 2 {
				socket, peer := transmissionTCPPair(t)
				want := request
				if name == "partial send error" {
					socket.failAfter = 1
					want = request[:1]
				} else if name == "complete send error" {
					socket.failAfter = len(request)
				}
				conn := transmissionAdaptiveConn(t, a, socket)
				n, err := conn.Write(request)
				if socket.failAfter > 0 {
					if n != 0 || !errors.Is(err, syscall.ECONNRESET) {
						t.Fatalf("engine failure result changed: %d, %v", n, err)
					}
				} else if n != len(request) || err != nil {
					t.Fatalf("pass-through Write = %d, %v", n, err)
				}
				got := make([]byte, len(want))
				if _, err := io.ReadFull(peer, got); err != nil || !bytes.Equal(got, want) {
					t.Fatalf("application stream changed: equal=%v err=%v", bytes.Equal(got, want), err)
				}
				if socket.writes.Load() == 0 {
					t.Fatal("fixture did not send application bytes")
				}
				if socket.failAfter == 0 {
					if err := peer.SetLinger(0); err != nil {
						t.Fatal(err)
					}
					peer.Close()
					if n, err := conn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, syscall.ECONNRESET) {
						t.Fatalf("Read = %d, %v; want peer reset", n, err)
					}
				}
				conn.Close()
			}
			stats := a.Stats()
			keys := destinationKeys(M.ParseSocksaddr("example.org:443"), 0)
			entry := stats.Entries[keys[0]]
			if entry == nil {
				t.Fatal("actual transmission lost failure evidence")
			}
			score := entry.Strategies[a.catalogIDs[0]]
			if score.Failure != 2 || score.BannedUntil.IsZero() || relearns.Load() != 1 || stats.Active != 0 {
				t.Fatalf("actual transmission lost failure/ban/relearning: %+v relearns=%d active=%d", score, relearns.Load(), stats.Active)
			}
		})
	}
}
