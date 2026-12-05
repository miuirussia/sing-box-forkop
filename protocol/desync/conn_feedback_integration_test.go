//go:build integration

package desync

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

func TestTCPFastDuplexSocketReplyBeforeWriteReturn(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(map[bool]string{false: "plaintext", true: "opaque TLS"}[encrypted], func(t *testing.T) {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			socket, err := net.Dial("tcp4", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer socket.Close()
			peer, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			socket.SetDeadline(time.Now().Add(3 * time.Second))
			peer.SetDeadline(time.Now().Add(3 * time.Second))
			a := adaptiveForTest(t)
			a.options.Adaptive.VerifyBytes = 1024
			raw := &replyBeforeWriteConn{Conn: socket}
			conn, err := a.DialContext(context.Background(), M.ParseSocksaddr("example.org:443"), 0,
				func(context.Context, context.Context, M.Socksaddr, option.DesyncOptions) (net.Conn, error) {
					return raw, nil
				})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			request := []byte("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n")
			if encrypted {
				initial := make(chan error, 1)
				go func() {
					_, err := io.ReadFull(peer, make([]byte, len(helloForTest())))
					if err == nil {
						_, err = peer.Write([]byte{22})
					}
					initial <- err
				}()
				if _, err := conn.Write(helloForTest()); err != nil {
					t.Fatal(err)
				}
				if _, err := conn.Read(make([]byte, 1)); err != nil {
					t.Fatal(err)
				}
				if err := <-initial; err != nil {
					t.Fatal(err)
				}
				request = []byte{23, 3, 3, 0, 1, 1}
			}
			response := bytes.Repeat([]byte("x"), 2048)
			serverDone := make(chan error, 1)
			go func() {
				got := make([]byte, len(request))
				_, err := io.ReadFull(peer, got)
				if err == nil && !bytes.Equal(got, request) {
					err = errors.New("application request changed")
				}
				if err == nil {
					_, err = peer.Write(response)
				}
				serverDone <- err
			}()
			readDone := make(chan error, 1)
			go func() {
				got := make([]byte, len(response))
				_, err := io.ReadFull(conn, got)
				if err == nil && !bytes.Equal(got, response) {
					err = errors.New("application reply changed")
				}
				readDone <- err
			}()
			raw.complete = func(n int, err error) (int, error) {
				select {
				case readErr := <-readDone:
					if readErr != nil {
						return n, readErr
					}
				case <-time.After(3 * time.Second):
					return n, errors.New("reply did not precede write completion")
				}
				c := conn.(*adaptiveConn)
				c.mu.Lock()
				defer c.mu.Unlock()
				if c.verified {
					t.Error("verified before write completion")
				}
				return n, err
			}
			if _, err := conn.Write(request); err != nil {
				t.Fatal(err)
			}
			if err := <-serverDone; err != nil {
				t.Fatal(err)
			}
			c := conn.(*adaptiveConn)
			if c.responseBytes != int64(len(response)) || c.verified == encrypted {
				t.Fatalf("fast socket reply: bytes=%d verified=%v", c.responseBytes, c.verified)
			}
		})
	}
}

func TestPostHandshakeRealTCPWriteReset(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	raw, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	peer, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	peer.SetDeadline(time.Now().Add(2 * time.Second))
	done := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(peer, make([]byte, len(helloForTest())))
		if err == nil {
			_, err = peer.Write([]byte{22})
		}
		done <- err
	}()
	a := adaptiveForTest(t)
	destination := M.ParseSocksaddr("example.org:443")
	dials := 0
	conn, err := a.DialContext(context.Background(), destination, 0, func(context.Context, context.Context, M.Socksaddr, option.DesyncOptions) (net.Conn, error) {
		dials++
		return raw, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = conn.Write(helloForTest()); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	peer.(*net.TCPConn).SetLinger(0)
	peer.Close()
	time.Sleep(20 * time.Millisecond)
	_, err = conn.Write([]byte{23, 3, 3, 0, 1, 1})
	if !errors.Is(err, syscall.ECONNRESET) && !errors.Is(err, syscall.EPIPE) {
		t.Fatalf("expected reset, got %v", err)
	}
	conn.Write([]byte{23, 3, 3, 0, 1, 1})
	conn.Read(make([]byte, 1))
	score := a.Stats().Entries[destinationKeys(destination, 0)[0]].Strategies[a.catalogIDs[0]]
	if score.Failure != 0 || score.Suspected != 1 || score.Handshakes != 1 || dials != 1 {
		t.Fatalf("feedback=%+v dials=%d", score, dials)
	}
}

func TestUnsentRealTCPWriteResetIsNeutral(t *testing.T) {
	a := adaptiveForTest(t)
	a.setCatalog(a.catalog[:1])
	relearns := 0
	a.onFailure = func([]string) { relearns++ }
	for range 2 {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := net.Dial("tcp4", listener.Addr().String())
		if err != nil {
			listener.Close()
			t.Fatal(err)
		}
		peer, err := listener.Accept()
		listener.Close()
		if err != nil {
			raw.Close()
			t.Fatal(err)
		}
		if err := peer.(*net.TCPConn).SetLinger(0); err != nil {
			peer.Close()
			raw.Close()
			t.Fatal(err)
		}
		peer.Close()
		conn, err := a.DialContext(context.Background(), M.ParseSocksaddr("example.org:443"), 0,
			func(context.Context, context.Context, M.Socksaddr, option.DesyncOptions) (net.Conn, error) {
				return raw, nil
			})
		if err != nil {
			raw.Close()
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		// Observe the peer's reset before any client bytes have been sent.
		if n, err := conn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, syscall.ECONNRESET) {
			conn.Close()
			t.Fatalf("expected unsent read reset: n=%d err=%v", n, err)
		}
		n, err := conn.Write(helloForTest())
		conn.Close()
		if n != 0 || (!errors.Is(err, syscall.EPIPE) && !errors.Is(err, syscall.ECONNRESET)) {
			t.Fatalf("expected zero-byte write reset: n=%d err=%v", n, err)
		}
	}
	if stats := a.Stats(); len(stats.Entries) != 0 || stats.Active != 0 || relearns != 0 {
		t.Fatalf("unsent socket changed learning: entries=%+v active=%d relearns=%d", stats.Entries, stats.Active, relearns)
	}
}
