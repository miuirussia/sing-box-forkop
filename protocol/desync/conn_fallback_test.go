package desync

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	engine "github.com/sagernet/sing-box/common/desync"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
)

func TestFallbackInitialSendBudget(t *testing.T) {
	for _, name := range []string{"slow dial split", "buffered send budget", "unsent write", "working split", "caller context deadline", "caller write deadline", "caller cancelled"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if name == "caller context deadline" {
					var deadlineCancel context.CancelFunc
					ctx, deadlineCancel = context.WithTimeout(ctx, 995*time.Millisecond)
					defer deadlineCancel()
				}
				started := time.Now()
				primaryCalls, backupCalls := 0, 0
				primary := &fallbackTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
					primaryCalls++
					if primaryCalls == 1 {
						if name == "unsent write" {
							client, peer := net.Pipe()
							t.Cleanup(func() { _ = peer.Close() })
							return client, nil
						}
						time.Sleep(990 * time.Millisecond)
					}
					return &scriptedConn{reader: bytes.NewReader(nil)}, nil
				}}
				backup := &fallbackTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
					backupCalls++
					return &scriptedConn{reader: bytes.NewReader(nil)}, nil
				}}
				h := newFallbackTestOutbound(t, primary, backup)
				h.adaptive.options.Adaptive.Timeout = badoption.Duration(time.Second)
				if name != "unsent write" {
					candidate := cloneDesyncOptions(h.options)
					delay := 20 * time.Millisecond
					if name == "working split" {
						delay = time.Millisecond
					}
					candidate.Profiles = []option.DesyncProfile{{Network: "tcp", Stages: []option.DesyncStage{{Kind: "split", Pos: "1", Delay: badoption.Duration(delay)}}}}
					if err := engine.Validate(candidate); err != nil {
						t.Fatal(err)
					}
					h.adaptive.setCatalog([]option.DesyncOptions{candidate})
				}
				destination := M.ParseSocksaddr("example.org:443")
				conn, err := h.DialContext(ctx, "tcp", destination)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if name == "caller write deadline" {
					if err := conn.SetWriteDeadline(started.Add(995 * time.Millisecond)); err != nil {
						t.Fatal(err)
					}
				}
				if name == "caller cancelled" {
					timer := time.AfterFunc(5*time.Millisecond, cancel)
					defer timer.Stop()
				}
				request := helloForTest()
				if name == "buffered send budget" {
					prefix := []byte("GET / HTTP/1.1\r\nHost:")
					if n, err := conn.Write(prefix); n != len(prefix) || err != nil {
						t.Fatalf("buffered prefix = %d, %v", n, err)
					}
					request = []byte(" example.org\r\n\r\n")
				}
				_, err = conn.Write(request)
				if name == "working split" {
					if err != nil {
						t.Fatal(err)
					}
				} else if err == nil {
					t.Fatal("expected initial send to fail")
				} else if name != "caller cancelled" && !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("initial send error: %v", err)
				}
				sendErr := err
				_ = conn.Close()
				assertNeutralFallbackScores(t, h.adaptive)
				wantFallback := name == "slow dial split" || name == "buffered send budget" || name == "unsent write"
				next, err := h.DialContext(context.Background(), "tcp", destination)
				if err != nil {
					t.Fatal(err)
				}
				_ = next.Close()
				if (backupCalls == 1) != wantFallback || primaryCalls+backupCalls != 2 {
					t.Errorf("after initial send %v: primary=%d backup=%d, want fallback=%v", sendErr, primaryCalls, backupCalls, wantFallback)
				}
			})
		})
	}
}

func TestFallbackBufferedInitialRead(t *testing.T) {
	for _, name := range []string{"reset", "EOF", "buffered TLS reset", "buffered TLS EOF", "empty write", "caller cancelled", "caller context deadline", "read deadline", "write deadline", "cancel error", "deadline error", "local timeout", "closed", "socket closed", "file closed", "bad descriptor", "unsupported", "full probes active", "full probes released", "response before reset"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				callerTimeout := time.Hour
				if name == "caller context deadline" {
					callerTimeout = 20 * time.Millisecond
				}
				ctx, cancel := context.WithTimeout(context.Background(), callerTimeout)
				defer cancel()
				peer := &feedbackTransportConn{feedbackWriteConn: &feedbackWriteConn{scriptedConn: &scriptedConn{reader: bytes.NewReader([]byte{22})}}, readErr: syscall.ECONNRESET}
				primaryCalls, backupCalls := 0, 0
				failureCall := 1
				if name == "full probes active" || name == "full probes released" {
					failureCall = 3
				}
				primary := &fallbackTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
					primaryCalls++
					if primaryCalls == failureCall {
						return peer, nil
					}
					return &scriptedConn{reader: bytes.NewReader(nil)}, nil
				}}
				backup := &fallbackTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
					backupCalls++
					return &scriptedConn{reader: bytes.NewReader(nil)}, nil
				}}
				h := newFallbackTestOutbound(t, primary, backup)
				candidate := cloneDesyncOptions(h.options)
				candidate.Profiles = []option.DesyncProfile{{Network: "tcp", Stages: []option.DesyncStage{{Kind: "split", Pos: "1"}}}}
				h.adaptive.setCatalog([]option.DesyncOptions{candidate})
				destination := M.ParseSocksaddr("example.org:443")
				var probes []net.Conn
				if name == "full probes active" || name == "full probes released" {
					for range h.adaptive.options.Adaptive.MaxConcurrent {
						probe, err := h.DialContext(context.Background(), "tcp", destination)
						if err != nil {
							t.Fatal(err)
						}
						defer probe.Close()
						probes = append(probes, probe)
					}
				}
				conn, err := h.DialContext(ctx, "tcp", destination)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if len(probes) > 0 && conn.(*adaptiveConn).probe {
					t.Fatal("saturated connection acquired a full probe")
				}
				request := []byte("GET / HTTP/1.1\r\nHost:")
				if name == "empty write" {
					request = nil
				} else if name == "buffered TLS reset" || name == "buffered TLS EOF" {
					request = helloForTest()[:10]
				}
				if n, err := conn.Write(request); n != len(request) || err != nil {
					t.Fatalf("buffered Write = %d, %v", n, err)
				}
				peer.mu.Lock()
				sent := peer.written.Len()
				peer.mu.Unlock()
				if sent != 0 {
					t.Fatal("request was sent instead of buffered")
				}
				switch name {
				case "EOF", "buffered TLS EOF":
					peer.readErr = io.EOF
				case "caller cancelled":
					cancel()
				case "caller context deadline":
					time.Sleep(callerTimeout)
				case "read deadline":
					err = conn.SetReadDeadline(time.Now().Add(-time.Second))
				case "write deadline":
					err = conn.SetWriteDeadline(time.Now().Add(-time.Second))
				case "cancel error":
					peer.readErr = context.Canceled
				case "deadline error":
					peer.readErr = context.DeadlineExceeded
				case "local timeout":
					peer.readErr = os.ErrDeadlineExceeded
				case "closed":
					err = conn.Close()
				case "socket closed":
					peer.readErr = net.ErrClosed
				case "file closed":
					peer.readErr = os.ErrClosed
				case "bad descriptor":
					peer.readErr = syscall.EBADF
				case "unsupported":
					peer.readErr = errors.ErrUnsupported
				case "full probes released":
					for _, probe := range probes {
						_ = probe.Close()
					}
				case "response before reset":
					peer.readErr = nil
					if n, err := conn.Read(make([]byte, 1)); n != 1 || err != nil {
						t.Fatalf("server response = %d, %v", n, err)
					}
					peer.readErr = syscall.ECONNRESET
				}
				if err != nil {
					t.Fatal(err)
				}
				if _, err := conn.Read(make([]byte, 1)); err == nil {
					t.Fatal("expected terminal read failure")
				}
				_ = conn.Close()
				if name != "response before reset" {
					assertNeutralFallbackScores(t, h.adaptive)
				}
				wantFallback := name == "reset" || name == "EOF" || name == "buffered TLS reset" || name == "buffered TLS EOF" || name == "full probes released"
				if got := h.adaptive.usesFallback(destination, 0); got != wantFallback {
					t.Errorf("fallback=%v, want %v", got, wantFallback)
				}
				if h.adaptive.usesFallback(M.ParseSocksaddr("other.example.org:443"), 0) || h.adaptive.usesFallback(destination, 1) || h.udpAdaptive.usesFallback(destination, 0) {
					t.Error("initial read failure changed another host or network")
				}
				callsBefore := primaryCalls
				next, err := h.DialContext(context.Background(), "tcp", destination)
				if err != nil {
					t.Fatal(err)
				}
				_ = next.Close()
				peer.mu.Lock()
				sent = peer.written.Len()
				peer.mu.Unlock()
				if (backupCalls == 1) != wantFallback || primaryCalls+backupCalls != callsBefore+1 || sent != 0 {
					t.Errorf("wrong next route or arbitrary replay: primary=%d backup=%d sent=%d", primaryCalls, backupCalls, sent)
				}
			})
		})
	}
}

func TestFallbackLocalTimeoutAfterInitialSend(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		primaryCalls, backupCalls := 0, 0
		peer := &feedbackWriteConn{scriptedConn: &scriptedConn{reader: bytes.NewReader(nil)}}
		primary := &fallbackTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
			primaryCalls++
			if primaryCalls == 1 {
				return peer, nil
			}
			return &scriptedConn{reader: bytes.NewReader(nil)}, nil
		}}
		backup := &fallbackTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
			backupCalls++
			return &scriptedConn{reader: bytes.NewReader(nil)}, nil
		}}
		h := newFallbackTestOutbound(t, primary, backup)
		destination := M.ParseSocksaddr("example.org:443")
		conn, err := h.DialContext(context.Background(), "tcp", destination)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := conn.Write(helloForTest()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(11 * time.Second)
		peer.writeErr = os.ErrDeadlineExceeded
		if _, err := conn.Write([]byte("later data")); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("local write timeout = %v", err)
		}
		_ = conn.Close()
		assertNeutralFallbackScores(t, h.adaptive)
		next, err := h.DialContext(context.Background(), "tcp", destination)
		if err != nil {
			t.Fatal(err)
		}
		_ = next.Close()
		if primaryCalls != 2 || backupCalls != 0 {
			t.Fatalf("unrelated local timeout selected fallback: primary=%d backup=%d", primaryCalls, backupCalls)
		}
	})
}

type bufferedFallbackWriteConn struct {
	net.Conn
	accepted chan struct{}
	release  chan struct{}
}

func (c *bufferedFallbackWriteConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	close(c.accepted)
	<-c.release
	return n, err
}

func (c *bufferedFallbackWriteConn) ApplicationDataSent() bool {
	return c.Conn.(*engine.Conn).ApplicationDataSent()
}

func TestFallbackBufferedReadDuringWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		backupCalls := 0
		backup := &fallbackTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
			backupCalls++
			return &scriptedConn{reader: bytes.NewReader(nil)}, nil
		}}
		h := newFallbackTestOutbound(t, &fallbackTestOutbound{}, backup)
		candidate := cloneDesyncOptions(h.options)
		candidate.Profiles = []option.DesyncProfile{{Network: "tcp", Stages: []option.DesyncStage{{Kind: "split", Pos: "1"}}}}
		h.adaptive.setCatalog([]option.DesyncOptions{candidate})
		accepted, release := make(chan struct{}), make(chan struct{})
		destination := M.ParseSocksaddr("example.org:443")
		conn, err := h.adaptive.DialContext(context.Background(), destination, 0,
			func(_ context.Context, lifetime context.Context, _ M.Socksaddr, options option.DesyncOptions) (net.Conn, error) {
				peer := &feedbackTransportConn{feedbackWriteConn: &feedbackWriteConn{scriptedConn: &scriptedConn{reader: bytes.NewReader(nil)}}, readErr: syscall.ECONNRESET}
				buffered, err := engine.NewConn(lifetime, peer, options)
				if err != nil {
					return nil, err
				}
				return &bufferedFallbackWriteConn{Conn: buffered, accepted: accepted, release: release}, nil
			})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		writeDone := make(chan error, 1)
		go func() {
			_, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost:"))
			writeDone <- err
		}()
		<-accepted
		_, readErr := conn.Read(make([]byte, 1))
		close(release)
		if err := <-writeDone; err != nil {
			t.Fatal(err)
		}
		if !errors.Is(readErr, syscall.ECONNRESET) {
			t.Fatalf("terminal concurrent read = %v", readErr)
		}
		assertNeutralFallbackScores(t, h.adaptive)
		if !h.adaptive.usesFallback(destination, 0) {
			t.Error("buffered request reset during Write did not select fallback")
			return
		}
		next, err := h.DialContext(context.Background(), "tcp", destination)
		if err != nil {
			t.Fatal(err)
		}
		_ = next.Close()
		if backupCalls != 1 {
			t.Fatalf("next connection missed fallback: calls=%d", backupCalls)
		}
	})
}

func assertNeutralFallbackScores(t *testing.T, adaptive *Adaptive) {
	t.Helper()
	for _, entry := range adaptive.Stats().Entries {
		for _, score := range entry.Strategies {
			if score.Failure != 0 || score.Success != 0 || score.Handshakes != 0 || score.Suspected != 0 {
				t.Errorf("initial failure changed neutral recipe scores: %+v", score)
			}
		}
	}
}
