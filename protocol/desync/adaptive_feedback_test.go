package desync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

func TestInitialDialFeedback(t *testing.T) {
	for _, scenario := range []string{"already cancelled", "cancelled during dial", "wrapped cancellation", "caller deadline", "local unsupported control", "refused", "connect timeout", "context connect timeout"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := adaptiveForTest(t)
				a.setCatalog(a.catalog[:1])
				relearns := 0
				a.onFailure = func([]string) { relearns++ }
				destination := M.ParseSocksaddr("example.org:443")
				for range 2 {
					ctx, cancel := context.WithCancel(context.Background())
					if scenario == "caller deadline" {
						cancel()
						ctx, cancel = context.WithTimeout(context.Background(), time.Second)
					}
					if scenario == "already cancelled" {
						cancel()
					}
					_, err := a.DialContext(ctx, destination, 0, func(ctx, _ context.Context, _ M.Socksaddr, _ option.DesyncOptions) (net.Conn, error) {
						switch scenario {
						case "already cancelled", "cancelled during dial":
							cancel()
							return nil, context.Canceled
						case "wrapped cancellation":
							return nil, fmt.Errorf("detour: %w", context.Canceled)
						case "local unsupported control":
							return nil, fmt.Errorf("TCP window clamp: %w", errors.ErrUnsupported)
						case "caller deadline":
							<-ctx.Done()
							return nil, fmt.Errorf("dial: %w", os.ErrDeadlineExceeded)
						case "connect timeout":
							return nil, os.ErrDeadlineExceeded
						case "context connect timeout":
							return nil, fmt.Errorf("connect timeout: %w", context.DeadlineExceeded)
						default:
							return nil, syscall.ECONNREFUSED
						}
					})
					cancel()
					if err == nil {
						t.Fatal("dial error was lost")
					}
				}
				want := uint64(0)
				if scenario == "refused" || scenario == "connect timeout" || scenario == "context connect timeout" {
					want = 2
				}
				for _, entry := range a.Stats().Entries {
					for _, score := range entry.Strategies {
						if score.Failure != want || score.Verified != 0 || score.Handshakes != 0 || score.Suspected != 0 || score.BannedUntil.IsZero() != (want == 0) {
							t.Errorf("connect feedback=%+v, want %d genuine failures", score, want)
						}
					}
				}
				if a.Stats().Active != 0 || (relearns > 0) != (want > 0) {
					t.Errorf("active=%d relearns=%d", a.Stats().Active, relearns)
				}
			})
		})
	}
}

func TestInitialDialDoesNotRetryAnExhaustedTotalBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := adaptiveForTest(t)
		calls := 0
		_, err := a.DialContext(context.Background(), M.ParseSocksaddr("example.org:443"), 0,
			func(ctx, _ context.Context, _ M.Socksaddr, _ option.DesyncOptions) (net.Conn, error) {
				calls++
				<-ctx.Done()
				return nil, ctx.Err()
			})
		if !errors.Is(err, context.DeadlineExceeded) || calls != 1 || a.Stats().Active != 0 {
			t.Fatalf("err=%v calls=%d active=%d", err, calls, a.Stats().Active)
		}
		for _, entry := range a.Stats().Entries {
			if len(entry.Strategies) != 1 || entry.Strategies[a.catalogIDs[0]].Failure != 1 {
				t.Errorf("unattempted recipes penalized after total budget: %+v", entry.Strategies)
			}
		}
	})
}

func TestInitialConnectFailureRetriesWithoutChangingFlight(t *testing.T) {
	a := adaptiveForTest(t)
	peer := &scriptedConn{reader: bytes.NewReader([]byte{22})}
	calls := 0
	conn, err := a.DialContext(context.Background(), M.ParseSocksaddr("example.org:443"), 0,
		func(context.Context, context.Context, M.Socksaddr, option.DesyncOptions) (net.Conn, error) {
			calls++
			if calls == 1 {
				return nil, syscall.ECONNREFUSED
			}
			return peer, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	hello := helloForTest()
	if _, err := conn.Write(hello); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || !bytes.Equal(peer.written.Bytes(), hello) || a.Stats().Active != 0 {
		t.Fatalf("calls=%d flight changed=%v active=%d", calls, !bytes.Equal(peer.written.Bytes(), hello), a.Stats().Active)
	}
}

func TestInitialWriteFeedbackRequiresSentTraffic(t *testing.T) {
	for _, payload := range []string{"hello", "http", "empty"} {
		for _, priorSend := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/priorSend=%v", payload, priorSend), func(t *testing.T) {
				a := adaptiveForTest(t)
				a.setCatalog(a.catalog[:1])
				relearns := 0
				a.onFailure = func([]string) { relearns++ }
				for range 2 {
					peer := &feedbackTransportConn{feedbackWriteConn: &feedbackWriteConn{scriptedConn: &scriptedConn{reader: bytes.NewReader(nil)}}, readErr: syscall.ECONNRESET}
					conn, err := a.DialContext(context.Background(), M.ParseSocksaddr("example.org:443"), 0,
						func(context.Context, context.Context, M.Socksaddr, option.DesyncOptions) (net.Conn, error) {
							return peer, nil
						})
					if err != nil {
						t.Fatal(err)
					}
					if priorSend {
						if _, err := conn.Write(helloForTest()); err != nil {
							t.Fatal(err)
						}
					}
					peer.writeErr = syscall.ECONNRESET
					request := helloForTest()
					if payload == "http" {
						request = []byte("POST / HTTP/1.1\r\nHost: example.org\r\n\r\n")
					} else if payload == "empty" {
						request = nil
					}
					if n, err := conn.Write(request); n != 0 || !errors.Is(err, syscall.ECONNRESET) {
						t.Fatalf("write changed: n=%d err=%v", n, err)
					}
					// The read-side echo must neither invent nor duplicate evidence.
					_, _ = conn.Read(make([]byte, 1))
					conn.Close()
				}
				want := uint64(0)
				if priorSend {
					want = 2
				}
				for _, entry := range a.Stats().Entries {
					for _, score := range entry.Strategies {
						if score.Failure != want || score.Handshakes != 0 || score.Verified != 0 || score.Suspected != 0 || score.BannedUntil.IsZero() != (want == 0) {
							t.Errorf("write feedback=%+v, want %d genuine failures", score, want)
						}
					}
				}
				if a.Stats().Active != 0 || (relearns > 0) != priorSend {
					t.Errorf("active=%d relearns=%d", a.Stats().Active, relearns)
				}
			})
		}
	}
}
