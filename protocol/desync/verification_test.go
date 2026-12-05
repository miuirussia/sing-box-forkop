package desync

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

func TestAdaptiveTLSContinuationRemainsInconclusive(t *testing.T) {
	a := adaptiveForTest(t)
	a.options.Adaptive.VerifyBytes = 1024
	peer := &scriptedConn{reader: bytes.NewReader(bytes.Repeat([]byte{22}, 2048))}
	connection, err := a.DialContext(context.Background(), M.ParseSocksaddr("example.org:443"), 0, func(context.Context, context.Context, M.Socksaddr, option.DesyncOptions) (net.Conn, error) {
		return peer, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if _, err = connection.Write(helloForTest()); err != nil {
		t.Fatal(err)
	}
	if _, err = connection.Read(make([]byte, 2048)); err != nil {
		t.Fatal(err)
	}
	id := strategyID(a.catalog[0])
	key := destinationKeys(M.ParseSocksaddr("example.org:443"), 0)[0]
	score := a.Stats().Entries[key].Strategies[id]
	if score.Success != 0 || score.Verified != 0 || score.Handshakes != 1 {
		t.Fatalf("handshake was accepted as verified: %+v", score)
	}
	if _, err = connection.Write([]byte{20, 3, 3, 0, 1, 1}); err != nil {
		t.Fatal(err)
	}
	if _, err = connection.Write([]byte{23, 3, 3, 0, 1, 1}); err != nil {
		t.Fatal(err)
	}
	if _, err = connection.Write([]byte{23, 3, 3, 0, 1, 1}); err != nil {
		t.Fatal(err)
	}
	peer.mu.Lock()
	peer.reader = bytes.NewReader(bytes.Repeat([]byte{23}, 2048))
	peer.mu.Unlock()
	if _, err = connection.Read(make([]byte, 2048)); err != nil {
		t.Fatal(err)
	}
	score = a.Stats().Entries[key].Strategies[id]
	if score.Success != 0 || score.Verified != 0 || score.Handshakes != 1 {
		t.Fatalf("opaque TLS continuation confirmed an application transfer: %+v", score)
	}
}

func TestTLSApplicationFeedbackRequiresLiveDuplexTransfer(t *testing.T) {
	for _, scenario := range []string{"transfer", "response before write returns", "read only", "write only", "cancelled", "expired deadline", "closed", "failed transport"} {
		t.Run(scenario, func(t *testing.T) {
			a, conn, _ := partialTLSResponse(t, false)
			a.options.Adaptive.VerifyBytes = 1024
			switch scenario {
			case "cancelled":
				conn.cancel()
			case "expired deadline":
				conn.readDeadline = time.Now().Add(-time.Second)
			case "closed":
				_ = conn.Close()
			case "failed transport":
				conn.transportErrorReported = true
			}
			if scenario == "response before write returns" {
				conn.ReportTLSApplicationData(1024, 0)
			}
			if scenario != "read only" {
				conn.ReportTLSApplicationData(0, 10)
			}
			if scenario != "write only" {
				conn.ReportTLSApplicationData(1023, 0)
				if scenario == "transfer" && conn.verified {
					t.Fatal("short application response was verified")
				}
				conn.ReportTLSApplicationData(1, 0)
				conn.ReportTLSApplicationData(1024, 0)
			}
			want := uint64(0)
			if scenario == "transfer" || scenario == "response before write returns" {
				want = 1
			}
			score := a.Stats().Entries[conn.keys[0]].Strategies[a.catalogIDs[0]]
			if score.Success != want || score.Verified != want || score.Failure != 0 {
				t.Fatalf("TLS feedback: %+v, want %d verified transfer(s)", score, want)
			}
		})
	}
}

func TestTLSApplicationFeedbackHasOneTransportOwner(t *testing.T) {
	_, conn, _ := partialTLSResponse(t, false)
	var owners atomic.Int32
	var group sync.WaitGroup
	for range 16 {
		group.Go(func() {
			if conn.ClaimTLSApplicationData() {
				owners.Add(1)
			}
		})
	}
	group.Wait()
	if owners.Load() != 1 || conn.ClaimTLSApplicationData() {
		t.Fatalf("transport feedback claimed %d times", owners.Load())
	}
}

func partialTLSResponse(t *testing.T, request bool) (*Adaptive, *adaptiveConn, *scriptedConn) {
	t.Helper()
	a := adaptiveForTest(t)
	peer := &scriptedConn{reader: bytes.NewReader(bytes.Repeat([]byte{22}, 2048))}
	conn, err := a.DialContext(context.Background(), M.ParseSocksaddr("example.org:443"), 0, func(context.Context, context.Context, M.Socksaddr, option.DesyncOptions) (net.Conn, error) {
		return peer, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err = conn.Write(helloForTest()); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Read(make([]byte, 2048)); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Write([]byte{20, 3, 3, 0, 1, 1}); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Write([]byte{23, 3, 3, 0, 1, 1}); err != nil {
		t.Fatal(err)
	}
	if request {
		if _, err = conn.Write([]byte{23, 3, 3, 0, 1, 1}); err != nil {
			t.Fatal(err)
		}
		peer.reader = bytes.NewReader(bytes.Repeat([]byte{23}, 16*1024))
		if _, err = conn.Read(make([]byte, 16*1024)); err != nil {
			t.Fatal(err)
		}
	}
	return a, conn.(*adaptiveConn), peer
}

func TestTLSContinuationCannotProveApplicationExchange(t *testing.T) {
	record := func(kind byte, length int) []byte {
		return append([]byte{kind, 3, 3, byte(length >> 8), byte(length)}, bytes.Repeat([]byte{1}, length)...)
	}
	ccs, encrypted := record(20, 1), record(23, 30)
	handshake := record(22, 30)
	for _, test := range []struct {
		name    string
		records [][]byte
	}{
		{name: "TLS 1.3 CCS and Finished", records: [][]byte{ccs, encrypted}},
		{name: "TLS 1.3 coalesced Finished and request", records: [][]byte{ccs, encrypted, encrypted}},
		{name: "TLS 1.2 handshake only", records: [][]byte{handshake, ccs, handshake}},
		{name: "TLS 1.2 application request", records: [][]byte{handshake, ccs, handshake, encrypted}},
	} {
		for _, fragment := range []bool{false, true} {
			t.Run(test.name+fmt.Sprint("/fragmented=", fragment), func(t *testing.T) {
				wire := bytes.Join(test.records, nil)
				a, conn, peer := partialTLSResponse(t, false)
				if fragment {
					for _, b := range wire {
						if _, err := conn.Write([]byte{b}); err != nil {
							t.Fatal(err)
						}
					}
				} else {
					if _, err := conn.Write(wire); err != nil {
						t.Fatal(err)
					}
				}
				peer.reader = bytes.NewReader(bytes.Repeat([]byte{23}, 65536))
				if _, err := conn.Read(make([]byte, 65536)); err != nil {
					t.Fatal(err)
				}
				score := a.Stats().Entries[conn.keys[0]].Strategies[a.catalogIDs[0]]
				if score.Verified != 0 || score.Success != 0 || score.Handshakes != 1 {
					t.Fatalf("TLS record boundaries were mistaken for application evidence: %+v", score)
				}
			})
		}
	}
}

func TestSlowCleanTLSResponseRemainsInconclusive(t *testing.T) {
	for _, request := range []bool{false, true} {
		a, conn, _ := partialTLSResponse(t, request)
		// Reproduce a clean short transfer after a long server-side delay,
		// and an idle server close after only the TLS Finished flight.
		conn.exchangeStarted = time.Now().Add(-20 * time.Second)
		if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("expected EOF, got %v", err)
		}
		for _, entry := range a.Stats().Entries {
			for _, score := range entry.Strategies {
				if score.Failure != 0 || score.Success != 0 {
					t.Fatalf("clean short response classified as failure or success: %+v", score)
				}
			}
		}
	}
}

type blockedTransferConn struct {
	net.Conn
	started chan struct{}
}

func (c *blockedTransferConn) Read(p []byte) (int, error) {
	close(c.started)
	return c.Conn.Read(p)
}

func TestSingleRequestTransferCapIsObservedOnlyDuringActiveRead(t *testing.T) {
	for _, scenario := range []string{"active", "no read", "caller deadline", "cancelled", "Finished only", "new request"} {
		t.Run(scenario, func(t *testing.T) {
			a, conn, _ := partialTLSResponse(t, scenario != "Finished only")
			client, server := net.Pipe()
			defer server.Close()
			blocked := &blockedTransferConn{Conn: client, started: make(chan struct{})}
			conn.conn = blocked
			if scenario == "Finished only" && conn.responseBytes != 0 {
				t.Fatal("fixture received data after the TLS continuation")
			}
			var done chan struct{}
			if scenario != "no read" {
				done = make(chan struct{})
				go func() { _, _ = conn.Read(make([]byte, 1)); close(done) }()
				select {
				case <-blocked.started:
				case <-time.After(time.Second):
					t.Fatal("Read did not start")
				}
			}
			if scenario == "cancelled" {
				conn.cancel()
			}
			if scenario == "new request" {
				conn.mu.Lock()
				conn.transferReadStarted = time.Now().Add(-16 * time.Second)
				conn.mu.Unlock()
				go func() { _, _ = io.ReadFull(server, make([]byte, 6)) }()
				if _, err := conn.Write([]byte{23, 3, 3, 0, 1, 1}); err != nil {
					t.Fatal(err)
				}
			}
			conn.mu.Lock()
			if scenario == "active" && conn.transferTimer == nil {
				conn.mu.Unlock()
				t.Fatal("partial transfer did not arm observation timer")
			}
			if scenario == "caller deadline" {
				conn.readDeadline = time.Now().Add(-time.Second)
			}
			// Run the timer's observation after its inactivity interval without
			// making this regression test wait fifteen real seconds.
			if scenario != "new request" {
				conn.transferReadStarted = time.Now().Add(-16 * time.Second)
			}
			conn.observeTransferStallLocked(conn.readEpoch)
			conn.observeTransferStallLocked(conn.readEpoch)
			conn.mu.Unlock()
			suspected := uint64(0)
			for _, entry := range a.Stats().Entries {
				for _, score := range entry.Strategies {
					if score.Failure != 0 || score.ConsecutiveFailures != 0 || !score.BannedUntil.IsZero() {
						t.Fatalf("passive observation counted as a failure: %+v", score)
					}
					suspected += score.Suspected
				}
			}
			want := uint64(0)
			if scenario == "active" {
				want = uint64(len(conn.keys))
			}
			if suspected != want {
				t.Fatalf("suspected observations=%d want %d", suspected, want)
			}
			_ = conn.Close()
			if done != nil {
				select {
				case <-done:
				case <-time.After(time.Second):
					t.Fatal("Read remained blocked after Close")
				}
			}
		})
	}
}

func TestCleanShortTransferIsNotBanned(t *testing.T) {
	a := adaptiveForTest(t)
	peer := &scriptedConn{reader: bytes.NewReader([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))}
	connection, err := a.DialContext(context.Background(), M.ParseSocksaddr("example.org:80"), 0, func(context.Context, context.Context, M.Socksaddr, option.DesyncOptions) (net.Conn, error) {
		return peer, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if _, err = connection.Write([]byte("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	if _, err = io.Copy(io.Discard, connection); err != nil {
		t.Fatal(err)
	}
	for _, entry := range a.Stats().Entries {
		for _, score := range entry.Strategies {
			if score.Failure != 0 || score.Success != 0 {
				t.Fatalf("short transfer falsely classified: %+v", score)
			}
		}
	}
}

type delayedResponseConn struct {
	scriptedConn
	initial bool
	timeout bool
	readErr error
}

func (c *delayedResponseConn) Read(p []byte) (int, error) {
	if c.initial {
		time.Sleep(3 * time.Second)
		if c.readErr != nil {
			return 0, c.readErr
		}
		if c.timeout {
			return 0, os.ErrDeadlineExceeded
		}
	}
	c.initial = true
	return copy(p, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"), nil
}

func TestSlowPersistentResponsesRemainInconclusive(t *testing.T) {
	for _, timeout := range []bool{false, true} {
		t.Run(fmt.Sprintf("timeout=%v", timeout), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := adaptiveForTest(t)
				verifications := 0
				a.onFailure = func([]string) { verifications++ }
				peer := &delayedResponseConn{timeout: timeout}
				connection, err := a.DialContext(context.Background(), M.ParseSocksaddr("example.org:80"), 0, func(context.Context, context.Context, M.Socksaddr, option.DesyncOptions) (net.Conn, error) {
					return peer, nil
				})
				if err != nil {
					t.Fatal(err)
				}
				defer connection.Close()
				for i := 0; i < 7; i++ {
					if _, err = connection.Write([]byte("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n")); err != nil {
						t.Fatal(err)
					}
					_, err = connection.Read(make([]byte, 1024))
					if err != nil && !(timeout && i > 0 && err == os.ErrDeadlineExceeded) {
						t.Fatal(err)
					}
				}
				for _, entry := range a.Stats().Entries {
					for _, score := range entry.Strategies {
						if score.Failure != 0 || score.ConsecutiveFailures != 0 || !score.BannedUntil.IsZero() || score.Suspected != 1 {
							t.Fatalf("latency penalized a healthy or inconclusive stream: %+v", score)
						}
					}
				}
				if verifications != 1 || connection.(*adaptiveConn).terminalFailure {
					t.Fatalf("verification requests=%d, terminal failure=%v", verifications, connection.(*adaptiveConn).terminalFailure)
				}
				peer.readErr = syscall.ECONNRESET
				if _, err = connection.Read(make([]byte, 1024)); err != syscall.ECONNRESET {
					t.Fatalf("transport failure=%v, want connection reset", err)
				}
				for _, entry := range a.Stats().Entries {
					for _, score := range entry.Strategies {
						if score.Failure != 0 || score.Suspected != 1 {
							t.Fatalf("transport error duplicated or penalized the neutral observation: %+v", score)
						}
					}
				}
			})
		})
	}
}

func TestHostPinBanAndForget(t *testing.T) {
	a := adaptiveForTest(t)
	keys := destinationKeys(M.ParseSocksaddr("example.org:443"), 0)
	first, second := a.catalogIDs[0], a.catalogIDs[1]
	a.observe(keys, first, "reset", false, 0)
	a.observe(keys, first, "reset", false, 0)
	if strategyID(a.ranked(keys, 3)[0]) == first {
		t.Fatal("banned strategy selected")
	}
	if err := a.control(keys, "pin", second); err != nil {
		t.Fatal(err)
	}
	if got := a.ranked(keys, 3); len(got) != 1 || strategyID(got[0]) != second {
		t.Fatal("pin not enforced")
	}
	if err := a.control(keys, "unpin", ""); err != nil {
		t.Fatal(err)
	}
	if err := a.control(keys, "unban", first); err != nil {
		t.Fatal(err)
	}
	if !a.Stats().Entries[keys[0]].Strategies[first].BannedUntil.IsZero() {
		t.Fatal("unban failed")
	}
	if err := a.control(keys, "forget", ""); err != nil {
		t.Fatal(err)
	}
	if a.Stats().Entries[keys[0]] != nil {
		t.Fatal("host remains after forget")
	}
}

func TestPassiveTransferSilenceDoesNotFailPersistentResponses(t *testing.T) {
	for _, complete := range []bool{true, false} {
		t.Run(fmt.Sprintf("complete=%v", complete), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := adaptiveForTest(t)
				verificationRequests := make(chan struct{}, 1)
				a.onFailure = func([]string) { verificationRequests <- struct{}{} }
				client, server := net.Pipe()
				defer server.Close()
				connection, err := a.DialContext(context.Background(), M.ParseSocksaddr("example.org:80"), 0, func(context.Context, context.Context, M.Socksaddr, option.DesyncOptions) (net.Conn, error) {
					return client, nil
				})
				if err != nil {
					t.Fatal(err)
				}
				defer connection.Close()
				length := 65536
				if complete {
					length = 16384
				}
				response := append([]byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n", length)), bytes.Repeat([]byte("x"), 16384)...)
				request := []byte("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n")
				go func() { _, _ = io.ReadFull(server, make([]byte, len(request))); _, _ = server.Write(response) }()
				if _, err = connection.Write(request); err != nil {
					t.Fatal(err)
				}
				if _, err = io.ReadFull(connection, make([]byte, len(response))); err != nil {
					t.Fatal(err)
				}
				done := make(chan struct{})
				go func() { _, _ = connection.Read(make([]byte, 1)); close(done) }()
				time.Sleep(16 * time.Second)
				for _, entry := range a.Stats().Entries {
					for _, score := range entry.Strategies {
						if score.Failure != 0 || score.ConsecutiveFailures != 0 || !score.BannedUntil.IsZero() {
							t.Fatalf("passive silence penalized strategy: %+v", score)
						}
						if score.Suspected != 1 || score.Success != 0 {
							t.Fatalf("missing single inconclusive degradation observation: %+v", score)
						}
					}
				}
				if len(verificationRequests) != 1 {
					t.Fatal("suspected degradation did not request one active verification")
				}
				if err = connection.Close(); err != nil {
					t.Fatal(err)
				}
				<-done
			})
		})
	}
}

func TestTransferWatchdogUsesConfiguredVerificationThreshold(t *testing.T) {
	for _, scenario := range []string{"stalled", "idle", "slow valid", "already verified"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := adaptiveForTest(t)
				peer := &scriptedConn{reader: bytes.NewReader(bytes.Repeat([]byte("x"), 16*1024))}
				connection, err := a.DialContext(context.Background(), M.ParseSocksaddr("example.org:80"), 0,
					func(context.Context, context.Context, M.Socksaddr, option.DesyncOptions) (net.Conn, error) {
						return peer, nil
					})
				if err != nil {
					t.Fatal(err)
				}
				defer connection.Close()
				conn := connection.(*adaptiveConn)
				if _, err = conn.Write([]byte("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n")); err != nil {
					t.Fatal(err)
				}
				if _, err = conn.Read(make([]byte, 16*1024)); err != nil {
					t.Fatal(err)
				}
				a.options.Adaptive.VerifyBytes = 192 * 1024
				if scenario == "already verified" {
					a.options.Adaptive.VerifyBytes = 32 * 1024
				}
				peer.reader = bytes.NewReader(bytes.Repeat([]byte{23}, 32*1024))
				if _, err := conn.Read(make([]byte, 32*1024)); err != nil {
					t.Fatal(err)
				}
				client, server := net.Pipe()
				defer server.Close()
				conn.conn = client
				done := make(chan struct{})
				if scenario != "idle" {
					go func() {
						if scenario == "slow valid" {
							_, _ = io.CopyN(io.Discard, conn, 160*1024)
						} else {
							_, _ = conn.Read(make([]byte, 1))
						}
						close(done)
					}()
				}
				if scenario == "slow valid" {
					for range 10 {
						time.Sleep(10 * time.Second)
						if _, err := server.Write(bytes.Repeat([]byte{23}, 16*1024)); err != nil {
							t.Fatal(err)
						}
					}
				}
				time.Sleep(16 * time.Second)
				for _, entry := range a.Stats().Entries {
					for _, score := range entry.Strategies {
						if score.Failure != 0 || score.ConsecutiveFailures != 0 || !score.BannedUntil.IsZero() {
							t.Fatalf("watchdog penalized a passive or slow stream: %+v", score)
						}
						want := uint64(0)
						if scenario == "stalled" {
							want = 1
						}
						if score.Suspected != want {
							t.Fatalf("suspected=%d want %d after 48 KiB response", score.Suspected, want)
						}
						if scenario == "slow valid" && score.Verified != 1 {
							t.Fatal("slow progressing transfer was not verified")
						}
					}
				}
				_ = conn.Close()
				if scenario != "idle" {
					<-done
				}
			})
		})
	}
}
