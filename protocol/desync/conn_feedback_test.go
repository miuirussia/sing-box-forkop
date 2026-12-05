package desync

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

type feedbackWriteConn struct {
	*scriptedConn
	writeErr error
}

type feedbackTransportConn struct {
	*feedbackWriteConn
	readErr error
}

func (c *feedbackTransportConn) Read(p []byte) (int, error) {
	if c.readErr != nil {
		return 0, c.readErr
	}
	return c.scriptedConn.Read(p)
}

type replyAndErrorConn struct {
	net.Conn
	err error
}

func (c *replyAndErrorConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.err != nil {
		err = c.err
	}
	return n, err
}

func TestUnverifiedResponseAndTransportErrorTogether(t *testing.T) {
	for _, readErr := range []error{syscall.ECONNRESET, io.EOF, context.Canceled, os.ErrDeadlineExceeded} {
		t.Run(readErr.Error(), func(t *testing.T) {
			a, c, peer := partialTLSResponse(t, true)
			requests := 0
			a.onFailure = func([]string) { requests++ }
			peer.reader = bytes.NewReader(bytes.Repeat([]byte{23}, 2048))
			c.conn = &replyAndErrorConn{Conn: peer, err: readErr}
			n, err := c.Read(make([]byte, 2048))
			if n != 2048 || err != readErr {
				t.Fatalf("read result changed: %d %v", n, err)
			}
			score := a.Stats().Entries[c.keys[0]].Strategies[a.catalogIDs[0]]
			want := uint64(0)
			if readErr == syscall.ECONNRESET {
				want = 1
			}
			if score.Failure != 0 || score.Suspected != want || score.Verified != 0 || requests != int(want) {
				t.Fatalf("reply hid its transport error or punished an inconclusive stream: %+v requests=%d", score, requests)
			}
			_, _ = c.Read(make([]byte, 1))
			if requests != int(want) {
				t.Fatal("read-side echo duplicated feedback")
			}
		})
	}
}

func TestActiveUnverifiedTransportFeedbackIsNeutralAndOnceOnly(t *testing.T) {
	for _, scenario := range []string{"write then read", "read then write", "short persistent response", "clean EOF", "stale keepalive", "cancelled", "caller timeout", "caller deadline", "closed", "already verified", "pinned"} {
		t.Run(scenario, func(t *testing.T) {
			a, c, peer := partialTLSResponse(t, true)
			requests := 0
			a.onFailure = func([]string) { requests++ }
			socket := &feedbackTransportConn{feedbackWriteConn: &feedbackWriteConn{scriptedConn: peer, writeErr: syscall.ECONNRESET}, readErr: syscall.ECONNRESET}
			want := uint64(1)
			switch scenario {
			case "short persistent response":
				// These same opaque bytes could be a completed short response.
				// Suspected may request verification, but must never add a ban.
				c.responseBytes = 6
			case "clean EOF":
				if _, err := c.Read(make([]byte, 1)); err != io.EOF {
					t.Fatal(err)
				}
				want = 0
			case "stale keepalive":
				c.lastRead = time.Now().Add(-time.Minute)
				c.lastWrite = c.lastRead
				want = 0
			case "cancelled":
				c.cancel()
				want = 0
			case "caller timeout":
				socket.writeErr = os.ErrDeadlineExceeded
				socket.readErr = os.ErrDeadlineExceeded
				want = 0
			case "caller deadline":
				c.SetDeadline(time.Now().Add(-time.Second))
				want = 0
			case "closed":
				c.Close()
				want = 0
			case "already verified":
				c.verified = true
				want = 0
			case "pinned":
				if err := a.control(c.keys, "pin", a.catalogIDs[0]); err != nil {
					t.Fatal(err)
				}
			}
			c.mu.Lock()
			c.conn = socket
			c.mu.Unlock()
			if scenario == "read then write" {
				_, _ = c.Read(make([]byte, 1))
			}
			for range 2 {
				_, _ = c.Write([]byte{23, 3, 3, 0, 1, 1})
			}
			for range 2 {
				_, _ = c.Read(make([]byte, 1))
			}
			score := a.Stats().Entries[c.keys[0]].Strategies[a.catalogIDs[0]]
			if score.Failure != 0 || score.ConsecutiveFailures != 0 || !score.BannedUntil.IsZero() || score.Suspected != want {
				t.Fatalf("unverified transport feedback: %+v, want %d neutral observation(s)", score, want)
			}
			if scenario == "pinned" {
				want = 0
			}
			if requests != int(want) {
				t.Fatalf("relearning requested %d times, want %d", requests, want)
			}
		})
	}
}

func (c *feedbackWriteConn) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return c.scriptedConn.Write(p)
}

func TestPostHandshakeWriteFeedback(t *testing.T) {
	for _, scenario := range []string{"reset", "caller timeout", "caller deadline", "cancelled", "clean EOF", "short response", "idle handshake"} {
		t.Run(scenario, func(t *testing.T) {
			a := adaptiveForTest(t)
			peer := &feedbackWriteConn{scriptedConn: &scriptedConn{reader: bytes.NewReader([]byte{22})}}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			destination := M.ParseSocksaddr("example.org:443")
			conn, err := a.DialContext(ctx, destination, 0, func(context.Context, context.Context, M.Socksaddr, option.DesyncOptions) (net.Conn, error) {
				return peer, nil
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
			c := conn.(*adaptiveConn)
			switch scenario {
			case "caller deadline":
				conn.SetWriteDeadline(time.Now().Add(-time.Second))
			case "cancelled":
				cancel()
			case "clean EOF":
				if _, err = conn.Read(make([]byte, 1)); err != io.EOF {
					t.Fatal(err)
				}
			case "short response":
				conn.Write([]byte{23, 3, 3, 0, 1, 1}) // Finished
				conn.Write([]byte{23, 3, 3, 0, 1, 1}) // application request
				peer.reader = bytes.NewReader([]byte{23, 3, 3, 0, 1, 1})
				conn.Read(make([]byte, 6))
			case "idle handshake":
				c.mu.Lock()
				c.lastRead = time.Now().Add(-time.Minute)
				c.mu.Unlock()
			}
			peer.writeErr = syscall.ECONNRESET
			if scenario == "caller timeout" {
				peer.writeErr = os.ErrDeadlineExceeded
			}
			for range 2 {
				if _, err = conn.Write([]byte{23, 3, 3, 0, 1, 1}); err == nil {
					t.Fatal("expected write failure")
				}
			}
			score := a.Stats().Entries[destinationKeys(destination, 0)[0]].Strategies[a.catalogIDs[0]]
			want := uint64(0)
			if scenario == "reset" || scenario == "short response" {
				want = 1
			}
			if score.Failure != 0 || score.Suspected != want || score.Verified != 0 || score.Handshakes != 1 {
				t.Fatalf("feedback=%+v, want %d neutral observation(s)", score, want)
			}
		})
	}
}
