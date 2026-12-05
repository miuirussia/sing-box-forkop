package desync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

func TestReadFeedbackExcludesAbortedBytes(t *testing.T) {
	for _, duplex := range []bool{false, true} {
		for _, outcome := range []string{"success", "EOF", "cancelled", "wrapped cancellation", "timeout", "context deadline", "caller deadline", "deadline before commit"} {
			if outcome == "deadline before commit" && !duplex {
				continue
			}
			t.Run(fmt.Sprintf("duplex=%v/%s", duplex, outcome), func(t *testing.T) {
				a := adaptiveForTest(t)
				a.options.Adaptive.VerifyBytes = 1024
				peer := &replyAndErrorConn{Conn: &scriptedConn{reader: bytes.NewReader(bytes.Repeat([]byte("x"), 2048))}}
				socket := &replyBeforeWriteConn{Conn: peer}
				conn, err := a.DialContext(context.Background(), M.ParseSocksaddr("example.org:80"), 0,
					func(context.Context, context.Context, M.Socksaddr, option.DesyncOptions) (net.Conn, error) {
						return socket, nil
					})
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				c := conn.(*adaptiveConn)
				// An aborted observation must not clear a concurrent failure's ban.
				a.observe(c.keys, a.catalogIDs[0], "prior failure", false, 0)
				a.observe(c.keys, a.catalogIDs[0], "prior failure", false, 0)
				switch outcome {
				case "EOF":
					peer.err = io.EOF
				case "cancelled":
					peer.err = context.Canceled
				case "wrapped cancellation":
					peer.err = fmt.Errorf("detour: %w", context.Canceled)
				case "timeout":
					peer.err = os.ErrDeadlineExceeded
				case "context deadline":
					peer.err = context.DeadlineExceeded
				}
				read := func() {
					if outcome == "caller deadline" {
						if err := c.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
							t.Fatal(err)
						}
					}
					n, err := c.Read(make([]byte, 2048))
					if n != 2048 || !errors.Is(err, peer.err) {
						t.Fatalf("read result changed: n=%d err=%v", n, err)
					}
					if !c.sealed || len(c.flight) != 0 {
						t.Fatal("returned bytes did not seal replay")
					}
					// Clearing the deadline before Write returns must not revive credit.
					if err := c.SetReadDeadline(time.Time{}); err != nil {
						t.Fatal(err)
					}
				}
				if duplex {
					socket.complete = func(n int, err error) (int, error) {
						if outcome != "success" && outcome != "EOF" {
							// An earlier successful read must not leave deferred credit
							// behind when the next read aborts this pending exchange.
							peer.Conn.(*scriptedConn).reader = bytes.NewReader(bytes.Repeat([]byte("x"), 3071))
							saved := peer.err
							peer.err = nil
							if n, err := c.Read(make([]byte, 1023)); n != 1023 || err != nil {
								t.Fatalf("early read: %d %v", n, err)
							}
							peer.err = saved
						}
						read()
						if outcome == "deadline before commit" {
							if err := c.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
								t.Fatal(err)
							}
						}
						return n, err
					}
				}
				if _, err := c.Write([]byte("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n")); err != nil {
					t.Fatal(err)
				}
				if !duplex {
					read()
				}
				wantVerified := uint64(0)
				if outcome == "success" || outcome == "EOF" {
					wantVerified = 1
				}
				score := a.Stats().Entries[c.keys[0]].Strategies[a.catalogIDs[0]]
				if score.Verified != wantVerified || score.Success != wantVerified || score.Failure != 2 || score.BannedUntil.IsZero() != (wantVerified == 1) || c.pendingReadBytes != 0 {
					t.Fatalf("aborted read supplied transfer credit: %+v pending=%d", score, c.pendingReadBytes)
				}
				if wantVerified == 0 {
					if err := c.SetReadDeadline(time.Time{}); err != nil {
						t.Fatal(err)
					}
					peer.err = nil
					peer.Conn.(*scriptedConn).reader = bytes.NewReader(nil)
					if n, err := c.Read(make([]byte, 1)); n != 0 || err != io.EOF {
						t.Fatalf("follow-up EOF changed: %d %v", n, err)
					}
					if got := a.Stats().Entries[c.keys[0]].Strategies[a.catalogIDs[0]]; got.Failure != 2 {
						t.Fatalf("aborted response became an early-read failure: %+v", got)
					}
					peer.Conn.(*scriptedConn).reader = bytes.NewReader(bytes.Repeat([]byte("y"), 1023))
					if _, err := c.Read(make([]byte, 2048)); err != nil {
						t.Fatal(err)
					}
					if c.verified {
						t.Fatal("aborted bytes leaked into subsequent valid reads")
					}
					peer.Conn.(*scriptedConn).reader = bytes.NewReader([]byte("z"))
					if _, err := c.Read(make([]byte, 1)); err != nil {
						t.Fatal(err)
					}
					if !c.verified {
						t.Fatal("valid reads after clearing deadline could not verify")
					}
				}
			})
		}
	}
}
