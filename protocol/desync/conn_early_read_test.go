package desync

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

func TestEarlyReadRequiresSentFlight(t *testing.T) {
	for _, flight := range []string{"unsent", "partial hello", "sent hello"} {
		for _, failure := range []string{"reset", "caller deadline", "wrapped cancellation"} {
			t.Run(flight+"/"+failure, func(t *testing.T) {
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
					if flight != "unsent" {
						hello := helloForTest()
						if flight == "partial hello" {
							hello = hello[:2]
						}
						if _, err = conn.Write(hello); err != nil {
							t.Fatal(err)
						}
					}
					switch failure {
					case "caller deadline":
						conn.SetReadDeadline(time.Now().Add(-time.Second))
						peer.readErr = os.ErrDeadlineExceeded
					case "wrapped cancellation":
						peer.readErr = fmt.Errorf("routing: %w", context.Canceled)
					}
					if _, err = conn.Read(make([]byte, 1)); err == nil || err == io.EOF {
						t.Fatalf("read error lost: %v", err)
					}
					conn.Close()
				}
				want := uint64(0)
				if flight == "sent hello" && failure == "reset" {
					want = 2
				}
				for _, entry := range a.Stats().Entries {
					for _, score := range entry.Strategies {
						if score.Failure != want || (score.BannedUntil.IsZero() != (want == 0)) {
							t.Fatalf("failure=%+v, want %d genuine failures", score, want)
						}
					}
				}
				if (relearns > 0) != (want > 0) {
					t.Fatalf("relearning requested %d times for %s/%s", relearns, flight, failure)
				}
			})
		}
	}
}
