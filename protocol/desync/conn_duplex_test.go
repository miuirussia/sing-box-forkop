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

// Delay the completion of a real or deterministic socket write while a reader
// consumes its reply. net.Conn permits the two operations to overlap.
type replyBeforeWriteConn struct {
	net.Conn
	complete func(int, error) (int, error)
}

func (c *replyBeforeWriteConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if c.complete != nil {
		return c.complete(n, err)
	}
	return n, err
}

func TestTCPFastDuplexReplyBeforeWriteReturn(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		for _, outcome := range []string{"success", "error", "short", "partial error", "full error", "cancelled", "deadline", "closed"} {
			t.Run(fmt.Sprintf("TLS=%v/%s", encrypted, outcome), func(t *testing.T) {
				a := adaptiveForTest(t)
				a.options.Adaptive.VerifyBytes = 1024
				peer := &scriptedConn{reader: bytes.NewReader([]byte{22})}
				raw := &replyBeforeWriteConn{Conn: peer}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				connection, err := a.DialContext(ctx, M.ParseSocksaddr("example.org:443"), 0,
					func(context.Context, context.Context, M.Socksaddr, option.DesyncOptions) (net.Conn, error) {
						return raw, nil
					})
				if err != nil {
					t.Fatal(err)
				}
				defer connection.Close()
				c := connection.(*adaptiveConn)
				request := []byte("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n")
				if encrypted {
					if _, err = c.Write(helloForTest()); err != nil {
						t.Fatal(err)
					}
					if _, err = c.Read(make([]byte, 1)); err != nil {
						t.Fatal(err)
					}
					request = []byte{23, 3, 3, 0, 1, 1}
				}
				peer.reader = bytes.NewReader(bytes.Repeat([]byte("x"), 2048))
				raw.complete = func(n int, err error) (int, error) {
					if _, err := io.ReadFull(c, make([]byte, 2048)); err != nil {
						t.Fatal(err)
					}
					if c.verified {
						t.Error("response verified before the send result was known")
					}
					switch outcome {
					case "error":
						return 0, syscall.ECONNRESET
					case "short":
						return n - 1, nil
					case "partial error":
						return n - 1, syscall.ECONNRESET
					case "full error":
						return n, syscall.ECONNRESET
					case "cancelled":
						cancel()
					case "deadline":
						c.SetWriteDeadline(time.Now().Add(-time.Second))
						return n, os.ErrDeadlineExceeded
					case "closed":
						c.Close()
					}
					return n, err
				}
				_, _ = c.Write(request)
				wantBytes, wantVerified := int64(0), false
				if outcome == "success" {
					wantBytes, wantVerified = 2048, !encrypted
				}
				if c.responseBytes != wantBytes || c.verified != wantVerified || c.pendingReadBytes != 0 {
					t.Fatalf("reply accounting: bytes=%d verified=%v, want %d/%v", c.responseBytes, c.verified, wantBytes, wantVerified)
				}
				// Failed writes must not leave bytes available to verify a later read.
				if outcome != "success" && outcome != "cancelled" && outcome != "closed" {
					peer.reader = bytes.NewReader([]byte("x"))
					_, _ = c.Read(make([]byte, 1))
					if c.verified {
						t.Fatal("failed send's reply leaked into later verification")
					}
					if outcome == "short" {
						raw.complete = nil
						if _, err := c.Write(request); err != nil {
							t.Fatal(err)
						}
						peer.reader = bytes.NewReader([]byte("x"))
						if _, err := c.Read(make([]byte, 1)); err != nil {
							t.Fatal(err)
						}
						if c.verified || c.responseBytes != 1 {
							t.Fatal("earlier partial send supplied a later request's evidence")
						}
					}
				}
			})
		}
	}
}

func TestTCPFastDuplexObservationIsBounded(t *testing.T) {
	a, c, peer := partialTLSResponse(t, false)
	a.options.Adaptive.VerifyBytes = 1024
	peer.reader = bytes.NewReader(bytes.Repeat([]byte("x"), 2<<20))
	c.conn = &replyBeforeWriteConn{Conn: peer, complete: func(n int, err error) (int, error) {
		if _, err := io.CopyN(io.Discard, c, 2<<20); err != nil {
			t.Fatal(err)
		}
		return n, err
	}}
	if _, err := c.Write([]byte{23, 3, 3, 0, 1, 1}); err != nil {
		t.Fatal(err)
	}
	if c.responseBytes != 14*1024 || c.pendingReadBytes != 0 || c.verified {
		t.Fatalf("opaque observation exceeded its bound or verified: %d/%v", c.responseBytes, c.verified)
	}
}
