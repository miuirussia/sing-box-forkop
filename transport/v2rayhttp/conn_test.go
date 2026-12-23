package v2rayhttp

import (
	"errors"
	"io"
	"testing"

	"golang.org/x/net/http2"
)

var streamReset = http2.StreamError{StreamID: 21, Code: http2.ErrCodeInternal, Cause: errors.New("received from peer")}

type resetBody struct{}

func (resetBody) Read([]byte) (int, error) { return 0, streamReset }

// Nested HTTP/2 clients must receive a terminal connection error rather than
// retrying an error belonging to the enclosing HTTP/2 stream forever.
func TestHTTP2ConnHidesStreamError(t *testing.T) {
	conn := NewHTTPConn(resetBody{}, io.Discard)
	_, err := conn.Read(make([]byte, 16))
	var streamError http2.StreamError
	if err == nil || errors.As(err, &streamError) {
		t.Fatalf("stream reset reached the reader as %T: %v", err, err)
	}
	if err.Error() != streamReset.Error() {
		t.Fatalf("stream reset reads %q", err)
	}
}
