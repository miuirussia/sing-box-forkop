package tlsspoof

import (
	"errors"
	"net"
	"testing"
)

func TestDesyncPrepareTimestampRequirement(t *testing.T) {
	session := &DesyncSession{opened: true}
	if err := session.Prepare(true); err == nil {
		t.Fatal("accepted a timestamp-dependent chain without negotiated timestamps")
	}
	if err := session.Prepare(false); err != nil {
		t.Fatal(err)
	}
	session.timestamps = true
	if err := session.Prepare(true); err != nil {
		t.Fatal(err)
	}
	session.closed = true
	if err := session.Prepare(false); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed preparation returned %v", err)
	}
}
