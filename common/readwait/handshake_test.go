package readwait

import (
	"bytes"
	"io"
	"net"
	"testing"

	sbufio "github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

type handshakeTestConn struct {
	*fakeStream
	responseRead bool
}

func (c *handshakeTestConn) Read(p []byte) (int, error) {
	if !c.responseRead {
		var header [1]byte
		if _, err := io.ReadFull(c.fakeStream, header[:]); err != nil {
			return 0, err
		}
		c.responseRead = true
	}
	if len(p) == 0 {
		return 0, nil
	}
	return c.fakeStream.Read(p)
}

func TestQUICHandshakeRestoresReadWaiter(t *testing.T) {
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	stream := newFakeStream(local)
	conn := NewQUICStreamConnWithHandshake(&handshakeTestConn{fakeStream: stream}, 1, func(reader io.Reader) bool {
		var header [1]byte
		_, err := io.ReadFull(reader, header[:])
		return err == nil && header[0] == 0
	})
	if !N.NeedHandshakeForRead(conn) {
		t.Fatal("response must start pending")
	}
	var output bytes.Buffer
	done := make(chan error, 1)
	go func() { _, err := sbufio.Copy(&output, conn); done <- err }()
	if _, err := remote.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.Write([]byte("payload")); err != nil {
		t.Fatal(err)
	}
	remote.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if output.String() != "payload" {
		t.Fatalf("unexpected payload %q", output.String())
	}
	if N.NeedHandshakeForRead(conn) {
		t.Fatal("accepted response stayed pending")
	}
	if stream.peeks.Load() < 2 || stream.earlyReads.Load() != 0 {
		t.Fatal("copy did not restore its read waiter after handshake")
	}
}
