//go:build with_quic

package trusttunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing/common/auth"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

func TestHTTP3(t *testing.T) {
	runEndToEnd(t, ProtocolHTTP3)
}

func TestHTTP3CloseInterruptsBlockedWrite(t *testing.T) {
	server := startTestServer(t, ProtocolHTTP3)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	client := server.newClient(t, ProtocolHTTP3, testPassword, &testDialer{}, nil)
	conn, err := client.DialContext(testContext(t), M.SocksaddrFromNet(listener.Addr()))
	require.NoError(t, err)
	defer conn.Close()
	select {
	case receiver := <-accepted:
		defer receiver.Close()
	case <-time.After(time.Second):
		t.Fatal("destination was not connected")
	}
	finished := make(chan error, 1)
	go func() {
		_, err := conn.Write(make([]byte, 16<<20))
		finished <- err
	}()
	select {
	case err := <-finished:
		t.Fatalf("write did not block on the non-reading destination: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	closed := make(chan error, 1)
	go func() { closed <- conn.Close() }()
	select {
	case err := <-closed:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("Close waited behind the blocked writer")
	}
	select {
	case err := <-finished:
		require.Error(t, err)
	case <-time.After(time.Second):
		t.Fatal("Close did not interrupt the writer")
	}
}

func TestHTTP3CloseFlushesLastWrite(t *testing.T) {
	server := startTestServer(t, ProtocolHTTP3)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	client := server.newClient(t, ProtocolHTTP3, testPassword, &testDialer{}, nil)
	payload := bytes.Repeat([]byte("last payload"), 32*1024)
	for range 3 {
		accepted := make(chan net.Conn, 1)
		go func() {
			conn, err := listener.Accept()
			if err == nil {
				accepted <- conn
			}
		}()
		conn, err := client.DialContext(testContext(t), M.SocksaddrFromNet(listener.Addr()))
		require.NoError(t, err)
		defer conn.Close()
		n, err := conn.Write(payload)
		require.NoError(t, err)
		require.Equal(t, len(payload), n)
		require.NoError(t, conn.Close())
		select {
		case receiver := <-accepted:
			require.NoError(t, receiver.SetReadDeadline(time.Now().Add(2*time.Second)))
			data, err := io.ReadAll(receiver)
			receiver.Close()
			require.NoError(t, err)
			require.True(t, bytes.Equal(payload, data), "an idle Close must preserve the queued payload: expected %d bytes, got %d", len(payload), len(data))
		case <-time.After(time.Second):
			t.Fatal("destination was not connected")
		}
	}
}

func TestHTTP3CloseInterruptsBlockedRead(t *testing.T) {
	server := startTestServer(t, ProtocolHTTP3)
	client := server.newClient(t, ProtocolHTTP3, testPassword, &testDialer{}, nil)
	conn, err := client.DialContext(testContext(t), startEchoServer(t))
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte("echo"))
	require.NoError(t, err)
	response := make([]byte, 4)
	_, err = io.ReadFull(conn, response)
	require.NoError(t, err)
	finished := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 1))
		finished <- err
	}()
	select {
	case err := <-finished:
		t.Fatalf("read did not wait for the silent peer: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	require.NoError(t, conn.Close())
	select {
	case err := <-finished:
		require.ErrorIs(t, err, net.ErrClosed)
	case <-time.After(time.Second):
		t.Fatal("Close did not interrupt the reader")
	}
	require.ErrorIs(t, conn.SetReadDeadline(time.Time{}), net.ErrClosed)
	require.ErrorIs(t, conn.SetWriteDeadline(time.Time{}), net.ErrClosed)
}

type delayedHTTP3Handler struct {
	Handler
	accepted chan *ServerConn
}

func (h *delayedHTTP3Handler) NewConnection(_ context.Context, conn *ServerConn, _ Metadata) {
	go func() {
		// Answer CONNECT without consuming the upload yet.
		_, _ = conn.Write(nil)
		h.accepted <- conn
	}()
}

func TestHTTP3GracefulCloseKeepsSessionActive(t *testing.T) {
	handler := &delayedHTTP3Handler{accepted: make(chan *ServerConn, 1)}
	service, err := NewService(ServiceOptions{
		Handler: handler,
		Users:   []auth.User{{Username: testUsername, Password: testPassword}},
	})
	require.NoError(t, err)
	t.Cleanup(func() { service.Close() })
	serverTLS, clientTLS := newTestTLS(t)
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { packetConn.Close() })
	go service.ServeQUIC(packetConn, serverTLS)
	server := &testServer{address: M.SocksaddrFromNet(packetConn.LocalAddr()), client: clientTLS}
	client := server.newClient(t, ProtocolHTTP3, testPassword, &testDialer{}, func(options *ClientOptions) {
		options.IdleTimeout = time.Millisecond
	})
	conn, err := client.DialContext(testContext(t), M.ParseSocksaddrHostPort("held.test", 443))
	require.NoError(t, err)
	receiver := <-handler.accepted
	defer receiver.Close()
	payload := bytes.Repeat([]byte("queued payload"), 1024)
	_, err = conn.Write(payload)
	require.NoError(t, err)
	session := conn.(*streamConn).session
	require.NoError(t, conn.Close())
	// Span the idle watcher's one-second tick while the peer has not consumed
	// the queued upload. The carrier is still in use by the graceful close.
	require.Never(t, func() bool { return session.ctx.Err() != nil }, 1200*time.Millisecond, 20*time.Millisecond)
	data, err := io.ReadAll(receiver)
	require.NoError(t, err)
	require.True(t, bytes.Equal(payload, data), "expected %d bytes, got %d", len(payload), len(data))
	require.NoError(t, receiver.Close())
	require.Eventually(t, func() bool { return session.streams.Load() == 0 }, time.Second, time.Millisecond)
}

func TestStreamClosedErrorHTTP3(t *testing.T) {
	for _, testCase := range []struct {
		err      error
		expected error
	}{
		{&http3.Error{Remote: true, ErrorCode: http3.ErrCodeNoError}, io.EOF},
		{E.Cause(&http3.Error{ErrorCode: http3.ErrCodeRequestCanceled}, "read"), net.ErrClosed},
		{&quic.StreamError{ErrorCode: quic.StreamErrorCode(http3.ErrCodeRequestCanceled)}, net.ErrClosed},
		{&http3.Error{Remote: true, ErrorCode: http3.ErrCodeFrameError}, nil},
		{&http3.Error{Remote: true, ErrorCode: errorCodeAuthenticationRequired}, nil},
	} {
		if got := streamClosedError(testCase.err); got != testCase.expected {
			t.Errorf("%v: got %v, want %v", testCase.err, got, testCase.expected)
		}
	}
}
