//go:build with_quic

package v2rayquic

import (
	"context"
	gotls "crypto/tls"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type testDialer struct {
	N.Dialer
	dial func(context.Context, string, M.Socksaddr) (net.Conn, error)
}

func (d testDialer) DialContext(ctx context.Context, network string, address M.Socksaddr) (net.Conn, error) {
	return d.dial(ctx, network, address)
}

func newTestClient(t *testing.T, ctx context.Context, dialer N.Dialer, address M.Socksaddr) *Client {
	t.Helper()
	config, err := tls.NewClient(ctx, logger.NOP(), "localhost", option.OutboundTLSOptions{Enabled: true, Insecure: true})
	require.NoError(t, err)
	transport, err := NewClient(ctx, dialer, address, option.V2RayQUICOptions{}, config)
	require.NoError(t, err)
	client := transport.(*Client)
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func TestCanceledDialDoesNotStartConnection(t *testing.T) {
	var dials atomic.Int32
	client := newTestClient(t, t.Context(), testDialer{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("unexpected dial")
	}}, M.ParseSocksaddr("127.0.0.1:443"))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := client.DialContext(ctx)
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, dials.Load())
}

func TestDialDeadlineWithUDPBlackhole(t *testing.T) {
	blackhole, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer blackhole.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client := newTestClient(t, ctx, N.SystemDialer, M.SocksaddrFromNet(blackhole.LocalAddr()))
	caller, stopCaller := context.WithTimeout(t.Context(), 60*time.Millisecond)
	defer stopCaller()
	done := make(chan error, 1)
	go func() { _, err := client.DialContext(caller); done <- err }()
	select {
	case err = <-done:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(time.Second):
		cancel()
		<-done
		t.Fatal("QUIC establishment ignored the caller's deadline")
	}
}

func TestWaitingDialCanCancelAndResetStopsEstablishment(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started := make(chan struct{})
	var startOnce sync.Once
	client := newTestClient(t, ctx, testDialer{dial: func(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
		startOnce.Do(func() { close(started) })
		<-ctx.Done()
		return nil, ctx.Err()
	}}, M.ParseSocksaddr("127.0.0.1:443"))
	first := make(chan error, 1)
	go func() { _, err := client.DialContext(t.Context()); first <- err }()
	<-started
	caller, stopCaller := context.WithTimeout(t.Context(), 60*time.Millisecond)
	defer stopCaller()
	waiter := make(chan error, 1)
	go func() { _, err := client.DialContext(caller); waiter <- err }()
	select {
	case err := <-waiter:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(time.Second):
		cancel()
		<-first
		<-waiter
		t.Fatal("a caller waiting for the establishment gate ignored cancellation")
	}
	closed := make(chan error, 1)
	go func() { closed <- client.Close() }()
	select {
	case err := <-closed:
		require.NoError(t, err)
	case <-time.After(time.Second):
		cancel()
		<-closed
		t.Fatal("Close blocked behind the pending network dial")
	}
	select {
	case err := <-first:
		require.ErrorIs(t, err, net.ErrClosed)
	case <-time.After(time.Second):
		cancel()
		<-first
		t.Fatal("Close did not cancel pending establishment")
	}
}

func TestResetDiscardsLateDial(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	releaseDial := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseDial)
	raw, peer := net.Pipe()
	defer raw.Close()
	defer peer.Close()
	client := newTestClient(t, t.Context(), testDialer{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		close(started)
		<-release // A carrier can finish after cancellation has already won.
		return raw, nil
	}}, M.ParseSocksaddr("127.0.0.1:443"))
	done := make(chan error, 1)
	go func() { _, err := client.DialContext(t.Context()); done <- err }()
	<-started
	closed := make(chan error, 1)
	go func() { closed <- client.Close() }()
	select {
	case err := <-closed:
		require.NoError(t, err)
	case <-time.After(time.Second):
		releaseDial()
		raw.Close()
		<-closed
		<-done
		t.Fatal("reset waited for a dialer that had not returned")
	}
	releaseDial()
	select {
	case err := <-done:
		require.ErrorIs(t, err, net.ErrClosed)
	case <-time.After(time.Second):
		raw.Close()
		<-done
		t.Fatal("stale establishment survived reset")
	}
	require.Nil(t, client.conn.Load())
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		require.ErrorIs(t, err, io.ErrClosedPipe)
	}
	_, err := peer.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)
}

func newEchoServer(t *testing.T) M.Socksaddr {
	t.Helper()
	certificateServer := httptest.NewTLSServer(nil)
	certificate := certificateServer.TLS.Certificates[0]
	certificateServer.Close()
	listener, err := quic.ListenAddr("127.0.0.1:0", &gotls.Config{
		Certificates: []gotls.Certificate{certificate}, NextProtos: []string{"h3"},
	}, &quic.Config{})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	var workers sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept(ctx)
			if err != nil {
				return
			}
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer conn.CloseWithError(0, "")
				for {
					stream, err := conn.AcceptStream(ctx)
					if err != nil {
						return
					}
					workers.Add(1)
					go func() {
						defer workers.Done()
						defer stream.Close()
						_, _ = io.Copy(stream, stream)
					}()
				}
			}()
		}
	}()
	t.Cleanup(func() {
		cancel()
		listener.Close()
		<-done
		workers.Wait()
	})
	return M.SocksaddrFromNet(listener.Addr())
}

func requireEcho(t *testing.T, conn net.Conn) {
	t.Helper()
	require.NoError(t, conn.SetDeadline(time.Now().Add(time.Second)))
	_, err := conn.Write([]byte("ping"))
	require.NoError(t, err)
	var response [4]byte
	_, err = io.ReadFull(conn, response[:])
	require.NoError(t, err)
	require.Equal(t, "ping", string(response[:]))
}

func TestSharedSessionSurvivesCallerCancellationAndResets(t *testing.T) {
	address := newEchoServer(t)
	var dials atomic.Int32
	carriers := make(chan context.Context, 2)
	client := newTestClient(t, t.Context(), testDialer{dial: func(ctx context.Context, network string, address M.Socksaddr) (net.Conn, error) {
		conn, err := N.SystemDialer.DialContext(ctx, network, address)
		if err == nil {
			dials.Add(1)
			carriers <- ctx
			// Model a detour that retains its carrier's lifetime context.
			context.AfterFunc(ctx, func() { conn.Close() })
		}
		return conn, err
	}}, address)
	caller, cancel := context.WithCancel(t.Context())
	defer cancel()
	first, err := client.DialContext(caller)
	require.NoError(t, err)
	defer first.Close()
	requireEcho(t, first)
	carrierContext := <-carriers
	cancel()
	require.NoError(t, carrierContext.Err(), "the published carrier must own its lifetime")
	requireEcho(t, first)
	second, err := client.DialContext(t.Context())
	require.NoError(t, err)
	defer second.Close()
	requireEcho(t, second)
	require.Same(t, first.(*StreamWrapper).Conn, second.(*StreamWrapper).Conn)
	require.EqualValues(t, 1, dials.Load())
	client.CloseIdleConnections()
	requireEcho(t, second)
	require.NoError(t, client.Close())
	select {
	case <-carrierContext.Done():
	case <-time.After(time.Second):
		t.Fatal("reset did not release the session context")
	}
	third, err := client.DialContext(t.Context())
	require.NoError(t, err, "Close is also used to reset transports after interface updates")
	defer third.Close()
	requireEcho(t, third)
	require.EqualValues(t, 2, dials.Load())
}
