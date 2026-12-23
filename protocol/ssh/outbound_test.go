package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	xssh "golang.org/x/crypto/ssh"
)

type sshTestServer struct {
	listener net.Listener
	access   sync.Mutex
	conns    map[net.Conn]bool
	workers  sync.WaitGroup
}

func newSSHTestServer(t *testing.T, beforeAccept ...func()) *sshTestServer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := xssh.NewSignerFromKey(key)
	require.NoError(t, err)
	config := &xssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(signer)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &sshTestServer{listener: listener, conns: make(map[net.Conn]bool)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			server.access.Lock()
			server.conns[conn] = true
			server.access.Unlock()
			server.workers.Add(1)
			go func() {
				defer server.workers.Done()
				defer conn.Close()
				defer func() {
					server.access.Lock()
					delete(server.conns, conn)
					server.access.Unlock()
				}()
				client, channels, requests, handshakeErr := xssh.NewServerConn(conn, config)
				if handshakeErr != nil {
					return
				}
				defer client.Close()
				go xssh.DiscardRequests(requests)
				for channel := range channels {
					for _, hook := range beforeAccept {
						hook()
					}
					stream, requests, acceptErr := channel.Accept()
					if acceptErr != nil {
						continue
					}
					go xssh.DiscardRequests(requests)
					server.workers.Add(1)
					go func() {
						defer server.workers.Done()
						defer stream.Close()
						_, _ = io.Copy(stream, stream)
					}()
				}
			}()
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		<-done
		server.terminateSessions()
		server.workers.Wait()
	})
	return server
}

func (s *sshTestServer) terminateSessions() {
	s.access.Lock()
	conns := make([]net.Conn, 0, len(s.conns))
	for conn := range s.conns {
		conns = append(conns, conn)
	}
	s.access.Unlock()
	for _, conn := range conns {
		conn.Close()
	}
}

func newSSHTestOutbound(t *testing.T, address net.Addr, dialer N.Dialer) (*Outbound, *adapter.Scope) {
	t.Helper()
	outbound := &Outbound{
		logger: logger.NOP(), dialer: dialer, serverAddr: M.SocksaddrFromNet(address),
		user: "test", clientVersion: "SSH-2.0-test",
	}
	scope := adapter.NewScope(t.Context(), logger.NOP())
	require.NoError(t, outbound.Start(adapter.StartStateInitialize, scope))
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	return outbound, scope
}

func sshTestEcho(ctx context.Context, outbound *Outbound) error {
	conn, err := outbound.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:80"))
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err = conn.Write([]byte("ping")); err != nil {
		return err
	}
	_, err = io.ReadFull(conn, make([]byte, 4))
	return err
}

func TestOutboundConcurrentLifecycle(t *testing.T) {
	server := newSSHTestServer(t)
	outbound, scope := newSSHTestOutbound(t, server.listener.Addr(), N.SystemDialer)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	finished := make(chan struct{})
	stop := make(chan struct{})
	go func() {
		defer close(finished)
		timer := time.NewTicker(100 * time.Microsecond)
		defer timer.Stop()
		var updates int
		for {
			select {
			case <-stop:
				return
			case <-timer.C:
				outbound.InterfaceUpdated(ctx)
				updates++
				if updates%8 == 0 {
					server.terminateSessions()
				}
			}
		}
	}()
	for range 60 {
		client, err := outbound.connect(ctx)
		if err == nil {
			outbound.releaseStream(client, false)
		}
	}
	close(stop)
	<-finished
	require.NoError(t, sshTestEcho(ctx, outbound), "the outbound must reconnect after resets")
	closed := make(chan error, 1)
	go func() { closed <- scope.Close() }()
	server.terminateSessions()
	require.NoError(t, <-closed)
}

type sshTestDialer struct {
	N.Dialer
	dial func(context.Context, string, M.Socksaddr) (net.Conn, error)
}

func (d *sshTestDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return d.dial(ctx, network, destination)
}

type sshBlockingCloseConn struct {
	net.Conn
	armed   atomic.Bool
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (c *sshBlockingCloseConn) Close() error {
	if c.armed.Load() {
		c.once.Do(func() { close(c.started) })
		<-c.release
	}
	return c.Conn.Close()
}

func TestOutboundResetDetachesBeforeClose(t *testing.T) {
	server := newSSHTestServer(t)
	var first *sshBlockingCloseConn
	dialer := &sshTestDialer{Dialer: N.SystemDialer}
	dialer.dial = func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		conn, err := N.SystemDialer.DialContext(ctx, network, destination)
		if err != nil || first != nil {
			return conn, err
		}
		first = &sshBlockingCloseConn{Conn: conn, started: make(chan struct{}), release: make(chan struct{})}
		return first, nil
	}
	outbound, _ := newSSHTestOutbound(t, server.listener.Addr(), dialer)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	oldClient, err := outbound.connect(ctx)
	require.NoError(t, err)
	first.armed.Store(true)
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(first.release) }) }
	t.Cleanup(release)
	resetDone := make(chan struct{})
	go func() { outbound.InterfaceUpdated(ctx); close(resetDone) }()
	select {
	case <-first.started:
	case <-ctx.Done():
		t.Fatal("reset did not close the old session")
	}
	newClient, err := outbound.connect(ctx)
	require.NoError(t, err)
	require.NotSame(t, oldClient, newClient)
	outbound.SetKeepIdleConnections(false)
	outbound.releaseStream(oldClient, false)
	outbound.CloseIdleConnections()
	release()
	<-resetDone
	require.Error(t, oldClient.Wait())
	require.NoError(t, sshTestEcho(ctx, outbound), "old-session cleanup must preserve the newer session")
	outbound.clientAccess.Lock()
	require.Same(t, newClient, outbound.client)
	outbound.clientAccess.Unlock()
	outbound.releaseStream(newClient, false)
}

func TestOutboundCancelPendingConnection(t *testing.T) {
	for _, action := range []string{"reset", "shutdown"} {
		for _, stage := range []string{"dial", "handshake"} {
			t.Run(action+"/"+stage, func(t *testing.T) {
				server := newSSHTestServer(t)
				started := make(chan struct{})
				address := server.listener.Addr()
				dialer := &sshTestDialer{Dialer: N.SystemDialer}
				dialer.dial = func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
					close(started)
					<-ctx.Done()
					return nil, ctx.Err()
				}
				if stage == "handshake" {
					listener, err := net.Listen("tcp", "127.0.0.1:0")
					require.NoError(t, err)
					address = listener.Addr()
					dialer.dial = N.SystemDialer.DialContext
					peerDone := make(chan struct{})
					go func() {
						defer close(peerDone)
						conn, err := listener.Accept()
						if err != nil {
							return
						}
						defer conn.Close()
						close(started)
						// A silent local peer leaves the client waiting for the SSH banner.
						_, _ = io.Copy(io.Discard, conn)
					}()
					t.Cleanup(func() { listener.Close(); <-peerDone })
				}
				outbound, scope := newSSHTestOutbound(t, address, dialer)
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				connected := make(chan error, 1)
				go func() { _, err := outbound.connect(ctx); connected <- err }()
				<-started
				waitContext, cancelWait := context.WithTimeout(t.Context(), 20*time.Millisecond)
				defer cancelWait()
				waiting := make(chan error, 1)
				go func() { _, err := outbound.connect(waitContext); waiting <- err }()
				select {
				case err := <-waiting:
					require.ErrorIs(t, err, context.DeadlineExceeded)
				case <-time.After(time.Second):
					t.Fatal("waiting caller did not honor its deadline")
				}
				closed := make(chan error, 1)
				go func() {
					if action == "shutdown" {
						closed <- scope.Close()
					} else {
						outbound.InterfaceUpdated(ctx)
						closed <- nil
					}
				}()
				select {
				case err := <-closed:
					require.NoError(t, err)
				case <-time.After(time.Second):
					t.Fatal("lifecycle operation waited for the pending connection")
				}
				select {
				case err := <-connected:
					require.Error(t, err)
				case <-time.After(time.Second):
					t.Fatal("lifecycle operation did not cancel the pending connection")
				}
				if action == "reset" {
					outbound.dialer = N.SystemDialer
					outbound.serverAddr = M.SocksaddrFromNet(server.listener.Addr())
					require.NoError(t, sshTestEcho(ctx, outbound))
				} else {
					_, err := outbound.connect(ctx)
					require.ErrorIs(t, err, net.ErrClosed)
				}
			})
		}
	}
}

func TestOutboundCarrierContextLifetime(t *testing.T) {
	server := newSSHTestServer(t)
	var carrierContext context.Context
	dialer := &sshTestDialer{Dialer: N.SystemDialer}
	dialer.dial = func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		conn, err := N.SystemDialer.DialContext(ctx, network, destination)
		if err == nil {
			carrierContext = ctx
			context.AfterFunc(ctx, func() { conn.Close() })
		}
		return conn, err
	}
	outbound, scope := newSSHTestOutbound(t, server.listener.Addr(), dialer)
	callerContext, cancelCaller := context.WithCancel(t.Context())
	defer cancelCaller()
	client, err := outbound.connect(callerContext)
	require.NoError(t, err)
	cancelCaller()
	require.NoError(t, carrierContext.Err(), "the carrier belongs to the published session")
	require.NoError(t, sshTestEcho(t.Context(), outbound))
	_, err = outbound.connect(callerContext)
	require.ErrorIs(t, err, context.Canceled, "a canceled caller must not reuse the live session")
	outbound.clientAccess.Lock()
	require.Same(t, client, outbound.client)
	outbound.clientAccess.Unlock()
	require.NoError(t, scope.Close())
	require.Error(t, carrierContext.Err(), "shutdown must release the carrier context")
}

func TestOutboundCancelPendingChannel(t *testing.T) {
	requested := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	server := newSSHTestServer(t, func() {
		once.Do(func() {
			close(requested)
			<-release
		})
	})
	var releaseOnce sync.Once
	releaseChannel := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseChannel)
	outbound, _ := newSSHTestOutbound(t, server.listener.Addr(), N.SystemDialer)
	client, err := outbound.connect(t.Context())
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dialed := make(chan error, 1)
	go func() {
		conn, err := outbound.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:80"))
		if conn != nil {
			conn.Close()
		}
		dialed <- err
	}()
	select {
	case <-requested:
	case <-time.After(time.Second):
		t.Fatal("server did not receive the channel request")
	}
	cancel()
	select {
	case err := <-dialed:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("DialContext waited for the remote target after caller cancellation")
	}
	outbound.clientAccess.Lock()
	require.Equal(t, 1, outbound.streams, "a canceled channel must release its session reference")
	outbound.clientAccess.Unlock()
	releaseChannel()
	require.NoError(t, sshTestEcho(t.Context(), outbound))
	outbound.clientAccess.Lock()
	require.Same(t, client, outbound.client, "canceling one channel must preserve the shared session")
	outbound.clientAccess.Unlock()
	outbound.releaseStream(client, false)
}
