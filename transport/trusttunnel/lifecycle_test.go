package trusttunnel

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/auth"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"

	"github.com/stretchr/testify/require"
)

type stalledSessionDialer struct {
	started chan struct{}
	once    sync.Once
}

func (d *stalledSessionDialer) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	d.once.Do(func() { close(d.started) })
	<-ctx.Done()
	return nil, ctx.Err()
}

func (*stalledSessionDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	panic("unused")
}

func TestClientOpeningCancellation(t *testing.T) {
	for _, action := range []string{"close", "reset", "context", "waiter"} {
		t.Run(action, func(t *testing.T) {
			constructionCtx, cancelConstruction := context.WithCancel(context.Background())
			defer cancelConstruction()
			_, tlsConfig := newTestTLS(t)
			dialer := &stalledSessionDialer{started: make(chan struct{})}
			client, err := NewClient(ClientOptions{
				Context: constructionCtx, Dialer: dialer, Server: M.ParseSocksaddr("127.0.0.1:443"),
				TLSConfig: tlsConfig, Username: testUsername,
			})
			require.NoError(t, err)
			ctx, cancel := context.WithCancel(context.Background())
			dialDone := make(chan error, 1)
			go func() { dialDone <- client.Check(ctx) }()
			<-dialer.started
			defer func() {
				cancel()
				client.Close()
			}()

			done := make(chan struct{})
			go func() {
				defer close(done)
				switch action {
				case "close":
					client.Close()
				case "reset":
					client.Reset()
				case "context":
					cancelConstruction()
				case "waiter":
					waiterCtx, cancelWaiter := context.WithCancel(context.Background())
					defer cancelWaiter()
					time.AfterFunc(20*time.Millisecond, cancelWaiter)
					require.ErrorIs(t, client.Check(waiterCtx), context.Canceled)
				}
			}()
			select {
			case <-done:
			case <-time.After(time.Second):
				cancel()
				<-done
				t.Fatal("lifecycle operation waited for the opening caller to cancel")
			}
			if action == "waiter" {
				select {
				case err := <-dialDone:
					t.Fatalf("canceling a waiter interrupted the opening caller: %v", err)
				default:
				}
				cancel()
			}
			select {
			case err := <-dialDone:
				require.Error(t, err)
			case <-time.After(time.Second):
				cancel()
				<-dialDone
				t.Fatal("opening attempt survived cancellation")
			}
		})
	}
}

type contextBoundSessionDialer struct {
	testDialer
	contexts chan context.Context
}

func (d *contextBoundSessionDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.testDialer.DialContext(ctx, network, destination)
	if err == nil {
		// Some carriers retain their dialing context to interrupt pending I/O.
		context.AfterFunc(ctx, func() { conn.Close() })
		d.contexts <- ctx
	}
	return conn, err
}

func TestClientRetainsCarrierContext(t *testing.T) {
	protocols := []string{ProtocolHTTP2}
	if quicIncluded {
		protocols = append(protocols, ProtocolHTTP3)
	}
	for _, protocol := range protocols {
		for _, action := range []string{"close", "reset", "context"} {
			t.Run(protocol+"/"+action, func(t *testing.T) {
				server := startTestServer(t, protocol)
				constructionCtx, cancelConstruction := context.WithCancel(context.Background())
				defer cancelConstruction()
				dialer := &contextBoundSessionDialer{contexts: make(chan context.Context, 1)}
				client := server.newClient(t, protocol, testPassword, dialer, func(options *ClientOptions) {
					options.Context = constructionCtx
				})
				_, _, err := client.getSession(testContext(t))
				require.NoError(t, err)
				carrierCtx := <-dialer.contexts
				require.NoError(t, carrierCtx.Err(), "session publication canceled the carrier")
				require.NoError(t, client.Check(testContext(t)))
				switch action {
				case "close":
					client.Close()
				case "reset":
					client.Reset()
				case "context":
					cancelConstruction()
				}
				select {
				case <-carrierCtx.Done():
				case <-time.After(time.Second):
					t.Fatal("retiring the session did not cancel its carrier context")
				}
			})
		}
	}
}

func TestClientCarrierOutlivesOpeningCaller(t *testing.T) {
	protocols := []string{ProtocolHTTP2}
	if quicIncluded {
		protocols = append(protocols, ProtocolHTTP3)
	}
	for _, protocol := range protocols {
		for _, action := range []string{"cancel", "deadline"} {
			t.Run(protocol+"/"+action, func(t *testing.T) {
				server := startTestServer(t, protocol)
				dialer := &contextBoundSessionDialer{contexts: make(chan context.Context, 1)}
				client := server.newClient(t, protocol, testPassword, dialer, nil)
				type valueKey struct{}
				callerCtx := context.WithValue(context.Background(), valueKey{}, "carrier metadata")
				var cancelCaller context.CancelFunc
				if action == "deadline" {
					callerCtx, cancelCaller = context.WithTimeout(callerCtx, time.Second)
				} else {
					callerCtx, cancelCaller = context.WithCancel(callerCtx)
				}
				defer cancelCaller()
				destination := startEchoServer(t)
				first, err := client.DialContext(callerCtx, destination)
				require.NoError(t, err)
				defer first.Close()
				carrierCtx := <-dialer.contexts
				require.Equal(t, "carrier metadata", carrierCtx.Value(valueKey{}))
				second, err := client.DialContext(testContext(t), destination)
				require.NoError(t, err)
				defer second.Close()
				if action == "deadline" {
					<-callerCtx.Done()
				} else {
					cancelCaller()
				}
				require.NoError(t, carrierCtx.Err(), "the opening caller ended a shared carrier")
				echoRoundTrip(t, first, 4096)
				echoRoundTrip(t, second, 4096)
				require.NoError(t, client.Check(testContext(t)))
			})
		}
	}
}

func TestClientOpeningReportsCallerDeadline(t *testing.T) {
	_, tlsConfig := newTestTLS(t)
	dialer := &stalledSessionDialer{started: make(chan struct{})}
	client, err := NewClient(ClientOptions{
		Dialer: dialer, Server: M.ParseSocksaddr("127.0.0.1:443"), TLSConfig: tlsConfig, Username: testUsername,
	})
	require.NoError(t, err)
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, client.Check(ctx), context.DeadlineExceeded)
}

// Model a TLS implementation finishing just as its caller is canceled. The
// session publisher must fence this result even if the handshake returns nil.
type heldHandshakeConfig struct {
	*testTLSConfig
	ready   chan struct{}
	release chan struct{}
	once    *sync.Once
}

func (c *heldHandshakeConfig) Clone() aTLS.Config {
	return &heldHandshakeConfig{c.testTLSConfig.Clone().(*testTLSConfig), c.ready, c.release, c.once}
}

func (c *heldHandshakeConfig) ClientHandshake(ctx context.Context, conn net.Conn) (aTLS.Conn, error) {
	tlsConn, err := aTLS.ClientHandshake(ctx, conn, c.testTLSConfig)
	if err == nil {
		c.once.Do(func() {
			close(c.ready)
			<-c.release
		})
	}
	return tlsConn, err
}

func TestClientOpeningCannotPublishAfterRetirement(t *testing.T) {
	for _, action := range []string{"reset", "close", "context"} {
		t.Run(action, func(t *testing.T) {
			server := startTestServer(t, ProtocolHTTP2)
			constructionCtx, cancelConstruction := context.WithCancel(context.Background())
			defer cancelConstruction()
			tlsConfig := &heldHandshakeConfig{
				testTLSConfig: server.client, ready: make(chan struct{}), release: make(chan struct{}), once: new(sync.Once),
			}
			client, err := NewClient(ClientOptions{
				Context: constructionCtx, Dialer: &testDialer{}, Server: server.address,
				TLSConfig: tlsConfig, Username: testUsername, Password: testPassword,
			})
			require.NoError(t, err)
			defer client.Close()
			done := make(chan error, 1)
			go func() {
				_, _, err := client.getSession(testContext(t))
				done <- err
			}()
			<-tlsConfig.ready
			retired := make(chan struct{})
			go func() {
				switch action {
				case "reset":
					client.Reset()
				case "close":
					client.Close()
				case "context":
					cancelConstruction()
				}
				close(retired)
			}()
			select {
			case <-retired:
			case <-time.After(time.Second):
				close(tlsConfig.release)
				<-retired
				<-done
				t.Fatal("retirement waited for the network operation")
			}
			close(tlsConfig.release)
			require.Error(t, <-done)
			client.access.Lock()
			published := client.session
			client.access.Unlock()
			require.Nil(t, published, "a retired handshake published a session")
			if action == "reset" {
				require.NoError(t, client.Check(testContext(t)), "Reset must permit a new session")
			}
		})
	}
}

type flowControlledHandler struct {
	Handler
	accepted chan *ServerConn
	written  chan error
	finished chan struct{}
}

func (h *flowControlledHandler) NewConnection(ctx context.Context, conn *ServerConn, metadata Metadata) {
	if metadata.Destination.Fqdn != "blocked.test" {
		h.Handler.NewConnection(ctx, conn, metadata)
		return
	}
	context.AfterFunc(ctx, func() { close(h.finished) })
	h.accepted <- conn
	go func() {
		_, err := conn.Write(make([]byte, 32<<20))
		h.written <- err
	}()
}

func TestServerCloseInterruptsFlowControlledWrite(t *testing.T) {
	protocols := []string{ProtocolHTTP2}
	if quicIncluded {
		protocols = append(protocols, ProtocolHTTP3)
	}
	for _, protocol := range protocols {
		t.Run(protocol, func(t *testing.T) {
			handler := &flowControlledHandler{
				Handler: &testHandler{}, accepted: make(chan *ServerConn, 1), written: make(chan error, 1), finished: make(chan struct{}),
			}
			service, err := NewService(ServiceOptions{Handler: handler, Users: []auth.User{{Username: testUsername, Password: testPassword}}})
			require.NoError(t, err)
			defer service.Close()
			serverTLS, clientTLS := newTestTLS(t)
			server := &testServer{service: service, client: clientTLS}
			if protocol == ProtocolHTTP3 {
				listener, err := net.ListenPacket(N.NetworkUDP, "127.0.0.1:0")
				require.NoError(t, err)
				defer listener.Close()
				server.address = M.SocksaddrFromNet(listener.LocalAddr())
				go service.ServeQUIC(listener, serverTLS)
			} else {
				listener, err := net.Listen(N.NetworkTCP, "127.0.0.1:0")
				require.NoError(t, err)
				server.address = M.SocksaddrFromNet(listener.Addr())
				go service.ServeTCP(listener, serverTLS)
			}
			client := server.newClient(t, protocol, testPassword, &testDialer{}, nil)
			echo, err := client.DialContext(testContext(t), startEchoServer(t))
			require.NoError(t, err)
			defer echo.Close()
			conn, err := client.DialContext(testContext(t), M.ParseSocksaddr("blocked.test:443"))
			require.NoError(t, err)
			defer conn.Close()
			serverConn := <-handler.accepted
			select {
			case err := <-handler.written:
				t.Fatalf("write did not block on flow control: %v", err)
			case <-time.After(100 * time.Millisecond):
			}
			closed := make(chan struct{})
			go func() { serverConn.Close(); close(closed) }()
			select {
			case <-closed:
			case <-time.After(time.Second):
				client.Close()
				service.Close()
				<-closed
				t.Fatal("Close waited behind the flow-controlled response writer")
			}
			require.Error(t, <-handler.written)
			select {
			case <-handler.finished:
			case <-time.After(time.Second):
				t.Fatal("Close did not release the request handler")
			}
			// Closing one stream must leave the carrier and unrelated streams usable.
			client.access.Lock()
			session := client.session
			client.access.Unlock()
			payload := []byte("carrier survives")
			_, err = echo.Write(payload)
			require.NoError(t, err)
			reply := make([]byte, len(payload))
			_, err = io.ReadFull(echo, reply)
			require.NoError(t, err)
			require.Equal(t, payload, reply)
			client.access.Lock()
			current := client.session
			client.access.Unlock()
			require.Same(t, session, current)
		})
	}
}
