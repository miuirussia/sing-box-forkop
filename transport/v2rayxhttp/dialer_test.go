package xhttp

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/common/xray/buf"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type waitingDialer struct {
	N.Dialer
	started chan struct{}
	release chan struct{}
}

func (d *waitingDialer) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	close(d.started)
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-d.release:
		return nil, net.ErrClosed
	}
}

func TestOpenStreamCancelsPendingDial(t *testing.T) {
	dialer := &waitingDialer{started: make(chan struct{}), release: make(chan struct{})}
	defer close(dialer.release)
	client := createHTTPClient(context.Background(), M.ParseSocksaddr("127.0.0.1:80"), dialer, &option.V2RayXHTTPBaseOptions{}, nil)
	defer client.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan error, 1)
	go func() {
		body, _, _, err := client.OpenStream(ctx, "http://example.test/x", "session", nil, false)
		if body != nil {
			body.Close()
		}
		finished <- err
	}()
	select {
	case <-dialer.started:
	case <-time.After(time.Second):
		t.Fatal("dial did not start")
	}
	cancel()
	select {
	case err := <-finished:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("OpenStream ignored cancellation during dialing")
	}
}

func TestOpenStreamCancelsPendingTLSHandshake(t *testing.T) {
	for _, alpn := range []string{"http/1.1", "h2"} {
		t.Run(alpn, func(t *testing.T) {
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
			destination := M.SocksaddrFromNet(listener.Addr())
			config, err := tls.NewClient(context.Background(), log.NewNOPFactory().NewLogger("test"), destination.AddrString(), option.OutboundTLSOptions{
				Enabled: true, Insecure: true, ALPN: []string{alpn},
			})
			require.NoError(t, err)
			client := createHTTPClient(context.Background(), destination, N.SystemDialer, &option.V2RayXHTTPBaseOptions{}, config)
			defer client.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			finished := make(chan error, 1)
			go func() {
				body, _, _, err := client.OpenStream(ctx, "https://example.test/x", "session", nil, false)
				if body != nil {
					body.Close()
				}
				finished <- err
			}()
			select {
			case conn := <-accepted:
				defer conn.Close()
			case <-time.After(time.Second):
				t.Fatal("TLS connection was not opened")
			}
			select {
			case err := <-finished:
				require.ErrorIs(t, err, context.DeadlineExceeded)
			case <-time.After(time.Second):
				t.Fatal("OpenStream ignored deadline during TLS handshake")
			}
		})
	}
}

func TestOpenStreamSurvivesCallerCancellationAfterDial(t *testing.T) {
	more := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("a"))
		w.(http.Flusher).Flush()
		select {
		case <-more:
			w.Write([]byte("b"))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		case <-r.Context().Done():
		}
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	destination := M.SocksaddrFromNet(server.Listener.Addr())
	config, err := tls.NewClient(context.Background(), log.NewNOPFactory().NewLogger("test"), destination.AddrString(), option.OutboundTLSOptions{
		Enabled: true, Insecure: true, ALPN: []string{"h2"},
	})
	require.NoError(t, err)
	client := createHTTPClient(context.Background(), destination, N.SystemDialer, &option.V2RayXHTTPBaseOptions{}, config)
	defer client.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	body, _, _, err := client.OpenStream(ctx, server.URL+"/session", "session", nil, false)
	require.NoError(t, err)
	defer body.Close()
	buffer := make([]byte, 1)
	_, err = io.ReadFull(body, buffer)
	require.NoError(t, err)
	cancel()
	close(more)
	_, err = io.ReadFull(body, buffer)
	require.NoError(t, err)
	require.Equal(t, "b", string(buffer))
}

// One failed request leaves the other sessions on its connection alone: the client takes no new sessions,
// as Xray's does, and its connections close once the last of them is over.
func TestFailedRequestKeepsItsNeighbours(t *testing.T) {
	more := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/fail") {
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("a"))
		w.(http.Flusher).Flush()
		select {
		case <-more:
			w.Write([]byte("b"))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		case <-r.Context().Done():
		}
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	destination := M.ParseSocksaddr(server.Listener.Addr().String())
	tlsConfig, err := tls.NewClient(context.Background(), log.NewNOPFactory().NewLogger("test"), destination.AddrString(), option.OutboundTLSOptions{
		Enabled:  true,
		Insecure: true,
		ALPN:     []string{"h2"},
	})
	require.NoError(t, err)
	client := createHTTPClient(context.Background(), destination, N.SystemDialer, &option.V2RayXHTTPBaseOptions{}, tlsConfig).(*DefaultDialerClient)
	download, _, _, err := client.OpenStream(context.Background(), server.URL+"/session", "session", nil, false)
	require.NoError(t, err)
	defer download.Close()
	received := make([]byte, 1)
	_, err = io.ReadFull(download, received)
	require.NoError(t, err)

	err = client.PostPacket(context.Background(), server.URL+"/fail", "session", "0", buf.MergeBytes(nil, []byte("upload")))
	require.Error(t, err)
	require.True(t, client.IsClosed())

	close(more)
	_, err = io.ReadFull(download, received)
	require.NoError(t, err)
	require.Equal(t, "b", string(received))
}

// A post its session gives up, as a close does with the posts the server has not answered, is no failure of
// the connection: the client stays in service for the other sessions.
func TestCancelledPostKeepsTheClient(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	destination := M.ParseSocksaddr(server.Listener.Addr().String())
	tlsConfig, err := tls.NewClient(context.Background(), log.NewNOPFactory().NewLogger("test"), destination.AddrString(), option.OutboundTLSOptions{
		Enabled:  true,
		Insecure: true,
		ALPN:     []string{"h2"},
	})
	require.NoError(t, err)
	client := createHTTPClient(context.Background(), destination, N.SystemDialer, &option.V2RayXHTTPBaseOptions{}, tlsConfig).(*DefaultDialerClient)
	defer client.Close()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	err = client.PostPacket(ctx, server.URL+"/session", "session", "0", buf.MergeBytes(nil, []byte("upload")))
	require.ErrorIs(t, err, context.Canceled)
	require.False(t, client.IsClosed())
}
