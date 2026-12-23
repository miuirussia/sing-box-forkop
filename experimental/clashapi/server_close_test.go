package clashapi

import (
	"context"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/observable"
	"github.com/sagernet/ws"
	"github.com/sagernet/ws/wsutil"

	"github.com/stretchr/testify/require"
)

func TestScopeCloseStopsWebsocketsWithoutCancellingParent(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	factory := log.NewDefaultFactory(parent, log.Formatter{}, io.Discard, "", nil, true)
	require.NoError(t, factory.Start())
	defer factory.Close()
	component, err := NewServer(clashTestContext(parent), factory, option.ClashAPIOptions{ExternalController: freeAddress(t)})
	require.NoError(t, err)
	server := component.(*Server)
	scope := adapter.NewScope(parent, log.NewNOPFactory().NewLogger("scope"))
	require.NoError(t, server.Start(adapter.StartStateStarted, scope))
	defer scope.Close()
	var connections []struct {
		path string
		conn net.Conn
	}
	for _, path := range []string{"/traffic", "/memory", "/connections", "/logs"} {
		conn, _, _, err := ws.Dial(context.Background(), "ws://"+server.httpServer.Addr+path)
		require.NoError(t, err, path)
		defer conn.Close()
		connections = append(connections, struct {
			path string
			conn net.Conn
		}{path, conn})
	}
	require.NoError(t, scope.Close())
	require.NoError(t, parent.Err(), "closing the controller must leave its parent alive")
	for _, connection := range connections {
		// These sockets can have a snapshot buffered before the close.
		require.NoError(t, connection.conn.SetReadDeadline(time.Now().Add(time.Second)))
		for {
			_, _, err := wsutil.ReadServerData(connection.conn)
			if err != nil {
				if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
					t.Errorf("%s websocket remained open after scope close", connection.path)
				}
				break
			}
		}
	}
}

type closingLogFactory struct {
	log.ObservableFactory
	unsubscribed chan struct{}
}

func (f *closingLogFactory) UnSubscribe(subscription observable.Subscription[log.Entry]) {
	f.ObservableFactory.UnSubscribe(subscription)
	close(f.unsubscribed)
}

type observedWriteListener struct {
	net.Listener
	writing chan struct{}
}

func (l *observedWriteListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		tcpConn.SetWriteBuffer(1024)
	}
	return &observedWriteConn{Conn: conn, writing: l.writing}, nil
}

type observedWriteConn struct {
	net.Conn
	writing chan struct{}
}

func (c *observedWriteConn) Write(p []byte) (int, error) {
	if len(p) > 512*1024 {
		select {
		case c.writing <- struct{}{}:
		default:
		}
	}
	return c.Conn.Write(p)
}

func TestScopeCloseUnblocksStreamingWrites(t *testing.T) {
	for _, websocket := range []bool{false, true} {
		name := "http"
		if websocket {
			name = "websocket"
		}
		t.Run(name, func(t *testing.T) {
			parent, cancel := context.WithCancel(context.Background())
			defer cancel()
			factory := &closingLogFactory{
				ObservableFactory: log.NewDefaultFactory(parent, log.Formatter{}, io.Discard, "", nil, true),
				unsubscribed:      make(chan struct{}),
			}
			require.NoError(t, factory.Start())
			defer factory.Close()
			component, err := NewServer(clashTestContext(parent), factory, option.ClashAPIOptions{})
			require.NoError(t, err)
			server := component.(*Server)
			host := httptest.NewUnstartedServer(server.httpServer.Handler)
			writing := make(chan struct{}, 1)
			host.Listener = &observedWriteListener{Listener: host.Listener, writing: writing}
			host.Start()
			defer host.Close()
			server.httpServer = host.Config
			scope := adapter.NewScope(parent, log.NewNOPFactory().NewLogger("scope"))
			scope.Add(server.close)
			defer scope.Close()
			var conn net.Conn
			if websocket {
				conn, _, _, err = ws.Dial(context.Background(), "ws"+strings.TrimPrefix(host.URL, "http")+"/logs")
			} else {
				conn, err = net.Dial("tcp", host.Listener.Addr().String())
				if err == nil {
					_, err = io.WriteString(conn, "GET /logs HTTP/1.1\r\nHost: localhost\r\n\r\n")
				}
			}
			require.NoError(t, err)
			defer conn.Close()
			// The client deliberately stops reading as a large log frame is written.
			message := strings.Repeat("x", 1<<20)
			untilWrite := time.NewTicker(10 * time.Millisecond)
			defer untilWrite.Stop()
			deadline := time.After(2 * time.Second)
		loop:
			for {
				factory.Logger().Info(message)
				select {
				case <-writing:
					break loop
				case <-untilWrite.C:
				case <-deadline:
					t.Fatal("stream did not begin writing")
				}
			}
			require.NoError(t, scope.Close())
			select {
			case <-factory.unsubscribed:
			case <-time.After(time.Second):
				t.Fatal("scope close left the log subscriber blocked in Write")
			}
			require.NoError(t, parent.Err())
		})
	}
}
