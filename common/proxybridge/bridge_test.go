package proxybridge

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type echoConnectionManager struct{ adapter.ConnectionManager }

func (echoConnectionManager) NewConnection(_ context.Context, _ N.Dialer, conn net.Conn, _ adapter.InboundContext, _ N.CloseHandlerFunc) {
	go func() {
		defer conn.Close()
		if N.ReportConnHandshakeSuccess(conn, nil) == nil {
			_, _ = io.Copy(conn, conn)
		}
	}()
}

func newTestBridge(t *testing.T, ctx context.Context) *Bridge {
	t.Helper()
	ctx = service.ContextWith[adapter.ConnectionManager](ctx, echoConnectionManager{})
	bridge, err := New(ctx, logger.NOP(), "test", N.SystemDialer)
	require.NoError(t, err)
	require.NoError(t, bridge.Start())
	t.Cleanup(func() { _ = bridge.Close() })
	return bridge
}

func dialTestBridge(t *testing.T, bridge *Bridge) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", M.ParseSocksaddrHostPort("127.0.0.1", bridge.Port()).String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(time.Second)))
	return conn
}

func requireClosedConnection(t *testing.T, conn net.Conn) {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(300*time.Millisecond)))
	_, err := conn.Read(make([]byte, 1))
	require.Error(t, err)
	if networkErr, ok := err.(net.Error); ok {
		require.False(t, networkErr.Timeout(), "connection remained open")
	}
}

func TestRejectedHandshakeClosesConnection(t *testing.T) {
	bridge := newTestBridge(t, t.Context())
	conn := dialTestBridge(t, bridge)
	_, err := conn.Write([]byte{5, 1, 0})
	require.NoError(t, err)
	var response [2]byte
	_, err = io.ReadFull(conn, response[:])
	require.NoError(t, err)
	require.Equal(t, [2]byte{5, 255}, response)
	requireClosedConnection(t, conn)
}

func TestPendingHandshakeCanceled(t *testing.T) {
	for _, closeBridge := range []bool{false, true} {
		t.Run(map[bool]string{false: "parent", true: "bridge"}[closeBridge], func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			bridge := newTestBridge(t, ctx)
			conn := dialTestBridge(t, bridge)
			// Waiting for authentication ensures acceptLoop has accepted this socket.
			_, err := conn.Write([]byte{5, 1, 2})
			require.NoError(t, err)
			var response [2]byte
			_, err = io.ReadFull(conn, response[:])
			require.NoError(t, err)
			require.Equal(t, [2]byte{5, 2}, response)
			if closeBridge {
				require.NoError(t, bridge.Close())
			} else {
				cancel()
			}
			requireClosedConnection(t, conn)
		})
	}
}

func TestPendingHandshakeDeadline(t *testing.T) {
	t.Parallel()
	bridge := newTestBridge(t, t.Context())
	conn := dialTestBridge(t, bridge)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(C.TCPTimeout+time.Second)))
	_, err := conn.Read(make([]byte, 1))
	require.Error(t, err)
	if networkErr, ok := err.(net.Error); ok {
		require.False(t, networkErr.Timeout(), "stalled authentication was not bounded")
	}
}

func TestEstablishedTunnelSurvivesBridgeClose(t *testing.T) {
	bridge := newTestBridge(t, t.Context())
	client := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", bridge.Port()), socks.Version5, bridge.Username(), bridge.Password())
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("example.test:80"))
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(time.Second)))
	for i := range 2 {
		_, err = conn.Write([]byte("ping"))
		require.NoError(t, err)
		var response [4]byte
		_, err = io.ReadFull(conn, response[:])
		require.NoError(t, err)
		require.Equal(t, "ping", string(response[:]))
		if i == 0 {
			require.NoError(t, bridge.Close())
		}
	}
}
