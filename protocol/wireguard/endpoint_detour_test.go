//go:build integration && linux && with_wireguard && with_gvisor

package wireguard_test

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

// Drop the first detour's packets without changing WireGuard's real handshake
// state or retry timer. Switching External closes these real UDP sockets.
type handshakeBlackholeOutbound struct {
	outbound.Adapter
	serverPort uint16
	initiated  chan time.Time
}

func (o *handshakeBlackholeOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, network, destination.String())
	if err != nil {
		return nil, err
	}
	return &handshakeBlackholeConn{Conn: conn, destination: destination, outbound: o}, nil
}

func (o *handshakeBlackholeOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, fmt.Errorf("test expects a single connected WireGuard peer")
}

type handshakeBlackholeConn struct {
	net.Conn
	destination M.Socksaddr
	outbound    *handshakeBlackholeOutbound
}

func (c *handshakeBlackholeConn) Write(p []byte) (int, error) {
	if c.destination.Port == c.outbound.serverPort && len(p) >= 4 && binary.LittleEndian.Uint32(p[:4]) == 1 {
		select {
		case c.outbound.initiated <- time.Now():
		default:
		}
	}
	return len(p), nil
}

func TestDetourRecoveryOutlastsWireGuardHandshakeRetry(t *testing.T) {
	if os.Getenv("SING_BOX_TEST_KERNEL_WIREGUARD") == "" {
		t.Skip("run in an isolated Linux container with NET_ADMIN, SYS_ADMIN and /dev/net/tun")
	}
	health := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(health.Close)
	healthPort := health.Listener.Addr().(*net.TCPAddr).Port
	initiated := make(chan time.Time, 1)
	var serverPort uint16
	deadPrivate, _ := newKeyPair(t)
	_, deadPublic := newKeyPair(t)
	deadPort := freeUDPPort(t)
	var history *urltest.HistoryStorage
	instance, logPath := startTunnelBoxWithOptions(t, "direct", func(keys tunnelKeys) []string {
		serverPort = uint16(keys.port)
		dead := tunnelKeys{clientPrivate: deadPrivate, serverPublic: deadPublic, port: deadPort}
		// The HTTP budget includes a warm probe and a measured probe. Keep
		// enough room for both under -race, below the real handshake retry.
		return []string{dead.client("dead", `, "detour": "External"`), keys.client("tunnel", `, "detour": "External", "amnezia": {"rekey_timeout": 10}`)}
	}, func(ctx context.Context, options *option.Options) {
		options.Log.Level = "debug"
		history = urltest.NewHistoryStorage()
		service.MustRegisterPtr(ctx, history)
		const blackholeType = "test-handshake-blackhole"
		registry := service.FromContext[adapter.OutboundRegistry](ctx).(*outbound.Registry)
		outbound.Register[struct{}](registry, blackholeType, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, _ struct{}) (adapter.Outbound, error) {
			return &handshakeBlackholeOutbound{
				Adapter:    outbound.NewAdapter(blackholeType, tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
				serverPort: serverPort, initiated: initiated,
			}, nil
		})
		options.Outbounds = append(options.Outbounds,
			option.Outbound{Type: blackholeType, Tag: "blackhole", Options: &struct{}{}},
			option.Outbound{Type: "selector", Tag: "External", Options: &option.SelectorOutboundOptions{
				GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{option.OutboundReference{Tag: "blackhole"}, option.OutboundReference{Tag: "direct"}}},
			}},
			option.Outbound{Type: "urltest", Tag: "dependent", Options: &option.URLTestOutboundOptions{
				GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{option.OutboundReference{Tag: "dead"}, option.OutboundReference{Tag: "tunnel"}}},
				URL:               fmt.Sprintf("http://10.77.0.1:%d/", healthPort), Timeout: badoption.Duration(4 * time.Second),
				Interval: badoption.Duration(time.Hour), IdleTimeout: badoption.Duration(time.Hour),
			}},
		)
	})
	t.Cleanup(func() {
		if t.Failed() {
			content, _ := os.ReadFile(logPath)
			t.Log(string(content))
		}
	})
	var firstHandshake time.Time
	select {
	case firstHandshake = <-initiated:
	case <-time.After(5 * time.Second):
		t.Fatal("the real WireGuard client did not initiate a handshake through the dead detour")
	}
	// Switch while the real handshake retry timer is armed. The initial sweep
	// and its late results must be superseded as well.
	time.Sleep(100 * time.Millisecond)
	external, loaded := instance.Outbound().Outbound("External")
	require.True(t, loaded)
	require.True(t, external.(*group.Selector).SelectOutbound("direct"))
	dependent, loaded := instance.Outbound().Outbound("dependent")
	require.True(t, loaded)
	time.Sleep(5200 * time.Millisecond)
	require.Less(t, time.Since(firstHandshake), 10*time.Second, "the first recovery must finish before the real handshake retry")
	require.Nil(t, history.LoadURLTestHistory("tunnel"), "a short recovery probe unexpectedly passed before the handshake retry")
	require.Equal(t, "dead", dependent.(*group.URLTest).Selected(N.NetworkTCP).Tag())
	// No manual health check or application dial: only automatic recovery can
	// discover that the second member becomes usable after the ten-second retry.
	require.Eventually(t, func() bool {
		return history.LoadURLTestHistory("tunnel") != nil && dependent.(*group.URLTest).Selected(N.NetworkTCP).Tag() == "tunnel"
	}, 30*time.Second, 20*time.Millisecond)
	require.GreaterOrEqual(t, time.Since(firstHandshake), 10*time.Second)
	require.Nil(t, history.LoadURLTestHistory("dead"))
}
