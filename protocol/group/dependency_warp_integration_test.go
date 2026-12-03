//go:build integration && linux && with_wireguard && with_gvisor

package group_test

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/cloudflare"
	"github.com/sagernet/sing-box/experimental/cachefile"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing-box/protocol/warp"

	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestRuntimeWARPCompletedProfileDetourIsolation(t *testing.T) {
	if os.Getenv("SING_BOX_TEST_KERNEL_WIREGUARD") == "" {
		t.Skip("run in an isolated Linux container with TUN and networking capabilities")
	}
	clientKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	serverKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	port := listener.LocalAddr().(*net.UDPAddr).Port
	require.NoError(t, listener.Close())

	// Seed a local peer profile so this exercises the real WARP/WireGuard
	// lifecycle without contacting Cloudflare or using an external service.
	profile := warp.Config{PrivateKey: clientKey.String()}
	profile.Interface.Addresses.V4 = "10.77.0.2"
	profile.Interface.Addresses.V6 = "fd77::2"
	var peer cloudflare.Peer
	peer.PublicKey = serverKey.PublicKey().String()
	peer.Endpoint.Host = "127.0.0.1"
	peer.Endpoint.Ports = []int{port}
	profile.Peers = []cloudflare.Peer{peer}
	content, err := json.Marshal(profile)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "warp.db")
	logger := log.NewNOPFactory().NewLogger("warp-cache")
	ctx := include.Context(t.Context())
	cache := cachefile.New(ctx, logger, option.CacheFileOptions{Enabled: true, Path: path, StoreWARPConfig: true})
	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { scope.Close() })
	require.NoError(t, scope.Start("warp-cache", cache, adapter.StartStateInitialize))
	require.NoError(t, cache.SaveWARPConfig("warp", &adapter.SavedBinary{Content: content, LastUpdated: time.Now()}))
	require.NoError(t, scope.Close())

	var requests atomic.Int32
	health := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(health.Close)
	healthPort := health.Listener.Addr().(*net.TCPAddr).Port
	logPath := filepath.Join(t.TempDir(), "warp.log")
	t.Cleanup(func() {
		if t.Failed() {
			content, _ := os.ReadFile(logPath)
			t.Log(string(content))
		}
	})
	instance, history := newRecoveryRuntimeBox(t, fmt.Sprintf(`{
	 "log":{"level":"debug","output":%q},
	 "experimental":{"cache_file":{"enabled":true,"path":%q,"store_warp_config":true}},
	 "endpoints":[{"type":"wireguard","tag":"server","private_key":%q,"listen_port":%d,
	  "address":["10.77.0.1/32"],"peers":[{"public_key":%q,"allowed_ips":["10.77.0.2/32"]}]},
	  {"type":"warp","tag":"warp","detour":"Data","profile":{"detour":"Registration"},"workers":1}],
	 "outbounds":[{"type":"direct","tag":"direct"},{"type":"direct","tag":"other-direct"},
	  {"type":"selector","tag":"Data","outbounds":["direct","other-direct"]},
	  {"type":"selector","tag":"Registration","outbounds":["direct","other-direct"]},
	  {"type":"urltest","tag":"dependent","outbounds":["warp"],"url":"http://10.77.0.1:%d/",
	   "timeout":"5s","interval":"1h","idle_timeout":"1h"}],
	 "route":{"final":"direct"}
	}`, logPath, path, serverKey.String(), port, clientKey.PublicKey().String(), healthPort))
	require.Eventually(t, func() bool { return history.LoadURLTestHistory("warp") != nil }, 10*time.Second, 10*time.Millisecond)
	// Allow startup readiness propagation to settle before measuring isolation.
	time.Sleep(1500 * time.Millisecond)
	original := history.LoadURLTestHistory("warp")
	before := requests.Load()
	registration, _ := instance.Outbound().Outbound("Registration")
	require.True(t, registration.(*group.Selector).SelectOutbound("other-direct"))
	require.Never(t, func() bool {
		return history.LoadURLTestHistory("warp") != original || requests.Load() != before
	}, 2500*time.Millisecond, 10*time.Millisecond, "completed profile detour rechecked the unchanged WireGuard path")

	// The actual data detour must still invalidate and recheck the same peer.
	data, _ := instance.Outbound().Outbound("Data")
	require.True(t, data.(*group.Selector).SelectOutbound("other-direct"))
	require.Eventually(t, func() bool {
		return history.LoadURLTestHistory("warp") != original && requests.Load() > before
	}, 8*time.Second, 10*time.Millisecond)
}
