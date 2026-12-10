//go:build integration

package group_test

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing/common/json"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestSOCKSChainRecoversAfterTCPDetourSwitch(t *testing.T) {
	health := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer health.Close()
	listen, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	socksPort := listen.Addr().(*net.TCPAddr).Port
	require.NoError(t, listen.Close())
	// Keep this port reserved but not accepting, so the incompatible proxy
	// cannot accidentally connect to another test's listener.
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer dead.Close()
	deadPort := dead.Addr().(*net.TCPAddr).Port
	content := fmt.Sprintf(`{
		"log": {"disabled": true},
		"inbounds": [{"type":"socks", "tag":"local-socks", "listen":"127.0.0.1", "listen_port":%d}],
		"outbounds": [
			{"type":"direct", "tag":"direct"},
			{"type":"http", "tag":"blocked", "server":"127.0.0.1", "server_port":%d},
			{"type":"selector", "tag":"External", "outbounds":["blocked","direct"]},
			{"type":"socks", "tag":"dead", "detour":"External", "network":"tcp", "server":"127.0.0.1", "server_port":%d},
			{"type":"socks", "tag":"compatible", "detour":"External", "network":"tcp", "server":"127.0.0.1", "server_port":%d},
			{"type":"urltest", "tag":"dependent", "outbounds":["dead","compatible"], "url":%q, "timeout":"500ms", "interval":"1h", "idle_timeout":"1h"}
		],
		"route": {"final":"direct"}
	}`, socksPort, deadPort, deadPort, socksPort, health.URL)
	ctx := include.Context(context.Background())
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(content))
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	defer instance.Close()
	dependent, loaded := instance.Outbound().Outbound("dependent")
	require.True(t, loaded)
	time.Sleep(700 * time.Millisecond)
	require.Equal(t, "dead", dependent.(*group.URLTest).Selected(N.NetworkTCP).Tag())
	external, loaded := instance.Outbound().Outbound("External")
	require.True(t, loaded)
	require.True(t, external.(*group.Selector).SelectOutbound("direct"))
	// No dependent URLTest/CheckOutbounds call or application dial.
	require.Eventually(t, func() bool {
		return dependent.(*group.URLTest).Selected(N.NetworkTCP).Tag() == "compatible"
	}, 10*time.Second, 10*time.Millisecond)
}

func startDetourRecoveryBox(t *testing.T, configure func(socksPort, deadPort int, healthURL string) string) *box.Box {
	t.Helper()
	health := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(health.Close)
	listen, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	socksPort := listen.Addr().(*net.TCPAddr).Port
	require.NoError(t, listen.Close())
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { dead.Close() })
	ctx := include.Context(context.Background())
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(configure(socksPort, dead.Addr().(*net.TCPAddr).Port, health.URL)))
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	t.Cleanup(func() { instance.Close() })
	return instance
}

func TestSOCKSChainRecoversAfterProviderDetourReplacement(t *testing.T) {
	for _, kind := range []string{"selector", "urltest", "fallback"} {
		for _, sameTag := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/same_tag_%t", kind, sameTag), func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "provider.json")
				var socksPort int
				instance := startDetourRecoveryBox(t, func(socks, dead int, health string) string {
					socksPort = socks
					require.NoError(t, os.WriteFile(path, []byte(fmt.Sprintf(`{"outbounds":[{"type":"socks","tag":"carrier","server":"127.0.0.1","server_port":%d}]}`, dead)), 0o600))
					source := fmt.Sprintf(`{"type":%q,"tag":"External","providers":["provider"]}`, kind)
					if kind == "urltest" || kind == "fallback" {
						source = fmt.Sprintf(`{"type":%q,"tag":"External","providers":["provider"],"url":%q,"timeout":"500ms","interval":"1h","idle_timeout":"1h"}`, kind, health)
					}
					return fmt.Sprintf(`{
						"log":{"disabled":true},
						"providers":[{"type":"local","tag":"provider","path":%q}],
						"inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":%d}],
						"outbounds":[{"type":"direct","tag":"direct"},%s,
							{"type":"socks","tag":"dead","detour":"External","network":"tcp","server":"127.0.0.1","server_port":%d},
							{"type":"socks","tag":"compatible","detour":"External","network":"tcp","server":"127.0.0.1","server_port":%d},
							{"type":"urltest","tag":"dependent","outbounds":["dead","compatible"],"url":%q,"timeout":"500ms","interval":"1h","idle_timeout":"1h"}],
						"route":{"final":"direct"}
					}`, path, socks, source, dead, socks, health)
				})
				dependent, _ := instance.Outbound().Outbound("dependent")
				external, _ := instance.Outbound().Outbound("External")
				old := external.(adapter.OutboundGroup).Selected(N.NetworkTCP)
				time.Sleep(700 * time.Millisecond)
				require.Equal(t, "dead", dependent.(*group.URLTest).Selected(N.NetworkTCP).Tag())
				tag := "replacement"
				if sameTag {
					tag = "carrier"
				}
				require.NoError(t, os.WriteFile(path, []byte(fmt.Sprintf(`{"outbounds":[{"type":"socks","tag":%q,"server":"127.0.0.1","server_port":%d}]}`, tag, socksPort)), 0o600))
				require.Eventually(t, func() bool {
					return external.(adapter.OutboundGroup).Selected(N.NetworkTCP) != old && dependent.(*group.URLTest).Selected(N.NetworkTCP).Tag() == "compatible"
				}, 8*time.Second, 10*time.Millisecond)
			})
		}
	}
}

func TestSOCKSChainRecoversThroughFallbackBackup(t *testing.T) {
	instance := startDetourRecoveryBox(t, func(socks, dead int, health string) string {
		listen, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		primaryPort := listen.Addr().(*net.TCPAddr).Port
		require.NoError(t, listen.Close())
		return fmt.Sprintf(`{
			"log":{"disabled":true},
			"inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":%d},
				{"type":"socks","tag":"primary-in","listen":"127.0.0.1","listen_port":%d}],
			"outbounds":[{"type":"direct","tag":"direct"},
				{"type":"http","tag":"blocked","server":"127.0.0.1","server_port":%d},
				{"type":"selector","tag":"External","outbounds":["blocked","direct"]},
				{"type":"socks","tag":"primary","server":"127.0.0.1","server_port":%d},
				{"type":"fallback","tag":"carrier","outbounds":["primary","External"],"url":%q,"timeout":"500ms","interval":"1h","idle_timeout":"1h"},
				{"type":"socks","tag":"dead","detour":"carrier","network":"tcp","server":"127.0.0.1","server_port":%d},
				{"type":"socks","tag":"compatible","detour":"carrier","network":"tcp","server":"127.0.0.1","server_port":%d},
				{"type":"urltest","tag":"dependent","outbounds":["dead","compatible"],"url":%q,"timeout":"500ms","interval":"1h","idle_timeout":"1h"}],
			"route":{"final":"direct","rules":[{"inbound":["primary-in"],"port":[%d,%d],"action":"reject"}]}
		}`, socks, primaryPort, dead, primaryPort, health, dead, socks, health, socks, dead)
	})
	dependent, _ := instance.Outbound().Outbound("dependent")
	carrier, _ := instance.Outbound().Outbound("carrier")
	time.Sleep(700 * time.Millisecond)
	require.Equal(t, "primary", carrier.(*group.Fallback).Selected(N.NetworkTCP).Tag())
	require.Equal(t, "dead", dependent.(*group.URLTest).Selected(N.NetworkTCP).Tag())
	external, _ := instance.Outbound().Outbound("External")
	require.True(t, external.(*group.Selector).SelectOutbound("direct"))
	require.Eventually(t, func() bool {
		return dependent.(*group.URLTest).Selected(N.NetworkTCP).Tag() == "compatible"
	}, 8*time.Second, 10*time.Millisecond)
	// A failed dependent handshake also invalidates its carrier, even though
	// the carrier's own health URL remains reachable.
	require.Eventually(t, func() bool {
		return carrier.(*group.Fallback).Selected(N.NetworkTCP).Tag() == "External"
	}, time.Second, 10*time.Millisecond)
}

func TestDependentFallbackRecoversOnDetourEvent(t *testing.T) {
	instance := startDetourRecoveryBox(t, func(socks, dead int, health string) string {
		return fmt.Sprintf(`{
			"log":{"disabled":true},
			"inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":%d}],
			"outbounds":[{"type":"direct","tag":"direct"},
				{"type":"http","tag":"blocked","server":"127.0.0.1","server_port":%d},
				{"type":"selector","tag":"External","outbounds":["blocked","direct"]},
				{"type":"socks","tag":"dead","detour":"External","network":"tcp","server":"127.0.0.1","server_port":%d},
				{"type":"socks","tag":"compatible","detour":"External","network":"tcp","server":"127.0.0.1","server_port":%d},
				{"type":"fallback","tag":"dependent","outbounds":["dead","compatible"],"url":%q,"timeout":"500ms","interval":"1h","idle_timeout":"1h"}],
			"route":{"final":"direct"}
		}`, socks, dead, dead, socks, health)
	})
	dependent, _ := instance.Outbound().Outbound("dependent")
	time.Sleep(700 * time.Millisecond)
	require.Equal(t, "dead", dependent.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag())
	external, _ := instance.Outbound().Outbound("External")
	require.True(t, external.(*group.Selector).SelectOutbound("direct"))
	// This must beat the first five-second startup retry, without an application
	// dial or a health-check API call. Exhausted retries are covered with fake time.
	require.Eventually(t, func() bool {
		return dependent.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag() == "compatible"
	}, 3*time.Second, 10*time.Millisecond)
}

func TestXHTTPSeparateDownloadDetourRecovers(t *testing.T) {
	instance := startDetourRecoveryBox(t, func(port, dead int, health string) string {
		const uuid = "11111111-2222-3333-4444-555555555555"
		return fmt.Sprintf(`{
			"log":{"disabled":true},
			"inbounds":[{"type":"vless","listen":"127.0.0.1","listen_port":%d,"users":[{"uuid":%q}],"transport":{"type":"xhttp","path":"/test"}}],
			"outbounds":[{"type":"direct","tag":"direct"},
				{"type":"http","tag":"blocked","server":"127.0.0.1","server_port":%d},
				{"type":"selector","tag":"External","outbounds":["blocked","direct"]},
				{"type":"socks","tag":"dead","network":"tcp","server":"127.0.0.1","server_port":%d},
				{"type":"vless","tag":"compatible","server":"127.0.0.1","server_port":%d,"uuid":%q,
					"transport":{"type":"xhttp","mode":"packet-up","path":"/test","download":{"server":"127.0.0.1","server_port":%d,"path":"/test","detour":"External"}}},
				{"type":"urltest","tag":"dependent","outbounds":["dead","compatible"],"url":%q,"timeout":"1s","interval":"1h","idle_timeout":"1h"}],
			"route":{"final":"direct"}
		}`, port, uuid, dead, dead, port, uuid, port, health)
	})
	dependent, _ := instance.Outbound().Outbound("dependent")
	time.Sleep(1200 * time.Millisecond)
	require.Equal(t, "dead", dependent.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag())
	external, _ := instance.Outbound().Outbound("External")
	require.True(t, external.(*group.Selector).SelectOutbound("direct"))
	// Upload has no detour. Only the download leg can trigger this recovery.
	require.Eventually(t, func() bool {
		return dependent.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag() == "compatible"
	}, 5*time.Second, 10*time.Millisecond)
}
