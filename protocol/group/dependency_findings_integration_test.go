//go:build integration

package group_test

import (
	"fmt"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/protocol/group"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestRuntimeURLTestRecoversThroughNestedFallbackBackup(t *testing.T) {
	for _, member := range []string{"inner", "nested"} {
		t.Run(member, func(t *testing.T) {
			general, destination := runtimeHealthServer(t), runtimeHealthServer(t)
			generalURL, err := url.Parse(general.URL)
			require.NoError(t, err)
			// The primary remains healthy for the fallback's URL throughout.
			// Only the backup can reach the parent's different destination.
			primary := newRecoveryRuntimeProxy(t, false, 0, func(host string) bool { return host == generalURL.Host })
			backup := newRecoveryRuntimeProxy(t, false, 0, nil)
			dead := runtimeUnusedPort(t)
			instance, history := newRecoveryRuntimeBox(t, fmt.Sprintf(`{
			 "log":{"disabled":true},
			 "outbounds":[{"type":"direct","tag":"direct"},
			  {"type":"http","tag":"blocked","server":"127.0.0.1","server_port":%d},
			  {"type":"selector","tag":"External","outbounds":["blocked","direct"]},%s,%s,
			  {"type":"fallback","tag":"inner","outbounds":["primary","backup"],"url":%q,
			   "timeout":"300ms","attempt_timeout":"300ms","interval":"1h","idle_timeout":"1h"},
			  {"type":"selector","tag":"nested","outbounds":["inner"]},
			  {"type":"urltest","tag":"parent","outbounds":["blocked",%q],"url":%q,
			   "timeout":"500ms","interval":"1h","idle_timeout":"1h"},
			  {"type":"urltest","tag":"primary-only","outbounds":["primary"],"url":%q,
			   "timeout":"500ms","interval":"1h","idle_timeout":"1h"}],
			 "route":{"final":"direct"}
			}`, dead, primary.outbound("primary", ""), backup.outbound("backup", "External"), general.URL, member, destination.URL, destination.URL))
			parent, _ := instance.Outbound().Outbound("parent")
			inner, _ := instance.Outbound().Outbound("inner")
			require.Eventually(t, func() bool { return primary.attempts.Load() > 0 }, 3*time.Second, 10*time.Millisecond)
			time.Sleep(1200 * time.Millisecond) // Finish startup probes before switching.
			require.Equal(t, "primary", inner.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag())
			require.Equal(t, "blocked", parent.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag())
			require.Nil(t, history.LoadURLTestHistory("inner"))
			external, _ := instance.Outbound().Outbound("External")
			require.True(t, external.(*group.Selector).SelectOutbound("direct"))
			// No parent health-check call or application dial may cause recovery.
			require.Eventually(t, func() bool {
				return parent.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag() == member && history.LoadURLTestHistory("inner") != nil
			}, 6*time.Second, 10*time.Millisecond)
			require.Equal(t, "primary", inner.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag())
			conn, err := parent.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr(strings.TrimPrefix(destination.URL, "http://")))
			require.NoError(t, err)
			defer conn.Close()
			require.NoError(t, recoveryHEAD(conn))
			result, err := parent.(adapter.URLTestGroup).URLTest(t.Context())
			require.NoError(t, err)
			require.Contains(t, result, member)
			require.NotContains(t, result, "primary", "a fallback backup's success belongs to the tested fallback path")
			victim, _ := instance.Outbound().Outbound("primary-only")
			result, err = victim.(adapter.URLTestGroup).URLTest(t.Context())
			require.NoError(t, err)
			require.Empty(t, result, "the primary must not reuse the fallback backup's success")
			previous := history.LoadURLTestHistory("inner")
			require.NotNil(t, previous)
			require.True(t, external.(*group.Selector).SelectOutbound("blocked"))
			require.Eventually(t, func() bool { return history.LoadURLTestHistory("inner") == nil }, 4*time.Second, 10*time.Millisecond,
				"a failed current fallback path must remove its previous successful history")
			require.True(t, external.(*group.Selector).SelectOutbound("direct"))
			require.Eventually(t, func() bool {
				current := history.LoadURLTestHistory("inner")
				return current != nil && current != previous
			}, 6*time.Second, 10*time.Millisecond)
		})
	}
}

func TestRuntimeDetourInvalidationPreservesFallbackPinUntilFailure(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("confirmed_failure_%t", fail), func(t *testing.T) {
			health := runtimeHealthServer(t)
			var failed atomic.Bool
			pinned := newRecoveryRuntimeProxy(t, false, 0, func(string) bool { return !failed.Load() })
			instance, history := newRecoveryRuntimeBox(t, fmt.Sprintf(`{
			 "log":{"disabled":true},
			 "outbounds":[{"type":"direct","tag":"direct"},{"type":"direct","tag":"other-direct"},
			  {"type":"selector","tag":"External","outbounds":["direct","other-direct"]},%s,
			  {"type":"fallback","tag":"dependent","outbounds":["direct","pinned"],"url":%q,
			   "timeout":"300ms","interval":"1h","idle_timeout":"1h"}],"route":{"final":"direct"}
			}`, pinned.outbound("pinned", "External"), health.URL))
			dependent, _ := instance.Outbound().Outbound("dependent")
			fallback := dependent.(*group.Fallback)
			require.Eventually(t, func() bool { return history.LoadURLTestHistory("pinned") != nil }, 3*time.Second, 10*time.Millisecond)
			require.True(t, fallback.SelectOutbound("pinned"))
			require.Equal(t, "pinned", fallback.Fixed())
			before := history.LoadURLTestHistory("pinned")
			failed.Store(fail)
			external, _ := instance.Outbound().Outbound("External")
			require.True(t, external.(*group.Selector).SelectOutbound("other-direct"))
			require.Equal(t, "pinned", fallback.Fixed(), "invalidation is not a confirmed health failure")
			if fail {
				require.Eventually(t, func() bool { return fallback.Fixed() == "" }, 4*time.Second, 10*time.Millisecond)
				require.Equal(t, "direct", fallback.Selected(N.NetworkTCP).Tag())
				require.Nil(t, history.LoadURLTestHistory("pinned"))
			} else {
				require.Eventually(t, func() bool {
					current := history.LoadURLTestHistory("pinned")
					return current != nil && current != before && fallback.Selected(N.NetworkTCP).Tag() == "pinned"
				}, 4*time.Second, 10*time.Millisecond)
				require.Equal(t, "pinned", fallback.Fixed(), "successful recovery must retain the user's pin")
			}
		})
	}
}
