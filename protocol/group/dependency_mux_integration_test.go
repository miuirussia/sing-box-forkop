//go:build integration

package group_test

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	outboundAdapter "github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func TestRuntimeMuxRecoveryDuringSupersededClose(t *testing.T) {
	for _, protocol := range []string{"smux", "h2mux", "yamux"} {
		for _, newPathWorks := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/new_path_works_%t", protocol, newPathWorks), func(t *testing.T) {
				health := runtimeHealthServer(t)
				port := recoverySOCKSPort(t)
				ctx := include.Context(t.Context())
				old := &retiringSSHCarrier{
					Adapter: outboundAdapter.NewAdapter("retiring-mux", "A", []string{"tcp"}, nil),
					started: make(chan struct{}), release: make(chan struct{}),
				}
				fresh := &retiringSSHCarrier{Adapter: outboundAdapter.NewAdapter("retiring-mux", "C", []string{"tcp"}, nil)}
				registry := service.FromContext[adapter.OutboundRegistry](ctx).(*outboundAdapter.Registry)
				outboundAdapter.Register[struct{}](registry, "retiring-mux", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, _ struct{}) (adapter.Outbound, error) {
					if tag == "A" {
						return old, nil
					}
					return fresh, nil
				})
				history := urltest.NewHistoryStorage()
				service.MustRegisterPtr(ctx, history)
				third := `{"type":"http","tag":"C","server":"127.0.0.1","server_port":1}`
				if newPathWorks {
					third = `{"type":"retiring-mux","tag":"C"}`
				}
				content := fmt.Sprintf(`{
				 "log":{"disabled":true},
				 "inbounds":[{"type":"shadowsocks","listen":"127.0.0.1","listen_port":%d,"method":"none","multiplex":{"enabled":true}}],
				 "outbounds":[{"type":"direct","tag":"direct"},{"type":"retiring-mux","tag":"A"},
				  {"type":"http","tag":"B","server":"127.0.0.1","server_port":1},%s,
				  {"type":"selector","tag":"External","outbounds":["A","B","C"]},
				  {"type":"shadowsocks","tag":"tunnel","method":"none","server":"127.0.0.1","server_port":%d,"detour":"External",
				   "multiplex":{"enabled":true,"protocol":%q,"max_connections":1}},
				  {"type":"urltest","tag":"dependent","outbounds":["tunnel"],"url":%q,"timeout":"1s","interval":"1h","idle_timeout":"1h"}],
				 "route":{"final":"direct"}
				}`, port, third, port, protocol, health.URL)
				options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(content))
				require.NoError(t, err)
				instance, err := box.New(box.Options{Context: ctx, Options: options})
				require.NoError(t, err)
				var releaseOnce sync.Once
				release := func() { releaseOnce.Do(func() { close(old.release) }) }
				t.Cleanup(func() { release(); instance.Close() })
				require.NoError(t, instance.Start())
				require.Eventually(t, func() bool { return history.LoadURLTestHistory("tunnel") != nil }, 4*time.Second, 10*time.Millisecond)
				// An actual application stream keeps the multiplex session in use.
				// Both recovery probes must still travel through a current carrier.
				tunnel, _ := instance.Outbound().Outbound("tunnel")
				stream, err := tunnel.DialContext(t.Context(), "tcp", M.ParseSocksaddr(strings.TrimPrefix(health.URL, "http://")))
				require.NoError(t, err)
				t.Cleanup(func() { release(); stream.Close() })
				// HTTP/2 multiplex streams do not implement socket deadlines.
				timer := time.AfterFunc(2*time.Second, func() { stream.Close() })
				_, err = fmt.Fprint(stream, "HEAD / HTTP/1.1\r\nHost: local\r\n\r\n")
				require.NoError(t, err)
				response, err := http.ReadResponse(bufio.NewReader(stream), &http.Request{Method: http.MethodHead})
				require.NoError(t, err)
				response.Body.Close()
				require.True(t, timer.Stop())
				old.armed.Store(true)
				external, _ := instance.Outbound().Outbound("External")
				done := make(chan struct{})
				go func() { external.(*group.Selector).SelectOutbound("B"); close(done) }()
				select {
				case <-old.started:
				case <-time.After(3 * time.Second):
					t.Fatal("old shared multiplex transport did not start closing")
				}
				time.Sleep(1500 * time.Millisecond)
				require.True(t, external.(*group.Selector).SelectOutbound("C"))
				if newPathWorks {
					require.Eventually(t, func() bool {
						return fresh.attempts.Load() > 0 && history.LoadURLTestHistory("tunnel") != nil
					}, 5*time.Second, 10*time.Millisecond, "recovery reused retired A or waited for its Close instead of dialing C")
				} else {
					require.Eventually(t, func() bool { return history.LoadURLTestHistory("tunnel") == nil }, 3*time.Second, 10*time.Millisecond,
						"unavailable C was credited with retired A's successful probe")
					require.Never(t, func() bool { return history.LoadURLTestHistory("tunnel") != nil }, 1500*time.Millisecond, 10*time.Millisecond)
				}
				current, attempts := history.LoadURLTestHistory("tunnel"), fresh.attempts.Load()
				release()
				select {
				case <-done:
				case <-time.After(3 * time.Second):
					t.Fatal("old Close did not complete")
				}
				require.Never(t, func() bool {
					return history.LoadURLTestHistory("tunnel") != current || fresh.attempts.Load() != attempts
				}, 2500*time.Millisecond, 10*time.Millisecond, "obsolete cleanup changed the current path's result")
			})
		}
	}
}
