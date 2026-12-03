//go:build integration

package group_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	inboundAdapter "github.com/sagernet/sing-box/adapter/inbound"
	outboundAdapter "github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing-box/protocol/snell"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// A real CONNECT proxy with a controllable handshake. Each timed-out probe
// closes its socket; opening the gate makes subsequent handshakes usable.
type recoveryRuntimeProxy struct {
	server   *httptest.Server
	gate     chan struct{}
	once     sync.Once
	attempts atomic.Int32
}

func newRecoveryRuntimeProxy(t *testing.T, gated bool, delay time.Duration, allow func(string) bool) *recoveryRuntimeProxy {
	t.Helper()
	proxy := &recoveryRuntimeProxy{gate: make(chan struct{})}
	if !gated {
		proxy.open()
	}
	proxy.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || allow != nil && !allow(r.Host) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		proxy.attempts.Add(1)
		select {
		case <-proxy.gate:
		case <-r.Context().Done():
			return
		}
		if delay > 0 {
			timer := time.NewTimer(delay)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-r.Context().Done():
				return
			}
		}
		peer, err := (&net.Dialer{Timeout: time.Second}).DialContext(r.Context(), N.NetworkTCP, r.Host)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer peer.Close()
		client, buffer, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		_, _ = buffer.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		if buffer.Flush() != nil {
			return
		}
		done := make(chan struct{})
		go func() {
			_, _ = io.Copy(peer, buffer)
			peer.Close()
			close(done)
		}()
		_, _ = io.Copy(client, peer)
		client.Close()
		<-done
	}))
	t.Cleanup(func() {
		proxy.open()
		proxy.server.Close()
	})
	return proxy
}

func (p *recoveryRuntimeProxy) open() { p.once.Do(func() { close(p.gate) }) }

func (p *recoveryRuntimeProxy) outbound(tag, detour string) string {
	address := M.SocksaddrFromNet(p.server.Listener.Addr())
	return fmt.Sprintf(`{"type":"http","tag":%q,"server":"127.0.0.1","server_port":%d,"detour":%q}`, tag, address.Port, detour)
}

func newRecoveryRuntimeBox(t *testing.T, content string) (*box.Box, *urltest.HistoryStorage) {
	t.Helper()
	ctx := include.Context(context.Background())
	history := urltest.NewHistoryStorage()
	// Use the same shared history that the groups publish for the control API.
	service.MustRegisterPtr(ctx, history)
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(content))
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	t.Cleanup(func() { instance.Close() })
	return instance, history
}

func runtimeHealthServer(t *testing.T) *httptest.Server {
	t.Helper()
	health := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	t.Cleanup(health.Close)
	return health
}

func runtimeUnusedPort(t *testing.T) uint16 {
	t.Helper()
	listener, err := net.Listen(N.NetworkTCP, "127.0.0.1:0")
	require.NoError(t, err)
	// Keep the socket reserved and never accept, matching a non-responsive proxy.
	t.Cleanup(func() { listener.Close() })
	return M.SocksaddrFromNet(listener.Addr()).Port
}

func TestRuntimeFallbackRecoversDestinationBackup(t *testing.T) {
	health, destination := runtimeHealthServer(t), runtimeHealthServer(t)
	healthURL, err := url.Parse(health.URL)
	require.NoError(t, err)
	primary := newRecoveryRuntimeProxy(t, false, 0, func(host string) bool { return host == healthURL.Host })
	backup := newRecoveryRuntimeProxy(t, true, 0, nil)
	dead := runtimeUnusedPort(t)
	instance, history := newRecoveryRuntimeBox(t, fmt.Sprintf(`{
		"log":{"disabled":true},
		"outbounds":[{"type":"direct","tag":"direct"},
			{"type":"http","tag":"blocked","server":"127.0.0.1","server_port":%d},
			{"type":"selector","tag":"External","outbounds":["blocked","direct"]},%s,
			{"type":"http","tag":"dead","server":"127.0.0.1","server_port":%d},%s,
			{"type":"fallback","tag":"dependent","outbounds":["primary","dead","backup"],"url":%q,
			 "timeout":"300ms","attempt_timeout":"300ms","interval":"1h","idle_timeout":"1h"}],
		"route":{"final":"direct"}
	}`, dead, primary.outbound("primary", ""), dead, backup.outbound("backup", "External"), health.URL))
	require.Eventually(t, func() bool { return history.LoadURLTestHistory("primary") != nil }, 3*time.Second, 10*time.Millisecond)
	time.Sleep(400 * time.Millisecond) // Complete the initial failed backup/dead checks.
	external, _ := instance.Outbound().Outbound("External")
	require.True(t, external.(*group.Selector).SelectOutbound("direct"))
	require.Eventually(t, func() bool { return backup.attempts.Load() > 0 }, 3*time.Second, 10*time.Millisecond)
	time.Sleep(700 * time.Millisecond) // The first short recovery has already timed out.
	backup.open()
	// Primary still passes the general health URL, but cannot serve destination.
	// No application dial or manual health check may be needed to restore backup.
	require.Eventually(t, func() bool { return history.LoadURLTestHistory("backup") != nil }, 7*time.Second, 10*time.Millisecond)
	fallback, _ := instance.Outbound().Outbound("dependent")
	require.Equal(t, "primary", fallback.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag())
	conn, err := fallback.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr(strings.TrimPrefix(destination.URL, "http://")))
	require.NoError(t, err)
	defer conn.Close()
	deadlineErr := conn.SetDeadline(time.Now().Add(2 * time.Second))
	if !errors.Is(deadlineErr, os.ErrInvalid) {
		require.NoError(t, deadlineErr)
	}
	timer := time.AfterFunc(2*time.Second, func() { conn.Close() })
	defer timer.Stop()
	_, err = fmt.Fprint(conn, "HEAD / HTTP/1.1\r\nHost: health.test\r\nConnection: close\r\n\r\n")
	require.NoError(t, err)
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodHead})
	require.NoError(t, err)
	response.Body.Close()
	require.Equal(t, http.StatusNoContent, response.StatusCode)
}

func TestRuntimeProviderReplacementDuringRecovery(t *testing.T) {
	for _, kind := range []string{"urltest", "fallback"} {
		for _, mode := range []string{"renamed", "same_tag", "repopulated"} {
			t.Run(kind+"/"+mode, func(t *testing.T) {
				health := runtimeHealthServer(t)
				primary := newRecoveryRuntimeProxy(t, false, 0, nil)
				old, fresh := newRecoveryRuntimeProxy(t, true, 0, nil), newRecoveryRuntimeProxy(t, true, 0, nil)
				path := filepath.Join(t.TempDir(), "provider.json")
				write := func(content string) { require.NoError(t, os.WriteFile(path, []byte(content), 0o600)) }
				write(`{"outbounds":[` + old.outbound("old", "External") + `]}`)
				dead := runtimeUnusedPort(t)
				static := "dead"
				if kind == "fallback" {
					static = "primary" // Prevent startup retries from masking scoped recovery.
				}
				instance, history := newRecoveryRuntimeBox(t, fmt.Sprintf(`{
					"log":{"disabled":true},"providers":[{"type":"local","tag":"p","path":%q}],
					"outbounds":[{"type":"direct","tag":"direct"},
					 {"type":"http","tag":"blocked","server":"127.0.0.1","server_port":%d},
					 {"type":"selector","tag":"External","outbounds":["blocked","direct"]},%s,
					 {"type":"http","tag":"dead","server":"127.0.0.1","server_port":%d},
					 {"type":%q,"tag":"dependent","outbounds":[%q],"providers":["p"],"exclude":"^sentinel$","url":%q,
					 "timeout":"300ms","interval":"1h","idle_timeout":"1h"}],"route":{"final":"direct"}
				}`, path, dead, primary.outbound("primary", ""), dead, kind, static, health.URL))
				time.Sleep(500 * time.Millisecond)
				external, _ := instance.Outbound().Outbound("External")
				require.True(t, external.(*group.Selector).SelectOutbound("direct"))
				require.Eventually(t, func() bool { return old.attempts.Load() > 0 }, 3*time.Second, 10*time.Millisecond)
				dependent, _ := instance.Outbound().Outbound("dependent")
				if mode == "repopulated" {
					// The provider keeps its last good set for an empty document.
					// A valid, excluded member removes every member of this group.
					write(fmt.Sprintf(`{"outbounds":[{"type":"http","tag":"sentinel","server":"127.0.0.1","server_port":%d}]}`, dead))
					require.Eventually(t, func() bool { return len(dependent.(adapter.OutboundGroup).All()) == 1 }, 3*time.Second, 10*time.Millisecond)
					time.Sleep(1200 * time.Millisecond) // Let the empty event goal park.
				}
				tag := "new"
				if mode == "same_tag" {
					tag = "old"
				}
				write(`{"outbounds":[` + fresh.outbound(tag, "External") + `]}`)
				require.Eventually(t, func() bool { return fresh.attempts.Load() > 0 }, 3*time.Second, 10*time.Millisecond)
				time.Sleep(700 * time.Millisecond)
				before := primary.attempts.Load()
				fresh.open()
				require.Eventually(t, func() bool { return history.LoadURLTestHistory("p/"+tag) != nil }, 7*time.Second, 10*time.Millisecond)
				if kind == "fallback" {
					require.Equal(t, before, primary.attempts.Load(), "scoped retry rechecked a valid unrelated primary")
				}
			})
		}
	}
}

func TestRuntimeUDPProviderChangeKeepsFallbackTCPPath(t *testing.T) {
	health := runtimeHealthServer(t)
	fast, slow := newRecoveryRuntimeProxy(t, false, 0, nil), newRecoveryRuntimeProxy(t, false, 50*time.Millisecond, nil)
	// Real DNS round trips exercise SOCKS5's TCP control connection and UDP relay.
	udp, err := net.ListenPacket(N.NetworkUDP, "127.0.0.1:0")
	require.NoError(t, err)
	dnsServer := &dns.Server{PacketConn: udp, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		_ = w.WriteMsg(new(dns.Msg).SetReply(r))
	})}
	go dnsServer.ActivateAndServe()
	t.Cleanup(func() { dnsServer.Shutdown() })
	reserve := func() uint16 {
		listener, err := net.Listen(N.NetworkTCP, "127.0.0.1:0")
		require.NoError(t, err)
		port := M.SocksaddrFromNet(listener.Addr()).Port
		require.NoError(t, listener.Close())
		return port
	}
	udpPort, preferredPort := reserve(), reserve()
	path := filepath.Join(t.TempDir(), "provider.json")
	write := func(tag string) {
		require.NoError(t, os.WriteFile(path, []byte(fmt.Sprintf(`{"outbounds":[{"type":"socks","tag":%q,"server":"127.0.0.1","server_port":%d,"network":"udp"}]}`, tag, udpPort)), 0o600))
	}
	write("old")
	instance, history := newRecoveryRuntimeBox(t, fmt.Sprintf(`{
		"log":{"disabled":true},"providers":[{"type":"local","tag":"p","path":%q}],
		"inbounds":[{"type":"socks","tag":"udp-source","listen":"127.0.0.1","listen_port":%d},
		 {"type":"socks","tag":"preferred-in","listen":"127.0.0.1","listen_port":%d}],
		"outbounds":[{"type":"direct","tag":"direct"},%s,%s,
		 {"type":"urltest","tag":"Fastest","outbounds":["tcp-stable"],"providers":["p"],"url":%q,
		  "udp_probe":{"server":"127.0.0.1","server_port":%d,"domain":"health.test"},"timeout":"500ms","interval":"1h","idle_timeout":"1h"},
		 {"type":"socks","tag":"preferred","server":"127.0.0.1","server_port":%d,"detour":"Fastest"},%s,
		 {"type":"fallback","tag":"dependent","outbounds":["preferred","alternative"],"url":%q,"timeout":"500ms","interval":"1h","idle_timeout":"1h"}],
		"route":{"final":"direct","rules":[{"inbound":["udp-source"],"network":"tcp","action":"route","outbound":"slow"}]}
	}`, path, udpPort, preferredPort, fast.outbound("tcp-stable", ""), slow.outbound("slow", ""), health.URL,
		M.SocksaddrFromNet(udp.LocalAddr()).Port, preferredPort, fast.outbound("alternative", ""), health.URL))
	fastest, _ := instance.Outbound().Outbound("Fastest")
	fallback, _ := instance.Outbound().Outbound("dependent")
	require.Eventually(t, func() bool {
		selected := fastest.(adapter.OutboundGroup).Selected(N.NetworkUDP)
		return selected != nil && selected.Tag() == "p/old" && history.LoadURLTestHistory("preferred") != nil
	}, 5*time.Second, 10*time.Millisecond)
	time.Sleep(2 * time.Second) // Let initial readiness notifications settle.
	original := history.LoadURLTestHistory("preferred")
	require.NotNil(t, original)
	require.Equal(t, "tcp-stable", fastest.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag())
	require.Equal(t, "preferred", fallback.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag())
	// Keep an actual TCP flow open across the UDP-only change as well.
	conn, err := fallback.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr(strings.TrimPrefix(health.URL, "http://")))
	require.NoError(t, err)
	defer conn.Close()
	write("new")
	require.Never(t, func() bool {
		return fallback.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag() != "preferred" || history.LoadURLTestHistory("preferred") != original
	}, 2500*time.Millisecond, 5*time.Millisecond)
	require.Eventually(t, func() bool {
		selected := fastest.(adapter.OutboundGroup).Selected(N.NetworkUDP)
		return selected != nil && selected.Tag() == "p/new"
	}, time.Second, 10*time.Millisecond)
	require.Equal(t, "tcp-stable", fastest.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag())
	require.NoError(t, conn.SetDeadline(time.Now().Add(time.Second)))
	_, err = fmt.Fprint(conn, "HEAD / HTTP/1.1\r\nHost: health.test\r\nConnection: close\r\n\r\n")
	require.NoError(t, err)
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodHead})
	require.NoError(t, err)
	response.Body.Close()
	require.Equal(t, http.StatusNoContent, response.StatusCode)
}

func TestRuntimeFallbackProbeIdentity(t *testing.T) {
	general := runtimeHealthServer(t)
	var access sync.Mutex
	var gate chan struct{}
	entered := make(chan struct{}, 4)
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		access.Lock()
		wait := gate
		access.Unlock()
		if wait != nil {
			entered <- struct{}{}
			select {
			case <-wait:
			case <-r.Context().Done():
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(destination.Close)
	generalURL, err := url.Parse(general.URL)
	require.NoError(t, err)
	primary := newRecoveryRuntimeProxy(t, false, 0, func(host string) bool { return host == generalURL.Host })
	instance, history := newRecoveryRuntimeBox(t, fmt.Sprintf(`{
		"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"backup"},%s,
		 {"type":"fallback","tag":"inner","outbounds":["primary","backup"],"url":%q,"timeout":"3s","interval":"1h","idle_timeout":"1h"},
		 {"type":"fallback","tag":"outer","outbounds":["inner"],"url":%q,"timeout":"3s","interval":"1h","idle_timeout":"1h"},
		 {"type":"urltest","tag":"victim","outbounds":["primary"],"url":%q,"timeout":"3s","interval":"1h","idle_timeout":"1h"}],
		"route":{"final":"backup"}}`, primary.outbound("primary", ""), general.URL, destination.URL, destination.URL))
	inner, _ := instance.Outbound().Outbound("inner")
	outer, _ := instance.Outbound().Outbound("outer")
	victim, _ := instance.Outbound().Outbound("victim")
	require.Eventually(t, func() bool {
		initial, err := outer.(adapter.URLTestGroup).URLTest(t.Context())
		return err == nil && len(initial) > 0
	}, 4*time.Second, 10*time.Millisecond)
	time.Sleep(1500 * time.Millisecond)
	require.Equal(t, "primary", inner.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag())
	release := make(chan struct{})
	access.Lock()
	gate = release
	access.Unlock()
	defer func() {
		access.Lock()
		if gate != nil {
			close(release)
		}
		access.Unlock()
	}()
	var outerResult, sharedResult, victimResult map[string]uint16
	var checks sync.WaitGroup
	checks.Go(func() { outerResult, _ = outer.(adapter.URLTestGroup).URLTest(t.Context()) })
	select {
	case <-entered:
	case <-time.After(4 * time.Second):
		t.Fatal("fallback did not reach the destination through its backup")
	}
	checks.Go(func() { sharedResult, _ = outer.(adapter.URLTestGroup).URLTest(t.Context()) })
	victimDone := make(chan struct{})
	checks.Go(func() {
		victimResult, _ = victim.(adapter.URLTestGroup).URLTest(t.Context())
		close(victimDone)
	})
	// The primary rejects CONNECT immediately. A result shared with the blocked
	// backup cannot answer this independent question.
	select {
	case <-victimDone:
	case <-time.After(time.Second):
		t.Error("primary probe joined a different fallback path")
	}
	time.Sleep(50 * time.Millisecond)
	access.Lock()
	gate = nil
	access.Unlock()
	// Release before waiting; defer remains responsible for fatal paths.
	close(release)
	checks.Wait()
	require.NotEmpty(t, outerResult)
	require.Equal(t, outerResult, sharedResult, "identical fallback questions stopped sharing")
	require.Empty(t, entered, "identical fallback questions dialed backup twice")
	require.Empty(t, victimResult, "a backup's success was attributed to primary")
	require.NotNil(t, history.LoadURLTestHistory("inner"))
}

func TestRuntimeFallbackProviderKeepsUnchangedTCP(t *testing.T) {
	health := runtimeHealthServer(t)
	primary := newRecoveryRuntimeProxy(t, false, 0, nil)
	providerPath := filepath.Join(t.TempDir(), "provider.json")
	write := func(tag string) {
		require.NoError(t, os.WriteFile(providerPath, []byte(fmt.Sprintf(`{"outbounds":[{"type":"socks","tag":%q,"network":"udp","server":"127.0.0.1","server_port":9}]}`, tag)), 0o600))
	}
	write("old")
	instance, history := newRecoveryRuntimeBox(t, fmt.Sprintf(`{
		"log":{"disabled":true},"providers":[{"type":"local","tag":"p","path":%q}],
		"outbounds":[{"type":"direct","tag":"direct"},%s,
		 {"type":"fallback","tag":"External","outbounds":["primary"],"providers":["p"],"url":%q,
		  "timeout":"300ms","interval":"1h","idle_timeout":"1h","interrupt_exist_connections":true}],"route":{"final":"direct"}}`, providerPath, primary.outbound("primary", ""), health.URL))
	external, _ := instance.Outbound().Outbound("External")
	require.Eventually(t, func() bool { return history.LoadURLTestHistory("primary") != nil }, 3*time.Second, 10*time.Millisecond)
	conn, err := external.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr(strings.TrimPrefix(health.URL, "http://")))
	require.NoError(t, err)
	defer conn.Close()
	write("new")
	require.Eventually(t, func() bool {
		return slices.Contains(external.(adapter.OutboundGroup).All(), "p/new")
	}, 3*time.Second, 10*time.Millisecond)
	require.Equal(t, "primary", external.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag())
	require.NoError(t, conn.SetDeadline(time.Now().Add(time.Second)))
	_, err = fmt.Fprint(conn, "HEAD / HTTP/1.1\r\nHost: health.test\r\nConnection: close\r\n\r\n")
	require.NoError(t, err)
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodHead})
	require.NoError(t, err, "UDP-only replacement interrupted an unchanged TCP connection")
	response.Body.Close()
}

func TestRuntimeFallbackProviderReplacesOnlyActualPath(t *testing.T) {
	for _, interruptExternal := range []bool{false, true} {
		t.Run(fmt.Sprintf("interrupt_external_%t", interruptExternal), func(t *testing.T) {
			primaryHealth, backupHealth := runtimeHealthServer(t), runtimeHealthServer(t)
			primaryURL, err := url.Parse(primaryHealth.URL)
			require.NoError(t, err)
			primary := newRecoveryRuntimeProxy(t, false, 0, func(host string) bool { return host == primaryURL.Host })
			fresh := newRecoveryRuntimeProxy(t, false, 0, nil)
			backup := newRecoveryRuntimeProxy(t, false, 0, nil)
			path := filepath.Join(t.TempDir(), "provider.json")
			write := func(proxy *recoveryRuntimeProxy) {
				require.NoError(t, os.WriteFile(path, []byte(`{"outbounds":[`+proxy.outbound("primary", "")+`]}`), 0o600))
			}
			write(primary)
			instance, history := newRecoveryRuntimeBox(t, fmt.Sprintf(`{
			 "log":{"disabled":true},"providers":[{"type":"local","tag":"p","path":%q}],
			 "outbounds":[{"type":"direct","tag":"direct"},%s,
			  {"type":"fallback","tag":"External","groups":[{"providers":["p"]},{"outbounds":["backup"]}],"url":%q,
			   "timeout":"300ms","interval":"1h","idle_timeout":"1h","interrupt_exist_connections":%t}],"route":{"final":"direct"}}`, path, backup.outbound("backup", ""), primaryHealth.URL, interruptExternal))
			external, _ := instance.Outbound().Outbound("External")
			require.Eventually(t, func() bool { return history.LoadURLTestHistory("p/primary") != nil }, 3*time.Second, 10*time.Millisecond)
			old, _ := instance.Outbound().Outbound("p/primary")
			open := func(destination string, isExternal bool) net.Conn {
				conn, err := external.DialContext(interrupt.ContextWithIsExternalConnection(t.Context(), isExternal), N.NetworkTCP, M.ParseSocksaddr(strings.TrimPrefix(destination, "http://")))
				require.NoError(t, err)
				t.Cleanup(func() { conn.Close() })
				return conn
			}
			internal, routed, stable := open(primaryHealth.URL, false), open(primaryHealth.URL, true), open(backupHealth.URL, false)
			write(fresh)
			require.Eventually(t, func() bool { current, _ := instance.Outbound().Outbound("p/primary"); return current != old }, 3*time.Second, 10*time.Millisecond)
			// Provider callbacks detach old paths synchronously before closing them.
			require.Eventually(t, func() bool {
				_ = internal.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
				_, err := internal.Read(make([]byte, 1))
				var timeout net.Error
				return err != nil && !(errors.As(err, &timeout) && timeout.Timeout())
			}, time.Second, 10*time.Millisecond)
			request := func(conn net.Conn) error {
				if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
					return err
				}
				if _, err := fmt.Fprint(conn, "HEAD / HTTP/1.1\r\nHost: health.test\r\nConnection: close\r\n\r\n"); err != nil {
					return err
				}
				response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodHead})
				if err == nil {
					response.Body.Close()
				}
				return err
			}
			require.NoError(t, request(stable), "same-tag replacement closed a connection through the unchanged backup")
			if interruptExternal {
				require.Error(t, request(routed))
			} else {
				require.NoError(t, request(routed), "replacement violated the retained external-connection policy")
			}
			require.NoError(t, request(open(primaryHealth.URL, false)), "new selected identity was interrupted")
		})
	}
}

func TestRuntimeOrdinaryCarrierIsolation(t *testing.T) {
	for _, mode := range []string{"ss_plain", "ss_uot", "ss_mux", "snell6_default", "snell6_unshaped", "snell6_unsafe-raw", "snell6_reuse"} {
		t.Run(mode, func(t *testing.T) {
			health := runtimeHealthServer(t)
			udp, err := net.ListenPacket(N.NetworkUDP, "127.0.0.1:0")
			require.NoError(t, err)
			dnsServer := &dns.Server{PacketConn: udp, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) { _ = w.WriteMsg(new(dns.Msg).SetReply(r)) })}
			go dnsServer.ActivateAndServe()
			t.Cleanup(func() { dnsServer.Shutdown() })
			reserve := func() uint16 {
				listener, err := net.Listen(N.NetworkTCP, "127.0.0.1:0")
				require.NoError(t, err)
				port := M.SocksaddrFromNet(listener.Addr()).Port
				require.NoError(t, listener.Close())
				return port
			}
			socksPort, memberPort := reserve(), reserve()
			path := filepath.Join(t.TempDir(), "provider.json")
			write := func(tag string) {
				require.NoError(t, os.WriteFile(path, []byte(fmt.Sprintf(`{"outbounds":[{"type":"socks","tag":%q,"network":"udp","server":"127.0.0.1","server_port":%d}]}`, tag, socksPort)), 0o600))
			}
			write("old")
			inbound := fmt.Sprintf(`{"type":"shadowsocks","listen":"127.0.0.1","listen_port":%d,"method":"none","multiplex":{"enabled":true}}`, memberPort)
			member := fmt.Sprintf(`{"type":"shadowsocks","tag":"member","server":"127.0.0.1","server_port":%d,"method":"none","detour":"Fastest"`, memberPort)
			if mode == "ss_uot" {
				member += `,"udp_over_tcp":{"enabled":true}`
			}
			if mode == "ss_mux" {
				member += `,"multiplex":{"enabled":true}`
			}
			member += `}`
			if strings.HasPrefix(mode, "snell6_") {
				snellMode := strings.TrimPrefix(mode, "snell6_")
				reuse := snellMode == "reuse"
				if reuse {
					snellMode = "default"
				}
				inbound = fmt.Sprintf(`{"type":"snell","version":6,"psk":"test-secret-key-long","mode":%q,"listen":"127.0.0.1","listen_port":%d}`, snellMode, memberPort)
				member = fmt.Sprintf(`{"type":"snell","version":6,"psk":"test-secret-key-long","mode":%q,"reuse":%t,"tag":"member","server":"127.0.0.1","server_port":%d,"detour":"Fastest"}`, snellMode, reuse, memberPort)
			}
			content := fmt.Sprintf(`{"log":{"disabled":true},"providers":[{"type":"local","tag":"p","path":%q}],
			 "inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":%d},%s],
			 "outbounds":[{"type":"direct","tag":"direct"},{"type":"socks","tag":"tcp-stable","network":"tcp","server":"127.0.0.1","server_port":%d},
			  {"type":"urltest","tag":"Fastest","outbounds":["tcp-stable"],"providers":["p"],"url":%q,"timeout":"500ms","interval":"1h","idle_timeout":"1h",
			   "udp_probe":{"server":"127.0.0.1","server_port":%d,"domain":"health.test"}},%s,
			  {"type":"urltest","tag":"dependent","outbounds":["member"],"url":%q,"timeout":"500ms","interval":"1h","idle_timeout":"1h",
			   "udp_probe":{"server":"127.0.0.1","server_port":%d,"domain":"health.test"}}],"route":{"final":"direct"}}`, path, socksPort, inbound, socksPort, health.URL, M.SocksaddrFromNet(udp.LocalAddr()).Port, member, health.URL, M.SocksaddrFromNet(udp.LocalAddr()).Port)
			ctx := include.Context(context.Background())
			// These tests exercise the real Snell constructors even in a base build.
			snell.RegisterInbound(service.FromContext[adapter.InboundRegistry](ctx).(*inboundAdapter.Registry))
			snell.RegisterOutbound(service.FromContext[adapter.OutboundRegistry](ctx).(*outboundAdapter.Registry))
			history := urltest.NewHistoryStorage()
			service.MustRegisterPtr(ctx, history)
			options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(content))
			require.NoError(t, err)
			instance, err := box.New(box.Options{Context: ctx, Options: options})
			require.NoError(t, err)
			require.NoError(t, instance.Start())
			t.Cleanup(func() { instance.Close() })
			dependent, _ := instance.Outbound().Outbound("dependent")
			fastest, _ := instance.Outbound().Outbound("Fastest")
			require.Eventually(t, func() bool { return history.LoadURLTestHistory("member") != nil }, 5*time.Second, 10*time.Millisecond)
			time.Sleep(1500 * time.Millisecond) // Initial readiness propagation has settled.
			original := history.LoadURLTestHistory("member")
			conn, err := dependent.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr(strings.TrimPrefix(health.URL, "http://")))
			require.NoError(t, err)
			defer conn.Close()
			request := func() {
				deadlineErr := conn.SetDeadline(time.Now().Add(2 * time.Second))
				if !errors.Is(deadlineErr, os.ErrInvalid) {
					require.NoError(t, deadlineErr)
				}
				timer := time.AfterFunc(2*time.Second, func() { conn.Close() })
				defer timer.Stop()
				_, err := fmt.Fprint(conn, "HEAD / HTTP/1.1\r\nHost: health.test\r\n\r\n")
				require.NoError(t, err)
				response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodHead})
				require.NoError(t, err)
				response.Body.Close()
			}
			request()
			packet, err := dependent.DialContext(t.Context(), N.NetworkUDP, M.SocksaddrFromNet(udp.LocalAddr()))
			require.NoError(t, err)
			defer packet.Close()
			probe := func(conn net.Conn) {
				deadlineErr := conn.SetDeadline(time.Now().Add(2 * time.Second))
				if !errors.Is(deadlineErr, os.ErrInvalid) {
					require.NoError(t, deadlineErr)
				}
				timer := time.AfterFunc(2*time.Second, func() { conn.Close() })
				defer timer.Stop()
				query := new(dns.Msg).SetQuestion("health.test.", dns.TypeA)
				payload, err := query.Pack()
				require.NoError(t, err)
				_, err = conn.Write(payload)
				require.NoError(t, err)
				buffer := make([]byte, 4096)
				n, err := conn.Read(buffer)
				require.NoError(t, err)
				var reply dns.Msg
				require.NoError(t, reply.Unpack(buffer[:n]))
				require.Equal(t, query.Id, reply.Id)
			}
			probe(packet)
			write("new")
			require.Eventually(t, func() bool { return slices.Contains(fastest.(adapter.OutboundGroup).All(), "p/new") }, 3*time.Second, 10*time.Millisecond)
			require.Never(t, func() bool { return history.LoadURLTestHistory("member") != original }, 1500*time.Millisecond, 10*time.Millisecond, "UDP-only replacement remeasured an unchanged TCP carrier")
			request()
			if mode == "ss_plain" {
				// Native UDP changed carriers; a fresh packet flow must recover.
				packet.Close()
				packet, err = dependent.DialContext(t.Context(), N.NetworkUDP, M.SocksaddrFromNet(udp.LocalAddr()))
				require.NoError(t, err)
				defer packet.Close()
			}
			probe(packet)
		})
	}
}
