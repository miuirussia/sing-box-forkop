//go:build integration

package group_test

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/protocol/group"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func openRecoverySOCKS(port int, destination string) (net.Conn, error) {
	conn, err := net.DialTimeout(N.NetworkTCP, fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		return nil, err
	}
	if err = conn.SetDeadline(time.Now().Add(5 * time.Second)); err == nil {
		_, err = conn.Write([]byte{5, 1, 0})
	}
	var response [10]byte
	if err == nil {
		_, err = io.ReadFull(conn, response[:2])
	}
	if err == nil {
		host, port, _ := net.SplitHostPort(destination)
		address, parseErr := net.ResolveTCPAddr(N.NetworkTCP, net.JoinHostPort(host, port))
		if parseErr != nil {
			err = parseErr
		} else {
			request := append([]byte{5, 1, 0, 1}, address.IP.To4()...)
			request = append(request, byte(address.Port>>8), byte(address.Port))
			_, err = conn.Write(request)
		}
	}
	if err == nil {
		_, err = io.ReadFull(conn, response[:])
		if err == nil && response[1] != 0 {
			err = fmt.Errorf("SOCKS connect failed: %d", response[1])
		}
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func recoverySOCKSPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen(N.NetworkTCP, "127.0.0.1:0")
	require.NoError(t, err)
	port := listener.Addr().(*net.TCPAddr).Port
	require.NoError(t, listener.Close())
	return port
}

func TestRuntimeDetourUploadEOFReceivesReply(t *testing.T) {
	for _, kind := range []string{"selector", "urltest", "fallback"} {
		t.Run(kind, func(t *testing.T) {
			listener, err := net.Listen(N.NetworkTCP, "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { listener.Close() })
			serverDone := make(chan error, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					serverDone <- err
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				upload, err := io.ReadAll(conn)
				if err == nil {
					_, err = conn.Write(append([]byte("REPLY:"), upload...))
				}
				serverDone <- err
			}()
			health := runtimeHealthServer(t)
			entryPort, upstreamPort := recoverySOCKSPort(t), recoverySOCKSPort(t)
			detour := fmt.Sprintf(`{"type":%q,"tag":"External","outbounds":["direct"]}`, kind)
			if kind != "selector" {
				detour = fmt.Sprintf(`{"type":%q,"tag":"External","outbounds":["direct"],"url":%q,"timeout":"1s","interval":"1h","idle_timeout":"1h"}`, kind, health.URL)
			}
			newRecoveryRuntimeBox(t, fmt.Sprintf(`{
			 "log":{"disabled":true},
			 "inbounds":[{"type":"socks","tag":"entry","listen":"127.0.0.1","listen_port":%d},
			  {"type":"socks","tag":"upstream","listen":"127.0.0.1","listen_port":%d}],
			 "outbounds":[{"type":"direct","tag":"direct"},%s,
			  {"type":"socks","tag":"tunnel","server":"127.0.0.1","server_port":%d,"detour":"External"}],
			 "route":{"rules":[{"inbound":["entry"],"outbound":"tunnel"}],"final":"direct"}
			}`, entryPort, upstreamPort, detour, upstreamPort))
			conn, err := openRecoverySOCKS(entryPort, listener.Addr().String())
			require.NoError(t, err)
			defer conn.Close()
			_, err = io.WriteString(conn, "hello")
			require.NoError(t, err)
			require.NoError(t, conn.(*net.TCPConn).CloseWrite())
			reply, err := io.ReadAll(conn)
			require.NoError(t, err)
			require.Equal(t, "REPLY:hello", string(reply), "upload EOF must retain the download half")
			require.NoError(t, <-serverDone)
		})
	}
}

func recoveryHEAD(conn net.Conn) error {
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	if _, err := fmt.Fprint(conn, "HEAD / HTTP/1.1\r\nHost: local\r\n\r\n"); err != nil {
		return err
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodHead})
	if err == nil {
		response.Body.Close()
		if response.StatusCode != http.StatusNoContent {
			return fmt.Errorf("unexpected status: %d", response.StatusCode)
		}
	}
	return err
}

func TestRuntimeNestedFallbackDetourChangeUsesDifferentHealthURL(t *testing.T) {
	innerHealth, parentHealth := runtimeHealthServer(t), runtimeHealthServer(t)
	parentURL, err := url.Parse(parentHealth.URL)
	require.NoError(t, err)
	var backupReady atomic.Bool
	var rejected atomic.Int32
	backup := newRecoveryRuntimeProxy(t, false, 0, func(host string) bool {
		if host == parentURL.Host && !backupReady.Load() {
			rejected.Add(1)
			return false
		}
		return true
	})
	fast := newRecoveryRuntimeProxy(t, false, 0, nil)
	slow := newRecoveryRuntimeProxy(t, false, 100*time.Millisecond, nil)
	dead := runtimeUnusedPort(t)
	instance, history := newRecoveryRuntimeBox(t, fmt.Sprintf(`{
	 "log":{"disabled":true},
	 "outbounds":[{"type":"direct","tag":"direct"},
	  {"type":"http","tag":"blocked","server":"127.0.0.1","server_port":%d},
	  {"type":"selector","tag":"External","outbounds":["direct","blocked"]},%s,%s,%s,
	  {"type":"fallback","tag":"inner","outbounds":["slow","backup"],"url":%q,
	   "timeout":"500ms","interval":"1h","idle_timeout":"1h"},
	  {"type":"urltest","tag":"parent","outbounds":["fast","inner"],"url":%q,
	   "timeout":"500ms","tolerance":1,"interval":"1h","idle_timeout":"1h"}],
	 "route":{"final":"direct"}
	}`, dead, fast.outbound("fast", "External"), slow.outbound("slow", "External"), backup.outbound("backup", ""), innerHealth.URL, parentHealth.URL))
	parent, _ := instance.Outbound().Outbound("parent")
	inner, _ := instance.Outbound().Outbound("inner")
	require.Eventually(t, func() bool {
		return rejected.Load() > 0 && history.LoadURLTestHistory("slow") != nil
	}, 4*time.Second, 10*time.Millisecond)
	// Let the initial scoped sweep finish before enabling the previously failed
	// parent URL; an in-flight startup sweep must not provide the recovery.
	time.Sleep(1500 * time.Millisecond)
	require.Equal(t, "fast", parent.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag())
	require.Equal(t, "slow", inner.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag())
	// Inner's backup passes its own URL, but parent has no successful sample of
	// that exit. Its newly usable path must be tested with parent's URL.
	require.Nil(t, history.LoadURLTestHistory("backup"))
	backupReady.Store(true)
	external, _ := instance.Outbound().Outbound("External")
	require.True(t, external.(*group.Selector).SelectOutbound("blocked"))
	// No manual check or application dial after the detour switch.
	require.Eventually(t, func() bool {
		return inner.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag() == "backup" &&
			parent.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag() == "inner" &&
			history.LoadURLTestHistory("backup") != nil
	}, 6*time.Second, 10*time.Millisecond)
}

func TestRuntimeDetourFallbackInterruptsExistingRoutedConnection(t *testing.T) {
	for _, interruptExternal := range []bool{false, true} {
		t.Run(fmt.Sprintf("interrupt_external_%t", interruptExternal), func(t *testing.T) {
			health := runtimeHealthServer(t)
			primary := newRecoveryRuntimeProxy(t, false, 0, nil)
			dead, port := runtimeUnusedPort(t), recoverySOCKSPort(t)
			instance, history := newRecoveryRuntimeBox(t, fmt.Sprintf(`{
			 "log":{"disabled":true},
			 "inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":%d}],
			 "outbounds":[{"type":"direct","tag":"direct"},
			  {"type":"http","tag":"blocked","server":"127.0.0.1","server_port":%d},
			  {"type":"selector","tag":"External","outbounds":["direct","blocked"],"interrupt_exist_connections":false},%s,
			  {"type":"fallback","tag":"inner","outbounds":["primary","direct"],"url":%q,
			   "timeout":"300ms","interval":"1h","idle_timeout":"1h","interrupt_exist_connections":%t}],
			 "route":{"final":"inner"}
			}`, port, dead, primary.outbound("primary", "External"), health.URL, interruptExternal))
			inner, _ := instance.Outbound().Outbound("inner")
			require.Eventually(t, func() bool { return history.LoadURLTestHistory("primary") != nil }, 3*time.Second, 10*time.Millisecond)
			require.Equal(t, "primary", inner.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag())
			destination := strings.TrimPrefix(health.URL, "http://")
			conn, err := openRecoverySOCKS(port, destination)
			require.NoError(t, err)
			defer conn.Close()
			require.NoError(t, recoveryHEAD(conn))
			external, _ := instance.Outbound().Outbound("External")
			require.True(t, external.(*group.Selector).SelectOutbound("blocked"))
			require.Eventually(t, func() bool {
				return inner.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag() == "direct"
			}, 3*time.Second, 10*time.Millisecond)
			if interruptExternal {
				require.Eventually(t, func() bool { return recoveryHEAD(conn) != nil }, 2*time.Second, 10*time.Millisecond,
					"fallback retained its old routed path despite interrupt_exist_connections")
			} else {
				require.NoError(t, recoveryHEAD(conn), "fallback interrupted a retained external connection")
			}
			fresh, err := openRecoverySOCKS(port, destination)
			require.NoError(t, err)
			defer fresh.Close()
			require.NoError(t, recoveryHEAD(fresh), "new fallback path was interrupted")
		})
	}
}

func TestRuntimeRoutedFallbackKeepsActualBackup(t *testing.T) {
	for _, interruptExternal := range []bool{false, true} {
		t.Run(fmt.Sprintf("interrupt_external_%t", interruptExternal), func(t *testing.T) {
			health, destination := runtimeHealthServer(t), runtimeHealthServer(t)
			healthURL, err := url.Parse(health.URL)
			require.NoError(t, err)
			allow := func(host string) bool { return host == healthURL.Host }
			primary, fresh := newRecoveryRuntimeProxy(t, false, 0, allow), newRecoveryRuntimeProxy(t, false, 0, allow)
			backup := newRecoveryRuntimeProxy(t, false, 0, nil)
			path := filepath.Join(t.TempDir(), "provider.json")
			write := func(proxy *recoveryRuntimeProxy) {
				require.NoError(t, os.WriteFile(path, []byte(`{"outbounds":[`+proxy.outbound("primary", "")+`]}`), 0o600))
			}
			write(primary)
			port := recoverySOCKSPort(t)
			instance, history := newRecoveryRuntimeBox(t, fmt.Sprintf(`{
			 "log":{"disabled":true},"providers":[{"type":"local","tag":"p","path":%q}],
			 "inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":%d}],
			 "outbounds":[{"type":"direct","tag":"direct"},%s,
			  {"type":"fallback","tag":"External","groups":[{"providers":["p"]},{"outbounds":["backup"]}],"url":%q,
			   "timeout":"300ms","interval":"1h","idle_timeout":"1h","interrupt_exist_connections":%t}],"route":{"final":"External"}
			}`, path, port, backup.outbound("backup", ""), health.URL, interruptExternal))
			require.Eventually(t, func() bool { return history.LoadURLTestHistory("p/primary") != nil }, 3*time.Second, 10*time.Millisecond)
			open := func(destination string) net.Conn {
				conn, err := openRecoverySOCKS(port, strings.TrimPrefix(destination, "http://"))
				require.NoError(t, err)
				t.Cleanup(func() { conn.Close() })
				require.NoError(t, recoveryHEAD(conn))
				return conn
			}
			routedPrimary, routedBackup := open(health.URL), open(destination.URL)
			write(fresh)
			require.Eventually(t, func() bool { return fresh.attempts.Load() > 0 }, 3*time.Second, 10*time.Millisecond)
			external, _ := instance.Outbound().Outbound("External")
			require.Equal(t, "p/primary", external.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag())
			require.NoError(t, recoveryHEAD(routedBackup), "router attachment retired an unchanged backup")
			if interruptExternal {
				require.Eventually(t, func() bool { return recoveryHEAD(routedPrimary) != nil }, time.Second, 10*time.Millisecond)
			} else {
				require.NoError(t, recoveryHEAD(routedPrimary), "retained external path was interrupted")
			}
			open(health.URL)
		})
	}
}

func TestRuntimeFallbackProviderReorderingInterruptsPaths(t *testing.T) {
	for _, interruptExternal := range []bool{false, true} {
		t.Run(fmt.Sprintf("interrupt_external_%t", interruptExternal), func(t *testing.T) {
			health := runtimeHealthServer(t)
			a, b := newRecoveryRuntimeProxy(t, false, 0, nil), newRecoveryRuntimeProxy(t, false, 0, nil)
			path := filepath.Join(t.TempDir(), "provider.json")
			first, second := a.outbound("a", ""), b.outbound("b", "")
			write := func(first, second string) {
				require.NoError(t, os.WriteFile(path, []byte(`{"outbounds":[`+first+`,`+second+`]}`), 0o600))
			}
			write(first, second)
			port := recoverySOCKSPort(t)
			instance, history := newRecoveryRuntimeBox(t, fmt.Sprintf(`{
			 "log":{"disabled":true},"providers":[{"type":"local","tag":"p","path":%q}],
			 "inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":%d}],
			 "outbounds":[{"type":"direct","tag":"direct"},
			  {"type":"fallback","tag":"External","providers":["p"],"url":%q,
			   "timeout":"300ms","interval":"1h","idle_timeout":"1h","interrupt_exist_connections":%t}],
			 "route":{"final":"External"}
			}`, path, port, health.URL, interruptExternal))
			external, _ := instance.Outbound().Outbound("External")
			fallback := external.(*group.Fallback)
			require.Eventually(t, func() bool {
				return history.LoadURLTestHistory("p/a") != nil && history.LoadURLTestHistory("p/b") != nil
			}, 3*time.Second, 10*time.Millisecond)
			require.Equal(t, "p/a", fallback.Selected(N.NetworkTCP).Tag())
			oldA, _ := instance.Outbound().Outbound("p/a")
			oldB, _ := instance.Outbound().Outbound("p/b")
			destination := strings.TrimPrefix(health.URL, "http://")
			open := func(isExternal bool) net.Conn {
				conn, err := fallback.DialContext(interrupt.ContextWithIsExternalConnection(t.Context(), isExternal), N.NetworkTCP, M.ParseSocksaddr(destination))
				require.NoError(t, err)
				t.Cleanup(func() { conn.Close() })
				require.NoError(t, recoveryHEAD(conn))
				return conn
			}
			internal, retainedExternal := open(false), open(true)
			routed, err := openRecoverySOCKS(port, destination)
			require.NoError(t, err)
			t.Cleanup(func() { routed.Close() })
			require.NoError(t, recoveryHEAD(routed))

			// Change only priority: the provider must retain both runtime objects.
			write(second, first)
			require.Eventually(t, func() bool {
				return fallback.Selected(N.NetworkTCP).Tag() == "p/b"
			}, 3*time.Second, 10*time.Millisecond)
			require.Equal(t, []string{"p/b", "p/a"}, fallback.All())
			currentA, _ := instance.Outbound().Outbound("p/a")
			currentB, _ := instance.Outbound().Outbound("p/b")
			require.Same(t, oldA, currentA)
			require.Same(t, oldB, currentB)
			for _, flow := range []struct {
				name   string
				conn   net.Conn
				closed bool
			}{
				{"internal", internal, true},
				{"external", retainedExternal, interruptExternal},
				{"routed", routed, interruptExternal},
			} {
				t.Run(flow.name, func(t *testing.T) {
					if flow.closed {
						assert.Eventually(t, func() bool { return recoveryHEAD(flow.conn) != nil }, time.Second, 10*time.Millisecond, "reordering kept the old path open")
					} else {
						require.NoError(t, recoveryHEAD(flow.conn), "reordering interrupted a retained external path")
					}
				})
			}
			open(false)
		})
	}
}

func TestRuntimeSlowDialFailureRetriesLateAlternative(t *testing.T) {
	health := runtimeHealthServer(t)
	var failed atomic.Bool
	primary := newRecoveryRuntimeProxy(t, false, 0, func(string) bool {
		if failed.Load() {
			time.Sleep(1300 * time.Millisecond)
			return false
		}
		return true
	})
	late := newRecoveryRuntimeProxy(t, true, 0, nil)
	port := recoverySOCKSPort(t)
	instance, history := newRecoveryRuntimeBox(t, fmt.Sprintf(`{
	 "log":{"disabled":true},"inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":%d}],
	 "outbounds":[%s,%s,{"type":"urltest","tag":"dependent","outbounds":["primary","late"],"url":%q,
	 "timeout":"300ms","interval":"1h","idle_timeout":"1h"}],"route":{"final":"dependent"}
	}`, port, primary.outbound("primary", ""), late.outbound("late", ""), health.URL))
	require.Eventually(t, func() bool { return history.LoadURLTestHistory("primary") != nil && late.attempts.Load() > 0 }, 3*time.Second, 10*time.Millisecond)
	time.Sleep(400 * time.Millisecond)
	failed.Store(true)
	started := time.Now()
	conn, err := openRecoverySOCKS(port, strings.TrimPrefix(health.URL, "http://"))
	if conn != nil {
		conn.Close()
	}
	require.Error(t, err)
	require.GreaterOrEqual(t, time.Since(started), 1300*time.Millisecond)
	require.Eventually(t, func() bool { return late.attempts.Load() >= 2 }, 3*time.Second, 10*time.Millisecond)
	time.Sleep(400 * time.Millisecond) // Both 300ms probes in the broad first sweep have failed.
	late.open()
	dependent, _ := instance.Outbound().Outbound("dependent")
	// No further application dial, detour event or health-check API call.
	require.Eventually(t, func() bool {
		return history.LoadURLTestHistory("late") != nil && dependent.(*group.URLTest).Selected(N.NetworkTCP).Tag() == "late"
	}, 7*time.Second, 10*time.Millisecond)
}

func TestRuntimeFallbackRecoversNestedUDPOnlySelector(t *testing.T) {
	health := runtimeHealthServer(t)
	port, dead := recoverySOCKSPort(t), runtimeUnusedPort(t)
	instance, history := newRecoveryRuntimeBox(t, fmt.Sprintf(`{
	 "log":{"disabled":true},
	 "inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":%d}],
	 "outbounds":[{"type":"direct","tag":"direct"},
	  {"type":"http","tag":"blocked","server":"127.0.0.1","server_port":%d},
	  {"type":"selector","tag":"External","outbounds":["blocked","direct"]},
	  {"type":"socks","tag":"primary","network":"tcp","server":"127.0.0.1","server_port":%d},
	  {"type":"socks","tag":"dead","network":"udp","server":"127.0.0.1","server_port":%d},
	  {"type":"socks","tag":"compatible","network":"udp","detour":"External","server":"127.0.0.1","server_port":%d},
	  {"type":"selector","tag":"nested","outbounds":["compatible"]},
	  {"type":"fallback","tag":"dependent","outbounds":["primary","dead","nested"],"url":%q,
	   "timeout":"300ms","interval":"1h","idle_timeout":"1h"}],
	 "route":{"final":"direct"}
	}`, port, dead, port, dead, port, health.URL))
	fallback, _ := instance.Outbound().Outbound("dependent")
	external, _ := instance.Outbound().Outbound("External")
	require.Eventually(t, func() bool { return history.LoadURLTestHistory("primary") != nil }, 3*time.Second, 10*time.Millisecond)
	// Finish the initial failed UDP checks. The healthy first TCP member then
	// stops startup retries, so they cannot mask missing detour recovery.
	time.Sleep(700 * time.Millisecond)
	require.Nil(t, history.LoadURLTestHistory("compatible"))
	require.Equal(t, "dead", fallback.(adapter.OutboundGroup).Selected(N.NetworkUDP).Tag())
	require.True(t, external.(*group.Selector).SelectOutbound("direct"))
	// No application dial or manual health check after the switch.
	require.Eventually(t, func() bool {
		return history.LoadURLTestHistory("compatible") != nil &&
			fallback.(adapter.OutboundGroup).Selected(N.NetworkUDP).Tag() == "nested"
	}, 4*time.Second, 10*time.Millisecond)
	require.Equal(t, "primary", fallback.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag())

	// Verify the recovered UDP selection carries real packets as well as health.
	echo, err := net.ListenPacket(N.NetworkUDP, "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var buffer [128]byte
		for {
			n, address, err := echo.ReadFrom(buffer[:])
			if err != nil {
				return
			}
			_, _ = echo.WriteTo(buffer[:n], address)
		}
	}()
	t.Cleanup(func() { echo.Close(); <-done })
	packet, err := fallback.ListenPacket(t.Context(), M.SocksaddrFromNet(echo.LocalAddr()))
	require.NoError(t, err)
	defer packet.Close()
	require.NoError(t, packet.SetDeadline(time.Now().Add(2*time.Second)))
	_, err = packet.WriteTo([]byte("recovered"), echo.LocalAddr())
	require.NoError(t, err)
	var buffer [128]byte
	n, _, err := packet.ReadFrom(buffer[:])
	require.NoError(t, err)
	require.Equal(t, "recovered", string(buffer[:n]))
}
