package group

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	outboundAdapter "github.com/sagernet/sing-box/adapter/outbound"
	providerAdapter "github.com/sagernet/sing-box/adapter/provider"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	proxyHTTP "github.com/sagernet/sing-box/protocol/http"
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type recoveryHTTPProxy struct {
	adapter.Outbound
	connections atomic.Int32
}

func (p *recoveryHTTPProxy) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	p.connections.Add(1)
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		reader := bufio.NewReader(server)
		request, err := http.ReadRequest(reader)
		if err != nil || request.Method != http.MethodConnect {
			return
		}
		if _, err = io.WriteString(server, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		if _, err = http.ReadRequest(reader); err != nil {
			return
		}
		_, _ = io.WriteString(server, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	}()
	return client, nil
}

func TestScopedTCPRecoveryStopsWithUnrelatedDeadUDP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		external := &recoveryHTTPProxy{Outbound: newFallbackHealthTestOutbound("External", true)}
		manager.outbounds[external.Tag()] = external
		ctx := service.ContextWith[adapter.OutboundManager](t.Context(), manager)
		member, err := proxyHTTP.NewOutbound(ctx, nil, log.NewNOPFactory().NewLogger("http"), "affected", option.HTTPOutboundOptions{
			DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: external.Tag()}},
			ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 8080},
		})
		if err != nil {
			t.Fatal(err)
		}
		member.(*proxyHTTP.Outbound).Adapter = outboundAdapter.NewAdapterWithDialerOptions("http", member.Tag(), []string{N.NetworkTCP}, option.DialerOptions{Detour: option.OutboundReference{Tag: external.Tag()}}, N.NetworkTCP)
		var udpAttempts atomic.Int32
		dead := &udpProbeTestOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("dead-udp", false), beforeUDP: func(context.Context, M.Socksaddr) error {
			udpAttempts.Add(1)
			return io.EOF
		}}
		dead.Adapter = outboundAdapter.NewAdapter("test", dead.Tag(), []string{N.NetworkUDP}, nil)
		dependent := newDependencyTestURLTest(t, manager, "dependent", member, dead)
		enableTestUDPProbe(t, dependent.group)
		deadHistory := dependent.group.history.LoadURLTestHistory(dead.Tag())
		notifyDetourChanged(manager, external.Tag(), N.NetworkTCP)
		time.Sleep(time.Second)
		synctest.Wait()
		if dependent.group.history.LoadURLTestHistory(member.Tag()) == nil || external.connections.Load() != 1 {
			t.Fatalf("TCP path did not recover once: connections=%d", external.connections.Load())
		}
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if external.connections.Load() != 1 || dependent.group.rechecking {
			t.Errorf("healthy TCP path kept retrying for unrelated UDP: connections=%d running=%t", external.connections.Load(), dependent.group.rechecking)
		}
		if udpAttempts.Load() != 0 || dead.dialCount != 0 || dependent.group.history.LoadURLTestHistory(dead.Tag()) != deadHistory || dependent.group.udpHistory.LoadURLTestHistory(dead.Tag()) != nil {
			t.Fatal("TCP event touched the unavailable UDP member or its measurements")
		}
		// A later broad request must still check both networks once, rather than
		// inheriting the completed event's scope or retrying for dead UDP forever.
		dependent.group.requestCheck(false)
		time.Sleep(time.Second)
		synctest.Wait()
		if external.connections.Load() != 2 || udpAttempts.Load() != 1 || dependent.group.rechecking {
			t.Fatal("full check lost its breadth or inherited scoped-event retries")
		}
	})
}

func TestScopedUDPOverTCPRecoveryUsesSharedHTTPHistory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		member := newFallbackHealthTestOutbound("udp-over-tcp", true)
		member.Adapter = outboundAdapter.NewAdapterWithDialerOptions("test", member.Tag(), []string{N.NetworkUDP}, option.DialerOptions{Detour: option.OutboundReference{Tag: "External"}}, N.NetworkTCP)
		dead := newFallbackHealthTestOutbound("dead-tcp", false)
		dead.Adapter = outboundAdapter.NewAdapter("test", dead.Tag(), []string{N.NetworkTCP}, nil)
		dependent := newDependencyTestURLTest(t, manager, "dependent", member, dead)
		dependent.group.history.DeleteURLTestHistory(dead.Tag())
		notifyDetourChanged(manager, "External", N.NetworkTCP)
		if dependent.group.history.LoadURLTestHistory(member.Tag()) != nil {
			t.Fatal("UDP-only member kept the old HTTP measurement of its changed TCP carrier")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if dependent.group.history.LoadURLTestHistory(member.Tag()) == nil || member.dialCount != 1 {
			t.Fatal("UDP recovery did not refresh its shared HTTP measurement")
		}
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if member.dialCount != 1 || dead.dialCount != 0 || dependent.group.rechecking || dependent.group.tcpSwitchGeneration != 0 {
			t.Fatal("UDP recovery retried for, probed or superseded the unrelated TCP path")
		}
	})
}

// This proxy preserves the network between payload and detour. The tests below
// block a real HTTP/DNS probe and check that another group still joins it.
type recoveryPayloadCarrier struct{ adapter.Outbound }

type provisioningDetourOutbound struct {
	*fallbackHealthTestOutbound
	ready atomic.Bool
}

func (o *provisioningDetourOutbound) DetourNetworks(string, string) []string {
	if o.ready.Load() {
		return []string{}
	}
	return []string{N.NetworkTCP}
}

func (o *provisioningDetourOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if !o.ready.Load() {
		return nil, io.EOF
	}
	return o.fallbackHealthTestOutbound.DialContext(ctx, network, destination)
}

func TestRecoveryMeasuresNewlyProvisionedMember(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		member := &provisioningDetourOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("provisioning", true)}
		member.Adapter = outboundAdapter.NewAdapter("test", member.Tag(), []string{N.NetworkTCP}, []string{"Registration"})
		dead := newFallbackHealthTestOutbound("dead", false)
		dead.Adapter = outboundAdapter.NewAdapter("test", dead.Tag(), []string{N.NetworkTCP}, nil)
		dependent := newDependencyTestURLTest(t, manager, "dependent", dead, member)
		dependent.group.history.DeleteURLTestHistory(dead.Tag())
		notifyDetourChanged(manager, "Registration", N.NetworkTCP)
		time.Sleep(time.Second)
		synctest.Wait()
		member.ready.Store(true)
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if dependent.Selected(N.NetworkTCP) != member || dependent.group.history.LoadURLTestHistory(member.Tag()) == nil {
			t.Fatal("inactive provisioning dependency dropped the unmeasured, newly ready member")
		}
		current, attempts := dependent.group.history.LoadURLTestHistory(member.Tag()), member.dialCount
		notifyDetourChanged(manager, "Registration", N.NetworkTCP)
		time.Sleep(time.Minute)
		synctest.Wait()
		if dependent.group.rechecking || dependent.group.history.LoadURLTestHistory(member.Tag()) != current || member.dialCount != attempts {
			t.Fatal("completed provisioning kept recovering or reacted to an inactive dependency")
		}
	})
}

func TestProvisioningRecoveryDoesNotFollowReplacedIdentity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		old := &provisioningDetourOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("p/member", true)}
		old.Adapter = outboundAdapter.NewAdapter("test", old.Tag(), []string{N.NetworkTCP}, []string{"Registration"})
		dependent := newDependencyTestURLTest(t, manager, "dependent", old)
		notifyDetourChanged(manager, "Registration", N.NetworkTCP)
		time.Sleep(time.Second)
		synctest.Wait()
		fresh := &provisioningDetourOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound(old.Tag(), true)}
		fresh.Adapter = old.Adapter
		fresh.ready.Store(true)
		manager.outbounds[fresh.Tag()] = fresh
		dependent.group.access.Lock()
		dependent.group.outbounds = []adapter.Outbound{fresh}
		dependent.group.access.Unlock()
		time.Sleep(time.Minute)
		synctest.Wait()
		if fresh.dialCount != 0 || dependent.group.rechecking {
			t.Fatal("an old provisioning goal followed an inactive replacement with the same tag")
		}
	})
}

func (p *recoveryPayloadCarrier) DetourNetworks(_ string, network string) []string {
	return []string{network}
}

func TestSingleNetworkEventKeepsUnaffectedProbeSharing(t *testing.T) {
	for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
		t.Run(network, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
				release := make(chan struct{})
				var attempts atomic.Int32
				block := func(ctx context.Context) error {
					attempts.Add(1)
					select {
					case <-release:
						return nil
					case <-ctx.Done():
						return ctx.Err()
					}
				}
				base := newFallbackHealthTestOutbound("shared", true)
				base.Adapter = outboundAdapter.NewAdapter("test", base.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, []string{"External"})
				var dialer adapter.Outbound = &dependencyProbeOutbound{fallbackHealthTestOutbound: base, beforeTCP: block}
				if network == N.NetworkUDP {
					dialer = &udpProbeTestOutbound{fallbackHealthTestOutbound: base, beforeUDP: func(ctx context.Context, _ M.Socksaddr) error { return block(ctx) }}
				}
				member := &recoveryPayloadCarrier{Outbound: dialer}
				first := newDependencyTestURLTest(t, manager, "first", member)
				second := newDependencyTestURLTest(t, manager, "second", member)
				coordinator := urltest.NewCoordinator()
				// Include a group using HTTP history for both payload networks. A UDP
				// event there must not invalidate an unchanged physical HTTP question.
				sharedHTTP := newDependencyTestURLTest(t, manager, "shared-http", member)
				sharedHTTP.group.coordinator = coordinator
				for _, group := range []*URLTestGroup{first.group, second.group} {
					group.coordinator = coordinator
					enableTestUDPProbe(t, group)
					if network == N.NetworkTCP {
						group.history.DeleteURLTestHistory(member.Tag())
					}
				}
				var probes sync.WaitGroup
				check := func(group *URLTestGroup) {
					if network == N.NetworkTCP {
						group.checkHTTPOutbounds(t.Context(), true)
					} else {
						group.checkUDPOutbounds(t.Context(), true)
					}
				}
				probes.Go(func() { check(first.group) })
				synctest.Wait()
				changed := N.NetworkUDP
				if network == N.NetworkUDP {
					changed = N.NetworkTCP
				}
				notifyDetourChanged(manager, "External", changed)
				probes.Go(func() { check(second.group) })
				synctest.Wait()
				if attempts.Load() != 1 {
					t.Errorf("unchanged %s probe was not shared: attempts=%d", network, attempts.Load())
				}
				close(release)
				probes.Wait()
				for _, group := range []*URLTestGroup{first.group, second.group} {
					history := group.history
					if network == N.NetworkUDP {
						history = group.udpHistory
					}
					if history.LoadURLTestHistory(member.Tag()) == nil {
						t.Errorf("group lost the unchanged %s result", network)
					}
				}
			})
		})
	}
}

func TestDialFailureRecoveryFindsUntestedAlternative(t *testing.T) {
	for _, trigger := range []string{"slow", "burst"} {
		t.Run(trigger, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				first, second := newFallbackHealthTestOutbound("dead", false), newFallbackHealthTestOutbound("untested", true)
				outbound := newDialTestURLTest(t, first, second)
				outbound.group.history.DeleteURLTestHistory(second.Tag())
				outbound.group.sharedHistory.DeleteURLTestHistory(second.Tag())
				attempts := 1
				if trigger == "burst" {
					attempts = maxDialFailures
				}
				for range attempts {
					_, err := openURLTestConnection(t.Context(), outbound, N.NetworkTCP, func(ctx context.Context, member adapter.Outbound) (net.Conn, error) {
						if trigger == "slow" {
							time.Sleep(2 * time.Second)
						}
						return member.DialContext(ctx, N.NetworkTCP, M.Socksaddr{})
					}, (*interrupt.Group).NewConn)
					if err == nil {
						t.Fatal("dead member dial succeeded")
					}
				}
				time.Sleep(time.Second)
				synctest.Wait()
				if outbound.Selected(N.NetworkTCP) != second || second.dialCount != 1 || outbound.group.history.LoadURLTestHistory(second.Tag()) == nil {
					t.Fatalf("%s recovery did not test the alternative: selected=%s probes=%d", trigger, outbound.Selected(N.NetworkTCP).Tag(), second.dialCount)
				}
				conn, err := outbound.DialContext(t.Context(), N.NetworkTCP, M.Socksaddr{})
				if err != nil {
					t.Fatal(err)
				}
				conn.Close()
			})
		})
	}
}

func TestDialFailureFullCheckCoalescesWithScopedEvent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		started, release := make(chan struct{}), make(chan struct{})
		var attempts atomic.Int32
		first := &dependencyProbeOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("dead", false), beforeTCP: func(context.Context) error {
			if attempts.Add(1) == 1 {
				close(started)
				<-release
			}
			return nil
		}}
		first.Adapter = outboundAdapter.NewAdapter("test", first.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, []string{"External"})
		second := newFallbackHealthTestOutbound("untested", true)
		outbound := newDependencyTestURLTest(t, manager, "dependent", first, second)
		outbound.group.history.DeleteURLTestHistory(second.Tag())
		notifyDetourChanged(manager, "External")
		time.Sleep(time.Second)
		<-started
		_, err := openURLTestConnection(t.Context(), outbound, N.NetworkTCP, func(context.Context, adapter.Outbound) (net.Conn, error) {
			return nil, context.DeadlineExceeded
		}, (*interrupt.Group).NewConn)
		if err == nil {
			t.Fatal("dead member dial succeeded")
		}
		close(release)
		synctest.Wait()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if outbound.Selected(N.NetworkTCP) != second || second.dialCount != 1 {
			t.Fatal("coalescing lost the full dial-failure check behind the scoped sweep")
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if second.dialCount != 1 || outbound.group.rechecking {
			t.Fatal("coalesced checks kept running after success")
		}
	})
}

func TestScopedRecoveryCoalescesFullCheckWithoutBroadeningRetries(t *testing.T) {
	for _, order := range []string{"event_then_full", "full_then_event"} {
		t.Run(order, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
				member := newFallbackHealthTestOutbound("affected-tcp", true)
				member.Adapter = outboundAdapter.NewAdapterWithDialerOptions("test", member.Tag(), []string{N.NetworkTCP}, option.DialerOptions{Detour: option.OutboundReference{Tag: "External"}}, N.NetworkTCP)

				var udpAttempts atomic.Int32
				dead := &udpProbeTestOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("dead-udp", false), beforeUDP: func(context.Context, M.Socksaddr) error {
					udpAttempts.Add(1)
					return io.EOF
				}}
				dead.Adapter = outboundAdapter.NewAdapter("test", dead.Tag(), []string{N.NetworkUDP}, nil)
				dependent := newDependencyTestURLTest(t, manager, "dependent", member, dead)
				enableTestUDPProbe(t, dependent.group)
				if order == "full_then_event" {
					dependent.group.requestCheck(false)
				}
				notifyDetourChanged(manager, "External", N.NetworkTCP)
				if order == "event_then_full" {
					dependent.group.requestCheck(false)
				}
				counts := func() (int, int, bool) {
					member.access.Lock()
					tcp := member.dialCount
					member.access.Unlock()
					dead.access.Lock()
					deadHTTP := dead.dialCount
					dead.access.Unlock()
					dependent.group.recheckAccess.Lock()
					running := dependent.group.rechecking
					dependent.group.recheckAccess.Unlock()
					return tcp, deadHTTP, running
				}
				time.Sleep(time.Second)
				synctest.Wait()
				if tcp, deadHTTP, _ := counts(); tcp != 1 || deadHTTP != 1 || udpAttempts.Load() != 1 {
					t.Fatal("coalescing lost or duplicated the full check")
				}
				time.Sleep(2 * time.Minute)
				synctest.Wait()
				if tcp, deadHTTP, running := counts(); tcp != 1 || deadHTTP != 1 || udpAttempts.Load() != 1 || running {
					t.Fatalf("full check broadened event retries: TCP=%d UDP=%d running=%t", tcp, udpAttempts.Load(), running)
				}
			})
		})
	}
}

func TestDetourRecoverySkipsUnrelatedSlowExits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		dead, backup := newFallbackHealthTestOutbound("dead", false), newFallbackHealthTestOutbound("backup", true)
		for _, member := range []*fallbackHealthTestOutbound{dead, backup} {
			member.Adapter = outboundAdapter.NewAdapter("test", member.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, []string{"External"})
		}
		unrelated := &blockingURLTestOutbound{Adapter: outboundAdapter.NewAdapter("test", "unrelated", []string{N.NetworkTCP}, nil), started: make(chan struct{})}
		dependent := newDependencyTestURLTest(t, manager, "dependent", dead, backup, unrelated)
		original := dependent.group.history.LoadURLTestHistory(unrelated.Tag())
		dependent.group.probeTimeout = time.Minute
		notifyDetourChanged(manager, "External")
		time.Sleep(time.Second)
		synctest.Wait()
		if dependent.Selected(N.NetworkTCP) != backup {
			t.Error("recovery waited for an unrelated slow exit")
		}
		select {
		case <-unrelated.started:
			t.Error("detour recovery probed an unrelated exit")
		default:
		}
		if dependent.group.history.LoadURLTestHistory(unrelated.Tag()) != original {
			t.Error("detour recovery changed an unrelated measurement")
		}
	})
}

func TestFallbackRecoveryDiscardsObsoleteProbeAndStopsOnClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
		var attempts atomic.Int32
		member := &dependencyProbeOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("tunnel", true), beforeTCP: func(context.Context) error {
			if attempts.Add(1) == 1 {
				close(started)
				<-release
				return io.EOF
			}
			return nil
		}}
		member.Adapter = outboundAdapter.NewAdapter("test", member.Tag(), []string{N.NetworkTCP}, []string{"External"})
		fallback := newTestFallback(fallbackCandidate{tag: member.Tag(), outbound: member})
		fallback.ctx, fallback.cancel = context.WithCancel(t.Context())
		defer fallback.Close()
		manager := &testOutboundManager{outbounds: map[string]adapter.Outbound{member.Tag(): member, fallback.Tag(): fallback}}
		fallback.outbound = manager
		fallback.initialized.Store(true)
		go func() { fallback.checkOutbounds(t.Context(), 0); close(done) }()
		<-started
		notifyDetourChanged(manager, "External")
		time.Sleep(time.Second)
		synctest.Wait()
		fresh := fallback.history.LoadURLTestHistory(member.Tag())
		if fresh == nil || attempts.Load() != 2 {
			t.Fatal("fallback joined its obsolete probe")
		}
		close(release)
		<-done
		if fallback.history.LoadURLTestHistory(member.Tag()) != fresh || !fallback.health[member.Tag()].alive {
			t.Fatal("obsolete fallback failure overwrote the new path")
		}
		notifyDetourChanged(manager, "External")
		fallback.Close()
		time.Sleep(time.Minute)
		synctest.Wait()
		if attempts.Load() != 2 || fallback.rechecking {
			t.Fatal("fallback recovery survived Close")
		}
	})
}

func TestFallbackScopedRecoveryRetriesHandshakeWithoutUnrelatedProbes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		readyAt := time.Now().Add(6 * time.Second)
		var attempts atomic.Int32
		member := &dependencyProbeOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("tunnel", true), beforeTCP: func(ctx context.Context) error {
			attempts.Add(1)
			if time.Now().Before(readyAt) {
				<-ctx.Done()
				return ctx.Err()
			}
			return nil
		}}
		member.Adapter = outboundAdapter.NewAdapter("test", member.Tag(), []string{N.NetworkTCP}, []string{"External"})
		unrelated := newFallbackHealthTestOutbound("unrelated", false)
		fallback := newTestFallback(fallbackCandidate{tag: member.Tag(), outbound: member}, fallbackCandidate{tag: unrelated.Tag(), outbound: unrelated})
		fallback.ctx, fallback.cancel = context.WithCancel(t.Context())
		defer fallback.Close()
		fallback.timeout = time.Second
		fallback.outbound = &testOutboundManager{outbounds: map[string]adapter.Outbound{member.Tag(): member, unrelated.Tag(): unrelated, fallback.Tag(): fallback}}
		fallback.health[unrelated.Tag()] = fallbackHealth{outbound: unrelated, checked: true}
		fallback.initialized.Store(true)
		notifyDetourChanged(fallback.outbound, "External")
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if attempts.Load() != 3 || fallback.Selected(N.NetworkTCP) != member || unrelated.dialCount != 0 {
			t.Fatalf("fallback recovery attempts=%d unrelated=%d selected=%s", attempts.Load(), unrelated.dialCount, selectedTag(fallback))
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if attempts.Load() != 3 || fallback.rechecking {
			t.Fatal("fallback recovery did not stop after success")
		}
	})
}

type orderedDependencyManager struct {
	*testOutboundManager
	ordered []adapter.Outbound
}

func (m *orderedDependencyManager) Outbounds() []adapter.Outbound { return m.ordered }

func TestDetourEventSnapshotsFallbackPathsBeforeInvalidation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		primary, dead, backup := newFallbackHealthTestOutbound("primary", true), newFallbackHealthTestOutbound("dead", false), newFallbackHealthTestOutbound("backup", true)
		backup.Adapter = outboundAdapter.NewAdapter("test", backup.Tag(), []string{N.NetworkTCP}, []string{"External"})
		carrier := newTestFallback(fallbackCandidate{tag: primary.Tag(), outbound: primary}, fallbackCandidate{tag: dead.Tag(), outbound: dead}, fallbackCandidate{tag: backup.Tag(), outbound: backup})
		carrier.Adapter = outboundAdapter.NewAdapter("fallback", "carrier", []string{N.NetworkTCP}, nil)
		carrier.ctx, carrier.cancel = context.WithCancel(t.Context())
		defer carrier.Close()
		carrier.initialized.Store(true)
		for _, member := range []*fallbackHealthTestOutbound{primary, dead, backup} {
			manager.outbounds[member.Tag()] = member
			carrier.health[member.Tag()] = fallbackHealth{outbound: member, checked: true, alive: member != dead}
		}
		manager.outbounds[carrier.Tag()] = carrier
		tunnel := newFallbackHealthTestOutbound("tunnel", true)
		tunnel.Adapter = outboundAdapter.NewAdapter("test", tunnel.Tag(), []string{N.NetworkTCP}, []string{carrier.Tag()})
		dependent := newDependencyTestURLTest(t, manager, "dependent", tunnel)
		ordered := &orderedDependencyManager{testOutboundManager: manager, ordered: []adapter.Outbound{carrier, dependent}}
		carrier.outbound, dependent.outbound, dependent.group.outbound = ordered, ordered, ordered
		notifyDetourChanged(ordered, "External")
		if dependent.group.history.LoadURLTestHistory(tunnel.Tag()) != nil {
			t.Fatal("invalidating a fallback backup hid its old dialable path from the next dependent")
		}
	})
}

func TestDetourRecoveryKeepsUnrelatedProbeInFlight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		affected := newFallbackHealthTestOutbound("affected", true)
		affected.Adapter = outboundAdapter.NewAdapter("test", affected.Tag(), []string{N.NetworkTCP}, []string{"External"})
		started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
		unrelated := &dependencyProbeOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("unrelated", true), beforeTCP: func(context.Context) error {
			close(started)
			<-release
			return nil
		}}
		dependent := newDependencyTestURLTest(t, manager, "dependent", affected, unrelated)
		old := dependent.group.history.LoadURLTestHistory(unrelated.Tag())
		time.Sleep(time.Millisecond)
		go func() { dependent.group.checkHTTPOutbounds(t.Context(), true); close(done) }()
		<-started
		notifyDetourChanged(manager, "External")
		synctest.Wait()
		close(release)
		<-done
		if fresh := dependent.group.history.LoadURLTestHistory(unrelated.Tag()); fresh == nil || fresh == old {
			t.Fatal("an unrelated probe result was discarded after a detour change")
		}
	})
}

func TestProviderDispatchContinuesWhileSelectorCloseBlocks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		old, replacement := newFallbackHealthTestOutbound("old", true), newFallbackHealthTestOutbound("new", true)
		provider := &testProvider{tag: "provider", outbounds: []adapter.Outbound{replacement}}
		factory := log.NewNOPFactory()
		dispatch := providerAdapter.NewAdapter(t.Context(), nil, manager, factory, factory.NewLogger("provider"), provider.Tag(), "test", option.ProviderHealthCheckOptions{})
		first := newDependencyTestSelector(t, manager, "first", old)
		second := newDependencyTestSelector(t, manager, "second", old)
		for _, selector := range []*Selector{first, second} {
			selector.providers, selector.providerTags = map[string]adapter.Provider{provider.Tag(): provider}, []string{provider.Tag()}
			selector.outboundsCache = make(map[string][]adapter.Outbound)
			selector.initialized.Store(true)
			dispatch.RegisterCallback(selector.onProviderUpdated)
		}
		manager.outbounds[replacement.Tag()] = replacement
		dead, backup := newFallbackHealthTestOutbound("dead", false), newFallbackHealthTestOutbound("backup", true)
		for _, member := range []*fallbackHealthTestOutbound{dead, backup} {
			member.Adapter = outboundAdapter.NewAdapter("test", member.Tag(), []string{N.NetworkTCP}, []string{second.Tag()})
		}
		dependent := newDependencyTestURLTest(t, manager, "dependent", dead, backup)
		client, server := net.Pipe()
		defer server.Close()
		release := make(chan struct{})
		defer close(release)
		first.interruptGroup.NewConn(&slowCloseConn{Conn: client, release: release}, false)
		done := make(chan struct{})
		go func() { dispatch.UpdateGroups(); close(done) }()
		synctest.Wait()
		if second.Selected(N.NetworkTCP) != replacement {
			t.Error("actual provider dispatcher stopped at the first group's Close")
		}
		select {
		case <-done:
		default:
			t.Error("provider dispatch waited for connection cleanup")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if dependent.Selected(N.NetworkTCP) != backup {
			t.Error("second callback did not recover its dependents before the first Close finished")
		}
	})
}

func TestFallbackDetourRecoveryAfterStartupRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		dead, backup := newFallbackHealthTestOutbound("dead", false), newFallbackHealthTestOutbound("backup", false)
		backup.Adapter = outboundAdapter.NewAdapter("test", backup.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, []string{"External"})
		manager.outbounds[dead.Tag()], manager.outbounds[backup.Tag()] = dead, backup
		ctx := service.ContextWith[adapter.OutboundManager](t.Context(), manager)
		factory := log.NewNOPFactory()
		outbound, err := NewFallback(ctx, nil, factory.NewLogger("fallback"), "dependent", option.FallbackOutboundOptions{
			GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{option.OutboundReference{Tag: dead.Tag()}, option.OutboundReference{Tag: backup.Tag()}}},
			URL:               "http://health.test/", Interval: badoption.Duration(time.Hour), IdleTimeout: badoption.Duration(time.Hour),
		})
		if err != nil {
			t.Fatal(err)
		}
		fallback := outbound.(*Fallback)
		manager.outbounds[fallback.Tag()] = fallback
		scope := adapter.NewScope(t.Context(), factory.NewLogger("scope"))
		defer scope.Close()
		for _, stage := range adapter.ListStartStages {
			if err := fallback.Start(stage, scope); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		backup.setAvailable(true)
		notifyDetourChanged(manager, "External")
		time.Sleep(time.Second)
		synctest.Wait()
		if fallback.Selected(N.NetworkTCP) != backup {
			t.Fatal("fallback did not recover after exhausting startup retries")
		}
	})
}

func TestFallbackRecoveryKeepsNecessaryAffectedBackups(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		primary, dead := newFallbackHealthTestOutbound("primary", true), newFallbackHealthTestOutbound("dead", false)
		recovered := newFallbackHealthTestOutbound("recovered", true)
		readyAt := time.Now().Add(6 * time.Second)
		var attempts atomic.Int32
		warming := &dependencyProbeOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("warming", true), beforeTCP: func(ctx context.Context) error {
			attempts.Add(1)
			if time.Now().Before(readyAt) {
				<-ctx.Done()
				return ctx.Err()
			}
			return nil
		}}
		for _, member := range []*fallbackHealthTestOutbound{recovered, warming.fallbackHealthTestOutbound} {
			member.Adapter = outboundAdapter.NewAdapter("test", member.Tag(), []string{N.NetworkTCP}, []string{"External"})
		}
		fallback := newTestFallback(
			fallbackCandidate{tag: primary.Tag(), outbound: primary}, fallbackCandidate{tag: dead.Tag(), outbound: dead},
			fallbackCandidate{tag: recovered.Tag(), outbound: recovered}, fallbackCandidate{tag: warming.Tag(), outbound: warming},
		)
		fallback.Adapter = outboundAdapter.NewAdapter("fallback", "dependent", []string{N.NetworkTCP, N.NetworkUDP}, nil)
		fallback.ctx, fallback.cancel = context.WithCancel(t.Context())
		defer fallback.Close()
		fallback.timeout = time.Second
		manager := &testOutboundManager{outbounds: map[string]adapter.Outbound{fallback.Tag(): fallback}}
		fallback.outbound = manager
		for _, candidate := range fallback.candidates {
			manager.outbounds[candidate.tag] = candidate.outbound
			fallback.health[candidate.tag] = fallbackHealth{outbound: candidate.outbound, checked: true, alive: candidate.outbound != dead}
		}
		fallback.initialized.Store(true)
		notifyDetourChanged(manager, "External")
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if !fallback.health[warming.Tag()].alive || attempts.Load() != 3 {
			t.Fatalf("healthy primary stopped the affected backup's recovery: alive=%t attempts=%d", fallback.health[warming.Tag()].alive, attempts.Load())
		}
		if recovered.dialCount != 1 || primary.dialCount != 0 || dead.dialCount != 0 {
			t.Fatal("retry probed recovered or unrelated candidates")
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if fallback.rechecking || attempts.Load() != 3 {
			t.Fatal("retries did not stop after every affected backup recovered")
		}
	})
}

func TestProviderChangeRebuildsPendingRecovery(t *testing.T) {
	for _, kind := range []string{"urltest", "fallback"} {
		for _, replacement := range []string{"renamed", "same_tag", "repopulated"} {
			t.Run(kind+"/"+replacement, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
					started, release := make(chan struct{}), make(chan struct{})
					var startedOnce sync.Once
					old := &dependencyProbeOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("provider/old", true), beforeTCP: func(context.Context) error {
						startedOnce.Do(func() { close(started) })
						<-release
						return io.EOF
					}}
					old.Adapter = outboundAdapter.NewAdapter("test", old.Tag(), []string{N.NetworkTCP}, []string{"External"})
					provider := &testProvider{tag: "provider", outbounds: []adapter.Outbound{old}}
					factory := log.NewNOPFactory()
					dispatch := providerAdapter.NewAdapter(t.Context(), nil, manager, factory, factory.NewLogger("provider"), provider.Tag(), "test", option.ProviderHealthCheckOptions{})
					var history *urltest.HistoryStorage
					var recovery *recoveryCheck
					var update func(string) error
					var fullCheck func()
					if kind == "urltest" {
						group := newDependencyTestURLTest(t, manager, "dependent", old)
						group.providers, group.providerTags = map[string]adapter.Provider{provider.Tag(): provider}, []string{provider.Tag()}
						group.outboundsCache = make(map[string][]adapter.Outbound)
						group.group.probeTimeout = time.Second
						history, recovery, update = group.group.history, &group.group.recoveryCheck, group.onProviderUpdated
						fullCheck = func() { group.group.requestCheck(false) }
					} else {
						group := newTestFallback(fallbackCandidate{tag: old.Tag(), outbound: old})
						group.Adapter = outboundAdapter.NewAdapter("fallback", "dependent", []string{N.NetworkTCP, N.NetworkUDP}, nil)
						group.ctx, group.cancel = context.WithCancel(t.Context())
						defer group.Close()
						group.timeout = time.Second
						group.outbound = manager
						group.providers = map[string]adapter.Provider{provider.Tag(): provider}
						group.groups = []fallbackGroup{{providerTags: []string{provider.Tag()}}}
						group.initialized.Store(true)
						manager.outbounds[group.Tag()], manager.outbounds[old.Tag()] = group, old
						history, recovery, update = group.history, &group.recoveryCheck, group.onProviderUpdated
						fullCheck = func() {
							group.recoveryCheck.request(group.ctx, false, nil, group.checkRecovery, group.hasUsableOutbound)
						}
					}
					dispatch.RegisterCallback(update)
					notifyDetourChanged(manager, "External")
					time.Sleep(time.Second)
					<-started
					if replacement == "repopulated" {
						provider.outbounds = nil
						delete(manager.outbounds, old.Tag())
						dispatch.UpdateGroups()
						synctest.Wait()
						time.Sleep(time.Minute)
						synctest.Wait()
						if recovery.rechecking || !recovery.recheckRecovery {
							t.Error("an empty provider did not park and retain its event goal")
						}
						fullCheck()
						time.Sleep(3 * time.Second)
						synctest.Wait()
						if recovery.rechecking || !recovery.recheckRecovery {
							t.Error("a full check lost or kept polling the parked event goal")
						}
					}
					tag := "provider/new"
					if replacement == "same_tag" {
						tag = old.Tag()
					}
					readyAt := time.Now().Add(6 * time.Second)
					var attempts atomic.Int32
					fresh := &dependencyProbeOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound(tag, true), beforeTCP: func(ctx context.Context) error {
						attempts.Add(1)
						if time.Now().Before(readyAt) {
							<-ctx.Done()
							return ctx.Err()
						}
						return nil
					}}
					fresh.Adapter = outboundAdapter.NewAdapter("test", tag, []string{N.NetworkTCP}, []string{"External"})
					provider.outbounds = []adapter.Outbound{fresh}
					delete(manager.outbounds, old.Tag())
					manager.outbounds[tag] = fresh
					dispatch.UpdateGroups()
					time.Sleep(12 * time.Second)
					synctest.Wait()
					result := history.LoadURLTestHistory(tag)
					if result == nil || attempts.Load() < 2 {
						t.Errorf("replacement did not outlast its first failed probe: history=%v attempts=%d", result, attempts.Load())
					}
					close(release)
					synctest.Wait()
					if history.LoadURLTestHistory(tag) != result {
						t.Error("obsolete member completion overwrote the replacement")
					}
					before := attempts.Load()
					time.Sleep(time.Minute)
					synctest.Wait()
					if recovery.rechecking || attempts.Load() != before {
						t.Error("replacement kept retrying after recovery")
					}
				})
			})
		}
	}
}

func TestFallbackUDPChangePreservesTCPHealth(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		ctx := service.ContextWith[adapter.OutboundManager](t.Context(), manager)
		preferred, err := socks.NewOutbound(ctx, nil, log.NewNOPFactory().NewLogger("socks"), "preferred", option.SOCKSOutboundOptions{
			DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "Fastest"}}, ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 1080},
		})
		if err != nil {
			t.Fatal(err)
		}
		alternative := newFallbackHealthTestOutbound("alternative", true)
		fallback := newTestFallback(fallbackCandidate{tag: preferred.Tag(), outbound: preferred}, fallbackCandidate{tag: alternative.Tag(), outbound: alternative})
		fallback.Adapter = outboundAdapter.NewAdapter("fallback", "carrier", []string{N.NetworkTCP, N.NetworkUDP}, nil)
		fallback.ctx, fallback.cancel = context.WithCancel(t.Context())
		defer fallback.Close()
		fallback.outbound = manager
		fallback.initialized.Store(true)
		for _, candidate := range fallback.candidates {
			manager.outbounds[candidate.tag] = candidate.outbound
			fallback.health[candidate.tag] = fallbackHealth{outbound: candidate.outbound, checked: true, alive: true}
		}
		manager.outbounds[fallback.Tag()] = fallback
		for _, carrier := range []string{N.NetworkTCP, N.NetworkUDP} {
			member := newFallbackHealthTestOutbound(carrier+"-tail", true)
			member.Adapter = outboundAdapter.NewAdapterWithDialerOptions("test", member.Tag(), []string{N.NetworkTCP}, option.DialerOptions{Detour: option.OutboundReference{Tag: fallback.Tag()}}, carrier)
			newDependencyTestURLTest(t, manager, carrier+"-dependent", member)
		}
		tcp := manager.outbounds["tcp-dependent"].(*URLTest).group
		udp := manager.outbounds["udp-dependent"].(*URLTest).group
		original := tcp.history.LoadURLTestHistory("tcp-tail")
		notifyDetourChanged(manager, "Fastest", N.NetworkUDP)
		if fallback.Selected(N.NetworkTCP) != preferred || !fallback.health[preferred.Tag()].alive || fallback.rechecking {
			t.Error("UDP-only carrier change invalidated healthy TCP fallback selection")
		}
		if tcp.history.LoadURLTestHistory("tcp-tail") != original || tcp.tcpSwitchGeneration != 0 {
			t.Error("UDP-only change invalidated a downstream TCP carrier")
		}
		if udp.history.LoadURLTestHistory("udp-tail") != nil || udp.tcpSwitchGeneration != 1 {
			t.Error("UDP-only change did not reach TCP-over-UDP downstream")
		}
	})
}

func TestProviderRefreshKeepsUnchangedRecoveryProbe(t *testing.T) {
	for _, kind := range []string{"urltest", "fallback"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
				started, release, canceled := make(chan struct{}), make(chan struct{}), make(chan struct{}, 4)
				var attempts atomic.Int32
				member := &dependencyProbeOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("affected", true), beforeTCP: func(ctx context.Context) error {
					if attempts.Add(1) == 1 {
						close(started)
					}
					select {
					case <-release:
						return nil
					case <-ctx.Done():
						canceled <- struct{}{}
						return ctx.Err()
					}
				}}
				member.Adapter = outboundAdapter.NewAdapter("test", member.Tag(), []string{N.NetworkTCP}, []string{"External"})
				old, fresh := newFallbackHealthTestOutbound("provider/udp", true), newFallbackHealthTestOutbound("provider/udp", true)
				for _, outbound := range []*fallbackHealthTestOutbound{old, fresh} {
					outbound.Adapter = outboundAdapter.NewAdapterWithDialerOptions("test", outbound.Tag(), []string{N.NetworkUDP}, option.DialerOptions{Detour: option.OutboundReference{Tag: "other"}}, N.NetworkUDP)
				}
				provider := &testProvider{tag: "provider", outbounds: []adapter.Outbound{old}}
				var update func(string) error
				if kind == "urltest" {
					group := newDependencyTestURLTest(t, manager, "dependent", member, old)
					group.Adapter = outboundAdapter.NewAdapter("urltest", group.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, []string{member.Tag()})
					group.providers, group.providerTags = map[string]adapter.Provider{provider.Tag(): provider}, []string{provider.Tag()}
					group.outboundsCache = make(map[string][]adapter.Outbound)
					group.group.probeTimeout = time.Minute
					update = group.onProviderUpdated
				} else {
					group := newTestFallback(fallbackCandidate{tag: member.Tag(), outbound: member}, fallbackCandidate{tag: old.Tag(), outbound: old})
					group.Adapter = outboundAdapter.NewAdapter("fallback", "dependent", []string{N.NetworkTCP, N.NetworkUDP}, nil)
					group.ctx, group.cancel = context.WithCancel(t.Context())
					defer group.Close()
					group.outbound, group.timeout = manager, time.Minute
					group.providers = map[string]adapter.Provider{provider.Tag(): provider}
					group.groups = []fallbackGroup{{outboundTags: []string{member.Tag()}, providerTags: []string{provider.Tag()}}}
					group.initialized.Store(true)
					manager.outbounds[group.Tag()], manager.outbounds[member.Tag()], manager.outbounds[old.Tag()] = group, member, old
					update = group.onProviderUpdated
				}
				notifyDetourChanged(manager, "External", N.NetworkTCP)
				time.Sleep(time.Second)
				<-started
				provider.outbounds = []adapter.Outbound{fresh}
				manager.outbounds[fresh.Tag()] = fresh
				if err := update(provider.Tag()); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if len(canceled) > 0 {
					t.Error("unrelated UDP provider replacement canceled an unchanged TCP recovery probe")
				}
				close(release)
				synctest.Wait()
				if attempts.Load() != 1 {
					t.Errorf("unchanged recovery was not shared: probes=%d", attempts.Load())
				}
			})
		})
	}
}

func TestFallbackScopedRecoveryKeepsCoalescedFullChecks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		primary, dead := newFallbackHealthTestOutbound("primary", true), newFallbackHealthTestOutbound("dead", false)
		recovered := newFallbackHealthTestOutbound("recovered", true)
		readyAt := time.Now().Add(6 * time.Second)
		var attempts atomic.Int32
		warming := &dependencyProbeOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("warming", true), beforeTCP: func(ctx context.Context) error {
			attempts.Add(1)
			if time.Now().Before(readyAt) {
				<-ctx.Done()
				return ctx.Err()
			}
			return nil
		}}
		for _, member := range []*fallbackHealthTestOutbound{recovered, warming.fallbackHealthTestOutbound} {
			member.Adapter = outboundAdapter.NewAdapter("test", member.Tag(), []string{N.NetworkTCP}, []string{"External"})
		}
		fallback := newTestFallback(fallbackCandidate{tag: primary.Tag(), outbound: primary}, fallbackCandidate{tag: dead.Tag(), outbound: dead},
			fallbackCandidate{tag: recovered.Tag(), outbound: recovered}, fallbackCandidate{tag: warming.Tag(), outbound: warming})
		fallback.Adapter = outboundAdapter.NewAdapter("fallback", "dependent", []string{N.NetworkTCP}, nil)
		fallback.ctx, fallback.cancel = context.WithCancel(t.Context())
		defer fallback.Close()
		fallback.timeout = time.Second
		manager := &testOutboundManager{outbounds: map[string]adapter.Outbound{fallback.Tag(): fallback}}
		fallback.outbound = manager
		for _, candidate := range fallback.candidates {
			manager.outbounds[candidate.tag] = candidate.outbound
			fallback.health[candidate.tag] = fallbackHealth{outbound: candidate.outbound, checked: true, alive: candidate.outbound != dead}
		}
		fallback.initialized.Store(true)
		notifyDetourChanged(manager, "External")
		full := func() {
			fallback.recoveryCheck.request(fallback.ctx, false, nil, fallback.checkRecovery, fallback.hasUsableOutbound)
		}
		for range 100 {
			full()
		}
		time.Sleep(time.Second)
		synctest.Wait()
		for range 100 {
			full()
		}
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if primary.dialCount != 2 || dead.dialCount != 2 || recovered.dialCount != 2 || attempts.Load() != 3 || fallback.rechecking {
			t.Fatalf("full checks were lost, duplicated, or broadened scoped retries: primary=%d dead=%d recovered=%d warming=%d running=%t",
				primary.dialCount, dead.dialCount, recovered.dialCount, attempts.Load(), fallback.rechecking)
		}
	})
}

func TestNestedFallbackRecoveryKeepsCapturedBackupPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		primary, dead := newFallbackHealthTestOutbound("primary", true), newFallbackHealthTestOutbound("dead", false)
		backup := newFallbackHealthTestOutbound("backup", true)
		backup.Adapter = outboundAdapter.NewAdapter("test", backup.Tag(), []string{N.NetworkTCP}, []string{"External"})
		inner := newTestFallback(fallbackCandidate{tag: primary.Tag(), outbound: primary}, fallbackCandidate{tag: dead.Tag(), outbound: dead}, fallbackCandidate{tag: backup.Tag(), outbound: backup})
		inner.Adapter = outboundAdapter.NewAdapter("fallback", "inner", []string{N.NetworkTCP}, nil)
		outer := newTestFallback(fallbackCandidate{tag: inner.Tag(), outbound: inner})
		outer.Adapter = outboundAdapter.NewAdapter("fallback", "outer", []string{N.NetworkTCP}, nil)
		for _, fallback := range []*Fallback{inner, outer} {
			fallback.ctx, fallback.cancel = context.WithCancel(t.Context())
			defer fallback.Close()
			fallback.outbound = manager
			fallback.initialized.Store(true)
			manager.outbounds[fallback.Tag()] = fallback
		}
		for _, candidate := range inner.candidates {
			manager.outbounds[candidate.tag] = candidate.outbound
			inner.health[candidate.tag] = fallbackHealth{outbound: candidate.outbound, checked: true, alive: candidate.outbound != dead}
		}
		parent := newDependencyTestURLTest(t, manager, "parent", inner)
		notifyDetourChanged(manager, "External")
		// Invalidating backup hides it from ordinary fallback dialing behind dead.
		// Both outer checks still owe the path captured before health changed.
		if len(inner.candidatesForNetwork(N.NetworkTCP)) != 2 {
			t.Fatal("test did not hide the affected backup")
		}
		// Exercise the URLTest's captured membership path directly before inner's
		// own retry can make the backup visible again.
		parent.group.checkRecovery(t.Context(), parent.group.recheckScope.clone())
		if parent.group.history.LoadURLTestHistory(backup.Tag()) == nil {
			t.Error("URLTest lost an affected fallback backup after health invalidation")
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if !outer.health[inner.Tag()].alive || outer.rechecking {
			t.Error("outer fallback forgot its captured candidate while the backup was hidden")
		}
	})
}

func TestFallbackNestedProviderReplacementRejectsOldIdentity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
		old := &dependencyProbeOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("provider/node", true), beforeTCP: func(context.Context) error {
			close(started)
			<-release
			return io.EOF
		}}
		fresh := newFallbackHealthTestOutbound(old.Tag(), true)
		source := newDependencyTestSelector(t, manager, "provider-selector", old)
		provider := &testProvider{tag: "provider", outbounds: []adapter.Outbound{fresh}}
		source.providers, source.providerTags = map[string]adapter.Provider{provider.Tag(): provider}, []string{provider.Tag()}
		source.outboundsCache = make(map[string][]adapter.Outbound)
		fallback := newTestFallback(fallbackCandidate{tag: source.Tag(), outbound: source})
		fallback.ctx, fallback.cancel = context.WithCancel(t.Context())
		defer fallback.Close()
		fallback.outbound, fallback.timeout = manager, time.Minute
		go func() { fallback.checkOutbounds(t.Context(), 0); close(done) }()
		<-started
		manager.outbounds[fresh.Tag()] = fresh
		if err := source.onProviderUpdated(provider.Tag()); err != nil {
			t.Fatal(err)
		}
		fallback.checkOutbounds(t.Context(), 0)
		result := fallback.history.LoadURLTestHistory(fresh.Tag())
		if result == nil || fresh.dialCount != 1 {
			t.Error("new same-tag nested exit joined the old identity's probe")
		}
		time.Sleep(time.Millisecond)
		close(release)
		<-done
		if fallback.history.LoadURLTestHistory(fresh.Tag()) != result || !fallback.health[source.Tag()].alive {
			t.Error("late result of the replaced nested exit overwrote current health")
		}
		fallback.checkOutbounds(t.Context(), time.Minute)
		if fresh.dialCount != 1 {
			t.Error("old completion displaced the new shared cached result")
		}
	})
}

func TestRecoverySupersedesNestedProviderExit(t *testing.T) {
	for _, kind := range []string{"urltest", "fallback"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
				started, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
				old := &dependencyProbeOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("provider/node", true), beforeTCP: func(ctx context.Context) error {
					close(started)
					<-ctx.Done()
					close(canceled)
					<-release
					return io.EOF
				}}
				fresh := newFallbackHealthTestOutbound(old.Tag(), true)
				for _, member := range []*fallbackHealthTestOutbound{old.fallbackHealthTestOutbound, fresh} {
					member.Adapter = outboundAdapter.NewAdapter("test", member.Tag(), []string{N.NetworkTCP}, []string{"External"})
				}
				source := newDependencyTestSelector(t, manager, "provider-selector", old)
				source.initialized.Store(true)
				provider := &testProvider{tag: "provider", outbounds: []adapter.Outbound{fresh}}
				source.providers, source.providerTags = map[string]adapter.Provider{provider.Tag(): provider}, []string{provider.Tag()}
				source.outboundsCache = make(map[string][]adapter.Outbound)
				var history *urltest.HistoryStorage
				if kind == "urltest" {
					dependent := newDependencyTestURLTest(t, manager, "dependent", source)
					dependent.group.probeTimeout = time.Minute
					history = dependent.group.history
				} else {
					dependent := newTestFallback(fallbackCandidate{tag: source.Tag(), outbound: source})
					dependent.Adapter = outboundAdapter.NewAdapter("fallback", "dependent", []string{N.NetworkTCP}, nil)
					dependent.ctx, dependent.cancel = context.WithCancel(t.Context())
					defer dependent.Close()
					dependent.timeout, dependent.outbound = time.Minute, manager
					dependent.initialized.Store(true)
					manager.outbounds[dependent.Tag()] = dependent
					history = dependent.history
				}
				notifyDetourChanged(manager, "External")
				time.Sleep(time.Second)
				<-started
				manager.outbounds[fresh.Tag()] = fresh
				if err := source.onProviderUpdated(provider.Tag()); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				select {
				case <-canceled:
				default:
					t.Error("nested provider replacement did not supersede the obsolete sweep")
				}
				time.Sleep(time.Second)
				synctest.Wait()
				result := history.LoadURLTestHistory(fresh.Tag())
				if result == nil || fresh.dialCount != 1 {
					t.Error("new nested exit waited for the obsolete handshake to finish")
				}
				close(release)
				synctest.Wait()
				if history.LoadURLTestHistory(fresh.Tag()) != result {
					t.Error("obsolete nested completion overwrote the new exit")
				}
			})
		})
	}
}
