package group

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	outboundAdapter "github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestFallbackUDPReadinessKeepsTCPConsumers(t *testing.T) {
	for _, udpFirst := range []bool{false, true} {
		name := "tcp_preferred"
		if udpFirst {
			name = "udp_preferred"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
				tcp, udp := newFallbackHealthTestOutbound("tcp", true), newFallbackHealthTestOutbound("udp", true)
				tcp.Adapter = outboundAdapter.NewAdapter("test", tcp.Tag(), []string{N.NetworkTCP}, nil)
				udp.Adapter = outboundAdapter.NewAdapter("test", udp.Tag(), []string{N.NetworkUDP}, nil)
				candidates := []fallbackCandidate{{tag: tcp.Tag(), outbound: tcp}, {tag: udp.Tag(), outbound: udp}}
				if udpFirst {
					candidates[0], candidates[1] = candidates[1], candidates[0]
				}
				source := newTestFallback(candidates...)
				source.Adapter = outboundAdapter.NewAdapter("fallback", "External", []string{N.NetworkTCP, N.NetworkUDP}, nil)
				source.ctx, source.cancel = context.WithCancel(t.Context())
				defer source.Close()
				source.outbound = manager
				source.initialized.Store(true)
				source.interruptExternalConnections = true
				manager.outbounds[source.Tag()] = source
				for _, candidate := range candidates {
					manager.outbounds[candidate.tag] = candidate.outbound
					source.health[candidate.tag] = fallbackHealth{outbound: candidate.outbound, checked: true, alive: true}
				}
				member := newFallbackHealthTestOutbound("tcp-member", true)
				member.Adapter = outboundAdapter.NewAdapterWithDialerOptions("test", member.Tag(), []string{N.NetworkTCP}, option.DialerOptions{Detour: option.OutboundReference{Tag: source.Tag()}}, N.NetworkTCP)
				dependent := newDependencyTestURLTest(t, manager, "dependent", member)
				history := dependent.group.history.LoadURLTestHistory(member.Tag())
				generation, epoch := dependent.group.tcpSwitchGeneration, source.cleanupEpoch.tcp.Load()
				udpCarrier := newFallbackHealthTestOutbound("tcp-over-udp", true)
				udpCarrier.Adapter = outboundAdapter.NewAdapterWithDialerOptions("test", udpCarrier.Tag(), []string{N.NetworkTCP}, option.DialerOptions{Detour: option.OutboundReference{Tag: source.Tag()}}, N.NetworkUDP)
				udpConsumer := newDependencyTestURLTest(t, manager, "udp-consumer", udpCarrier)
				udpGeneration := udpConsumer.group.tcpSwitchGeneration
				streamUDP := newFallbackHealthTestOutbound("udp-over-tcp", true)
				streamUDP.Adapter = outboundAdapter.NewAdapterWithDialerOptions("test", streamUDP.Tag(), []string{N.NetworkUDP}, option.DialerOptions{Detour: option.OutboundReference{Tag: source.Tag()}}, N.NetworkTCP)
				streamConsumer := newDependencyTestURLTest(t, manager, "stream-consumer", streamUDP)
				streamHistory := streamConsumer.group.history.LoadURLTestHistory(streamUDP.Tag())
				streamGeneration := streamConsumer.group.udpSwitchGeneration
				stable, err := source.DialContext(t.Context(), N.NetworkTCP, M.Socksaddr{})
				if err != nil {
					t.Fatal(err)
				}
				defer stable.Close()
				started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
				var attempts atomic.Int32
				go func() {
					defer close(done)
					conn, err := openURLTestConnection(t.Context(), dependent, N.NetworkTCP, func(context.Context, adapter.Outbound) (net.Conn, error) {
						if attempts.Add(1) != 1 {
							return nil, io.EOF
						}
						close(started)
						<-release
						client, peer := net.Pipe()
						peer.Close()
						return client, nil
					}, (*interrupt.Group).NewConn)
					if err != nil {
						t.Error(err)
					} else {
						conn.Close()
					}
				}()
				<-started
				for _, testErr := range []error{io.EOF, nil} {
					source.applyCheckResults(t.Context(), []fallbackCheckResult{{candidate: fallbackCandidate{tag: udp.Tag(), outbound: udp}, tag: udp.Tag(), exit: udp, at: time.Now(), delay: 1, err: testErr}}, make(map[string]uint16), true)
				}
				synctest.Wait()
				if dependent.group.history.LoadURLTestHistory(member.Tag()) != history || dependent.group.tcpSwitchGeneration != generation || source.cleanupEpoch.tcp.Load() != epoch {
					t.Error("UDP readiness changed TCP history, dial generation or cleanup epoch")
				}
				if udpConsumer.group.history.LoadURLTestHistory(udpCarrier.Tag()) != nil || udpConsumer.group.tcpSwitchGeneration != udpGeneration+2 {
					t.Error("UDP readiness did not reach TCP payloads using the UDP carrier")
				}
				if streamConsumer.group.history.LoadURLTestHistory(streamUDP.Tag()) != streamHistory || streamConsumer.group.udpSwitchGeneration != streamGeneration {
					t.Error("UDP readiness invalidated UDP payloads using the TCP carrier")
				}
				if _, err := stable.Write([]byte("request")); err != nil {
					t.Error("UDP readiness closed an established TCP connection:", err)
				} else if _, err := stable.Read(make([]byte, 4096)); err != nil {
					t.Error(err)
				}
				close(release)
				<-done
				if attempts.Load() != 1 {
					t.Error("UDP readiness retried an unchanged TCP dial")
				}
			})
		})
	}
}

func TestFallbackProviderReorderingKeepsOtherNetworkAndIncomingAttachments(t *testing.T) {
	for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
		t.Run(network, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				otherNetwork := N.NetworkUDP
				if network == N.NetworkUDP {
					otherNetwork = N.NetworkTCP
				}
				members := make([]adapter.Outbound, 0, 3)
				var candidates []fallbackCandidate
				for index, tag := range []string{"p/a", "p/b", "p/stable"} {
					payload := network
					if index == 2 {
						payload = otherNetwork
					}
					member := &udpProbeTestOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound(tag, true)}
					member.Adapter = outboundAdapter.NewAdapter("test", tag, []string{payload}, nil)
					members = append(members, member)
					candidates = append(candidates, fallbackCandidate{tag: tag, outbound: member})
				}
				source := newTestFallback(candidates...)
				defer source.Close()
				source.interruptExternalConnections = true
				provider := &testProvider{tag: "p", outbounds: []adapter.Outbound{members[1], members[0], members[2]}}
				source.providers = map[string]adapter.Provider{provider.Tag(): provider}
				source.groups = []fallbackGroup{{providerTags: []string{provider.Tag()}}}
				for _, candidate := range candidates {
					source.health[candidate.tag] = fallbackHealth{outbound: candidate.outbound, checked: true, alive: true}
				}
				var connections []struct {
					urlTestDeadlineConnection
					network string
				}
				for _, payload := range []string{N.NetworkTCP, N.NetworkUDP} {
					conn, err := source.DialContext(t.Context(), payload, M.Socksaddr{})
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
					connections = append(connections, struct {
						urlTestDeadlineConnection
						network string
					}{conn, payload})
				}
				packet, err := source.ListenPacket(t.Context(), M.Socksaddr{})
				if err != nil {
					t.Fatal(err)
				}
				defer packet.Close()
				incoming := &urlTestTrackedCloser{}
				defer source.AttachConnectionForNetwork(network, incoming)()
				if err := source.onProviderUpdated(provider.Tag()); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if source.Selected(network) != members[1] || source.Selected(otherNetwork) != members[2] {
					t.Fatal("reordering published the wrong network selections")
				}
				for _, conn := range connections {
					if closed := conn.SetReadDeadline(time.Now()) != nil; closed != (conn.network == network) {
						t.Errorf("%s connection closed=%t after %s reordering", conn.network, closed, network)
					}
				}
				if closed := packet.SetReadDeadline(time.Now()) != nil; closed != (network == N.NetworkUDP) {
					t.Errorf("packet connection closed=%t after %s reordering", closed, network)
				}
				if incoming.closed {
					t.Error("provider reordering closed an incoming attachment directly")
				}
			})
		})
	}
}

func TestDialFailureRetriesLateTCPAlternative(t *testing.T) {
	for _, trigger := range []string{"slow", "burst"} {
		t.Run(trigger, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
				dead := newFallbackHealthTestOutbound("dead", false)
				dead.Adapter = outboundAdapter.NewAdapter("test", dead.Tag(), []string{N.NetworkTCP}, nil)
				var ready atomic.Bool
				var attempts, udpAttempts atomic.Int32
				late := &dependencyProbeOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("late", true), beforeTCP: func(ctx context.Context) error {
					attempts.Add(1)
					if !ready.Load() {
						<-ctx.Done()
						return ctx.Err()
					}
					return nil
				}}
				late.Adapter = outboundAdapter.NewAdapter("test", late.Tag(), []string{N.NetworkTCP}, nil)
				deadUDP := &udpProbeTestOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("dead-udp", false), beforeUDP: func(context.Context, M.Socksaddr) error {
					udpAttempts.Add(1)
					return io.EOF
				}}
				deadUDP.Adapter = outboundAdapter.NewAdapter("test", deadUDP.Tag(), []string{N.NetworkUDP}, nil)
				dependent := newDependencyTestURLTest(t, manager, "dependent", dead, late, deadUDP)
				enableTestUDPProbe(t, dependent.group)
				dependent.group.probeTimeout = 300 * time.Millisecond
				dependent.group.history.DeleteURLTestHistory(late.Tag())
				failures := 1
				if trigger == "burst" {
					failures = maxDialFailures
				}
				for range failures {
					_, err := openURLTestConnection(t.Context(), dependent, N.NetworkTCP, func(context.Context, adapter.Outbound) (net.Conn, error) {
						if trigger == "slow" {
							time.Sleep(1300 * time.Millisecond)
						}
						return nil, io.EOF
					}, (*interrupt.Group).NewConn)
					if err == nil {
						t.Fatal("dead member dial succeeded")
					}
				}
				time.Sleep(2 * time.Second)
				synctest.Wait()
				if attempts.Load() != 1 || udpAttempts.Load() != 1 || deadUDP.dialCount != 1 {
					t.Fatal("first dial-failure check was not one broad sweep")
				}
				ready.Store(true)
				time.Sleep(10 * time.Second)
				synctest.Wait()
				if dependent.Selected(N.NetworkTCP) != late || dependent.group.history.LoadURLTestHistory(late.Tag()) == nil {
					t.Error("late alternative waited for another dial or the hourly check")
				}
				before := attempts.Load()
				time.Sleep(2 * time.Minute)
				synctest.Wait()
				if dependent.group.rechecking || attempts.Load() != before || udpAttempts.Load() != 1 || deadUDP.dialCount != 1 {
					t.Error("TCP recovery retried unrelated UDP or continued after success")
				}
			})
		})
	}
}

func TestDialFailureCoalescesWithoutCancellingValidSweep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started, release, cancelled := make(chan struct{}), make(chan struct{}), make(chan struct{}, 1)
		var attempts atomic.Int32
		member := &dependencyProbeOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("tcp", true), beforeTCP: func(ctx context.Context) error {
			if attempts.Add(1) == 1 {
				close(started)
				select {
				case <-release:
				case <-ctx.Done():
					cancelled <- struct{}{}
					return ctx.Err()
				}
			}
			return nil
		}}
		member.Adapter = outboundAdapter.NewAdapter("test", member.Tag(), []string{N.NetworkTCP}, nil)
		other := newFallbackHealthTestOutbound("other-udp", false)
		other.Adapter = outboundAdapter.NewAdapter("test", other.Tag(), []string{N.NetworkUDP}, nil)
		dependent := newDialTestURLTest(t, member, other)
		g := dependent.group
		g.probeTimeout = time.Minute
		g.dialFailed(t.Context(), member, io.EOF, 1300*time.Millisecond, N.NetworkTCP)
		time.Sleep(time.Second)
		<-started
		for range 100 {
			g.dialFailed(t.Context(), member, io.EOF, 1300*time.Millisecond, N.NetworkTCP)
		}
		synctest.Wait()
		if len(cancelled) > 0 {
			t.Error("an application failure cancelled a valid recovery probe")
		}
		close(release)
		synctest.Wait()
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if g.rechecking || attempts.Load() > 2 || other.dialCount != 1 {
			t.Errorf("failures duplicated or broadened recovery: TCP=%d unrelated UDP=%d running=%t", attempts.Load(), other.dialCount, g.rechecking)
		}
	})
}

func TestDialFailureGoalSurvivesProviderReplacement(t *testing.T) {
	for _, replacement := range []string{"renamed", "same_tag", "repopulated"} {
		t.Run(replacement, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
				started := make(chan struct{}, 1)
				old := &dependencyProbeOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("p/old", true), beforeTCP: func(ctx context.Context) error {
					select {
					case started <- struct{}{}:
					default:
					}
					<-ctx.Done()
					return ctx.Err()
				}}
				old.Adapter = outboundAdapter.NewAdapter("test", old.Tag(), []string{N.NetworkTCP}, nil)
				dependent := newDependencyTestURLTest(t, manager, "dependent", old)
				provider := &testProvider{tag: "p", outbounds: []adapter.Outbound{old}}
				dependent.providers, dependent.providerTags = map[string]adapter.Provider{provider.Tag(): provider}, []string{provider.Tag()}
				dependent.outboundsCache = make(map[string][]adapter.Outbound)
				g := dependent.group
				g.probeTimeout = 300 * time.Millisecond
				g.dialFailed(t.Context(), old, io.EOF, 1300*time.Millisecond, N.NetworkTCP)
				time.Sleep(time.Second)
				<-started
				if replacement == "repopulated" {
					provider.outbounds = nil
					delete(manager.outbounds, old.Tag())
					if err := dependent.onProviderUpdated(provider.Tag()); err != nil {
						t.Fatal(err)
					}
					time.Sleep(time.Minute)
					synctest.Wait()
					if g.rechecking || !g.recheckRecovery {
						t.Fatal("empty provider did not park and retain its failed-network goal")
					}
				}
				tag := "p/new"
				if replacement == "same_tag" {
					tag = old.Tag()
				}
				var ready atomic.Bool
				fresh := &dependencyProbeOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound(tag, true), beforeTCP: func(ctx context.Context) error {
					if !ready.Load() {
						<-ctx.Done()
						return ctx.Err()
					}
					return nil
				}}
				fresh.Adapter = outboundAdapter.NewAdapter("test", fresh.Tag(), []string{N.NetworkTCP}, nil)
				provider.outbounds = []adapter.Outbound{fresh}
				delete(manager.outbounds, old.Tag())
				manager.outbounds[fresh.Tag()] = fresh
				if err := dependent.onProviderUpdated(provider.Tag()); err != nil {
					t.Fatal(err)
				}
				time.Sleep(2 * time.Second)
				synctest.Wait()
				ready.Store(true)
				time.Sleep(10 * time.Second)
				synctest.Wait()
				if g.history.LoadURLTestHistory(fresh.Tag()) == nil || dependent.Selected(N.NetworkTCP) != fresh || g.rechecking {
					t.Error("provider replacement lost the failed-network retry goal")
				}
			})
		})
	}
}

func TestDialFailureKeepsNewNetworkGoalDuringSweep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		started, release := make(chan struct{}), make(chan struct{})
		var tcpAttempts atomic.Int32
		tcp := &dependencyProbeOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("tcp", true), beforeTCP: func(context.Context) error {
			if tcpAttempts.Add(1) == 1 {
				close(started)
				<-release
			}
			return nil
		}}
		tcp.Adapter = outboundAdapter.NewAdapter("test", tcp.Tag(), []string{N.NetworkTCP}, nil)
		var udpReady atomic.Bool
		udp := &udpProbeTestOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("udp", false), beforeUDP: func(context.Context, M.Socksaddr) error {
			if !udpReady.Load() {
				return io.EOF
			}
			return nil
		}}
		udp.Adapter = outboundAdapter.NewAdapter("test", udp.Tag(), []string{N.NetworkUDP}, nil)
		dependent := newDependencyTestURLTest(t, manager, "dependent", tcp, udp)
		g := dependent.group
		enableTestUDPProbe(t, g)
		g.probeTimeout = time.Minute
		g.dialFailed(t.Context(), tcp, io.EOF, 1300*time.Millisecond, N.NetworkTCP)
		time.Sleep(time.Second)
		<-started
		g.dialFailed(t.Context(), udp, io.EOF, 1300*time.Millisecond, N.NetworkUDP)
		close(release)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		udpReady.Store(true)
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if g.udpHistory.LoadURLTestHistory(udp.Tag()) == nil || dependent.Selected(N.NetworkUDP) != udp || g.rechecking {
			t.Error("finishing the TCP sweep dropped the UDP goal added while it ran")
		}
	})
}

func TestDialFailureRetryGoalStopsOnClose(t *testing.T) {
	for _, running := range []bool{false, true} {
		name := "pending"
		if running {
			name = "running"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				started := make(chan struct{})
				var attempts atomic.Int32
				member := &dependencyProbeOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("dead", false), beforeTCP: func(ctx context.Context) error {
					attempts.Add(1)
					close(started)
					<-ctx.Done()
					return ctx.Err()
				}}
				dependent := newDialTestURLTest(t, member)
				g := dependent.group
				g.probeTimeout = time.Minute
				g.dialFailed(t.Context(), member, io.EOF, 1300*time.Millisecond, N.NetworkTCP)
				if running {
					time.Sleep(time.Second)
					<-started
				}
				g.Close()
				time.Sleep(2 * time.Minute)
				synctest.Wait()
				want := int32(0)
				if running {
					want = 1
				}
				if g.rechecking || attempts.Load() != want {
					t.Error("dial-failure recovery outlived shutdown")
				}
			})
		})
	}
}

func TestFallbackHTTPDependencyThroughUDPOnlySelectors(t *testing.T) {
	manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
	member := newFallbackHealthTestOutbound("udp-only", true)
	member.Adapter = outboundAdapter.NewAdapterWithDialerOptions("test", member.Tag(), []string{N.NetworkUDP}, option.DialerOptions{Detour: option.OutboundReference{Tag: "External"}}, N.NetworkTCP)
	other := newFallbackHealthTestOutbound("other", true)
	inner := newDependencyTestSelector(t, manager, "inner", member, other)
	outer := newDependencyTestSelector(t, manager, "outer", inner)
	for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
		affected := make(map[string]bool)
		dependentHTTPExits(manager, outer, "External", map[string]bool{network: true}, affected)
		if affected[member.Tag()] != (network == N.NetworkTCP) {
			t.Errorf("%s event affected HTTP exit=%t, want %t", network, affected[member.Tag()], network == N.NetworkTCP)
		}
	}
	// Ordinary TCP payload traversal must still honor the UDP-only membership.
	affected := make(map[string]bool)
	dependentExits(manager, outer, "External", N.NetworkTCP, map[string]bool{N.NetworkTCP: true}, make(map[string]bool), affected)
	if len(affected) != 0 {
		t.Fatal("HTTP health traversal broadened TCP payload membership")
	}
	inner.selected.Store(other)
	dependentHTTPExits(manager, outer, "External", map[string]bool{N.NetworkTCP: true}, affected)
	if len(affected) != 0 {
		t.Fatal("HTTP health traversal followed an inactive selector branch")
	}
}

func TestDetourNetworkUnknownAndInactiveDependencies(t *testing.T) {
	manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
	for _, test := range []struct {
		name     string
		carriers []string
		tcp, udp bool
	}{
		{name: "unknown", tcp: true, udp: true},
		{name: "inactive", carriers: []string{}},
		{name: "data", carriers: []string{N.NetworkUDP}, udp: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			member := newFallbackHealthTestOutbound("warp", true)
			member.Adapter = outboundAdapter.NewAdapterWithDialerOptions("test", member.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, option.DialerOptions{Detour: option.OutboundReference{Tag: "External"}}, test.carriers...)
			for network, want := range map[string]bool{N.NetworkTCP: test.tcp, N.NetworkUDP: test.udp} {
				if got := dependsOnDetour(manager, member, "External", N.NetworkTCP, map[string]bool{network: true}, make(map[detourPath]bool)); got != want {
					t.Errorf("%s event affected dependency=%t, want %t", network, got, want)
				}
			}
		})
	}
}
