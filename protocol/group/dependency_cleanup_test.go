package group

import (
	"context"
	"fmt"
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

type cleanupCloseHook func()

func (f cleanupCloseHook) Close() error { f(); return nil }

type cleanupSource struct {
	connections func() *interrupt.Group
	selectNext  func(adapter.Outbound)
	selected    func() adapter.Outbound
	close       func()
	network     string
}

func newCleanupSource(t *testing.T, manager *testOutboundManager, kind string, members ...adapter.Outbound) cleanupSource {
	t.Helper()
	provider := &testProvider{tag: "provider"}
	result := cleanupSource{network: N.NetworkTCP}
	switch kind {
	case "selector", "selector_provider":
		source := newDependencyTestSelector(t, manager, "External", members...)
		source.initialized.Store(true)
		result.connections = func() *interrupt.Group { return source.interruptGroup }
		result.selected = func() adapter.Outbound { return source.Selected(N.NetworkTCP) }
		result.close = func() { source.Close() }
		result.selectNext = func(next adapter.Outbound) {
			if kind == "selector_provider" {
				source.providers, source.providerTags = map[string]adapter.Provider{provider.Tag(): provider}, []string{provider.Tag()}
				source.outboundsCache = make(map[string][]adapter.Outbound)
				provider.outbounds = []adapter.Outbound{next}
				if err := source.onProviderUpdated(provider.Tag()); err != nil {
					t.Error(err)
				}
			} else if !source.SelectOutbound(next.Tag()) {
				t.Error("selector did not switch")
			}
		}
	case "urltest", "urltest_udp", "urltest_provider":
		source := newDependencyTestURLTest(t, manager, "External", members...)
		g := source.group
		g.started = true
		if kind == "urltest_udp" {
			result.network = N.NetworkUDP
			enableTestUDPProbe(t, g)
			g.selectedOutboundUDP, g.initialUDPReady = members[0], true
		}
		result.connections = func() *interrupt.Group { return g.connectionsForNetwork(result.network) }
		result.selected = func() adapter.Outbound { return source.Selected(result.network) }
		result.close = func() { source.Close() }
		result.selectNext = func(next adapter.Outbound) {
			if kind == "urltest_provider" {
				source.providers, source.providerTags = map[string]adapter.Provider{provider.Tag(): provider}, []string{provider.Tag()}
				source.outboundsCache = make(map[string][]adapter.Outbound)
				provider.outbounds = []adapter.Outbound{next}
				if err := source.onProviderUpdated(provider.Tag()); err != nil {
					t.Error(err)
				}
				return
			}
			storage := g.history
			if kind == "urltest_udp" {
				storage = g.udpHistory
			}
			for _, member := range members {
				storage.DeleteURLTestHistory(member.Tag())
			}
			storage.StoreURLTestHistory(next.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 1})
			if kind == "urltest_udp" {
				if _, err := g.selectForDial(t.Context(), N.NetworkUDP); err != nil {
					t.Error(err)
				}
			} else {
				g.updateSelection(true, false, nil)
			}
		}
	case "fallback", "fallback_provider":
		var candidates []fallbackCandidate
		for _, member := range members {
			candidates = append(candidates, fallbackCandidate{tag: member.Tag(), outbound: member})
			manager.outbounds[member.Tag()] = member
		}
		source := newTestFallback(candidates...)
		source.Adapter = outboundAdapter.NewAdapter("fallback", "External", []string{N.NetworkTCP, N.NetworkUDP}, nil)
		source.ctx, source.cancel = context.WithCancel(t.Context())
		source.outbound = manager
		source.initialized.Store(true)
		manager.outbounds[source.Tag()] = source
		result.connections = func() *interrupt.Group { return source.interruptGroup }
		result.selected = func() adapter.Outbound { return source.Selected(N.NetworkTCP) }
		result.close = func() { source.Close() }
		result.selectNext = func(next adapter.Outbound) {
			if kind == "fallback_provider" {
				source.providers = map[string]adapter.Provider{provider.Tag(): provider}
				source.groups = []fallbackGroup{{providerTags: []string{provider.Tag()}}}
				provider.outbounds = []adapter.Outbound{next}
				if err := source.onProviderUpdated(provider.Tag()); err != nil {
					t.Error(err)
				}
			} else if !source.SelectOutbound(next.Tag()) {
				t.Error("fallback did not switch")
			}
		}
	}
	t.Cleanup(result.close)
	return result
}

var cleanupSourceKinds = []string{"selector", "selector_provider", "urltest", "urltest_udp", "urltest_provider", "fallback", "fallback_provider"}

func TestCleanupRechecksOldPersistentCarrier(t *testing.T) {
	for _, kind := range cleanupSourceKinds {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
				old, bad := newFallbackHealthTestOutbound("old", true), newFallbackHealthTestOutbound("bad", false)
				source := newCleanupSource(t, manager, kind, old, bad)
				persistent, backup := newFallbackHealthTestOutbound("persistent", true), newFallbackHealthTestOutbound("backup", true)
				persistent.Adapter = outboundAdapter.NewAdapterWithDialerOptions("test", persistent.Tag(), []string{N.NetworkTCP}, option.DialerOptions{Detour: option.OutboundReference{Tag: "External"}}, source.network)
				dependent := newDependencyTestURLTest(t, manager, "dependent", persistent, backup)
				release, done := make(chan struct{}), make(chan struct{})
				source.connections().Add(cleanupCloseHook(func() { <-release }), false)
				source.connections().Add(cleanupCloseHook(func() { persistent.setAvailable(false) }), false)
				go func() { source.selectNext(bad); close(done) }()
				synctest.Wait()
				time.Sleep(2 * time.Second)
				synctest.Wait()
				if persistent.dialCount != 1 || dependent.group.history.LoadURLTestHistory(persistent.Tag()) == nil {
					t.Error("old working transport was not successfully probed before teardown")
				}
				close(release)
				<-done
				if selected := source.selected(); selected == nil || selected.Tag() != bad.Tag() {
					t.Error("test source did not retain the new carrier")
				}
				time.Sleep(5 * time.Second)
				synctest.Wait()
				if persistent.dialCount < 2 || dependent.Selected(N.NetworkTCP) != backup {
					t.Errorf("actual teardown did not recheck old-carrier health: probes=%d selected=%s", persistent.dialCount, dependent.Selected(N.NetworkTCP).Tag())
				}
			})
		})
	}
}

func TestObsoleteCleanupPreservesNewPathAndDial(t *testing.T) {
	for _, kind := range cleanupSourceKinds {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
				old, bad, fresh := newFallbackHealthTestOutbound("old", true), newFallbackHealthTestOutbound("bad", false), newFallbackHealthTestOutbound("fresh", true)
				source := newCleanupSource(t, manager, kind, old, bad, fresh)
				persistent := newFallbackHealthTestOutbound("persistent", true)
				persistent.Adapter = outboundAdapter.NewAdapterWithDialerOptions("test", persistent.Tag(), []string{N.NetworkTCP}, option.DialerOptions{Detour: option.OutboundReference{Tag: "External"}}, source.network)
				dependent := newDependencyTestURLTest(t, manager, "dependent", persistent)
				release, done := make(chan struct{}), make(chan struct{})
				source.connections().Add(cleanupCloseHook(func() { <-release }), false)
				go func() { source.selectNext(bad); close(done) }()
				synctest.Wait()
				time.Sleep(2 * time.Second)
				synctest.Wait()
				source.selectNext(fresh)
				time.Sleep(2 * time.Second)
				synctest.Wait()
				history := dependent.group.history.LoadURLTestHistory(persistent.Tag())
				before := persistent.dialCount
				dialStarted, dialRelease, dialDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
				var attempts atomic.Int32
				client, peer := net.Pipe()
				defer peer.Close()
				go func() {
					defer close(dialDone)
					conn, err := openURLTestConnection(t.Context(), dependent, N.NetworkTCP, func(context.Context, adapter.Outbound) (net.Conn, error) {
						if attempts.Add(1) != 1 {
							return nil, io.EOF
						}
						close(dialStarted)
						<-dialRelease
						return client, nil
					}, (*interrupt.Group).NewConn)
					if err != nil {
						t.Error(err)
					} else {
						conn.Close()
					}
				}()
				<-dialStarted
				close(release)
				<-done
				time.Sleep(3 * time.Second)
				synctest.Wait()
				if dependent.group.history.LoadURLTestHistory(persistent.Tag()) != history || persistent.dialCount != before {
					t.Error("obsolete cleanup invalidated or probed the newer path")
				}
				close(dialRelease)
				<-dialDone
				if attempts.Load() != 1 {
					t.Error("obsolete cleanup retried a valid dial on the newer path")
				}
			})
		})
	}
}

func TestCleanupCoalescesFastOrRetainedConnections(t *testing.T) {
	for _, kind := range cleanupSourceKinds {
		for _, external := range []bool{false, true} {
			name := "fast"
			if external {
				name = "retained_external"
			}
			t.Run(kind+"/"+name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
					old, fresh := newFallbackHealthTestOutbound("old", true), newFallbackHealthTestOutbound("fresh", true)
					source := newCleanupSource(t, manager, kind, old, fresh)
					persistent := newFallbackHealthTestOutbound("persistent", true)
					persistent.Adapter = outboundAdapter.NewAdapterWithDialerOptions("test", persistent.Tag(), []string{N.NetworkTCP}, option.DialerOptions{Detour: option.OutboundReference{Tag: "External"}}, source.network)
					newDependencyTestURLTest(t, manager, "dependent", persistent)
					var closed atomic.Bool
					source.connections().Add(cleanupCloseHook(func() { closed.Store(true) }), external)
					source.selectNext(fresh)
					time.Sleep(5 * time.Second)
					synctest.Wait()
					if persistent.dialCount != 1 || closed.Load() == external {
						t.Errorf("fast switch duplicated probes or violated interruption policy: probes=%d closed=%t", persistent.dialCount, closed.Load())
					}
				})
			})
		}
	}
}

func TestCleanupShutdownDoesNotRecheck(t *testing.T) {
	for _, kind := range cleanupSourceKinds {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
				old, bad := newFallbackHealthTestOutbound("old", true), newFallbackHealthTestOutbound("bad", false)
				source := newCleanupSource(t, manager, kind, old, bad)
				persistent := newFallbackHealthTestOutbound("persistent", true)
				persistent.Adapter = outboundAdapter.NewAdapterWithDialerOptions("test", persistent.Tag(), []string{N.NetworkTCP}, option.DialerOptions{Detour: option.OutboundReference{Tag: "External"}}, source.network)
				dependent := newDependencyTestURLTest(t, manager, "dependent", persistent)
				release, done := make(chan struct{}), make(chan struct{})
				source.connections().Add(cleanupCloseHook(func() { <-release }), false)
				go func() { source.selectNext(bad); close(done) }()
				synctest.Wait()
				time.Sleep(2 * time.Second)
				synctest.Wait()
				history := dependent.group.history.LoadURLTestHistory(persistent.Tag())
				before := persistent.dialCount
				source.close()
				close(release)
				<-done
				time.Sleep(5 * time.Second)
				synctest.Wait()
				if dependent.group.history.LoadURLTestHistory(persistent.Tag()) != history || persistent.dialCount != before {
					t.Error("cleanup completion after source shutdown changed live measurements")
				}
			})
		})
	}
}

func TestCleanupRechecksDependentFallback(t *testing.T) {
	for _, kind := range []string{"selector_provider", "urltest_udp", "fallback"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
				old, bad := newFallbackHealthTestOutbound("old", true), newFallbackHealthTestOutbound("bad", false)
				source := newCleanupSource(t, manager, kind, old, bad)
				persistent, backup := newFallbackHealthTestOutbound("persistent", true), newFallbackHealthTestOutbound("backup", true)
				persistent.Adapter = outboundAdapter.NewAdapterWithDialerOptions("test", persistent.Tag(), []string{N.NetworkTCP}, option.DialerOptions{Detour: option.OutboundReference{Tag: "External"}}, source.network)
				dependent := newTestFallback(fallbackCandidate{tag: persistent.Tag(), outbound: persistent}, fallbackCandidate{tag: backup.Tag(), outbound: backup})
				dependent.Adapter = outboundAdapter.NewAdapter("fallback", "dependent", []string{N.NetworkTCP}, nil)
				dependent.ctx, dependent.cancel = context.WithCancel(t.Context())
				defer dependent.Close()
				dependent.outbound = manager
				dependent.initialized.Store(true)
				manager.outbounds[dependent.Tag()], manager.outbounds[persistent.Tag()], manager.outbounds[backup.Tag()] = dependent, persistent, backup
				for _, candidate := range dependent.candidates {
					dependent.health[candidate.tag] = fallbackHealth{outbound: candidate.outbound, checked: true, alive: true}
				}
				release, done := make(chan struct{}), make(chan struct{})
				source.connections().Add(cleanupCloseHook(func() { <-release }), false)
				source.connections().Add(cleanupCloseHook(func() { persistent.setAvailable(false) }), false)
				go func() { source.selectNext(bad); close(done) }()
				synctest.Wait()
				time.Sleep(2 * time.Second)
				synctest.Wait()
				if !dependent.health[persistent.Tag()].alive {
					t.Error("old carrier's successful health was not observed")
				}
				close(release)
				<-done
				time.Sleep(5 * time.Second)
				synctest.Wait()
				if persistent.dialCount < 2 || dependent.Selected(N.NetworkTCP) != backup {
					t.Errorf("fallback credited old transport after teardown: probes=%d selected=%s", persistent.dialCount, dependent.Selected(N.NetworkTCP).Tag())
				}
			})
		})
	}
}

func TestCleanupKeepsIndependentNetworkGeneration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		a, b, c := newFallbackHealthTestOutbound("a", true), newFallbackHealthTestOutbound("b", true), newFallbackHealthTestOutbound("c", true)
		source := newDependencyTestURLTest(t, manager, "External", a, b, c)
		g := source.group
		g.started = true
		enableTestUDPProbe(t, g)
		g.selectedOutboundTCP, g.selectedOutboundUDP = a, a
		g.initialTCPReady, g.initialUDPReady = true, true
		makeDependent := func(network string) (*URLTest, *fallbackHealthTestOutbound, *fallbackHealthTestOutbound) {
			persistent, backup := newFallbackHealthTestOutbound(network+"-persistent", true), newFallbackHealthTestOutbound(network+"-backup", true)
			persistent.Adapter = outboundAdapter.NewAdapterWithDialerOptions("test", persistent.Tag(), []string{N.NetworkTCP}, option.DialerOptions{Detour: option.OutboundReference{Tag: source.Tag()}}, network)
			return newDependencyTestURLTest(t, manager, network+"-dependent", persistent, backup), persistent, backup
		}
		tcp, tcpPersistent, tcpBackup := makeDependent(N.NetworkTCP)
		udp, udpPersistent, _ := makeDependent(N.NetworkUDP)
		release, done := make(chan struct{}), make(chan struct{})
		g.interruptGroup.Add(cleanupCloseHook(func() { <-release }), false)
		g.interruptGroup.Add(cleanupCloseHook(func() { tcpPersistent.setAvailable(false) }), false)
		g.history.DeleteURLTestHistory(a.Tag())
		g.history.StoreURLTestHistory(b.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 1})
		go func() { g.updateSelection(true, false, nil); close(done) }()
		synctest.Wait()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		g.udpHistory.StoreURLTestHistory(c.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 1})
		g.updateSelection(false, true, nil)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		freshUDP := udp.group.history.LoadURLTestHistory(udpPersistent.Tag())
		close(release)
		<-done
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if tcp.Selected(N.NetworkTCP) != tcpBackup || tcpPersistent.dialCount < 2 {
			t.Error("a newer UDP path suppressed the still-current TCP teardown")
		}
		if udp.group.history.LoadURLTestHistory(udpPersistent.Tag()) != freshUDP || udpPersistent.dialCount != 1 {
			t.Error("TCP cleanup invalidated the independent newer UDP carrier")
		}
	})
}

// A dial can have obtained its old session before teardown but return it after
// cleanup. Its successful result must be fenced even without stored history.
type cleanupHeldOutbound struct {
	*fallbackHealthTestOutbound
	hold             atomic.Bool
	started, release chan struct{}
}

func (o *cleanupHeldOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := o.fallbackHealthTestOutbound.DialContext(ctx, network, destination)
	if err == nil && o.hold.Load() {
		close(o.started)
		<-o.release
	}
	return conn, err
}

func TestCleanupFencesProbeStillUsingOldSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		old, bad := newFallbackHealthTestOutbound("old", true), newFallbackHealthTestOutbound("bad", false)
		source := newCleanupSource(t, manager, "selector", old, bad)
		persistent := &cleanupHeldOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("persistent", true), started: make(chan struct{}), release: make(chan struct{})}
		persistent.Adapter = outboundAdapter.NewAdapterWithDialerOptions("test", persistent.Tag(), []string{N.NetworkTCP}, option.DialerOptions{Detour: option.OutboundReference{Tag: "External"}}, N.NetworkTCP)
		backup := newFallbackHealthTestOutbound("backup", true)
		dependent := newDependencyTestURLTest(t, manager, "dependent", persistent, backup)
		release, done := make(chan struct{}), make(chan struct{})
		source.connections().Add(cleanupCloseHook(func() { <-release }), false)
		source.connections().Add(cleanupCloseHook(func() { persistent.setAvailable(false) }), false)
		go func() { source.selectNext(bad); close(done) }()
		synctest.Wait()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		dependent.group.history.DeleteURLTestHistory(persistent.Tag())
		persistent.hold.Store(true)
		probeDone := make(chan struct{})
		go func() {
			dependent.group.checkHTTPOutbounds(t.Context(), true)
			close(probeDone)
		}()
		<-persistent.started
		close(release)
		<-done
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if dependent.Selected(N.NetworkTCP) != backup {
			t.Error("an old session probe in flight suppressed post-teardown recovery")
		}
		close(persistent.release)
		<-probeDone
		if dependent.group.history.LoadURLTestHistory(persistent.Tag()) != nil || dependent.Selected(N.NetworkTCP) != backup {
			t.Error("late old-session success was credited after teardown")
		}
	})
}

func TestNestedSelectorRepopulationKeepsRecoveryGoal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		old := newFallbackHealthTestOutbound("p/old", false)
		old.Adapter = outboundAdapter.NewAdapterWithDialerOptions("test", old.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, option.DialerOptions{Detour: option.OutboundReference{Tag: "External"}}, N.NetworkTCP)
		provider := &testProvider{tag: "p", outbounds: []adapter.Outbound{old}}
		nested := newDependencyTestSelector(t, manager, "nested", old)
		nested.providers, nested.providerTags = map[string]adapter.Provider{provider.Tag(): provider}, []string{provider.Tag()}
		nested.outboundsCache = make(map[string][]adapter.Outbound)
		nested.initialized.Store(true)
		if err := nested.onProviderUpdated(provider.Tag()); err != nil {
			t.Fatal(err)
		}
		dependent := newDependencyTestURLTest(t, manager, "dependent", nested)
		notifyDetourChanged(manager, "External")
		time.Sleep(2 * time.Second)
		synctest.Wait()
		delete(manager.outbounds, old.Tag())
		provider.outbounds = nil
		if err := nested.onProviderUpdated(provider.Tag()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Second)
		synctest.Wait()
		fresh := newFallbackHealthTestOutbound("p/new", false)
		fresh.Adapter = outboundAdapter.NewAdapterWithDialerOptions("test", fresh.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, option.DialerOptions{Detour: option.OutboundReference{Tag: "External"}}, N.NetworkTCP)
		manager.outbounds[fresh.Tag()] = fresh
		provider.outbounds = []adapter.Outbound{fresh}
		if err := nested.onProviderUpdated(provider.Tag()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		fresh.setAvailable(true)
		time.Sleep(30 * time.Second)
		synctest.Wait()
		if dependent.group.history.LoadURLTestHistory(fresh.Tag()) == nil {
			t.Errorf("nested repopulation lost recovery: replacement probes=%d", fresh.dialCount)
		}
	})
}

func TestCleanupDoesNotInvalidateNewlyReadyUDPPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		a, b := newFallbackHealthTestOutbound("a", true), newFallbackHealthTestOutbound("b", true)
		source := newDependencyTestURLTest(t, manager, "External", a, b)
		g := source.group
		g.started = true
		enableTestUDPProbe(t, g)
		g.selectedOutboundUDP, g.initialUDPReady = a, true
		persistent := newFallbackHealthTestOutbound("persistent", true)
		persistent.Adapter = outboundAdapter.NewAdapterWithDialerOptions("test", persistent.Tag(), []string{N.NetworkTCP}, option.DialerOptions{Detour: option.OutboundReference{Tag: source.Tag()}}, N.NetworkUDP)
		dependent := newDependencyTestURLTest(t, manager, "dependent", persistent)
		release, done := make(chan struct{}), make(chan struct{})
		g.udpInterruptGroup.Add(cleanupCloseHook(func() { <-release }), false)
		go func() { g.updateSelection(false, true, nil); close(done) }()
		synctest.Wait()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		g.udpHistory.StoreURLTestHistory(b.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 1})
		g.updateSelection(false, true, nil)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		history := dependent.group.history.LoadURLTestHistory(persistent.Tag())
		before := persistent.dialCount
		close(release)
		<-done
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if dependent.group.history.LoadURLTestHistory(persistent.Tag()) != history || persistent.dialCount != before {
			t.Error("cleanup of an unready UDP selection invalidated the newer ready path")
		}
	})
}

func TestCleanupReachesCurrentConsumers(t *testing.T) {
	for _, initialConsumer := range []bool{false, true} {
		t.Run(fmt.Sprintf("initial_consumer_%t", initialConsumer), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
				old, fresh := newFallbackHealthTestOutbound("old", true), newFallbackHealthTestOutbound("fresh", false)
				external := newDependencyTestSelector(t, manager, "External", old, fresh)
				persistent := newFallbackHealthTestOutbound("persistent", true)
				persistent.Adapter = outboundAdapter.NewAdapterWithDialerOptions("test", persistent.Tag(), []string{N.NetworkTCP}, option.DialerOptions{Detour: option.OutboundReference{Tag: external.Tag()}}, N.NetworkTCP)
				backup, other := newFallbackHealthTestOutbound("backup", true), newFallbackHealthTestOutbound("other", true)
				nested := newDependencyTestSelector(t, manager, "nested", other, persistent)
				nested.initialized.Store(true)
				current := newDependencyTestURLTest(t, manager, "current", nested, backup)
				var original *URLTest
				if initialConsumer {
					original = newDependencyTestURLTest(t, manager, "original", persistent, backup)
					original.group.coordinator = current.group.coordinator
					original.group.sharedHistory = current.group.sharedHistory
				}
				unrelated := newDependencyTestURLTest(t, manager, "unrelated", other)
				untouched := unrelated.group.history.LoadURLTestHistory(other.Tag())
				release, done := make(chan struct{}), make(chan struct{})
				external.interruptGroup.Add(cleanupCloseHook(func() { <-release }), false)
				external.interruptGroup.Add(cleanupCloseHook(func() { persistent.setAvailable(false) }), false)
				go func() { external.SelectOutbound(fresh.Tag()); close(done) }()
				synctest.Wait()
				time.Sleep(2 * time.Second)
				if !nested.SelectOutbound(persistent.Tag()) {
					t.Fatal("could not activate the old shared client")
				}
				time.Sleep(2 * time.Second)
				synctest.Wait()
				sampled := current.group.history.LoadURLTestHistory(persistent.Tag()) != nil
				close(release)
				<-done
				time.Sleep(10 * time.Second)
				synctest.Wait()
				if !sampled {
					t.Fatal("fixture did not sample the still-open old client")
				}
				if original != nil && original.Selected(N.NetworkTCP) != backup {
					t.Fatal("the initial consumer did not recover")
				}
				if current.Selected(N.NetworkTCP) != backup || current.group.history.LoadURLTestHistory(persistent.Tag()) != nil {
					t.Fatal("cleanup missed the newly active consumer")
				}
				if unrelated.group.history.LoadURLTestHistory(other.Tag()) != untouched || other.dialCount != 0 {
					t.Fatal("cleanup touched an unrelated branch")
				}
			})
		})
	}
}
