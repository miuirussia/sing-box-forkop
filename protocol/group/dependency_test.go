package group

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	outboundAdapter "github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/vless"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

func TestSelectorSwitchRechecksDependentTunnels(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first := newFallbackHealthTestOutbound("nl-media", true)
		second := newFallbackHealthTestOutbound("nl", true)
		for _, member := range []*fallbackHealthTestOutbound{first, second} {
			member.Adapter = outboundAdapter.NewAdapter("test", member.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, []string{"External"})
		}
		dependent := newDialTestURLTest(t, first, second)
		defer dependent.group.Close()
		manager := dependent.outbound.(*testOutboundManager)
		manager.outbounds[dependent.Tag()] = dependent
		a, b := newTestOutbound("a"), newTestOutbound("b")
		external := &Selector{
			Adapter: outboundAdapter.NewAdapter(C.TypeSelector, "External", []string{N.NetworkTCP, N.NetworkUDP}, []string{"a", "b"}),
			ctx:     t.Context(), outbound: manager,
			outbounds:      map[string]adapter.Outbound{"a": a, "b": b},
			interruptGroup: interrupt.NewGroup(),
		}
		external.selected.Store(a)
		manager.outbounds[external.Tag()] = external
		manager.outbounds[a.Tag()], manager.outbounds[b.Tag()] = a, b
		first.setAvailable(false)
		if !external.SelectOutbound("b") {
			t.Fatal("selector switch failed")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if selected := dependent.Selected(N.NetworkTCP); selected != second {
			t.Fatalf("dependent selected %s, want healthy alternative %s without ping check", selected.Tag(), second.Tag())
		}
	})
}

func newDependencyTestURLTest(t *testing.T, manager *testOutboundManager, tag string, members ...adapter.Outbound) *URLTest {
	t.Helper()
	logger := log.NewNOPFactory().NewLogger("test")
	group, err := NewURLTestGroup(t.Context(), manager, logger, members, "http://health.test/", nil, time.Hour, 0, time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { group.Close() })
	group.tag = tag
	outbound := &URLTest{
		Adapter: outboundAdapter.NewAdapter(C.TypeURLTest, tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
		ctx:     t.Context(), outbound: manager, group: group, logger: logger,
	}
	for _, member := range members {
		manager.outbounds[member.Tag()] = member
		outbound.tags = append(outbound.tags, member.Tag())
	}
	for index, member := range members {
		group.storeHistory(MemberTag(member), &adapter.URLTestHistory{Time: time.Now(), Delay: uint16(100 * (index + 1))})
	}
	group.performUpdateCheck()
	outbound.initialized.Store(true)
	manager.outbounds[tag] = outbound
	return outbound
}

func newDependencyTestSelector(t *testing.T, manager *testOutboundManager, tag string, members ...adapter.Outbound) *Selector {
	t.Helper()
	selector := &Selector{
		Adapter: outboundAdapter.NewAdapter(C.TypeSelector, tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
		ctx:     t.Context(), outbound: manager,
		outbounds: make(map[string]adapter.Outbound), interruptGroup: interrupt.NewGroup(),
	}
	for _, member := range members {
		selector.tags = append(selector.tags, member.Tag())
		selector.outbounds[member.Tag()] = member
		manager.outbounds[member.Tag()] = member
	}
	selector.selected.Store(members[0])
	manager.outbounds[tag] = selector
	return selector
}

func TestDetourChangeInvalidatesNestedProviderExitSamples(t *testing.T) {
	for _, kind := range []string{"selector", "urltest"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
				tunnel := newFallbackHealthTestOutbound("provider/tunnel", true)
				tunnel.Adapter = outboundAdapter.NewAdapter(C.TypeWireGuard, tunnel.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, []string{"External"})
				backup := newFallbackHealthTestOutbound("backup", true)
				var nested adapter.Outbound
				provider := &testProvider{tag: "provider", outbounds: []adapter.Outbound{tunnel}}
				// Provider-only groups have no static Dependencies, but expose the
				// provider's runtime tags through All.
				if kind == "selector" {
					selector := newDependencyTestSelector(t, manager, "nested", tunnel)
					selector.providers = map[string]adapter.Provider{provider.Tag(): provider}
					selector.providerTags = []string{provider.Tag()}
					selector.outboundsCache = make(map[string][]adapter.Outbound)
					if err := selector.onProviderUpdated(provider.Tag()); err != nil {
						t.Fatal(err)
					}
					nested = selector
				} else {
					urlTest := newDependencyTestURLTest(t, manager, "nested", tunnel)
					urlTest.providers = map[string]adapter.Provider{provider.Tag(): provider}
					urlTest.providerTags = []string{provider.Tag()}
					urlTest.outboundsCache = make(map[string][]adapter.Outbound)
					if err := urlTest.onProviderUpdated(provider.Tag()); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
					nested = urlTest
				}
				outbound := newDependencyTestURLTest(t, manager, "dependent", nested, backup)
				group := outbound.group
				enableTestUDPProbe(t, group)
				group.initialTCPSweepDone, group.initialUDPSweepDone = true, true
				for _, storage := range []*urltest.HistoryStorage{group.history, group.udpHistory} {
					for index, delay := range []uint16{10, 12, 11} {
						storage.StoreURLTestHistory(tunnel.Tag(), &adapter.URLTestHistory{Time: time.Now().Add(time.Duration(index-3) * time.Second), Delay: delay})
					}
					storage.StoreURLTestHistory(backup.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 100})
				}
				group.performUpdateCheck()
				unaffected := group.history.LoadURLTestHistory(backup.Tag())
				notifyDetourChanged(manager, "External")
				for network, storage := range map[string]*urltest.HistoryStorage{N.NetworkTCP: group.history, N.NetworkUDP: group.udpHistory} {
					if _, tested := storage.LoadDelay(tunnel.Tag(), true); tested {
						t.Fatalf("%s kept the nested concrete exit's old measurement", network)
					}
					storage.StoreURLTestHistory(tunnel.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 500})
					if delay, tested := storage.LoadDelay(tunnel.Tag(), true); !tested || delay != 500 {
						t.Fatalf("%s retained old smoothing samples: delay=%d tested=%t", network, delay, tested)
					}
				}
				if group.history.LoadURLTestHistory(backup.Tag()) != unaffected {
					t.Fatal("an unrelated exit's measurement was invalidated")
				}
				group.performUpdateCheck()
				for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
					if got := outbound.Selected(network); got != backup {
						t.Fatalf("%s selected %s, want the tested faster backup", network, got.Tag())
					}
				}
			})
		})
	}
}

func TestDetourNotificationFollowsSelectedUDPBranch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		a, b := newFallbackHealthTestOutbound("a", true), newFallbackHealthTestOutbound("b", true)
		fastest := newDependencyTestURLTest(t, manager, "Fastest", a, b)
		enableTestUDPProbe(t, fastest.group)
		fastest.group.udpHistory.StoreURLTestHistory(a.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 100})
		fastest.group.udpHistory.StoreURLTestHistory(b.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 1})
		fastest.group.started = true
		leaf := newFallbackHealthTestOutbound("manual", true)
		external := newDependencyTestSelector(t, manager, "External", leaf, fastest)
		tunnel := newFallbackHealthTestOutbound("tunnel", true)
		tunnel.Adapter = outboundAdapter.NewAdapter(C.TypePhobos, tunnel.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, []string{external.Tag()})
		dependent := newDependencyTestURLTest(t, manager, "dependent", tunnel)
		original := dependent.group.history.LoadURLTestHistory(tunnel.Tag())

		fastest.group.updateSelection(false, true, nil)
		if dependent.group.history.LoadURLTestHistory(tunnel.Tag()) != original || dependent.group.probeGeneration != 0 {
			t.Fatal("a switch inside an inactive Fastest branch invalidated the manual path")
		}
		if !external.SelectOutbound(fastest.Tag()) {
			t.Fatal("manual switch to Fastest failed")
		}
		if dependent.group.history.LoadURLTestHistory(tunnel.Tag()) != nil {
			t.Fatal("manual switch did not invalidate the dependent tunnel")
		}
		dependent.group.storeHistory(tunnel.Tag(), original)
		fastest.group.udpHistory.DeleteURLTestHistory(b.Tag())
		fastest.group.updateSelection(false, true, nil)
		if dependent.group.history.LoadURLTestHistory(tunnel.Tag()) != nil || dependent.group.probeGeneration != 2 {
			t.Fatal("a UDP switch on the selected Fastest path was not propagated")
		}
	})
}

func TestURLTestDialTimeUDPSelectionNotifiesDependents(t *testing.T) {
	for _, initial := range []bool{false, true} {
		name := "switch"
		if initial {
			name = "first tested selection"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
				a, b := newFallbackHealthTestOutbound("a", true), newFallbackHealthTestOutbound("b", true)
				fastest := newDependencyTestURLTest(t, manager, "Fastest", a, b)
				enableTestUDPProbe(t, fastest.group)
				fastest.group.udpHistory.StoreURLTestHistory(b.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 1})
				if initial {
					fastest.group.selectedOutboundUDP, fastest.group.initialUDPReady = nil, false
				}
				fastest.group.started = true
				tunnel := newFallbackHealthTestOutbound("tunnel", true)
				tunnel.Adapter = outboundAdapter.NewAdapter(C.TypeWARP, tunnel.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, []string{fastest.Tag()})
				dependent := newDependencyTestURLTest(t, manager, "dependent", tunnel)
				picked, err := fastest.group.selectForDial(t.Context(), N.NetworkUDP)
				if err != nil || picked.outbound != b {
					t.Fatalf("UDP selected %v, %v, want b", picked.outbound, err)
				}
				if dependent.group.history.LoadURLTestHistory(tunnel.Tag()) != nil {
					t.Fatal("dial-time UDP selection kept the previous tunnel measurement")
				}
				fastest.group.updateSelection(false, true, nil)
				if dependent.group.probeGeneration != 1 {
					t.Fatalf("notification generation = %d, want one notification", dependent.group.probeGeneration)
				}
			})
		})
	}
}

func TestURLTestSlowNonTimeoutFailureRequestsRecovery(t *testing.T) {
	for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
		t.Run(network, func(t *testing.T) {
			for _, duration := range []time.Duration{2 * time.Second, 10 * time.Second} {
				t.Run(duration.String(), func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						member := newFallbackHealthTestOutbound("member", true)
						outbound := newDialTestURLTest(t, member)
						_, err := openURLTestConnection(t.Context(), outbound, network, func(context.Context, adapter.Outbound) (net.Conn, error) {
							time.Sleep(duration)
							return nil, io.EOF
						}, (*interrupt.Group).NewConn)
						if err == nil {
							t.Fatal("slow EOF dial succeeded")
						}
						time.Sleep(time.Second)
						synctest.Wait()
						if outbound.group.history.LoadURLTestHistory(member.Tag()) == nil {
							t.Fatal("slow non-timeout failure waited for the periodic check")
						}
					})
				})
			}
		})
	}
}

type dependencyProbeOutbound struct {
	*fallbackHealthTestOutbound
	beforeTCP func(context.Context) error
}

func (o *dependencyProbeOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if network == N.NetworkTCP && o.beforeTCP != nil {
		if err := o.beforeTCP(ctx); err != nil {
			return nil, err
		}
	}
	return o.fallbackHealthTestOutbound.DialContext(ctx, network, destination)
}

func TestDetourChangeSupersedesObsoleteRecoverySweep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
		var attempts atomic.Int32
		member := &dependencyProbeOutbound{
			fallbackHealthTestOutbound: newFallbackHealthTestOutbound("tunnel", true),
			beforeTCP: func(ctx context.Context) error {
				if attempts.Add(1) == 1 {
					close(started)
					<-ctx.Done()
					close(canceled)
					<-release // Even a transport slow to acknowledge cancellation cannot hold recovery.
					return io.EOF
				}
				return nil
			},
		}
		member.Adapter = outboundAdapter.NewAdapter(C.TypeWireGuard, member.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, []string{"External"})
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		outbound := newDependencyTestURLTest(t, manager, "dependent", member)
		outbound.group.probeTimeout = time.Minute
		notifyDetourChanged(manager, "External")
		time.Sleep(time.Second)
		<-started
		notifyDetourChanged(manager, "External")
		<-canceled
		time.Sleep(time.Second)
		synctest.Wait()
		fresh := outbound.group.history.LoadURLTestHistory(member.Tag())
		if fresh == nil || attempts.Load() != 2 {
			t.Fatalf("new path did not recover before the obsolete probe ended: result=%v attempts=%d", fresh, attempts.Load())
		}
		close(release)
		synctest.Wait()
		if outbound.group.history.LoadURLTestHistory(member.Tag()) != fresh {
			t.Fatal("abandoned probe overwrote the new path's result")
		}
	})
}

func TestDetourChangeDiscardsPreviousPathProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
		var attempts atomic.Int32
		member := &dependencyProbeOutbound{
			fallbackHealthTestOutbound: newFallbackHealthTestOutbound("tunnel", true),
			beforeTCP: func(context.Context) error {
				if attempts.Add(1) == 1 {
					close(started)
					<-release
					return io.EOF
				}
				return nil
			},
		}
		member.Adapter = outboundAdapter.NewAdapter(C.TypeWireGuard, member.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, []string{"External"})
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		outbound := newDependencyTestURLTest(t, manager, "dependent", member)
		go func() {
			outbound.group.checkHTTPOutbounds(t.Context(), true)
			close(done)
		}()
		<-started
		notifyDetourChanged(manager, "External")
		time.Sleep(time.Second)
		synctest.Wait()
		fresh := outbound.group.history.LoadURLTestHistory(member.Tag())
		if fresh == nil {
			t.Fatal("new path was not probed independently")
		}
		close(release)
		<-done
		if outbound.group.history.LoadURLTestHistory(member.Tag()) != fresh {
			t.Fatal("old path's later failure deleted the new path's success")
		}
	})
}

func TestDetourChangeDiscardsPreviousPathUDPProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
		var attempts atomic.Int32
		member := &udpProbeTestOutbound{
			fallbackHealthTestOutbound: newFallbackHealthTestOutbound("tunnel", true),
			beforeUDP: func(context.Context, M.Socksaddr) error {
				if attempts.Add(1) == 1 {
					close(started)
					<-release
				}
				return nil
			},
		}
		member.Adapter = outboundAdapter.NewAdapter(C.TypeWireGuard, member.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, []string{"External"})
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		outbound := newDependencyTestURLTest(t, manager, "dependent", member)
		enableTestUDPProbe(t, outbound.group)
		go func() {
			outbound.group.checkUDP(t.Context(), member.Tag(), member)
			close(done)
		}()
		<-started
		notifyDetourChanged(manager, "External")
		close(release)
		<-done
		if outbound.group.udpHistory.LoadURLTestHistory(member.Tag()) != nil {
			t.Fatal("previous path's successful UDP probe was accepted after invalidation")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if outbound.group.udpHistory.LoadURLTestHistory(member.Tag()) == nil {
			t.Fatal("new path's UDP probe did not restore readiness")
		}
	})
}

func TestURLTestRecoveryStopsOnClose(t *testing.T) {
	for _, running := range []bool{false, true} {
		name := "pending"
		if running {
			name = "running"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				started := make(chan struct{})
				var attempts atomic.Int32
				member := &dependencyProbeOutbound{
					fallbackHealthTestOutbound: newFallbackHealthTestOutbound("tunnel", true),
					beforeTCP: func(ctx context.Context) error {
						attempts.Add(1)
						close(started)
						<-ctx.Done()
						return ctx.Err()
					},
				}
				outbound := newDialTestURLTest(t, member)
				outbound.group.requestCheck(false)
				if running {
					time.Sleep(time.Second)
					<-started
					outbound.group.requestCheck(false)
				}
				outbound.group.Close()
				time.Sleep(2 * time.Minute)
				synctest.Wait()
				want := int32(0)
				if running {
					want = 1
				}
				if attempts.Load() != want || outbound.group.rechecking {
					t.Fatalf("closed recovery worker kept running: attempts=%d running=%t", attempts.Load(), outbound.group.rechecking)
				}
			})
		})
	}
}

func TestURLTestRecoveryCoalescesRequestsDuringSweep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started, release := make(chan struct{}), make(chan struct{})
		var attempts atomic.Int32
		member := &dependencyProbeOutbound{
			fallbackHealthTestOutbound: newFallbackHealthTestOutbound("tunnel", true),
			beforeTCP: func(context.Context) error {
				if attempts.Add(1) == 1 {
					close(started)
					<-release
				}
				return nil
			},
		}
		outbound := newDialTestURLTest(t, member)
		outbound.group.requestCheck(false)
		synctest.Wait()
		for range 100 {
			outbound.group.requestCheck(false)
		}
		time.Sleep(time.Second)
		<-started
		for range 100 {
			outbound.group.requestCheck(false)
		}
		close(release)
		synctest.Wait()
		time.Sleep(time.Second)
		synctest.Wait()
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if attempts.Load() != 2 {
			t.Fatalf("%d probes for one active sweep and coalesced requests, want 2", attempts.Load())
		}
	})
}

func TestURLTestStartupSuppressesDependencyPropagation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		a, b := newFallbackHealthTestOutbound("a", true), newFallbackHealthTestOutbound("b", true)
		fastest := newDependencyTestURLTest(t, manager, "Fastest", a, b)
		tunnel := newFallbackHealthTestOutbound("tunnel", true)
		tunnel.Adapter = outboundAdapter.NewAdapter(C.TypeWireGuard, tunnel.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, []string{fastest.Tag()})
		dependent := newDependencyTestURLTest(t, manager, "dependent", tunnel)
		original := dependent.group.history.LoadURLTestHistory(tunnel.Tag())
		// Provider checks run during Start, before PostStart enables propagation.
		fastest.group.history.DeleteURLTestHistory(a.Tag())
		fastest.group.performUpdateCheck()
		if dependent.group.history.LoadURLTestHistory(tunnel.Tag()) != original {
			t.Fatal("a startup-time provider probe propagated a detour change")
		}
		// A manual switch can also race another URLTest's group initialization.
		uninitialized := &URLTest{Adapter: outboundAdapter.NewAdapter(C.TypeURLTest, "initializing", nil, nil)}
		manager.outbounds[uninitialized.Tag()] = uninitialized
		writing, written := make(chan struct{}), make(chan struct{})
		go func() {
			close(writing)
			for range 100 {
				uninitialized.group = &URLTestGroup{tag: uninitialized.Tag()}
			}
			close(written)
		}()
		<-writing
		for range 100 {
			notifyDetourChanged(manager, "manual")
		}
		<-written
		fastest.group.started = true
		fastest.group.history.DeleteURLTestHistory(b.Tag())
		fastest.group.storeHistory(a.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 1})
		fastest.group.performUpdateCheck()
		if dependent.group.history.LoadURLTestHistory(tunnel.Tag()) != nil {
			t.Fatal("runtime UDP switch did not resume propagation")
		}
	})
}

func TestURLTestLifecyclePublishesGroupBeforeNotifications(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		member := newFallbackHealthTestOutbound("member", true)
		manager := &testOutboundManager{outbounds: map[string]adapter.Outbound{member.Tag(): member}}
		ctx := service.ContextWith[adapter.OutboundManager](pause.WithDefaultManager(t.Context()), manager)
		outbound, err := NewURLTest(ctx, nil, log.NewNOPFactory().NewLogger("test"), "group", option.URLTestOutboundOptions{GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{option.OutboundReference{Tag: member.Tag()}}}})
		if err != nil {
			t.Fatal(err)
		}
		group := outbound.(*URLTest)
		manager.outbounds[group.Tag()] = group
		scope := adapter.NewScope(t.Context(), log.NewNOPFactory().NewLogger("test"))
		defer scope.Close()
		if err := group.Start(adapter.StartStateStart, scope); err != nil {
			t.Fatal(err)
		}
		if group.initialized.Load() || group.group.tag != group.Tag() {
			t.Fatal("group was published for notifications before lifecycle initialization")
		}
		if err := group.Start(adapter.StartStateStarted, scope); err != nil {
			t.Fatal(err)
		}
		if !group.initialized.Load() {
			t.Fatal("completed initialization did not enable runtime notifications")
		}
		synctest.Wait()
	})
}

func TestURLTestRecoveryCheckSurvivesSlowFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first := newFallbackHealthTestOutbound("only", true)
		outbound := newDialTestURLTest(t, first)
		defer outbound.group.Close()
		outbound.group.history.DeleteURLTestHistory(first.Tag())
		outbound.group.dialFailed(context.Background(), first, context.DeadlineExceeded, 10*time.Second, N.NetworkTCP)
		time.Sleep(time.Second)
		synctest.Wait()
		if outbound.group.history.LoadURLTestHistory(first.Tag()) == nil {
			t.Fatal("a slow timeout did not trigger a recovery check")
		}
	})
}

func TestDetourRecoveryRetriesUntilAnAlternativeIsUsable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		dead := newFallbackHealthTestOutbound("dead", false)
		readyAt := time.Now().Add(6 * time.Second)
		var attempts atomic.Int32
		tunnel := &dependencyProbeOutbound{
			fallbackHealthTestOutbound: newFallbackHealthTestOutbound("tunnel", true),
			beforeTCP: func(ctx context.Context) error {
				attempts.Add(1)
				if time.Now().Before(readyAt) {
					<-ctx.Done()
					return ctx.Err()
				}
				return nil
			},
		}
		for _, member := range []*fallbackHealthTestOutbound{dead, tunnel.fallbackHealthTestOutbound} {
			member.Adapter = outboundAdapter.NewAdapter(C.TypeWireGuard, member.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, []string{"External"})
		}
		dependent := newDependencyTestURLTest(t, manager, "dependent", dead, tunnel)
		dependent.group.probeTimeout = time.Second
		notifyDetourChanged(manager, "External")
		time.Sleep(6 * time.Second)
		synctest.Wait()
		if attempts.Load() != 2 || dependent.group.history.LoadURLTestHistory(tunnel.Tag()) != nil {
			t.Fatal("short recovery probes did not fail before the handshake retry")
		}
		time.Sleep(4 * time.Second)
		synctest.Wait()
		if attempts.Load() != 3 || dependent.Selected(N.NetworkTCP) != tunnel {
			t.Fatal("recovery did not select the compatible alternative without another request")
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if attempts.Load() != 3 || dependent.group.rechecking {
			t.Fatal("recovery continued after an alternative became usable")
		}
	})
}

func TestDetourRecoveryBackoffIsBoundedAndSuperseded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		member := &dependencyProbeOutbound{
			fallbackHealthTestOutbound: newFallbackHealthTestOutbound("tunnel", false),
			beforeTCP: func(context.Context) error {
				attempts.Add(1)
				return io.EOF
			},
		}
		outbound := newDialTestURLTest(t, member)
		outbound.group.history.DeleteURLTestHistory(member.Tag())
		outbound.group.requestCheck(true)
		// 1, 3, 7, 15, 31, 61, 91 seconds: coalesced requests must not
		// turn sustained failures into a probe storm or stop retries.
		for range 120 {
			outbound.group.requestCheck(false)
			time.Sleep(time.Second)
			synctest.Wait()
		}
		if got := attempts.Load(); got != 7 {
			t.Fatalf("backoff made %d attempts, want 7", got)
		}
		outbound.group.requestCheck(true)
		time.Sleep(time.Second)
		synctest.Wait()
		if attempts.Load() != 8 {
			t.Fatal("a new detour did not reset the old backoff")
		}
		outbound.group.Close()
		time.Sleep(time.Minute)
		synctest.Wait()
		if attempts.Load() != 8 || outbound.group.rechecking {
			t.Fatal("recovery backoff survived shutdown")
		}
	})
}

func TestDetourChangeKeepsUnrelatedDials(t *testing.T) {
	for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
		t.Run(network, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
				tunnel := newFallbackHealthTestOutbound("tunnel", true)
				tunnel.Adapter = outboundAdapter.NewAdapter(C.TypeWireGuard, tunnel.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, []string{"External"})
				independent := newFallbackHealthTestOutbound("independent", true)
				outbound := newDependencyTestURLTest(t, manager, "dependent", tunnel, independent)
				group := outbound.group
				enableTestUDPProbe(t, group)
				group.initialTCPReady, group.initialUDPReady = true, true
				if network == N.NetworkTCP {
					group.selectedOutboundTCP, group.selectedOutboundUDP = independent, tunnel
				} else {
					group.selectedOutboundTCP, group.selectedOutboundUDP = tunnel, independent
				}
				group.udpHistory.StoreURLTestHistory(independent.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 1})
				started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
				client, server := net.Pipe()
				defer server.Close()
				var attempts int
				go func() {
					defer close(done)
					conn, err := openURLTestConnection(t.Context(), outbound, network, func(context.Context, adapter.Outbound) (net.Conn, error) {
						attempts++
						if attempts != 1 {
							return nil, io.EOF
						}
						close(started)
						<-release
						return client, nil
					}, (*interrupt.Group).NewConn)
					if err != nil {
						t.Error(err)
					} else {
						conn.Close()
					}
				}()
				<-started
				tcpGeneration, udpGeneration := group.tcpSwitchGeneration, group.udpSwitchGeneration
				notifyDetourChanged(manager, "External")
				if network == N.NetworkTCP {
					if group.tcpSwitchGeneration != tcpGeneration || group.udpSwitchGeneration != udpGeneration+1 {
						t.Error("UDP detour change invalidated the independent TCP selection")
					}
				} else if group.udpSwitchGeneration != udpGeneration || group.tcpSwitchGeneration != tcpGeneration+1 {
					t.Error("TCP detour change invalidated the independent UDP selection")
				}
				close(release)
				<-done
				if attempts != 1 {
					t.Fatalf("unrelated successful dial was attempted %d times", attempts)
				}
			})
		})
	}
}

func TestDetourChangeSupersedesRecoveryBeforeSlowClose(t *testing.T) {
	for _, kind := range []string{"selector", "urltest", "urltest_dial"} {
		for _, interruptExternal := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/interrupt_external_%t", kind, interruptExternal), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
					a, b, c := newFallbackHealthTestOutbound("a", true), newFallbackHealthTestOutbound("b", true), newFallbackHealthTestOutbound("c", true)
					var connections *interrupt.Group
					var selectNext func(adapter.Outbound)
					if kind == "selector" {
						source := newDependencyTestSelector(t, manager, "External", a, b, c)
						source.interruptExternalConnections = interruptExternal
						connections = source.interruptGroup
						selectNext = func(next adapter.Outbound) { source.SelectOutbound(next.Tag()) }
					} else {
						source := newDependencyTestURLTest(t, manager, "External", a, b, c)
						group := source.group
						group.started = true
						group.interruptExternalConnections = interruptExternal
						if kind == "urltest_dial" {
							enableTestUDPProbe(t, group)
							connections = group.udpInterruptGroup
						} else {
							connections = group.connectionsForNetwork(N.NetworkUDP)
						}
						selectNext = func(next adapter.Outbound) {
							storage := group.history
							if kind == "urltest_dial" {
								storage = group.udpHistory
							}
							for _, member := range []adapter.Outbound{a, b, c} {
								storage.DeleteURLTestHistory(member.Tag())
							}
							storage.StoreURLTestHistory(next.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 1})
							if kind == "urltest_dial" {
								_, _ = group.selectForDial(t.Context(), N.NetworkUDP)
							} else {
								group.updateSelection(false, true, nil)
							}
						}
					}
					started, canceled, releaseProbe := make(chan struct{}), make(chan struct{}), make(chan struct{})
					var attempts atomic.Int32
					tunnel := &dependencyProbeOutbound{
						fallbackHealthTestOutbound: newFallbackHealthTestOutbound("tunnel", true),
						beforeTCP: func(ctx context.Context) error {
							if attempts.Add(1) == 1 {
								close(started)
								<-ctx.Done()
								close(canceled)
								<-releaseProbe
								return io.EOF
							}
							return nil
						},
					}
					tunnel.Adapter = outboundAdapter.NewAdapter(C.TypeWireGuard, tunnel.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, []string{"External"})
					dependent := newDependencyTestURLTest(t, manager, "dependent", tunnel)
					dependent.group.probeTimeout = time.Minute
					notifyDetourChanged(manager, "External")
					time.Sleep(time.Second)
					<-started
					releaseClose := make(chan struct{})
					client, server := net.Pipe()
					defer server.Close()
					connections.NewConn(&slowCloseConn{Conn: client, release: releaseClose}, false)
					external := &urlTestTrackedCloser{}
					connections.Add(external, true)
					done := make(chan struct{})
					go func() {
						selectNext(b)
						close(done)
					}()
					synctest.Wait()
					select {
					case <-canceled:
					default:
						close(releaseClose)
						close(releaseProbe)
						t.Fatal("slow Close delayed cancellation of obsolete recovery")
					}
					selectNext(c)
					time.Sleep(time.Second)
					synctest.Wait()
					fresh := dependent.group.history.LoadURLTestHistory(tunnel.Tag())
					if fresh == nil || attempts.Load() != 2 {
						t.Error("latest detour did not recover while the old Close was blocked")
					}
					generation := dependent.group.probeGeneration
					close(releaseClose)
					close(releaseProbe)
					<-done
					synctest.Wait()
					if dependent.group.probeGeneration != generation || dependent.group.history.LoadURLTestHistory(tunnel.Tag()) != fresh {
						t.Error("obsolete cleanup invalidated the latest recovery")
					}
					if external.closed != interruptExternal {
						t.Errorf("external connection closed=%t, want %t", external.closed, interruptExternal)
					}
				})
			})
		}
	}
}

func TestDetourRecoverySharesNewAndSubsequentProbes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		coordinator := urltest.NewCoordinator()
		var attempts atomic.Int32
		oldStarted, oldRelease := make(chan struct{}), make(chan struct{})
		newRelease := make(chan struct{})
		tunnel := &dependencyProbeOutbound{
			fallbackHealthTestOutbound: newFallbackHealthTestOutbound("tunnel", true),
			beforeTCP: func(context.Context) error {
				if attempts.Add(1) == 1 {
					close(oldStarted)
					<-oldRelease
					return io.EOF
				}
				<-newRelease
				return nil
			},
		}
		tunnel.Adapter = outboundAdapter.NewAdapter(C.TypeWireGuard, tunnel.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, []string{"External"})
		first := newDependencyTestURLTest(t, manager, "first", tunnel)
		second := newDependencyTestURLTest(t, manager, "second", tunnel)
		first.group.coordinator, second.group.coordinator = coordinator, coordinator
		var old sync.WaitGroup
		for _, outbound := range []*URLTest{first, second} {
			old.Go(func() { outbound.group.checkHTTPOutbounds(t.Context(), true) })
		}
		<-oldStarted
		synctest.Wait()
		notifyDetourChanged(manager, "External")
		time.Sleep(time.Second)
		synctest.Wait()
		if attempts.Load() != 2 {
			t.Errorf("new-path recovery made %d probes, want one old and one shared new probe", attempts.Load())
		}
		close(newRelease)
		synctest.Wait()
		fresh := first.group.history.LoadURLTestHistory(tunnel.Tag())
		if fresh == nil || second.group.history.LoadURLTestHistory(tunnel.Tag()) == nil {
			t.Error("shared recovery did not restore both groups")
		}
		close(oldRelease)
		old.Wait()
		if first.group.history.LoadURLTestHistory(tunnel.Tag()) != fresh {
			t.Error("old shared probe overwrote the new generation")
		}
		time.Sleep(time.Second)
		first.group.checkHTTPOutbounds(t.Context(), false)
		second.group.checkHTTPOutbounds(t.Context(), false)
		if attempts.Load() != 2 {
			t.Error("scheduled checks lost the shared new-generation cache")
		}
	})
}

func TestDetourRecoveryDoesNotWaitForItsOwnOldConnections(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		dead, backup := newFallbackHealthTestOutbound("dead", false), newFallbackHealthTestOutbound("backup", true)
		for _, member := range []*fallbackHealthTestOutbound{dead, backup} {
			member.Adapter = outboundAdapter.NewAdapter(C.TypeWireGuard, member.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, []string{"External"})
		}
		dependent := newDependencyTestURLTest(t, manager, "dependent", dead, backup)
		client, server := net.Pipe()
		defer server.Close()
		release := make(chan struct{})
		defer close(release)
		dependent.group.interruptGroup.NewConn(&slowCloseConn{Conn: client, release: release}, false)
		notifyDetourChanged(manager, "External")
		time.Sleep(time.Second)
		synctest.Wait()
		if dependent.Selected(N.NetworkTCP) != backup || dependent.group.rechecking {
			t.Fatal("recovery waited for the failed member's connection Close")
		}
		notifyDetourChanged(manager, "External")
		time.Sleep(time.Second)
		synctest.Wait()
		if dependent.group.history.LoadURLTestHistory(backup.Tag()) == nil || backup.dialCount != 2 {
			t.Fatal("old cleanup blocked recovery after the next detour change")
		}
	})
}

func TestDetourChangesFollowCarrierNetworks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		a, b := newFallbackHealthTestOutbound("a", true), newFallbackHealthTestOutbound("b", true)
		fastest := newDependencyTestURLTest(t, manager, "Fastest", a, b)
		enableTestUDPProbe(t, fastest.group)
		fastest.group.selectedOutboundTCP, fastest.group.selectedOutboundUDP = a, b
		fastest.group.initialTCPReady, fastest.group.initialUDPReady = true, true
		fastest.group.started = true
		external := newDependencyTestSelector(t, manager, "External", fastest)
		ctx := service.ContextWith[adapter.OutboundManager](t.Context(), manager)
		// A UDP-only advertised payload still uses VLESS's TCP carrier.
		tcpProxy, err := vless.NewOutbound(ctx, nil, log.NewNOPFactory().NewLogger("vless"), "udp-over-tcp", option.VLESSOutboundOptions{
			DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: external.Tag()}},
			ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 443},
			UUID:          "11111111-2222-3333-4444-555555555555", Network: "udp",
		})
		if err != nil {
			t.Fatal(err)
		}
		udpTunnel := newFallbackHealthTestOutbound("tcp-over-udp", true)
		udpTunnel.Adapter = outboundAdapter.NewAdapterWithDialerOptions(C.TypeWireGuard, udpTunnel.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, option.DialerOptions{Detour: option.OutboundReference{Tag: external.Tag()}}, N.NetworkUDP)
		dependent := newDependencyTestURLTest(t, manager, "dependent", udpTunnel, tcpProxy)
		group := dependent.group
		enableTestUDPProbe(t, group)
		group.selectedOutboundTCP, group.selectedOutboundUDP = udpTunnel, tcpProxy
		group.initialTCPReady, group.initialUDPReady = true, true
		udpProxyResult := &adapter.URLTestHistory{Time: time.Now(), Delay: 1}
		group.udpHistory.StoreURLTestHistory(tcpProxy.Tag(), udpProxyResult)
		unaffected := group.history.LoadURLTestHistory(udpTunnel.Tag())
		started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
		var attempts int
		client, server := net.Pipe()
		defer server.Close()
		go func() {
			defer close(done)
			conn, err := openURLTestConnection(t.Context(), dependent, N.NetworkTCP, func(context.Context, adapter.Outbound) (net.Conn, error) {
				attempts++
				if attempts > 1 {
					return nil, io.EOF
				}
				close(started)
				<-release
				return client, nil
			}, (*interrupt.Group).NewConn)
			if err != nil {
				t.Error(err)
			} else {
				conn.Close()
			}
		}()
		<-started
		tcpGeneration, udpGeneration := group.tcpSwitchGeneration, group.udpSwitchGeneration
		fastest.group.history.DeleteURLTestHistory(a.Tag())
		fastest.group.updateSelection(true, false, nil)
		if group.probeGeneration != 1 || group.tcpSwitchGeneration != tcpGeneration || group.udpSwitchGeneration != udpGeneration+1 {
			t.Error("TCP carrier switch did not isolate the independent UDP carrier")
		}
		if group.history.LoadURLTestHistory(udpTunnel.Tag()) != unaffected || group.udpHistory.LoadURLTestHistory(tcpProxy.Tag()) != nil {
			t.Error("TCP carrier switch invalidated the wrong payload measurements")
		}
		close(release)
		<-done
		if attempts != 1 {
			t.Error("TCP dial through an unchanged UDP carrier was discarded")
		}
		group.udpHistory.StoreURLTestHistory(tcpProxy.Tag(), udpProxyResult)
		fastest.group.udpHistory.StoreURLTestHistory(a.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 1})
		fastest.group.updateSelection(false, true, nil)
		if group.tcpSwitchGeneration != tcpGeneration+1 || group.udpSwitchGeneration != udpGeneration+1 {
			t.Error("UDP carrier switch invalidated the independent TCP carrier")
		}
		if group.udpHistory.LoadURLTestHistory(tcpProxy.Tag()) != udpProxyResult {
			t.Error("UDP carrier switch invalidated UDP-over-TCP's healthy measurement")
		}
	})
}

type referrerDetourOutbound struct {
	*fallbackHealthTestOutbound
	references []string
}

func TestDetourRecoverySharesNewUDPProbes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		var attempts atomic.Int32
		oldRelease, newRelease := make(chan struct{}), make(chan struct{})
		member := &udpProbeTestOutbound{
			fallbackHealthTestOutbound: newFallbackHealthTestOutbound("tunnel", true),
			beforeUDP: func(context.Context, M.Socksaddr) error {
				if attempts.Add(1) == 1 {
					<-oldRelease
					return io.EOF
				}
				<-newRelease
				return nil
			},
		}
		member.Adapter = outboundAdapter.NewAdapter(C.TypeWireGuard, member.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, []string{"External"})
		first := newDependencyTestURLTest(t, manager, "first", member)
		second := newDependencyTestURLTest(t, manager, "second", member)
		coordinator := urltest.NewCoordinator()
		for _, outbound := range []*URLTest{first, second} {
			enableTestUDPProbe(t, outbound.group)
			outbound.group.coordinator = coordinator
		}
		var old sync.WaitGroup
		for _, outbound := range []*URLTest{first, second} {
			old.Go(func() { outbound.group.checkUDPOutbounds(t.Context(), true) })
		}
		synctest.Wait()
		notifyDetourChanged(manager, "External")
		time.Sleep(time.Second)
		synctest.Wait()
		if attempts.Load() != 2 {
			t.Errorf("new-path UDP recovery made %d probes, want one old and one shared new probe", attempts.Load())
		}
		close(newRelease)
		synctest.Wait()
		fresh := first.group.udpHistory.LoadURLTestHistory(member.Tag())
		if fresh == nil || second.group.udpHistory.LoadURLTestHistory(member.Tag()) == nil {
			t.Error("shared UDP recovery did not restore both groups")
		}
		close(oldRelease)
		old.Wait()
		if first.group.udpHistory.LoadURLTestHistory(member.Tag()) != fresh {
			t.Error("old shared UDP failure overwrote the new generation")
		}
	})
}

func (o *referrerDetourOutbound) References() ([]string, []string) { return o.references, nil }

func TestDetourRecoveryFollowsReferrerOnlyActiveDependencies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		a, b, manual := newFallbackHealthTestOutbound("a", true), newFallbackHealthTestOutbound("b", true), newFallbackHealthTestOutbound("manual", true)
		fastest := newDependencyTestURLTest(t, manager, "Fastest", a, b)
		fastest.group.started = true
		external := newDependencyTestSelector(t, manager, "External", manual, fastest)
		member := &referrerDetourOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("tailnet", true), references: []string{external.Tag()}}
		member.Adapter = outboundAdapter.NewAdapter(C.TypeTailscale, member.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, nil)
		dependent := newDependencyTestURLTest(t, manager, "dependent", member)
		original := dependent.group.history.LoadURLTestHistory(member.Tag())
		fastest.group.history.DeleteURLTestHistory(a.Tag())
		fastest.group.updateSelection(true, false, nil)
		if dependent.group.probeGeneration != 0 || dependent.group.history.LoadURLTestHistory(member.Tag()) != original {
			t.Fatal("inactive TCP detour branch affected a Referrer-only dependency")
		}
		external.SelectOutbound(fastest.Tag())
		if dependent.group.history.LoadURLTestHistory(member.Tag()) != nil {
			t.Fatal("Referrer-only detour was not invalidated")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if dependent.group.history.LoadURLTestHistory(member.Tag()) == nil {
			t.Fatal("Referrer-only dependent did not recover automatically")
		}
		generation := dependent.group.probeGeneration
		fastest.group.storeHistory(a.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 1})
		fastest.group.history.DeleteURLTestHistory(b.Tag())
		fastest.group.updateSelection(true, false, nil)
		if dependent.group.probeGeneration != generation+1 {
			t.Fatal("active TCP-only change did not reach Referrer-only dependencies")
		}
	})
}
