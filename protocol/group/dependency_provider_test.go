package group

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	outboundAdapter "github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type carrierTestManager struct {
	*testOutboundManager
	access sync.RWMutex
}

func (m *carrierTestManager) Outbound(tag string) (adapter.Outbound, bool) {
	m.access.RLock()
	defer m.access.RUnlock()
	return m.testOutboundManager.Outbound(tag)
}

func TestURLTestSharedHistoryProviderReplacementKeepsUDPCarriers(t *testing.T) {
	for _, sameTag := range []bool{false, true} {
		for _, interruptExternal := range []bool{false, true} {
			t.Run(fmt.Sprintf("same_tag_%t/interrupt_external_%t", sameTag, interruptExternal), func(t *testing.T) {
				echo, err := net.ListenPacket(N.NetworkUDP, "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer echo.Close()
				go func() {
					var buffer [64]byte
					for {
						n, address, err := echo.ReadFrom(buffer[:])
						if err != nil {
							return
						}
						_, _ = echo.WriteTo(buffer[:n], address)
					}
				}()
				manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
				tcp := newFallbackHealthTestOutbound("p/tcp", true)
				tcp.Adapter = outboundAdapter.NewAdapter("test", tcp.Tag(), []string{N.NetworkTCP}, nil)
				udp := &fallbackContextBoundOutbound{Adapter: outboundAdapter.NewAdapter("test", "p/udp", []string{N.NetworkUDP}, nil)}
				source := newDependencyTestURLTest(t, manager, "source", tcp, udp)
				lockedManager := &carrierTestManager{testOutboundManager: manager}
				source.outbound, source.group.outbound = lockedManager, lockedManager
				source.group.interruptExternalConnections = interruptExternal
				provider := &testProvider{tag: "p", outbounds: []adapter.Outbound{tcp, udp}}
				source.providers, source.providerTags = map[string]adapter.Provider{provider.Tag(): provider}, []string{provider.Tag()}
				source.outboundsCache = make(map[string][]adapter.Outbound)
				openPacket := func(external bool) net.PacketConn {
					t.Helper()
					conn, err := source.ListenPacket(interrupt.ContextWithIsExternalConnection(t.Context(), external), M.SocksaddrFromNet(echo.LocalAddr()))
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { conn.Close() })
					return conn
				}
				probe := func(conn net.PacketConn) {
					t.Helper()
					if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
						t.Fatal("unchanged UDP carrier closed:", err)
					}
					if _, err := conn.WriteTo([]byte("ping"), echo.LocalAddr()); err != nil {
						t.Fatal(err)
					}
					var buffer [64]byte
					if n, _, err := conn.ReadFrom(buffer[:]); err != nil || string(buffer[:n]) != "ping" {
						t.Fatalf("UDP echo = %q, %v", buffer[:n], err)
					}
				}
				internal, external := openPacket(false), openPacket(true)
				probe(internal)
				started, release, closed := make(chan struct{}), make(chan struct{}), make(chan struct{})
				var once sync.Once
				resume := func() { once.Do(func() { close(release) }) }
				defer resume()
				source.group.interruptGroup.Add(cleanupCloseHook(func() { close(started); <-release; close(closed) }), false)
				tag := "p/new-tcp"
				if sameTag {
					tag = tcp.Tag()
				}
				freshTCP := newFallbackHealthTestOutbound(tag, true)
				freshTCP.Adapter = outboundAdapter.NewAdapter("test", tag, []string{N.NetworkTCP}, nil)
				manager.outbounds[tag] = freshTCP
				provider.outbounds = []adapter.Outbound{freshTCP, udp}
				if err := source.onProviderUpdated(provider.Tag()); err != nil {
					t.Fatal(err)
				}
				select {
				case <-started:
				case <-time.After(time.Second):
					t.Fatal("old TCP cleanup did not start")
				}
				if source.Selected(N.NetworkUDP) != udp {
					t.Fatal("UDP selection changed")
				}
				probe(internal)
				probe(external)
				freshUDP := &fallbackContextBoundOutbound{Adapter: udp.Adapter}
				lockedManager.access.Lock()
				manager.outbounds[udp.Tag()] = freshUDP
				lockedManager.access.Unlock()
				provider.outbounds = []adapter.Outbound{freshTCP, freshUDP}
				if err := source.onProviderUpdated(provider.Tag()); err != nil {
					t.Fatal(err)
				}
				if err := internal.SetDeadline(time.Time{}); !errors.Is(err, net.ErrClosed) {
					t.Fatalf("retired UDP carrier stayed open: %v", err)
				}
				if interruptExternal {
					if err := external.SetDeadline(time.Time{}); !errors.Is(err, net.ErrClosed) {
						t.Fatalf("external UDP carrier ignored interruption: %v", err)
					}
				} else {
					probe(external)
				}
				current := openPacket(false)
				probe(current)
				resume()
				select {
				case <-closed:
				case <-time.After(time.Second):
					t.Fatal("old TCP cleanup did not finish")
				}
				probe(current)
			})
		}
	}
}

func TestProviderDetourReplacementNotifiesBeforeClose(t *testing.T) {
	for _, kind := range []string{"selector", "urltest"} {
		for _, sameTag := range []bool{false, true} {
			name := "new_tag"
			if sameTag {
				name = "same_tag"
			}
			t.Run(kind+"/"+name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
					old := newFallbackHealthTestOutbound("provider/old", true)
					tag := "provider/new"
					if sameTag {
						tag = old.Tag()
					}
					replacement := newFallbackHealthTestOutbound(tag, true)
					provider := &testProvider{tag: "provider", outbounds: []adapter.Outbound{replacement}}
					var update func() error
					var connections *interrupt.Group
					if kind == "selector" {
						source := newDependencyTestSelector(t, manager, "External", old)
						source.providers = map[string]adapter.Provider{provider.Tag(): provider}
						source.providerTags = []string{provider.Tag()}
						source.outboundsCache = make(map[string][]adapter.Outbound)
						// Use the lifecycle stage, also exercising publication of readiness.
						if err := source.Start(adapter.StartStateStarted, nil); err != nil {
							t.Fatal(err)
						}
						update = func() error { return source.onProviderUpdated(provider.Tag()) }
						connections = source.interruptGroup
					} else {
						source := newDependencyTestURLTest(t, manager, "External", old)
						source.providers = map[string]adapter.Provider{provider.Tag(): provider}
						source.providerTags = []string{provider.Tag()}
						source.outboundsCache = make(map[string][]adapter.Outbound)
						source.group.started = true
						update = func() error { return source.onProviderUpdated(provider.Tag()) }
						connections = source.group.interruptGroup
					}
					manager.outbounds[tag] = replacement
					dead, backup := newFallbackHealthTestOutbound("dead", false), newFallbackHealthTestOutbound("backup", true)
					for _, member := range []*fallbackHealthTestOutbound{dead, backup} {
						member.Adapter = outboundAdapter.NewAdapter(C.TypeSOCKS, member.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, []string{"External"})
					}
					dependent := newDependencyTestURLTest(t, manager, "dependent", dead, backup)
					client, server := net.Pipe()
					defer server.Close()
					release := make(chan struct{})
					defer close(release)
					connections.NewConn(&slowCloseConn{Conn: client, release: release}, false)
					done := make(chan error, 1)
					go func() { done <- update() }()
					synctest.Wait()
					if dependent.group.probeGeneration == 0 || dependent.group.history.LoadURLTestHistory(backup.Tag()) != nil {
						t.Fatal("provider replacement did not invalidate dependents before Close")
					}
					time.Sleep(time.Second)
					synctest.Wait()
					if dependent.Selected(N.NetworkTCP) != backup {
						t.Fatal("provider replacement did not recover without a manual check")
					}
					// The update may return before asynchronous cleanup finishes.
					select {
					case err := <-done:
						if err != nil {
							t.Fatal(err)
						}
					default:
					}
				})
			})
		}
	}
}

func TestDetourTraversalUsesReachableFallbackCandidates(t *testing.T) {
	manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
	primary, manual := newFallbackHealthTestOutbound("primary", true), newFallbackHealthTestOutbound("manual", true)
	changed := newDependencyTestSelector(t, manager, "External", manual)
	inactive := newDependencyTestSelector(t, manager, "inactive", manual, changed)
	fallback := newTestFallback(fallbackCandidate{tag: primary.Tag(), outbound: primary}, fallbackCandidate{tag: inactive.Tag(), outbound: inactive})
	fallback.Adapter = outboundAdapter.NewAdapter(C.TypeFallback, "carrier", []string{N.NetworkTCP, N.NetworkUDP}, nil)
	manager.outbounds[fallback.Tag()] = fallback
	member := newFallbackHealthTestOutbound("tunnel", true)
	member.Adapter = outboundAdapter.NewAdapter(C.TypeSOCKS, member.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, []string{fallback.Tag()})
	depends := func() bool {
		return dependsOnDetour(manager, member, changed.Tag(), N.NetworkTCP, map[string]bool{N.NetworkTCP: true}, make(map[detourPath]bool))
	}
	if depends() {
		t.Fatal("inactive selector branch was traversed through fallback")
	}
	inactive.selected.Store(changed)
	if !depends() {
		t.Fatal("reachable fallback backup was ignored because the primary is selected")
	}
	// Fallback tries only its first unhealthy candidate after usable candidates.
	fallback.health[primary.Tag()] = fallbackHealth{outbound: primary, checked: true}
	fallback.health[inactive.Tag()] = fallbackHealth{outbound: inactive, checked: true}
	if depends() {
		t.Fatal("an unhealthy backup excluded by fallback dialing was traversed")
	}
}

func TestURLTestFirstSuccessfulSweepNotifiesDependents(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		member := newFallbackHealthTestOutbound("member", false)
		source := newDependencyTestURLTest(t, manager, "Fastest", member)
		source.group.history.DeleteURLTestHistory(member.Tag())
		source.group.initialTCPReady, source.group.initialUDPReady = false, false
		source.group.started = true
		tunnel := newFallbackHealthTestOutbound("tunnel", true)
		tunnel.Adapter = outboundAdapter.NewAdapter(C.TypeSOCKS, tunnel.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, []string{source.Tag()})
		dependent := newDependencyTestURLTest(t, manager, "dependent", tunnel)
		member.setAvailable(true)
		source.group.checkHTTPOutbounds(context.Background(), true)
		if !source.group.initialTCPReady || dependent.group.probeGeneration == 0 {
			t.Fatal("successful sweep of the same initial member did not publish readiness")
		}
	})
}

func TestProviderNotificationsRespectLifecycle(t *testing.T) {
	for _, kind := range []string{"selector", "urltest"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
				old := newFallbackHealthTestOutbound("provider/node", true)
				provider := &testProvider{tag: "provider", outbounds: []adapter.Outbound{old}}
				var update func() error
				var closeSource func() error
				if kind == "selector" {
					source := newDependencyTestSelector(t, manager, "External", old)
					source.providers, source.providerTags = map[string]adapter.Provider{provider.Tag(): provider}, []string{provider.Tag()}
					source.outboundsCache = make(map[string][]adapter.Outbound)
					update = func() error { return source.onProviderUpdated(provider.Tag()) }
					closeSource = source.Close
				} else {
					source := newDependencyTestURLTest(t, manager, "External", old)
					source.providers, source.providerTags = map[string]adapter.Provider{provider.Tag(): provider}, []string{provider.Tag()}
					source.outboundsCache = make(map[string][]adapter.Outbound)
					update = func() error { return source.onProviderUpdated(provider.Tag()) }
					closeSource = source.Close
				}
				member := newFallbackHealthTestOutbound("dependent/member", true)
				member.Adapter = outboundAdapter.NewAdapter(C.TypeSOCKS, member.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, []string{"External"})
				dependent := newDependencyTestURLTest(t, manager, "dependent", member)
				for _, phase := range []string{"startup", "closed"} {
					if phase == "closed" {
						if err := closeSource(); err != nil {
							t.Fatal(err)
						}
					}
					replacement := newFallbackHealthTestOutbound(old.Tag(), true)
					provider.outbounds = []adapter.Outbound{replacement}
					manager.outbounds[replacement.Tag()] = replacement
					if err := update(); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
					if dependent.group.probeGeneration != 0 {
						t.Fatalf("%s provider callback propagated recovery", phase)
					}
				}
			})
		})
	}
}

func TestURLTestProviderReplacementKeepsUnchangedCarrier(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		// Keep provider probes pending, so only the replacement itself is observed.
		release := make(chan struct{})
		defer close(release)
		blockUDP := func(context.Context, M.Socksaddr) error { <-release; return nil }
		tcp := newFallbackHealthTestOutbound("provider/tcp", true)
		udp := &udpProbeTestOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("provider/udp", true), beforeUDP: blockUDP}
		source := newDependencyTestURLTest(t, manager, "Fastest", tcp, udp)
		enableTestUDPProbe(t, source.group)
		source.group.selectedOutboundTCP, source.group.selectedOutboundUDP = tcp, udp
		source.group.initialTCPReady, source.group.initialUDPReady = true, true
		source.group.started = true
		provider := &testProvider{tag: "provider", outbounds: []adapter.Outbound{tcp, udp}}
		source.providers, source.providerTags = map[string]adapter.Provider{provider.Tag(): provider}, []string{provider.Tag()}
		source.outboundsCache = make(map[string][]adapter.Outbound)
		member := newFallbackHealthTestOutbound("dependent/member", true)
		member.Adapter = outboundAdapter.NewAdapterWithDialerOptions(C.TypeWireGuard, member.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, option.DialerOptions{Detour: option.OutboundReference{Tag: source.Tag()}}, N.NetworkUDP)
		dependent := newDependencyTestURLTest(t, manager, "dependent", member)
		history := dependent.group.history.LoadURLTestHistory(member.Tag())
		replacement := &dependencyProbeOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound(tcp.Tag(), true), beforeTCP: func(context.Context) error {
			<-release
			return nil
		}}
		provider.outbounds = []adapter.Outbound{replacement, udp}
		manager.outbounds[tcp.Tag()] = replacement
		if err := source.onProviderUpdated(provider.Tag()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if dependent.group.probeGeneration != 0 || dependent.group.history.LoadURLTestHistory(member.Tag()) != history {
			t.Fatal("TCP provider replacement invalidated the unchanged UDP carrier")
		}
		// The corresponding UDP replacement must notify the dependent immediately.
		source.group.udpHistory.StoreURLTestHistory(udp.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 1})
		udpReplacement := &udpProbeTestOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound(udp.Tag(), true), beforeUDP: blockUDP}
		provider.outbounds = []adapter.Outbound{replacement, udpReplacement}
		manager.outbounds[udp.Tag()] = udpReplacement
		if err := source.onProviderUpdated(provider.Tag()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if dependent.group.probeGeneration == 0 || dependent.group.history.LoadURLTestHistory(member.Tag()) != nil {
			t.Fatal("UDP provider replacement did not invalidate its dependent")
		}
	})
}

func TestURLTestProviderRepopulationNotifiesDependents(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		old := newFallbackHealthTestOutbound("provider/old", true)
		source := newDependencyTestURLTest(t, manager, "Fastest", old)
		source.group.started = true
		provider := &testProvider{tag: "provider"}
		source.providers, source.providerTags = map[string]adapter.Provider{provider.Tag(): provider}, []string{provider.Tag()}
		source.outboundsCache = make(map[string][]adapter.Outbound)
		if err := source.onProviderUpdated(provider.Tag()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		member := newFallbackHealthTestOutbound("dependent/member", true)
		member.Adapter = outboundAdapter.NewAdapter(C.TypeSOCKS, member.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, []string{source.Tag()})
		dependent := newDependencyTestURLTest(t, manager, "dependent", member)
		replacement := newFallbackHealthTestOutbound("provider/new", true)
		provider.outbounds = []adapter.Outbound{replacement}
		manager.outbounds[replacement.Tag()] = replacement
		if err := source.onProviderUpdated(provider.Tag()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if dependent.group.probeGeneration == 0 {
			t.Fatal("repopulated provider did not notify dependents of its tested selection")
		}
	})
}

func TestFallbackProviderRejectsObsoleteDial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old := &cleanupHeldOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("p/node", true), started: make(chan struct{}), release: make(chan struct{})}
		old.hold.Store(true)
		fresh := newFallbackHealthTestOutbound(old.Tag(), true)
		provider := &testProvider{tag: "p", outbounds: []adapter.Outbound{fresh}}
		fallback := newTestFallback(fallbackCandidate{tag: old.Tag(), outbound: old})
		fallback.groups = []fallbackGroup{{providerTags: []string{provider.Tag()}}}
		fallback.providers = map[string]adapter.Provider{provider.Tag(): provider}
		fallback.attemptTimeout = time.Minute
		done := make(chan error, 1)
		go func() {
			conn, err := fallback.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:80"))
			if conn != nil {
				conn.Close()
			}
			done <- err
		}()
		<-old.started
		if err := fallback.onProviderUpdated(provider.Tag()); err != nil {
			t.Fatal(err)
		}
		close(old.release)
		if err := <-done; err == nil {
			t.Fatal("a successful obsolete dial escaped provider retirement")
		}
		conn, err := fallback.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:80"))
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		synctest.Wait()
	})
}

func TestFallbackProviderTracksEarlyHandshakeBackup(t *testing.T) {
	first := &fallbackBrokenWriteOutbound{Adapter: outboundAdapter.NewAdapter("test", "first", []string{N.NetworkTCP}, nil), early: true}
	backup := &fallbackContextBoundOutbound{Adapter: outboundAdapter.NewAdapter("test", "p/backup", []string{N.NetworkTCP}, nil)}
	fresh := &fallbackContextBoundOutbound{Adapter: outboundAdapter.NewAdapter("test", backup.Tag(), []string{N.NetworkTCP}, nil)}
	provider := &testProvider{tag: "p", outbounds: []adapter.Outbound{fresh}}
	fallback := newTestFallback(fallbackCandidate{tag: first.Tag(), outbound: first}, fallbackCandidate{tag: backup.Tag(), outbound: backup})
	fallback.outbound = &testOutboundManager{outbounds: map[string]adapter.Outbound{first.Tag(): first, backup.Tag(): fresh}}
	fallback.groups = []fallbackGroup{{outboundTags: []string{first.Tag()}, providerTags: []string{provider.Tag()}}}
	fallback.providers = map[string]adapter.Provider{provider.Tag(): provider}
	conn, err := fallback.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:80"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// First Write changes the actual path to p/backup. The initial broken
	// connection cannot accept a deadline until that handshake has failed over.
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	if err := fallback.onProviderUpdated(provider.Tag()); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("retired handshake backup stayed open")
	} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		t.Fatal("retired handshake backup was not interrupted")
	}
}

func TestFallbackProviderKeepsBackupHandshakeInFlight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first := &fallbackBrokenWriteOutbound{Adapter: outboundAdapter.NewAdapter("test", "p/first", []string{N.NetworkTCP}, nil), early: true}
		fresh := &fallbackBrokenWriteOutbound{Adapter: outboundAdapter.NewAdapter("test", first.Tag(), []string{N.NetworkTCP}, nil), early: true}
		backup := &ordinaryHeldCarrier{Outbound: newTestOutbound("backup"), started: make(chan string, 1), release: make(chan struct{})}
		provider := &testProvider{tag: "p", outbounds: []adapter.Outbound{fresh}}
		fallback := newTestFallback(fallbackCandidate{tag: first.Tag(), outbound: first}, fallbackCandidate{tag: backup.Tag(), outbound: backup})
		fallback.attemptTimeout = time.Minute
		fallback.outbound = &testOutboundManager{outbounds: map[string]adapter.Outbound{first.Tag(): fresh, backup.Tag(): backup}}
		fallback.providers = map[string]adapter.Provider{provider.Tag(): provider}
		fallback.groups = []fallbackGroup{{providerTags: []string{provider.Tag()}}, {outboundTags: []string{backup.Tag()}}}
		conn, err := fallback.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:80"))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		done := make(chan error, 1)
		go func() { _, err := conn.Write([]byte("ping")); done <- err }()
		<-backup.started
		if err := fallback.onProviderUpdated(provider.Tag()); err != nil {
			t.Fatal(err)
		}
		close(backup.release)
		if err := <-done; err != nil {
			t.Fatalf("retired primary interrupted an unchanged backup handshake: %v", err)
		}
	})
}
