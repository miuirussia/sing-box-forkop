package group

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	outboundAdapter "github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	M "github.com/sagernet/sing/common/metadata"
)

type lateSelectorCarrier struct {
	outboundAdapter.Adapter
	entered, release chan struct{}
	conn             *lateSelectorConn
}

func (o *lateSelectorCarrier) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	close(o.entered)
	<-o.release // A transport can finish successfully after cancellation.
	return o.conn, nil
}

func (o *lateSelectorCarrier) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	_, err := o.DialContext(ctx, "udp", destination)
	return o.conn, err
}

type lateSelectorConn struct {
	net.Conn
	closing, release chan struct{}
	once             sync.Once
}

func (c *lateSelectorConn) Close() error {
	c.once.Do(func() { close(c.closing) })
	<-c.release
	return c.Conn.Close()
}

func (c *lateSelectorConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Read(p)
	return n, c.RemoteAddr(), err
}

func (c *lateSelectorConn) WriteTo(p []byte, _ net.Addr) (int, error) { return c.Write(p) }

func TestSourceLateCarrierResults(t *testing.T) {
	for _, kind := range []string{"selector", "fallback"} {
		for _, operation := range []string{"tcp", "udp", "listen"} {
			for _, transition := range []string{"switch", "same_tag_provider", "A_B_A"} {
				for _, policy := range []struct{ external, interrupt, cancel bool }{
					{}, {external: true}, {external: true, interrupt: true}, {cancel: true}, {external: true, cancel: true},
				} {
					t.Run(fmt.Sprintf("%s/%s/%s/external_%t/interrupt_%t/cancel_%t", kind, operation, transition, policy.external, policy.interrupt, policy.cancel), func(t *testing.T) {
						synctest.Test(t, func(t *testing.T) {
							client, peer := net.Pipe()
							defer peer.Close()
							physical := &lateSelectorConn{Conn: client, closing: make(chan struct{}), release: make(chan struct{})}
							defer close(physical.release)
							old := &lateSelectorCarrier{Adapter: outboundAdapter.NewAdapter("test", "p/node", []string{"tcp", "udp"}, nil), entered: make(chan struct{}), release: make(chan struct{}), conn: physical}
							fresh := newFallbackHealthTestOutbound("B", true)
							manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
							selector := newDependencyTestSelector(t, manager, "External", old, fresh)
							fallback := newTestFallback(fallbackCandidate{tag: old.Tag(), outbound: old}, fallbackCandidate{tag: fresh.Tag(), outbound: fresh})
							fallback.attemptTimeout = time.Hour
							var source adapter.Outbound = selector
							if kind == "fallback" {
								source = fallback
							}
							selector.interruptExternalConnections = policy.interrupt
							fallback.interruptExternalConnections = policy.interrupt
							ctx, cancel := context.WithCancel(interrupt.ContextWithIsExternalConnection(t.Context(), policy.external))
							defer cancel()
							done := make(chan error, 1)
							go func() {
								if operation == "listen" {
									conn, err := source.ListenPacket(ctx, M.Socksaddr{})
									if conn != nil {
										defer conn.Close()
									}
									done <- err
								} else {
									conn, err := source.DialContext(ctx, operation, M.Socksaddr{})
									if conn != nil {
										defer conn.Close()
									}
									done <- err
								}
							}()
							<-old.entered
							if transition == "same_tag_provider" {
								fresh.Adapter = outboundAdapter.NewAdapter("test", old.Tag(), []string{"tcp", "udp"}, nil)
								p := &testProvider{tag: "p", outbounds: []adapter.Outbound{fresh}}
								selector.providers, selector.providerTags = map[string]adapter.Provider{p.Tag(): p}, []string{p.Tag()}
								selector.outboundsCache = make(map[string][]adapter.Outbound)
								manager.outbounds[fresh.Tag()] = fresh
								update := func() error { return selector.onProviderUpdated(p.Tag()) }
								if kind == "fallback" {
									fallback.providers = map[string]adapter.Provider{p.Tag(): p}
									fallback.groups = []fallbackGroup{{providerTags: []string{p.Tag()}}}
									update = func() error { return fallback.onProviderUpdated(p.Tag()) }
								}
								if err := update(); err != nil {
									t.Fatal(err)
								}
							} else if !source.(adapter.SelectableOutboundGroup).SelectOutbound(fresh.Tag()) {
								t.Fatal("switch failed")
							}
							if transition == "A_B_A" && !source.(adapter.SelectableOutboundGroup).SelectOutbound(old.Tag()) {
								t.Fatal("switch back to A failed")
							}
							if policy.cancel {
								cancel()
							}
							close(old.release)
							synctest.Wait()
							select {
							case err := <-done:
								if policy.cancel {
									if !errors.Is(err, context.Canceled) {
										t.Errorf("cancelled dial returned %v", err)
									}
								} else if policy.external && !policy.interrupt {
									if err != nil {
										t.Errorf("retained external dial returned %v", err)
									}
								} else if !errors.Is(err, net.ErrClosed) {
									t.Errorf("obsolete carrier was accepted: %v", err)
								}
							default:
								t.Error("obsolete carrier result waited for physical Close")
							}
						})
					})
				}
			}
		}
	}
}

func TestURLTestLateCarrierDoesNotWaitForClose(t *testing.T) {
	for _, operation := range []string{"tcp", "udp", "listen"} {
		for _, cancelled := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/cancel_%t", operation, cancelled), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					client, peer := net.Pipe()
					defer peer.Close()
					physical := &lateSelectorConn{Conn: client, closing: make(chan struct{}), release: make(chan struct{})}
					defer close(physical.release)
					old := &lateSelectorCarrier{Adapter: outboundAdapter.NewAdapter("test", "old", []string{"tcp", "udp"}, nil), entered: make(chan struct{}), release: make(chan struct{}), conn: physical}
					var openedUDP bool
					fresh := &udpProbeTestOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("fresh", true), beforeUDP: func(context.Context, M.Socksaddr) error {
						openedUDP = true
						return nil
					}}
					manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
					source := newDependencyTestURLTest(t, manager, "source", old, fresh)
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					done := make(chan error, 1)
					go func() {
						if operation == "listen" {
							conn, err := source.ListenPacket(ctx, M.Socksaddr{})
							if conn != nil {
								defer conn.Close()
							}
							done <- err
						} else {
							conn, err := source.DialContext(ctx, operation, M.Socksaddr{})
							if conn != nil {
								defer conn.Close()
							}
							done <- err
						}
					}()
					<-old.entered
					if cancelled {
						cancel()
					} else {
						source.group.history.DeleteURLTestHistory(old.Tag())
						source.group.updateSelection(true, true, nil)
					}
					close(old.release)
					synctest.Wait()
					select {
					case err := <-done:
						if cancelled && !errors.Is(err, context.Canceled) || !cancelled && (err != nil || fresh.dialCount == 0 && !openedUDP) {
							t.Errorf("late URLTest result did not preserve cancellation/current path: %v", err)
						}
					default:
						t.Error("new URLTest path waited for obsolete carrier Close")
					}
				})
			})
		}
	}
}
