package group

import (
	"context"
	"fmt"
	"io"
	"net"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/mieru"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/shadowtls"
	"github.com/sagernet/sing-box/protocol/snell"
	"github.com/sagernet/sing-box/protocol/tor"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func TestOrdinaryConstructorCarrierIsolation(t *testing.T) {
	type constructor func(context.Context) (adapter.Outbound, error)
	logger := log.NewNOPFactory().NewLogger("test")
	dial := option.DialerOptions{Detour: option.OutboundReference{Tag: "External"}}
	server := option.ServerOptions{Server: "127.0.0.1", ServerPort: 443}
	tests := []struct {
		name       string
		new        constructor
		udpCarrier string
	}{
		{"shadowsocks_plain", func(ctx context.Context) (adapter.Outbound, error) {
			return shadowsocks.NewOutbound(ctx, nil, logger, "member", option.ShadowsocksOutboundOptions{DialerOptions: dial, ServerOptions: server, Method: "none"})
		}, N.NetworkUDP},
		{"shadowsocks_uot", func(ctx context.Context) (adapter.Outbound, error) {
			return shadowsocks.NewOutbound(ctx, nil, logger, "member", option.ShadowsocksOutboundOptions{DialerOptions: dial, ServerOptions: server, Method: "none", UDPOverTCP: &option.UDPOverTCPOptions{Enabled: true}})
		}, N.NetworkTCP},
		{"shadowsocks_mux", func(ctx context.Context) (adapter.Outbound, error) {
			return shadowsocks.NewOutbound(ctx, nil, logger, "member", option.ShadowsocksOutboundOptions{DialerOptions: dial, ServerOptions: server, Method: "none", Multiplex: &option.OutboundMultiplexOptions{Enabled: true}})
		}, N.NetworkTCP},
	}
	for _, version := range []int{4, 6} {
		modes := []string{"none", "http", "tls"}
		if version == 6 {
			modes = []string{"default", "unshaped", "unsafe-raw"}
		}
		for _, mode := range modes {
			for _, reuse := range []bool{false, true} {
				tests = append(tests, struct {
					name       string
					new        constructor
					udpCarrier string
				}{
					fmt.Sprintf("snell%d_%s/reuse_%t", version, mode, reuse),
					func(ctx context.Context) (adapter.Outbound, error) {
						options := option.SnellOutboundOptions{Version: version, AbstractSnellOutboundOptions: option.AbstractSnellOutboundOptions{DialerOptions: dial, ServerOptions: server, PSK: "test-key", Reuse: reuse, Network: "udp"}}
						if version == 4 {
							options.ObfsOptions.ObfsMode = mode
						} else {
							options.V6Options.Mode = mode
						}
						return snell.NewOutbound(ctx, nil, logger, "member", options)
					}, N.NetworkTCP,
				})
			}
		}
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
			ctx := service.ContextWith[adapter.OutboundManager](t.Context(), manager)
			member, err := tt.new(ctx)
			if err != nil {
				t.Fatal(err)
			}
			scope := adapter.NewScope(t.Context(), logger)
			defer scope.Close()
			if lifecycle, ok := member.(adapter.Lifecycle); ok {
				if err := lifecycle.Start(adapter.StartStateInitialize, scope); err != nil {
					t.Fatal(err)
				}
			}
			for _, payload := range []string{N.NetworkTCP, N.NetworkUDP} {
				want := N.NetworkTCP
				if payload == N.NetworkUDP {
					want = tt.udpCarrier
				}
				got := member.(adapter.DetourNetwork).DetourNetworks("External", payload)
				if !reflect.DeepEqual(got, []string{want}) {
					t.Errorf("%s payload carrier = %v, want %s", payload, got, want)
				}
				for _, changed := range []string{N.NetworkTCP, N.NetworkUDP} {
					if got := dependsOnDetour(manager, member, "External", payload, map[string]bool{changed: true}, make(map[detourPath]bool)); got != (changed == want) {
						t.Errorf("%s event affected %s payload = %t", changed, payload, got)
					}
				}
			}
		})
	}
}

type ordinaryHeldCarrier struct {
	adapter.Outbound
	started chan string
	release chan struct{}
}

func (o *ordinaryHeldCarrier) DialContext(ctx context.Context, network string, _ M.Socksaddr) (net.Conn, error) {
	o.started <- network
	select {
	case <-o.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	client, server := net.Pipe()
	go func() { defer server.Close(); _, _ = io.Copy(io.Discard, server) }()
	return client, nil
}

func TestShadowsocksUDPSwitchKeepsActiveTCPDial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		carrier := &ordinaryHeldCarrier{Outbound: newTestOutbound("External"), started: make(chan string, 2), release: make(chan struct{})}
		manager.outbounds[carrier.Tag()] = carrier
		ctx := service.ContextWith[adapter.OutboundManager](t.Context(), manager)
		member, err := shadowsocks.NewOutbound(ctx, nil, log.NewNOPFactory().NewLogger("test"), "member", option.ShadowsocksOutboundOptions{DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: carrier.Tag()}}, ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 443}, Method: "none"})
		if err != nil {
			t.Fatal(err)
		}
		dependent := newDependencyTestURLTest(t, manager, "dependent", member)
		enableTestUDPProbe(t, dependent.group)
		original := dependent.group.history.LoadURLTestHistory(member.Tag())
		done := make(chan net.Conn, 1)
		go func() {
			conn, err := dependent.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:80"))
			if err != nil {
				t.Error(err)
			}
			done <- conn
		}()
		if network := <-carrier.started; network != N.NetworkTCP {
			t.Fatalf("actual carrier = %s", network)
		}
		notifyDetourChanged(manager, carrier.Tag(), N.NetworkUDP)
		unchanged := dependent.group.history.LoadURLTestHistory(member.Tag()) == original
		close(carrier.release)
		conn := <-done
		if conn != nil {
			conn.Close()
		}
		synctest.Wait()
		if !unchanged || len(carrier.started) != 0 {
			t.Fatal("UDP-only change invalidated or retried the active TCP path")
		}
		dependent.group.Close()
		time.Sleep(time.Second)
	})
}

func TestOtherOrdinaryConstructorCarriers(t *testing.T) {
	manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
	ctx := service.ContextWith[adapter.OutboundManager](t.Context(), manager)
	logger := log.NewNOPFactory().NewLogger("test")
	dial := option.DialerOptions{Detour: option.OutboundReference{Tag: "External"}}
	server := option.ServerOptions{Server: "127.0.0.1", ServerPort: 443}
	tests := []struct {
		name     string
		new      func() (adapter.Outbound, error)
		tcp, udp string
	}{
		{"shadowtls", func() (adapter.Outbound, error) {
			return shadowtls.NewOutbound(ctx, nil, logger, "member", option.ShadowTLSOutboundOptions{DialerOptions: dial, ServerOptions: server, Version: 3, OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{Enabled: true, Insecure: true}}})
		}, N.NetworkTCP, N.NetworkTCP},
		{"tor", func() (adapter.Outbound, error) {
			return tor.NewOutbound(ctx, nil, logger, "member", option.TorOutboundOptions{DialerOptions: dial})
		}, N.NetworkTCP, N.NetworkTCP},
		{"mieru_tcp", func() (adapter.Outbound, error) {
			return mieru.NewOutbound(ctx, nil, logger, "member", option.MieruOutboundOptions{DialerOptions: dial, ServerOptions: server, Transport: "TCP"})
		}, N.NetworkTCP, N.NetworkTCP},
		{"mieru_udp", func() (adapter.Outbound, error) {
			return mieru.NewOutbound(ctx, nil, logger, "member", option.MieruOutboundOptions{DialerOptions: dial, ServerOptions: server, Transport: "UDP"})
		}, N.NetworkUDP, N.NetworkUDP},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			member, err := tt.new()
			if err != nil {
				t.Fatal(err)
			}
			for _, payload := range []string{N.NetworkTCP, N.NetworkUDP} {
				want := tt.tcp
				if payload == N.NetworkUDP {
					want = tt.udp
				}
				if got := member.(adapter.DetourNetwork).DetourNetworks("External", payload); !reflect.DeepEqual(got, []string{want}) {
					t.Errorf("%s payload carrier=%v, want %s", payload, got, want)
				}
			}
		})
	}
}
