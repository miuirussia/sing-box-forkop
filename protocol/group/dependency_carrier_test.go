//go:build with_quic

package group

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/httpclient"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/hysteria"
	"github.com/sagernet/sing-box/protocol/hysteria2"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing-box/protocol/tuic"
	"github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing-box/protocol/vmess"
	_ "github.com/sagernet/sing-box/transport/v2rayquic"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func TestUDPProtocolConstructorCarrierIsolation(t *testing.T) {
	for _, protocol := range []string{"tuic", "hysteria", "hysteria2", "hysteria2_realm"} {
		t.Run(protocol, func(t *testing.T) {
			manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
			ctx := service.ContextWith[adapter.OutboundManager](t.Context(), manager)
			logger := log.NewNOPFactory().NewLogger("test")
			ctx = service.ContextWith[adapter.HTTPClientManager](ctx, httpclient.NewManager(ctx, logger, nil, ""))
			dial := option.DialerOptions{Detour: option.OutboundReference{Tag: "External"}}
			server := option.ServerOptions{Server: "127.0.0.1", ServerPort: 443}
			tls := option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{Enabled: true, Insecure: true}}
			var member adapter.Outbound
			var err error
			switch protocol {
			case "tuic":
				member, err = tuic.NewOutbound(ctx, nil, logger, "member", option.TUICOutboundOptions{
					DialerOptions: dial, ServerOptions: server, OutboundTLSOptionsContainer: tls,
					UUID: "11111111-2222-3333-4444-555555555555", Network: "tcp", UDPOverStream: true,
				})
			case "hysteria":
				member, err = hysteria.NewOutbound(ctx, nil, logger, "member", option.HysteriaOutboundOptions{
					DialerOptions: dial, ServerOptions: server, OutboundTLSOptionsContainer: tls, Network: "tcp", UpMbps: 10, DownMbps: 10,
				})
			default:
				options := option.Hysteria2OutboundOptions{DialerOptions: dial, ServerOptions: server, OutboundTLSOptionsContainer: tls, Network: "tcp"}
				if protocol == "hysteria2_realm" {
					options.ServerOptions = option.ServerOptions{}
					options.Realm = &option.Hysteria2Realm{
						ServerURL: "https://127.0.0.1/", RealmID: "test", STUNServers: []string{"127.0.0.1:3478"},
						HTTPClient: &option.HTTPClientOptions{DialerOptions: dial, Version: 1},
					}
				}
				member, err = hysteria2.NewOutbound(ctx, nil, logger, "member", options)
			}
			if err != nil {
				t.Fatal(err)
			}
			want := []string{N.NetworkUDP}
			if protocol == "hysteria2_realm" {
				want = []string{N.NetworkTCP, N.NetworkUDP}
			}
			if got := member.(adapter.DetourNetwork).DetourNetworks("External", N.NetworkTCP); !reflect.DeepEqual(got, want) {
				t.Errorf("outer networks for TCP payload = %v, want %v", got, want)
			}
			dependent := newDependencyTestURLTest(t, manager, "dependent", member)
			original := dependent.group.history.LoadURLTestHistory(member.Tag())
			notifyDetourChanged(manager, "External", N.NetworkTCP)
			if protocol == "hysteria2_realm" {
				if dependent.group.probeGeneration == 0 {
					t.Fatal("Realm's auxiliary HTTP path was classified as UDP-only")
				}
				return
			}
			if dependent.group.probeGeneration != 0 || dependent.group.tcpSwitchGeneration != 0 || dependent.group.history.LoadURLTestHistory(member.Tag()) != original {
				t.Fatal("TCP-only detour change invalidated a UDP carrier")
			}
			notifyDetourChanged(manager, "External", N.NetworkUDP)
			if dependent.group.probeGeneration != 1 || dependent.group.tcpSwitchGeneration != 1 || dependent.group.history.LoadURLTestHistory(member.Tag()) != nil {
				t.Fatal("UDP detour change did not invalidate the TCP payload over UDP")
			}
		})
	}
}

func TestXHTTPConstructorDetourLegIsolation(t *testing.T) {
	for _, protocol := range []string{"vless", "vmess", "trojan"} {
		for _, legs := range []struct {
			name                           string
			upload, download               string
			sameDetour, directUpload       bool
			http2, single, inheritDownload bool
		}{
			{name: "tcp_upload_udp_download", upload: N.NetworkTCP, download: N.NetworkUDP},
			{name: "udp_upload_tcp_download", upload: N.NetworkUDP, download: N.NetworkTCP},
			{name: "shared_detour", upload: N.NetworkTCP, download: N.NetworkUDP, sameDetour: true},
			{name: "direct_upload", upload: N.NetworkTCP, download: N.NetworkTCP, directUpload: true},
			{name: "http2_upload", upload: N.NetworkTCP, download: N.NetworkTCP, http2: true},
			{name: "inherited_download", upload: N.NetworkTCP, download: N.NetworkUDP, inheritDownload: true},
			{name: "unused_download", upload: N.NetworkTCP, download: N.NetworkUDP, single: true},
		} {
			t.Run(protocol+"/"+legs.name, func(t *testing.T) {
				manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
				for _, tag := range []string{"upload", "download"} {
					manager.outbounds[tag] = newTestOutbound(tag)
				}
				ctx := service.ContextWith[adapter.OutboundManager](t.Context(), manager)
				logger := log.NewNOPFactory().NewLogger("test")
				tlsFor := func(network string) option.OutboundTLSOptionsContainer {
					if network == N.NetworkTCP {
						return option.OutboundTLSOptionsContainer{}
					}
					return option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{Enabled: true, Insecure: true, ALPN: []string{"h3"}}}
				}
				uploadTag, downloadTag := "upload", "download"
				if legs.sameDetour {
					downloadTag = uploadTag
				}
				if legs.directUpload {
					uploadTag = ""
				}
				transport := &option.V2RayTransportOptions{Type: "xhttp", XHTTPOptions: option.V2RayXHTTPOptions{
					Mode: "packet-up", Download: &option.V2RayXHTTPDownloadOptions{
						ServerOptions:               option.ServerOptions{Server: "127.0.0.1", ServerPort: 443},
						OutboundTLSOptionsContainer: tlsFor(legs.download), Detour: downloadTag,
					},
				}}
				if legs.inheritDownload {
					transport.XHTTPOptions.Download.Detour = ""
					downloadTag = uploadTag
				}
				if legs.single {
					transport.XHTTPOptions.Mode = "stream-one"
					downloadTag = ""
				}
				uploadTLS := tlsFor(legs.upload)
				if legs.http2 {
					uploadTLS.TLS = &option.OutboundTLSOptions{Enabled: true, Insecure: true, ALPN: []string{"h2"}}
				}
				dial := option.DialerOptions{Detour: option.OutboundReference{Tag: uploadTag}}
				server := option.ServerOptions{Server: "127.0.0.1", ServerPort: 443}
				const uuid = "11111111-2222-3333-4444-555555555555"
				var member adapter.Outbound
				var err error
				switch protocol {
				case "vless":
					member, err = vless.NewOutbound(ctx, nil, logger, "member", option.VLESSOutboundOptions{DialerOptions: dial, ServerOptions: server, UUID: uuid, Transport: transport, OutboundTLSOptionsContainer: uploadTLS})
				case "vmess":
					member, err = vmess.NewOutbound(ctx, nil, logger, "member", option.VMessOutboundOptions{DialerOptions: dial, ServerOptions: server, UUID: uuid, Security: "auto", Transport: transport, OutboundTLSOptionsContainer: uploadTLS})
				case "trojan":
					member, err = trojan.NewOutbound(ctx, nil, logger, "member", option.TrojanOutboundOptions{DialerOptions: dial, ServerOptions: server, Password: "test", Transport: transport, OutboundTLSOptionsContainer: uploadTLS})
				}
				if err != nil {
					t.Fatal(err)
				}
				for _, tag := range []string{"upload", "download"} {
					for _, carrier := range []string{N.NetworkTCP, N.NetworkUDP} {
						want := tag == uploadTag && carrier == legs.upload || tag == downloadTag && carrier == legs.download
						dependent := newDependencyTestURLTest(t, manager, "dependent", member)
						original := dependent.group.history.LoadURLTestHistory(member.Tag())
						notifyDetourChanged(manager, tag, carrier)
						invalidated := dependent.group.history.LoadURLTestHistory(member.Tag()) == nil
						if invalidated != want || !want && dependent.group.history.LoadURLTestHistory(member.Tag()) != original {
							t.Errorf("notification %s/%s invalidated=%t, want %t", tag, carrier, invalidated, want)
						}
						for _, payload := range []string{N.NetworkTCP, N.NetworkUDP} {
							got := dependsOnDetour(manager, member, tag, payload, map[string]bool{carrier: true}, make(map[detourPath]bool))
							if got != want {
								t.Errorf("%s payload %s via %s: affected=%t, want %t", payload, tag, carrier, got, want)
							}
						}
					}
				}
			})
		}
	}
}

func TestRealmConstructorSeparateControlDetour(t *testing.T) {
	for _, named := range []bool{false, true} {
		for _, version := range []int{1, 3} {
			t.Run(fmt.Sprintf("named_%t/http_%d", named, version), func(t *testing.T) {
				manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
				ctx := service.ContextWith[adapter.OutboundManager](t.Context(), manager)
				logger := log.NewNOPFactory().NewLogger("test")
				control := option.HTTPClientOptions{DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "control"}}, Version: version, DisableVersionFallback: true}
				clients := []option.HTTPClient(nil)
				if named {
					client := option.HTTPClient(control)
					client.Tag = "shared-control"
					clients = append(clients, client)
					control = option.HTTPClientOptions{Tag: client.Tag}
				}
				ctx = service.ContextWith[adapter.HTTPClientManager](ctx, httpclient.NewManager(ctx, logger, clients, ""))
				member, err := hysteria2.NewOutbound(ctx, nil, logger, "realm", option.Hysteria2OutboundOptions{
					DialerOptions:               option.DialerOptions{Detour: option.OutboundReference{Tag: "data"}},
					OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{Enabled: true, Insecure: true}},
					Realm:                       &option.Hysteria2Realm{ServerURL: "https://127.0.0.1/", RealmID: "test", STUNServers: []string{"127.0.0.1:3478"}, HTTPClient: &control},
				})
				if err != nil {
					t.Fatal(err)
				}
				for _, tag := range []string{"data", "control"} {
					for _, carrier := range []string{N.NetworkTCP, N.NetworkUDP} {
						want := carrier == N.NetworkUDP
						if tag == "control" && version == 1 {
							want = carrier == N.NetworkTCP
						}
						got := dependsOnDetour(manager, member, tag, N.NetworkTCP, map[string]bool{carrier: true}, make(map[detourPath]bool))
						if got != want {
							t.Errorf("%s via %s: affected=%t, want %t", tag, carrier, got, want)
						}
					}
				}
			})
		}
	}
}

func TestShadowsocksPluginCarrierIsolation(t *testing.T) {
	for _, plugin := range []struct{ name, options, carrier string }{
		{"obfs-local", "obfs=http", N.NetworkTCP},
		{"obfs-local", "obfs=tls", N.NetworkTCP},
		{"v2ray-plugin", "mode=websocket", N.NetworkTCP},
		{"v2ray-plugin", "mode=quic;tls;host=localhost", N.NetworkUDP},
	} {
		for _, streamUDP := range []string{"native", "uot", "mux"} {
			t.Run(plugin.name+"/"+plugin.options+"/"+streamUDP, func(t *testing.T) {
				manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
				ctx := service.ContextWith[adapter.OutboundManager](t.Context(), manager)
				options := option.ShadowsocksOutboundOptions{DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "External"}}, ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 443}, Method: "none", Plugin: plugin.name, PluginOptions: plugin.options}
				if streamUDP == "uot" {
					options.UDPOverTCP = &option.UDPOverTCPOptions{Enabled: true}
				}
				if streamUDP == "mux" {
					options.Multiplex = &option.OutboundMultiplexOptions{Enabled: true}
				}
				member, err := shadowsocks.NewOutbound(ctx, nil, log.NewNOPFactory().NewLogger("test"), "member", options)
				if err != nil {
					t.Fatal(err)
				}
				for _, payload := range []string{N.NetworkTCP, N.NetworkUDP} {
					want := plugin.carrier
					if payload == N.NetworkUDP && streamUDP == "native" {
						want = N.NetworkUDP
					}
					if got := member.(adapter.DetourNetwork).DetourNetworks("External", payload); !reflect.DeepEqual(got, []string{want}) {
						t.Errorf("%s payload carrier = %v, want %s", payload, got, want)
					}
				}
			})
		}
	}
}
