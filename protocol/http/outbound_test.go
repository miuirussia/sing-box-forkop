//go:build with_quic

package http

import (
	"context"
	"reflect"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func TestHTTPDetourNetworksFollowTransportVersion(t *testing.T) {
	for _, test := range []struct {
		name            string
		version         int
		disableFallback bool
		networks        []string
	}{
		{"default", 0, false, []string{N.NetworkTCP}},
		{"http2", 2, false, []string{N.NetworkTCP}},
		{"http3 fallback", 3, false, []string{N.NetworkUDP, N.NetworkTCP}},
		{"http3", 3, true, []string{N.NetworkUDP}},
	} {
		t.Run(test.name, func(t *testing.T) {
			options := option.HTTPOutboundOptions{
				DialerOptions:               option.DialerOptions{Detour: option.OutboundReference{Tag: "carrier"}},
				ServerOptions:               option.ServerOptions{Server: "proxy.example", ServerPort: 443},
				Version:                     test.version,
				DisableVersionFallback:      test.disableFallback,
				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{Enabled: true, ServerName: "proxy.example", Insecure: true}},
			}
			ctx := service.ContextWith[adapter.OutboundManager](context.Background(), &httpTestOutboundManager{})
			outbound, err := NewOutbound(ctx, nil, log.NewNOPFactory().NewLogger("test"), "proxy", options)
			if err != nil {
				t.Fatal(err)
			}
			client := outbound.(*Outbound)
			defer client.client.Close()
			for _, payload := range []string{N.NetworkTCP, N.NetworkUDP} {
				if got := client.DetourNetworks("carrier", payload); !reflect.DeepEqual(got, test.networks) {
					t.Fatalf("%s detours through %v, want %v", payload, got, test.networks)
				}
			}
		})
	}
}

type httpTestOutboundManager struct{ adapter.OutboundManager }
