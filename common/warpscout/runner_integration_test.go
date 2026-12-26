//go:build integration

package warpscout

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestEngineThroughRelayCompletesOrCancelsSilentPeers(t *testing.T) {
	path := os.Getenv("WARPSCOUT_TEST_ENGINE")
	if path == "" {
		t.Skip("run release/forkop/test-warpscout.sh to build the native scanner")
	}
	for _, test := range []struct {
		name          string
		cancelOnStart bool
	}{
		{"complete", false}, {"cancel", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			relay, err := NewRelay(ctx, &relayTestDialer{}, []string{server.LocalAddr().String()})
			if err != nil {
				t.Fatal(err)
			}
			defer relay.Close()
			private, err := wgtypes.GeneratePrivateKey()
			if err != nil {
				t.Fatal(err)
			}
			peer, err := wgtypes.GeneratePrivateKey()
			if err != nil {
				t.Fatal(err)
			}
			parameters := Parameters{
				PrivateKey: private.String(), PeerPublicKey: peer.PublicKey().String(),
				TunnelIP: "172.16.0.2", Endpoints: relay.Addresses(), MaxCandidates: 1, MaxHits: 1,
				Concurrency: 24, PPS: 120, TimeoutMS: 1500, DeadlineMS: 25000,
				PingIP: "1.1.1.1", ProbeTrace: true, TraceIP: "104.16.132.229", TraceHost: "cp.cloudflare.com", RequireTrace: true,
				DurabilityPings: 3, DurabilityIntervalMS: 120,
			}
			var events []Event
			err = Run(ctx, path, parameters, func(event Event) {
				events = append(events, event)
				if test.cancelOnStart && event.Type == "start" {
					cancel()
				}
			})
			if test.cancelOnStart {
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("cancelled scan: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(events) < 2 {
				t.Fatalf("missing scan events: %+v", events)
			}
			first, last := events[0], events[len(events)-1]
			if first.Type != "start" || first.Total != 1 || last.Type != "done" || last.Scanned != 1 || last.Hits != 0 || last.Aborted {
				t.Fatalf("silent peer was not fully checked: %+v", events)
			}
		})
	}
}
