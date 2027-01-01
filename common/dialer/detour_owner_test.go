package dialer

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type detourOwnerTestManager struct {
	adapter.OutboundManager
	carrier  adapter.Outbound
	reporter *detourOwnerTestReporter
}

func (m *detourOwnerTestManager) Outbound(string) (adapter.Outbound, bool) {
	return m.carrier, true
}

func (m *detourOwnerTestManager) Outbounds() []adapter.Outbound {
	return []adapter.Outbound{m.carrier, m.reporter}
}

type detourOwnerTestOutbound struct {
	adapter.Outbound
	track func(context.Context)
}

func (o *detourOwnerTestOutbound) SetDetourFailureTracker(track func(context.Context)) {
	o.track = track
}

func (o *detourOwnerTestOutbound) TrackDetourFailure(ctx context.Context) {
	if o.track != nil {
		o.track(ctx)
	}
}

func (*detourOwnerTestOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	client, server := net.Pipe()
	_ = server.Close()
	return client, nil
}

type detourOwnerTestReporter struct {
	adapter.Outbound
	snapshots int
	failures  int
}

func (r *detourOwnerTestReporter) DetourFailureHandler(adapter.Outbound, string) func(error) {
	r.snapshots++
	return func(error) { r.failures++ }
}

func TestDetourOwnerSnapshotsDistinctPaths(t *testing.T) {
	for _, background := range []bool{false, true} {
		name := "existing_sockets"
		if background {
			name = "new_background_sockets"
		}
		t.Run(name, func(t *testing.T) {
			reporter := new(detourOwnerTestReporter)
			manager := &detourOwnerTestManager{carrier: new(detourOwnerTestOutbound), reporter: reporter}
			ctx := service.ContextWith[adapter.OutboundManager](t.Context(), manager)
			ctx, bind := ContextWithOutboundDetours(ctx)
			outbound := new(detourOwnerTestOutbound)
			bind(outbound)
			d, err := New(ctx, option.DialerOptions{Detour: option.OutboundReference{Tag: "carrier"}}, false)
			if err != nil {
				t.Fatal(err)
			}
			open := func(network string) {
				conn, dialErr := d.DialContext(ctx, network, M.Socksaddr{})
				if dialErr != nil {
					t.Fatal(dialErr)
				}
				t.Cleanup(func() { _ = conn.Close() })
			}
			var attempt context.Context
			var finish func(error)
			if background {
				attempt, finish = ContextWithDetourFailure(ctx)
				TrackOutboundDetours(attempt, outbound)
			}
			for range 256 {
				open(N.NetworkTCP)
			}
			if !background {
				attempt, finish = ContextWithDetourFailure(ctx)
				TrackOutboundDetours(attempt, outbound)
			}
			finish(errors.New("pooled stream failed"))
			if reporter.snapshots != 1 || reporter.failures != 1 {
				t.Fatalf("same carrier needs one health snapshot and failure, got %d and %d", reporter.snapshots, reporter.failures)
			}

			// Each new attempt gets a fresh observation, while distinct carrier
			// networks stay ambiguous even when all sockets use the same member.
			attempt, finish = ContextWithDetourFailure(ctx)
			TrackOutboundDetours(attempt, outbound)
			open(N.NetworkUDP)
			finish(errors.New("ambiguous pooled stream failed"))
			if reporter.snapshots != 3 || reporter.failures != 1 {
				t.Fatalf("distinct networks must keep separate observations and skip attribution, got %d and %d", reporter.snapshots, reporter.failures)
			}
		})
	}
}
