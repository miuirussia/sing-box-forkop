package provider

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	outboundAdapter "github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

type cancelledProbeOutbound struct {
	outboundAdapter.Adapter
	started chan struct{}
	calls   atomic.Int32
}

func (o *cancelledProbeOutbound) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	o.calls.Add(1)
	o.started <- struct{}{}
	<-ctx.Done()
	return nil, ctx.Err()
}

func (o *cancelledProbeOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("not used")
}

func healthcheckProvider(t *testing.T, count int) (*Adapter, []*cancelledProbeOutbound, chan struct{}) {
	t.Helper()
	factory := log.NewNOPFactory()
	p := NewAdapter(context.Background(), nil, nil, factory, factory.NewLogger("test"), "sub", "inline", option.ProviderHealthCheckOptions{})
	p.timeout = time.Hour
	started := make(chan struct{}, count)
	var nodes []*cancelledProbeOutbound
	for i := 0; i < count; i++ {
		node := &cancelledProbeOutbound{Adapter: outboundAdapter.NewAdapter("test", fmt.Sprint(i), []string{"tcp"}, nil), started: started}
		nodes = append(nodes, node)
		p.outbounds = append(p.outbounds, node)
	}
	require.NoError(t, p.Start())
	t.Cleanup(func() { p.Close() })
	return &p, nodes, started
}

func TestHealthCheckCancellationSkipsQueuedProbes(t *testing.T) {
	p, nodes, started := healthcheckProvider(t, 30)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan error, 1)
	go func() { _, err := p.HealthCheck(ctx); finished <- err }()
	for range 10 {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("probes did not start")
		}
	}
	cancel()
	select {
	case err := <-finished:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("request cancellation did not stop healthcheck")
	}
	var calls int32
	for _, node := range nodes {
		calls += node.calls.Load()
	}
	require.EqualValues(t, 10, calls)
}

func TestProviderCloseCancelsActiveHealthCheck(t *testing.T) {
	p, _, started := healthcheckProvider(t, 1)
	finished := make(chan error, 1)
	go func() { _, err := p.HealthCheck(context.Background()); finished <- err }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("probe did not start")
	}
	require.NoError(t, p.Close())
	select {
	case err := <-finished:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("provider close left a probe running")
	}
}

func TestProviderMayCloseImmediatelyAfterStart(t *testing.T) {
	for range 30 {
		factory := log.NewNOPFactory()
		p := NewAdapter(context.Background(), nil, nil, factory, factory.NewLogger("test"), "sub", "inline", option.ProviderHealthCheckOptions{Enabled: true})
		require.NoError(t, p.Start())
		require.NoError(t, p.Close())
	}
}

func TestNormalizeTagsSkipsExplicitSuffixes(t *testing.T) {
	opts := []option.Outbound{{Tag: "node"}, {Tag: "node #2"}, {Tag: "node"}, {Tag: "node #4"}, {Tag: "node"}}
	normalizeOutboundTags(opts, false, nil)
	var tags []string
	for _, opt := range opts {
		tags = append(tags, opt.Tag)
	}
	require.Equal(t, []string{"node", "node #2", "node #3", "node #4", "node #5"}, tags)
}

func BenchmarkNormalizeRepeatedTags(b *testing.B) {
	for _, size := range []int{1000, 2000, 4000} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			opts := make([]option.Outbound, size)
			b.ReportAllocs()
			for b.Loop() {
				for i := range opts {
					opts[i].Tag = "node"
				}
				normalizeOutboundTags(opts, false, nil)
			}
		})
	}
}

var _ adapter.Outbound = (*cancelledProbeOutbound)(nil)
