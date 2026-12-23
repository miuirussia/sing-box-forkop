package warp

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

type peerUpdateTestEndpoint struct {
	adapter.Endpoint
	control      adapter.WARPEndpointControl
	destinations []M.Socksaddr
}

func (e *peerUpdateTestEndpoint) WARPControl() *adapter.WARPEndpointControl { return &e.control }

func (e *peerUpdateTestEndpoint) SetPeerEndpoint(ctx context.Context, destination M.Socksaddr) error {
	e.destinations = append(e.destinations, destination)
	return ctx.Err()
}

func TestWARPUpdatePreservesDeviceAndRejectsStaleState(t *testing.T) {
	inner := &peerUpdateTestEndpoint{}
	ready := make(chan struct{})
	close(ready)
	original := adapter.WARPEndpointState{Address: "engage.cloudflareclient.com", Port: 2408, Instance: "one"}
	inner.control.Current = original
	w := &Endpoint{ctx: context.Background(), endpoint: inner, await: ready}
	next := adapter.WARPEndpointState{Address: "188.114.97.5", Port: 4500}
	result, err := w.SetWARPEndpoint(context.Background(), next, original)
	if err != nil || result.Previous != original || result.Current.Instance != "one" || w.endpoint != inner {
		t.Fatalf("update: %+v %v", result, err)
	}
	if _, err = w.SetWARPEndpoint(context.Background(), next, original); !errors.Is(err, ErrEndpointChanged) {
		t.Fatalf("stale update: %v", err)
	}
	if _, err = w.SetWARPEndpoint(context.Background(), original, result.Current); err != nil {
		t.Fatalf("hostname rollback: %v", err)
	}
	if len(inner.destinations) != 2 || inner.destinations[1].Fqdn != original.Address {
		t.Fatalf("updates: %+v", inner.destinations)
	}
	for _, address := range []string{"0.0.0.0", "ff02::1", "bad\nendpoint=x", "host/name", ""} {
		if _, err = w.SetWARPEndpoint(context.Background(), adapter.WARPEndpointState{Address: address, Port: 2408}, original); !errors.Is(err, adapter.ErrWARPInvalidRequest) {
			t.Fatalf("address %q accepted: %v", address, err)
		}
	}
}

func TestWARPConcurrentUpdatesHaveOneWinner(t *testing.T) {
	inner := &peerUpdateTestEndpoint{}
	ready := make(chan struct{})
	close(ready)
	original := adapter.WARPEndpointState{Address: "162.159.192.1", Port: 2408, Instance: "one"}
	inner.control.Current = original
	w := &Endpoint{ctx: context.Background(), endpoint: inner, await: ready}
	var group sync.WaitGroup
	for range 20 {
		group.Go(func() {
			_, _ = w.SetWARPEndpoint(context.Background(), adapter.WARPEndpointState{Address: "188.114.97.5", Port: 4500}, original)
		})
	}
	group.Wait()
	if len(inner.destinations) != 1 {
		t.Fatalf("stale requests changed endpoint %d times", len(inner.destinations))
	}
}

func TestWARPTraceAndScanFilters(t *testing.T) {
	body := "ip=198.51.100.1\nloc=FI\ncolo=HEL\nwarp=on\n"
	result := parseTrace(body, 85)
	if !result.OK || !accepts(result, adapter.WARPScanOptions{Countries: []string{"FI"}, MaxRTT: 100}) {
		t.Fatalf("trace: %+v", result)
	}
	for _, bad := range []string{"ip=198.51.100.1\nwarp=off", "ip=bad\nloc=FI\ncolo=HEL\nwarp=on", "ip=198.51.100.1\nloc=fin\ncolo=HEL\nwarp=on"} {
		if parseTrace(bad, 0).OK {
			t.Fatalf("bad trace accepted: %q", bad)
		}
	}
	for _, options := range []adapter.WARPScanOptions{{Candidates: 0}, {Candidates: 129}, {Candidates: 1, MaxRTT: -1}, {Candidates: 1, Countries: []string{"FIN"}}, {Candidates: 1, ExcludeColos: []string{"FI"}}} {
		if ValidateScanOptions(options) == nil {
			t.Fatalf("bad scan options accepted: %+v", options)
		}
	}
	original := adapter.WARPEndpointState{Address: "188.114.97.5", Port: 4500}
	seen := map[adapter.WARPEndpointState]bool{original: true}
	for _, candidate := range scanCandidates(128, original) {
		if seen[candidate] {
			t.Fatalf("repeated candidate: %+v", candidate)
		}
		seen[candidate] = true
	}
}

func TestWARPUpdateCancellationWhileQueued(t *testing.T) {
	inner := &peerUpdateTestEndpoint{}
	ready := make(chan struct{})
	close(ready)
	w := &Endpoint{ctx: context.Background(), endpoint: inner, await: ready}
	inner.control.Access.Lock()
	defer inner.control.Access.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := w.SetWARPEndpoint(ctx, adapter.WARPEndpointState{Address: "188.114.97.5", Port: 4500}, adapter.WARPEndpointState{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("queued cancelled request: %v", err)
	}
}

type blockingCheckEndpoint struct {
	peerUpdateTestEndpoint
	entered chan struct{}
	release chan struct{}
}

func (e *blockingCheckEndpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	close(e.entered)
	select {
	case <-e.release:
	case <-ctx.Done():
	}
	return nil, net.ErrClosed
}
func TestWARPCheckSerializesSharedAliasUpdates(t *testing.T) {
	inner := &blockingCheckEndpoint{entered: make(chan struct{}), release: make(chan struct{})}
	ready := make(chan struct{})
	close(ready)
	original := adapter.WARPEndpointState{Address: "162.159.192.1", Port: 2408, Instance: "one"}
	inner.control.Current = original
	a := &Endpoint{ctx: context.Background(), endpoint: inner, await: ready}
	b := &Endpoint{ctx: context.Background(), endpoint: inner, await: ready}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	checked := make(chan adapter.WARPCheckResult, 1)
	go func() { result, _ := a.CheckWARP(ctx); checked <- result }()
	<-inner.entered
	updateCtx, stopUpdate := context.WithCancel(ctx)
	defer stopUpdate()
	updateDone := make(chan error, 1)
	go func() {
		_, err := b.SetWARPEndpoint(updateCtx, adapter.WARPEndpointState{Address: "188.114.97.5", Port: 4500}, original)
		updateDone <- err
	}()
	select {
	case err := <-updateDone:
		t.Fatalf("alias update overtook the active check: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	stopUpdate()
	if err := <-updateDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled alias update: %v", err)
	}
	close(inner.release)
	result := <-checked
	content, _ := json.Marshal(result)
	var response struct {
		Current *adapter.WARPEndpointState `json:"current"`
	}
	json.Unmarshal(content, &response)
	if response.Current == nil || *response.Current != original {
		t.Fatalf("check lost verified token: %s", content)
	}
	updated, err := b.SetWARPEndpoint(ctx, adapter.WARPEndpointState{Address: "188.114.97.5", Port: 4500}, original)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.SetWARPEndpoint(ctx, original, original); !errors.Is(err, ErrEndpointChanged) {
		t.Fatalf("stale token: %v", err)
	}
	// Failed probes must also identify the peer they attempted.
	inner.entered = make(chan struct{})
	next, err := a.CheckWARP(ctx)
	if err != nil {
		t.Fatal(err)
	}
	content, _ = json.Marshal(next)
	json.Unmarshal(content, &response)
	if response.Current == nil || *response.Current != updated.Current {
		t.Fatalf("follow-up token: %s", content)
	}
}
