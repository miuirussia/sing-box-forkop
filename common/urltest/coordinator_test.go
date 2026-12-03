package urltest

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type coordinatorTestDialer struct {
	access sync.Mutex
	dials  int
	block  chan struct{}
}

func (d *coordinatorTestDialer) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	d.access.Lock()
	d.dials++
	block := d.block
	d.access.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		buffer := make([]byte, 4096)
		_, _ = server.Read(buffer)
		_, _ = server.Write([]byte("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
	}()
	return client, nil
}

func (d *coordinatorTestDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("not used")
}

func (d *coordinatorTestDialer) dialCount() int {
	d.access.Lock()
	defer d.access.Unlock()
	return d.dials
}

func TestCoordinatorReusesFreshResults(t *testing.T) {
	coordinator := NewCoordinator()
	dialer := &coordinatorTestDialer{}
	link := "http://health.test/generate_204"
	if _, _, err := coordinator.Check(context.Background(), link, nil, "node", dialer, time.Second, 0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := coordinator.Check(context.Background(), link, nil, "node", dialer, time.Second, time.Minute); err != nil {
		t.Fatal(err)
	}
	if dialer.dialCount() != 1 {
		t.Fatalf("a fresh result was not reused: %d", dialer.dialCount())
	}
	if _, _, err := coordinator.Check(context.Background(), link, nil, "node", dialer, time.Second, 0); err != nil {
		t.Fatal(err)
	}
	if dialer.dialCount() != 2 {
		t.Fatalf("a forced check reused a cached result: %d", dialer.dialCount())
	}
	if _, _, err := coordinator.Check(context.Background(), link, nil, "other", dialer, time.Second, time.Minute); err != nil {
		t.Fatal(err)
	}
	if dialer.dialCount() != 3 {
		t.Fatalf("results are shared between different outbounds: %d", dialer.dialCount())
	}
}

func TestCoordinatorInvalidatesOnlyChangedExits(t *testing.T) {
	c := NewCoordinator()
	changed, independent := &coordinatorTestDialer{}, &coordinatorTestDialer{}
	check := func(tag string, dialer *coordinatorTestDialer) {
		t.Helper()
		if _, _, err := c.CheckOutbound(t.Context(), "http://health.test/", nil, tag, dialer, time.Second, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	check("changed", changed)
	check("independent", independent)
	c.Invalidate(map[string]bool{"changed": true})
	check("independent", independent)
	check("changed", changed)
	if changed.dialCount() != 2 || independent.dialCount() != 1 {
		t.Fatal("detour invalidation did not retain the independent exit's cached result")
	}
}

func TestCoordinatorUDPInvalidationKeepsHTTPMeasurement(t *testing.T) {
	c := NewCoordinator()
	dialer := &coordinatorTestDialer{}
	check := func() {
		t.Helper()
		if _, _, err := c.CheckOutbound(t.Context(), "http://health.test/", nil, "exit", dialer, time.Second, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	check()
	c.InvalidateNetworks(nil, map[string]bool{"exit": true})
	check()
	if dialer.dialCount() != 1 {
		t.Fatal("a UDP-only path change discarded the shared HTTP measurement")
	}
	c.InvalidateNetworks(map[string]bool{"exit": true}, nil)
	check()
	if dialer.dialCount() != 2 {
		t.Fatal("the changed HTTP path was not invalidated")
	}
}

func TestCoordinatorSharesNewGenerationBeforeOldProbeEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewCoordinator()
		oldRelease, newRelease := make(chan struct{}), make(chan struct{})
		dialer := &coordinatorTestDialer{block: oldRelease}
		check := func() {
			if _, _, err := c.CheckOutbound(t.Context(), "http://health.test/", nil, "exit", dialer, time.Minute, time.Minute); err != nil {
				t.Error(err)
			}
		}
		var old, fresh sync.WaitGroup
		old.Go(check)
		synctest.Wait()
		c.Invalidate(map[string]bool{"exit": true})
		dialer.access.Lock()
		dialer.block = newRelease
		dialer.access.Unlock()
		fresh.Go(check)
		fresh.Go(check)
		synctest.Wait()
		if dialer.dialCount() != 2 {
			t.Errorf("new generation made %d probes, want one old and one shared new probe", dialer.dialCount())
		}
		close(newRelease)
		fresh.Wait()
		close(oldRelease)
		old.Wait()
		check()
		if dialer.dialCount() != 2 {
			t.Fatal("old completion replaced the shared new-generation result")
		}
	})
}

func TestCoordinatorProbesReplacementWithSameTag(t *testing.T) {
	first := &coordinatorTestDialer{}
	replacement := &coordinatorTestDialer{}
	coordinator := NewCoordinator()
	const link = "http://health.test/generate_204"
	if _, _, err := coordinator.CheckOutbound(t.Context(), link, nil, "node", first, time.Second, 0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := coordinator.CheckOutbound(t.Context(), link, nil, "node", replacement, time.Second, time.Minute); err != nil {
		t.Fatal(err)
	}
	if count := replacement.dialCount(); count != 1 {
		t.Fatalf("replacement was dialed %d times, want 1", count)
	}
}

func TestCoordinatorCollapsesConcurrentChecks(t *testing.T) {
	coordinator := NewCoordinator()
	dialer := &coordinatorTestDialer{block: make(chan struct{})}
	link := "http://health.test/generate_204"
	var wait sync.WaitGroup
	check := func() {
		defer wait.Done()
		_, _, _ = coordinator.Check(context.Background(), link, nil, "node", dialer, time.Second, 0)
	}
	wait.Add(1)
	go check()
	deadline := time.Now().Add(time.Second)
	for dialer.dialCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	for index := 0; index < 3; index++ {
		wait.Add(1)
		go check()
	}
	time.Sleep(100 * time.Millisecond)
	close(dialer.block)
	wait.Wait()
	if dialer.dialCount() != 1 {
		t.Fatalf("concurrent checks were not collapsed: %d", dialer.dialCount())
	}
}

// Callers waiting on a check whose owner walked away share one new check.
func TestCoordinatorRestartsAnAbandonedCheckOnce(t *testing.T) {
	coordinator := NewCoordinator()
	dialer := &coordinatorTestDialer{block: make(chan struct{})}
	link := "http://health.test/generate_204"
	ownerContext, cancelOwner := context.WithCancel(context.Background())
	ownerDone := make(chan struct{})
	go func() {
		_, _, _ = coordinator.Check(ownerContext, link, nil, "node", dialer, time.Second, 0)
		close(ownerDone)
	}()
	deadline := time.Now().Add(time.Second)
	for dialer.dialCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	var wait sync.WaitGroup
	for index := 0; index < 3; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if _, _, err := coordinator.Check(context.Background(), link, nil, "node", dialer, time.Second, 0); err != nil {
				t.Error(err)
			}
		}()
	}
	time.Sleep(100 * time.Millisecond)
	cancelOwner()
	<-ownerDone
	time.Sleep(100 * time.Millisecond)
	close(dialer.block)
	wait.Wait()
	if dialer.dialCount() != 2 {
		t.Fatalf("callers of an abandoned check did not share one new check: %d dials", dialer.dialCount())
	}
}

type coordinatorSlowDialer struct {
	access sync.Mutex
	dials  int
	delay  time.Duration
	fail   bool
}

func (d *coordinatorSlowDialer) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	d.access.Lock()
	d.dials++
	delay := d.delay
	fail := d.fail
	d.access.Unlock()
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if fail {
		return nil, errors.New("unavailable")
	}
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		buffer := make([]byte, 4096)
		_, _ = server.Read(buffer)
		_, _ = server.Write([]byte("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
	}()
	return client, nil
}

func (d *coordinatorSlowDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("not used")
}

func (d *coordinatorSlowDialer) dialCount() int {
	d.access.Lock()
	defer d.access.Unlock()
	return d.dials
}

// Groups probe the same node with different budgets, so a result is only
// shared between callers that asked the same question.
func TestCoordinatorSharesResultsPerBudget(t *testing.T) {
	const link = "http://health.test/generate_204"

	check := func(coordinator *Coordinator, detour N.Dialer, budget time.Duration, maxAge time.Duration) error {
		_, _, err := coordinator.Check(context.Background(), link, nil, "node", detour, budget, maxAge)
		return err
	}

	quick := &coordinatorSlowDialer{}
	coordinator := NewCoordinator()
	if err := check(coordinator, quick, time.Second, 0); err != nil {
		t.Fatal(err)
	}
	if err := check(coordinator, quick, time.Second, time.Minute); err != nil {
		t.Fatal(err)
	}
	if quick.dialCount() != 1 {
		t.Fatalf("a recent result of the same check was not reused: %d", quick.dialCount())
	}
	if err := check(coordinator, quick, 20*time.Millisecond, time.Minute); err != nil {
		t.Fatal(err)
	}
	if quick.dialCount() != 2 {
		t.Fatalf("a different budget must run its own check: %d", quick.dialCount())
	}
	if err := check(coordinator, quick, time.Second, 0); err != nil {
		t.Fatal(err)
	}
	if quick.dialCount() != 3 {
		t.Fatalf("a forced check must not reuse a cached result: %d", quick.dialCount())
	}

	slow := &coordinatorSlowDialer{delay: 120 * time.Millisecond}
	coordinator = NewCoordinator()
	if err := check(coordinator, slow, 20*time.Millisecond, 0); err == nil {
		t.Fatal("a node slower than the budget must fail its check")
	}
	if err := check(coordinator, slow, 20*time.Millisecond, time.Minute); err == nil {
		t.Fatal("a node slower than the budget must fail its check")
	}
	if slow.dialCount() != 1 {
		t.Fatalf("a recent failure of the same check was not reused: %d", slow.dialCount())
	}
}
