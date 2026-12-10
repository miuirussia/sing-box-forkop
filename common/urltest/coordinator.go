package urltest

import (
	"context"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	N "github.com/sagernet/sing/common/network"
)

const (
	coordinatorPruneInterval = time.Minute
	coordinatorRetention     = 30 * time.Minute
)

// Coordinator collapses concurrent probes of the same outbound and lets
// independent groups reuse recent HTTP results.
type Coordinator struct {
	access    sync.Mutex
	checks    map[coordinatorKey]*coordinatorCheck
	udpChecks map[udpCoordinatorKey]*coordinatorCheck
	lastPrune time.Time
}

// coordinatorKey identifies a question about an outbound. The timeout is part
// of it because groups probe the same node with different budgets, and a
// verdict produced under one budget does not answer for another.
type coordinatorKey struct {
	tag            string
	link           string
	expectedStatus string
	timeout        time.Duration
	outbound       any
}

type udpCoordinatorKey struct {
	tag      string
	timeout  time.Duration
	probe    UDPProbe
	outbound N.Dialer
}

type coordinatorCheck struct {
	done      chan struct{}
	at        time.Time
	delay     uint16
	err       error
	abandoned bool
}

func NewCoordinator() *Coordinator {
	return &Coordinator{
		checks:    make(map[coordinatorKey]*coordinatorCheck),
		udpChecks: make(map[udpCoordinatorKey]*coordinatorCheck),
		lastPrune: time.Now(),
	}
}

// Invalidate prevents new callers from joining or reusing measurements of an
// exit's previous detour. Existing callers still own their results and must
// discard them when their detour generation changes.
func (c *Coordinator) Invalidate(tags map[string]bool) {
	c.InvalidateNetworks(tags, tags)
}

// InvalidateNetworks preserves measurements and in-flight sharing on an
// unchanged payload probe path.
func (c *Coordinator) InvalidateNetworks(tcp, udp map[string]bool) {
	c.access.Lock()
	defer c.access.Unlock()
	for key := range c.checks {
		if tcp[key.tag] {
			delete(c.checks, key)
		}
	}
	for key := range c.udpChecks {
		if udp[key.tag] {
			delete(c.udpChecks, key)
		}
	}
}

// Check runs a URL test for tag with the given timeout, unless an identical
// test is already running or finished less than maxAge ago; pass maxAge 0 to
// force a fresh test. It returns the delay and the time the returned result was
// produced, so callers can store an accurate history record.
func (c *Coordinator) Check(ctx context.Context, link string, expectedStatus ExpectedStatus, tag string, detour N.Dialer, timeout time.Duration, maxAge time.Duration) (uint16, time.Time, error) {
	return c.checkHTTP(ctx, link, expectedStatus, tag, detour, timeout, maxAge, nil)
}

// ProbeOutbound resolves single-selection groups, stopping at a fallback whose
// actual exit depends on the destination. Its result belongs to that path,
// rather than to the primary it happens to advertise.
func ProbeOutbound(outbound adapter.Outbound) adapter.Outbound {
	for {
		group, ok := outbound.(adapter.OutboundGroup)
		if !ok || outbound.Type() == C.TypeFallback {
			return outbound
		}
		exit := group.Selected(N.NetworkTCP)
		if exit == nil {
			return outbound
		}
		outbound = exit
	}
}

// CheckOutbound shares identical questions about the same actual probe path.
// A provider replacement with the same tag has a different identity.
func (c *Coordinator) CheckOutbound(ctx context.Context, link string, expectedStatus ExpectedStatus, tag string, detour N.Dialer, timeout time.Duration, maxAge time.Duration) (uint16, time.Time, error) {
	identity := detour
	if outbound, ok := detour.(adapter.Outbound); ok {
		identity = ProbeOutbound(outbound)
	}
	return c.checkHTTP(ctx, link, expectedStatus, tag, detour, timeout, maxAge, identity)
}

func (c *Coordinator) checkHTTP(ctx context.Context, link string, expectedStatus ExpectedStatus, tag string, detour N.Dialer, timeout time.Duration, maxAge time.Duration, identity any) (uint16, time.Time, error) {
	retain := identity == nil || reflect.ValueOf(identity).Comparable()
	if !retain {
		identity = new(byte)
	}
	key := coordinatorKey{tag: tag, link: link, expectedStatus: expectedStatusKey(expectedStatus), timeout: timeout, outbound: identity}
	return coordinate(ctx, c, c.checks, key, timeout, maxAge, retain, func(testCtx context.Context) (uint16, error) {
		return urlTestWithTimeout(testCtx, link, detour, expectedStatus, timeout)
	})
}

// CheckUDP joins an identical UDP probe in flight. Completed results remain
// local to the group so that a failed UDP dial can invalidate its result.
func (c *Coordinator) CheckUDP(ctx context.Context, probe *UDPProbe, tag string, detour N.Dialer, timeout time.Duration) (uint16, time.Time, error) {
	if !reflect.ValueOf(detour).Comparable() {
		delay, err := probe.Check(ctx, detour, timeout)
		return delay, time.Now(), err
	}
	// Providers can replace an outbound while keeping its tag.
	key := udpCoordinatorKey{tag: tag, timeout: timeout, probe: *probe, outbound: detour}
	return coordinate(ctx, c, c.udpChecks, key, timeout, 0, false, func(testCtx context.Context) (uint16, error) {
		return probe.check(testCtx, detour)
	})
}

func coordinate[K comparable](ctx context.Context, c *Coordinator, checks map[K]*coordinatorCheck, key K, timeout time.Duration, maxAge time.Duration, retain bool, run func(context.Context) (uint16, error)) (uint16, time.Time, error) {
	if err := ctx.Err(); err != nil {
		return 0, time.Now(), err
	}
	c.access.Lock()
	for {
		existing, loaded := checks[key]
		if !loaded {
			break
		}
		select {
		case <-existing.done:
			if maxAge > 0 && !existing.abandoned && time.Since(existing.at) < maxAge {
				c.access.Unlock()
				return existing.delay, existing.at, existing.err
			}
		default:
			c.access.Unlock()
			select {
			case <-existing.done:
				if !existing.abandoned {
					return existing.delay, existing.at, existing.err
				}
			case <-ctx.Done():
				return 0, time.Now(), ctx.Err()
			}
			c.access.Lock()
			continue
		}
		break
	}
	check := &coordinatorCheck{done: make(chan struct{})}
	checks[key] = check
	c.pruneLocked()
	c.access.Unlock()

	attemptCtx, finish := dialer.ContextWithDetourFailure(ctx)
	testCtx, cancel := context.WithTimeout(attemptCtx, timeout)
	testDone := make(chan struct{})
	var (
		delay   uint16
		testErr error
	)
	go func() {
		delay, testErr = run(testCtx)
		close(testDone)
	}()
	select {
	case <-testDone:
		check.delay, check.err = delay, testErr
	case <-testCtx.Done():
		check.err = testCtx.Err()
	}
	cancel()
	check.at = time.Now()
	// A caller that walked away says nothing about the node.
	check.abandoned = ctx.Err() != nil
	finish(check.err)
	if !retain || check.abandoned {
		c.access.Lock()
		if checks[key] == check {
			delete(checks, key)
		}
		close(check.done)
		c.access.Unlock()
	} else {
		close(check.done)
	}
	return check.delay, check.at, check.err
}

func (c *Coordinator) pruneLocked() {
	now := time.Now()
	if now.Sub(c.lastPrune) < coordinatorPruneInterval {
		return
	}
	c.lastPrune = now
	for key, check := range c.checks {
		select {
		case <-check.done:
			if now.Sub(check.at) > coordinatorRetention {
				delete(c.checks, key)
			}
		default:
		}
	}
}

func expectedStatusKey(status ExpectedStatus) string {
	if len(status) == 0 {
		return ""
	}
	var builder strings.Builder
	for index, item := range status {
		if index > 0 {
			builder.WriteByte('/')
		}
		builder.WriteString(strconv.Itoa(int(item.Start)))
		builder.WriteByte('-')
		builder.WriteString(strconv.Itoa(int(item.End)))
	}
	return builder.String()
}
