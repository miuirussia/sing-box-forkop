package dialer

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
)

type detourFailureKey struct{}
type detourConnectionKey struct{}

type detourFailure struct {
	access     sync.Mutex
	done       atomic.Bool
	handlers   []func(error)
	collectors []func() []func(error)
}

// ContextWithDetourFailure tracks detours until the complete outbound attempt,
// including its handshake, succeeds or fails. Nested operations share the attempt.
func ContextWithDetourFailure(ctx context.Context) (context.Context, func(error)) {
	if ctx.Value(detourFailureKey{}) != nil {
		return ctx, func(error) {}
	}
	failure := new(detourFailure)
	return context.WithValue(ctx, detourFailureKey{}, failure), func(err error) {
		failure.finish(ctx, err)
	}
}

// ReportDetourFailure reports a deferred outbound handshake failure.
func ReportDetourFailure(ctx context.Context, err error) {
	if failure, _ := ctx.Value(detourFailureKey{}).(*detourFailure); failure != nil {
		failure.finish(ctx, err)
	}
}

func (f *detourFailure) finish(ctx context.Context, err error) {
	f.access.Lock()
	if f.done.Load() {
		f.access.Unlock()
		return
	}
	f.done.Store(true)
	handlers := f.handlers
	collectors := f.collectors
	f.handlers = nil
	f.collectors = nil
	f.access.Unlock()
	for _, collect := range collectors {
		handlers = append(handlers, collect()...)
	}
	if err != nil && ctx.Err() == nil {
		for _, handler := range handlers {
			handler(err)
		}
	}
}

func contextWithDetourConnection(ctx context.Context, d *DetourDialer, network string) (context.Context, *detourConnection) {
	if ctx.Value(detourFailureKey{}) == nil && d.owner == nil {
		return ctx, nil
	}
	connection := &detourConnection{dialer: d, network: network}
	if d.owner != nil {
		d.owner.access.Lock()
		d.owner.connections[connection] = struct{}{}
		d.owner.access.Unlock()
	}
	return context.WithValue(ctx, detourConnectionKey{}, connection), connection
}

// TrackDetourMember records concrete members actually dialed by a detour.
// Groups call it after choosing a member, so destination-dependent fallbacks
// do not blame their advertised primary when they used a backup.
func TrackDetourMember(ctx context.Context, member adapter.Outbound, network string) {
	TrackOutboundDetours(ctx, member)
	failure, _ := ctx.Value(detourFailureKey{}).(*detourFailure)
	connection, _ := ctx.Value(detourConnectionKey{}).(*detourConnection)
	if connection == nil {
		return
	}
	if _, isGroup := member.(adapter.OutboundGroup); isGroup {
		return
	}
	if connection.dialer.owner != nil {
		connection.observe(member)
	}
	if failure == nil {
		return
	}
	handlers := detourFailureHandlers(connection.dialer.outboundManager, member, network)
	failure.access.Lock()
	if !failure.done.Load() {
		failure.handlers = append(failure.handlers, handlers...)
	}
	failure.access.Unlock()
}

func detourFailureHandlers(manager adapter.OutboundManager, member adapter.Outbound, network string) []func(error) {
	var handlers []func(error)
	for _, outbound := range manager.Outbounds() {
		if reporter, ok := outbound.(adapter.DetourFailureReporter); ok {
			if handler := reporter.DetourFailureHandler(member, network); handler != nil {
				handlers = append(handlers, handler)
			}
		}
	}
	return handlers
}
