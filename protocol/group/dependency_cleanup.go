package group

import (
	"context"
	"slices"
	"sync/atomic"

	N "github.com/sagernet/sing/common/network"
)

// A cleanup owns only the source path it retired, independently for TCP/UDP.
// Atomic epochs can be checked under a dependent group's lock without taking
// the source lock (which dependency traversal can also need).
type detourCleanupEpoch struct {
	tcp, udp atomic.Uint64
	closed   atomic.Bool
}

type detourCleanupStamp struct {
	epoch    *detourCleanupEpoch
	tcp, udp uint64
}

type detourCleanup func(valid func(string) bool)

func (e *detourCleanupEpoch) advance(tcp, udp bool) detourCleanupStamp {
	if tcp {
		e.tcp.Add(1)
	}
	if udp {
		e.udp.Add(1)
	}
	return e.snapshot()
}

func (e *detourCleanupEpoch) snapshot() detourCleanupStamp {
	return detourCleanupStamp{e, e.tcp.Load(), e.udp.Load()}
}

func (s detourCleanupStamp) current(network string) bool {
	if s.epoch.closed.Load() {
		return false
	}
	if network == N.NetworkUDP {
		return s.epoch.udp.Load() == s.udp
	}
	return s.epoch.tcp.Load() == s.tcp
}

func (s detourCleanupStamp) after(cleanup detourCleanup, ctx context.Context, networks ...string) func() {
	if cleanup == nil {
		return nil
	}
	return func() {
		cleanup(func(network string) bool {
			if len(networks) > 0 && !slices.Contains(networks, network) {
				return false
			}
			if ctx.Err() != nil {
				return false
			}
			return s.current(network)
		})
	}
}
