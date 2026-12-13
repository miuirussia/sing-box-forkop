package desync

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func (h *Outbound) Dependencies() []string {
	dependencies := h.Adapter.Dependencies()
	if h.options.Fallback == "" || slices.Contains(dependencies, h.options.Fallback) {
		return dependencies
	}
	return append(slices.Clone(dependencies), h.options.Fallback)
}

func (h *Outbound) fallbackOutbound() (adapter.Outbound, error) {
	manager := service.FromContext[adapter.OutboundManager](h.ctx)
	if manager == nil {
		return nil, fmt.Errorf("desync: fallback requires an outbound manager")
	}
	fallback, loaded := manager.Outbound(h.options.Fallback)
	if !loaded {
		return nil, fmt.Errorf("desync: fallback outbound %q not found", h.options.Fallback)
	}
	return fallback, nil
}

func (h *Outbound) fallbackAdaptive(network string) *Adaptive {
	if h.options.Fallback == "" {
		return nil
	}
	if network == N.NetworkUDP {
		return h.udpAdaptive
	}
	return h.adaptive
}

func fallbackDialError(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed) || errors.Is(err, errors.ErrUnsupported) {
		return false
	}
	deadline, ok := ctx.Deadline()
	return !ok || time.Now().Before(deadline)
}

// Route-resolved addresses are tried serially by the caller. Keep the remaining
// primary attempts available before switching the logical hostname to fallback.
func hasRemainingResolvedAddresses(destination M.Socksaddr, metadata *adapter.InboundContext) bool {
	if !destination.IsIP() || !metadata.Destination.IsDomain() || metadata.Destination.Port != destination.Port {
		return false
	}
	addresses := metadata.DestinationAddresses
	index := slices.Index(addresses, destination.Addr)
	if index < 0 {
		return false
	}
	// Repeated answers do not add another primary path. Only an address
	// first seen after the current address should defer fallback.
	for _, address := range addresses[index+1:] {
		if !slices.Contains(addresses[:index+1], address) {
			return true
		}
	}
	return false
}

func (a *Adaptive) usesFallback(identity M.Socksaddr, generation uint64) bool {
	key := destinationKeys(identity, generation)[0]
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pruneLocked(time.Now())
	entry := a.entries[key]
	return !a.closed && entry != nil && entry.Fallback
}

func (a *Adaptive) markFallback(identity M.Socksaddr, generation uint64) {
	a.markFallbackKey(destinationKeys(identity, generation)[0])
}

func (a *Adaptive) markFallbackKey(key string) {
	a.markFallbackKeyForProbe(key, true)
}

func (a *Adaptive) markFallbackKeyForProbe(key string, probe bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed || (!probe && a.active[key] > 0) {
		return
	}
	entry := a.entries[key]
	if entry == nil {
		entry = &Entry{Strategies: map[string]Score{}}
		a.entries[key] = entry
	}
	entry.Fallback = true
	entry.Updated = time.Now()
	a.pruneLocked(entry.Updated)
	a.scheduleFlushLocked()
}
