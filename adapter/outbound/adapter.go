package outbound

import (
	"context"
	"slices"

	"github.com/sagernet/sing-box/option"
)

type Adapter struct {
	outboundType         string
	outboundTag          string
	network              []string
	dependencies         []string
	detourNetworks       []string
	detourPaths          map[string][]string
	detourFailureTracker func(context.Context)
}

func (a *Adapter) SetDetourFailureTracker(track func(context.Context)) {
	a.detourFailureTracker = track
}

func (a *Adapter) TrackDetourFailure(ctx context.Context) {
	if a.detourFailureTracker != nil {
		a.detourFailureTracker(ctx)
	}
}

func NewAdapter(outboundType string, outboundTag string, network []string, dependencies []string) Adapter {
	return Adapter{
		outboundType: outboundType,
		outboundTag:  outboundTag,
		network:      network,
		dependencies: dependencies,
	}
}

func NewAdapterWithDialerOptions(outboundType string, outboundTag string, network []string, dialOptions option.DialerOptions, detourNetworks ...string) Adapter {
	var dependencies []string
	if dialOptions.Detour.Tag != "" {
		dependencies = []string{dialOptions.Detour.Tag}
	}
	a := NewAdapter(outboundType, outboundTag, network, dependencies)
	a.detourNetworks = detourNetworks
	return a
}

func (a *Adapter) DetourNetworks(detour, _ string) []string {
	if networks, loaded := a.detourPaths[detour]; loaded {
		return networks
	}
	return a.detourNetworks
}

// WithDetours records the actual carrier of each transport leg. An empty tag
// identifies a leg using the outbound's primary dialer.
func (a Adapter) WithDetours(primary string, paths map[string][]string) Adapter {
	resolved := make(map[string][]string)
	for tag, networks := range paths {
		if tag == "" {
			tag = primary
		}
		if tag == "" {
			continue
		}
		for _, network := range networks {
			if !slices.Contains(resolved[tag], network) {
				resolved[tag] = append(resolved[tag], network)
			}
		}
	}
	if a.detourPaths == nil {
		a.detourPaths = make(map[string][]string)
	}
	for tag, networks := range resolved {
		if !slices.Contains(a.dependencies, tag) {
			a.dependencies = append(a.dependencies, tag)
		}
		a.detourPaths[tag] = networks
	}
	return a
}

func (a *Adapter) Type() string {
	return a.outboundType
}

func (a *Adapter) Tag() string {
	return a.outboundTag
}

func (a *Adapter) Network() []string {
	return a.network
}

func (a *Adapter) Dependencies() []string {
	return a.dependencies
}
