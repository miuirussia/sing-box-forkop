package adapter

import (
	"context"
	"net/netip"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// Note: for proxy protocols, outbound creates early connections by default.

type Outbound interface {
	Type() string
	Tag() string
	Network() []string
	Dependencies() []string
	N.Dialer
}

type ParameterizedOutbound interface {
	Outbound
	DeriveOutbound(parameters json.RawMessage) (Outbound, error)
}

type OutboundWithPreferredRoutes interface {
	Outbound
	PreferredDomain(metadata *InboundContext, domain string) bool
	PreferredAddress(metadata *InboundContext, address netip.Addr) bool
}

type OutboundWithMultiplex interface {
	Outbound
	MultiplexEnabled() bool
}

type IPOnlyOutbound interface {
	Outbound
	IPOnly(metadata *InboundContext) bool
}

type FlowOutbound interface {
	Outbound
	tun.Port
	PreMatchFlow(network string, destination netip.Addr) PreMatchAction
}

type OutboundRegistry interface {
	option.OutboundOptionsRegistry
	CreateOutbound(ctx context.Context, router Router, logger log.ContextLogger, tag string, outboundType string, options any) (Outbound, error)
	UnsafeCreateOutbound(ctx context.Context, router Router, logger log.ContextLogger, tag string, outboundType string, options any) (Outbound, error)
}

type OutboundManager interface {
	Lifecycle
	Outbounds() []Outbound
	Outbound(tag string) (Outbound, bool)
	Default() Outbound
	Remove(tag string) error
	Create(ctx context.Context, router Router, logger log.ContextLogger, tag string, outboundType string, options any) error
}

type OutboundReferenceBinder interface {
	BindReference(reference option.OutboundReference, tag *string) error
}

func BindOutboundReference(ctx context.Context, reference option.OutboundReference, tag *string) error {
	if len(reference.Parameters) == 0 {
		if tag != nil {
			*tag = reference.Tag
		}
		return nil
	}
	manager := service.FromContext[OutboundManager](ctx)
	if manager == nil {
		return E.New("missing outbound manager")
	}
	binder, supported := manager.(OutboundReferenceBinder)
	if !supported {
		return E.New("outbound manager does not support reference parameters")
	}
	return binder.BindReference(reference, tag)
}

type IdleConnectionKeeper interface {
	SetKeepIdleConnections(keep bool)
	CloseIdleConnections()
}

type Referrer interface {
	References() (outbounds []string, dnsServers []string)
}

// DetourFailureReporter captures a member's health before a dependent outbound
// connects. The handler invalidates that observation if the dependent fails.
type DetourFailureReporter interface {
	DetourFailureHandler(member Outbound, network string) func(error)
}

// DetourNetwork reports the outer networks used to reach a dependency for a
// payload network. A nil result means either TCP or UDP may be used; a non-nil
// empty result means the dependency is inactive. Network describes payloads only.
type DetourNetwork interface {
	DetourNetworks(detour, network string) []string
}
