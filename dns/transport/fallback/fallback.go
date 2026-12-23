package fallback

import (
	"context"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
)

func RegisterTransport(registry *dns.TransportRegistry) {
	dns.RegisterTransport[option.FallbackDNSServerOptions](registry, C.DNSTypeFallback, NewTransport)
}

var _ adapter.DNSTransport = (*Transport)(nil)

type Transport struct {
	dns.TransportAdapter
	manager      adapter.DNSTransportManager
	logger       logger.ContextLogger
	tags         []string
	strategyName string
	timeout      time.Duration
	strategy     ExchangeStrategy
}

func NewTransport(ctx context.Context, logger log.ContextLogger, tag string, options option.FallbackDNSServerOptions) (adapter.DNSTransport, error) {
	if len(options.Servers) == 0 {
		return nil, E.New("missing servers")
	}
	_, err := CreateStrategy(options.Strategy, nil, logger, options.Timeout.Build())
	if err != nil {
		return nil, err
	}
	return &Transport{
		TransportAdapter: dns.NewTransportAdapter(C.DNSTypeFallback, tag, options.Servers),
		manager:          service.FromContext[adapter.DNSTransportManager](ctx),
		logger:           logger,
		tags:             options.Servers,
		strategyName:     options.Strategy,
		timeout:          options.Timeout.Build(),
	}, nil
}

func (t *Transport) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	servers := make([]adapter.DNSTransport, len(t.tags))
	for i, tag := range t.tags {
		server, loaded := t.manager.Transport(tag)
		if !loaded {
			return E.New("server ", tag, " not found")
		}
		servers[i] = server
	}
	var err error
	t.strategy, err = CreateStrategy(t.strategyName, servers, t.logger, t.timeout)
	return err
}

func (t *Transport) Reset() {
}

func (t *Transport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	return t.strategy(ctx, message)
}

func (t *Transport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
	callback(t.Exchange(ctx, message))
}
