package fallback

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type lateTransportManager struct {
	adapter.DNSTransportManager
	servers map[string]adapter.DNSTransport
}

func (m *lateTransportManager) Transport(tag string) (adapter.DNSTransport, bool) {
	server, ok := m.servers[tag]
	return server, ok
}

type fixedTransport struct{ dns.TransportAdapter }

func (t *fixedTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	return new(mDNS.Msg).SetReply(message), nil
}

func (t *fixedTransport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(*mDNS.Msg, error)) {
	callback(t.Exchange(ctx, message))
}

func (t *fixedTransport) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (t *fixedTransport) Reset()                                         {}

func TestFallbackResolvesServersAtInitialization(t *testing.T) {
	for _, strategy := range []string{"sequential", "parallel"} {
		t.Run(strategy, func(t *testing.T) {
			manager := &lateTransportManager{servers: make(map[string]adapter.DNSTransport)}
			ctx := service.ContextWith[adapter.DNSTransportManager](context.Background(), manager)
			logger := log.NewNOPFactory().NewLogger("test")
			transport, err := NewTransport(ctx, logger, "fallback", option.FallbackDNSServerOptions{Servers: []string{"late"}, Strategy: strategy})
			require.NoError(t, err)
			manager.servers["late"] = &fixedTransport{dns.NewTransportAdapter("test", "late", nil)}
			scope := adapter.NewScope(ctx, logger)
			defer scope.Close()
			require.NoError(t, transport.Start(adapter.StartStateInitialize, scope))
			query := new(mDNS.Msg).SetQuestion("example.test.", mDNS.TypeA)
			response, err := transport.Exchange(ctx, query)
			require.NoError(t, err)
			require.Equal(t, query.Id, response.Id)
			require.True(t, response.Response)
		})
	}
}
