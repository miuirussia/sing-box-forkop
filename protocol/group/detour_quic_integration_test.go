//go:build integration && with_quic

package group

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	outboundAdapter "github.com/sagernet/sing-box/adapter/outbound"
	boxTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	hysteriaOutbound "github.com/sagernet/sing-box/protocol/hysteria"
	hysteria2Outbound "github.com/sagernet/sing-box/protocol/hysteria2"
	"github.com/sagernet/sing-box/route"
	"github.com/sagernet/sing-quic/hysteria"
	"github.com/sagernet/sing-quic/hysteria2"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type detourQUICResponseHandler struct {
	mode                    string
	ready, response, served chan struct{}
}

type detourQUICCarrier struct{ *fallbackHealthTestOutbound }

func (o *detourQUICCarrier) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if network == N.NetworkUDP {
		return (&net.Dialer{}).DialContext(ctx, network, destination.String())
	}
	return o.fallbackHealthTestOutbound.DialContext(ctx, network, destination)
}

func (h *detourQUICResponseHandler) NewConnectionEx(_ context.Context, conn net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	defer conn.Close()
	defer close(h.served)
	close(h.ready)
	<-h.response
	switch h.mode {
	case "refused":
		_ = N.ReportHandshakeFailure(conn, errors.New("destination refused"))
	case "eof":
		// Closing without a response is a failed handshake.
	case "accepted_empty":
		_ = N.ReportConnHandshakeSuccess(conn, nil)
	default:
		_, _ = conn.Write([]byte("ok"))
	}
}

func (*detourQUICResponseHandler) NewPacketConnectionEx(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

func TestDetourFailureDuringQUICResponse(t *testing.T) {
	for _, protocol := range []string{"hysteria", "hysteria2"} {
		t.Run(protocol, func(t *testing.T) {
			for _, mode := range []string{"refused", "eof", "accepted_empty", "later_disconnect", "caller_canceled", "client_closed"} {
				t.Run(mode, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
					defer cancel()
					logger := log.NewNOPFactory().NewLogger("test")
					certServer := httptest.NewTLSServer(nil)
					certificate := certServer.TLS.Certificates[0]
					certServer.Close()
					key, err := x509.MarshalPKCS8PrivateKey(certificate.PrivateKey)
					if err != nil {
						t.Fatal(err)
					}
					tlsConfig, err := boxTLS.NewServer(ctx, logger, option.InboundTLSOptions{
						Enabled:     true,
						Certificate: []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]}))},
						Key:         []string{string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))},
					})
					if err != nil {
						t.Fatal(err)
					}
					if err = tlsConfig.Start(); err != nil {
						t.Fatal(err)
					}
					defer tlsConfig.Close()
					listener, err := net.ListenPacket("udp", "127.0.0.1:0")
					if err != nil {
						t.Fatal(err)
					}
					defer listener.Close()
					handler := &detourQUICResponseHandler{mode: mode, ready: make(chan struct{}), response: make(chan struct{}), served: make(chan struct{})}
					if protocol == "hysteria" {
						server, serverErr := hysteria.NewService[int](hysteria.ServiceOptions{Context: ctx, Logger: logger, TLSConfig: tlsConfig, Handler: handler, SendBPS: 10000000, ReceiveBPS: 10000000})
						if serverErr != nil {
							t.Fatal(serverErr)
						}
						server.UpdateUsers([]int{0}, []string{"test"})
						if err = server.Start(listener); err != nil {
							t.Fatal(err)
						}
						defer server.Close()
					} else {
						server, serverErr := hysteria2.NewService[int](hysteria2.ServiceOptions{Context: ctx, Logger: logger, TLSConfig: tlsConfig, Handler: handler})
						if serverErr != nil {
							t.Fatal(serverErr)
						}
						server.UpdateUsers([]int{0}, []string{"test"})
						if err = server.Start(listener); err != nil {
							t.Fatal(err)
						}
						defer server.Close()
					}
					first := &detourQUICCarrier{newFallbackHealthTestOutbound("first", true)}
					second := newFallbackHealthTestOutbound("second", true)
					group := newDialTestURLTest(t, first, second)
					manager := group.outbound.(*testOutboundManager)
					manager.outbounds[group.Tag()] = group
					ctx = service.ContextWith[adapter.OutboundManager](ctx, manager)
					registry := outboundAdapter.NewRegistry()
					hysteriaOutbound.RegisterOutbound(registry)
					hysteria2Outbound.RegisterOutbound(registry)
					serverOptions := option.ServerOptions{Server: "127.0.0.1", ServerPort: M.SocksaddrFromNet(listener.LocalAddr()).Port}
					dialOptions := option.DialerOptions{Detour: option.OutboundReference{Tag: group.Tag()}}
					tlsOptions := option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{Enabled: true, Insecure: true}}
					var options any
					if protocol == "hysteria" {
						options = &option.HysteriaOutboundOptions{DialerOptions: dialOptions, ServerOptions: serverOptions, AuthString: "test", UpMbps: 10, DownMbps: 10, OutboundTLSOptionsContainer: tlsOptions}
					} else {
						options = &option.Hysteria2OutboundOptions{DialerOptions: dialOptions, ServerOptions: serverOptions, Password: "test", OutboundTLSOptionsContainer: tlsOptions, DisableChromeParrot: true}
					}
					member, err := registry.CreateOutbound(ctx, nil, logger, "exit", protocol, options)
					if err != nil {
						t.Fatal(err)
					}
					defer member.(adapter.InterfaceUpdateListener).InterfaceUpdated(context.Background())
					client, inbound := net.Pipe()
					defer client.Close()
					defer inbound.Close()
					_ = client.SetDeadline(time.Now().Add(5 * time.Second))
					done := make(chan error, 1)
					route.NewConnectionManager(ctx, logger).NewConnection(ctx, member, inbound, adapter.InboundContext{Destination: M.ParseSocksaddr("destination.test:443")}, func(err error) { done <- err })
					select {
					case <-handler.ready:
					case err = <-done:
						t.Fatalf("QUIC connection failed before request: %v", err)
					case <-ctx.Done():
						t.Fatal("QUIC request did not reach server")
					}
					if mode == "caller_canceled" {
						cancel()
					}
					if mode == "caller_canceled" || mode == "client_closed" {
						client.Close()
					}
					close(handler.response)
					if mode == "later_disconnect" {
						var reply [2]byte
						if _, err = io.ReadFull(client, reply[:]); err != nil || string(reply[:]) != "ok" {
							t.Fatalf("read QUIC reply: %q, %v", reply, err)
						}
					}
					select {
					case <-done:
					case <-time.After(5 * time.Second):
						t.Fatal("QUIC connection did not close")
					}
					<-handler.served
					failed := mode == "refused" || mode == "eof"
					want := adapter.Outbound(first)
					if failed {
						want = second
					}
					if group.Selected(N.NetworkTCP) != want || (group.group.history.LoadURLTestHistory(first.Tag()) == nil) != failed {
						t.Fatalf("unexpected %s carrier health after %s", protocol, mode)
					}
				})
			}
		})
	}
}
