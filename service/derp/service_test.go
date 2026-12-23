//go:build with_tailscale

package derp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/tailscale/derp/derphttp"
	"github.com/sagernet/tailscale/net/netmon"
	"github.com/sagernet/tailscale/types/key"

	"github.com/stretchr/testify/require"
)

func newDERPTestService(t *testing.T) (*Service, *adapter.Scope) {
	t.Helper()
	certificateServer := httptest.NewTLSServer(nil)
	certificate := certificateServer.TLS.Certificates[0]
	certificateServer.Close()
	keyDER, err := x509.MarshalPKCS8PrivateKey(certificate.PrivateKey)
	require.NoError(t, err)
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	ctx := context.Background()
	logger := log.NewNOPFactory().Logger()
	service, err := NewService(ctx, logger, "test", option.DERPServiceOptions{
		ConfigPath: filepath.Join(t.TempDir(), "derp.json"),
		MeshPSK:    strings.Repeat("a", 64),
		InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{TLS: &option.InboundTLSOptions{
			Enabled:     true,
			Certificate: []string{string(certificatePEM)},
			Key:         []string{string(keyPEM)},
		}},
	})
	require.NoError(t, err)
	d := service.(*Service)
	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() {
		require.NoError(t, scope.Close())
		// Also clean up when running this regression against the broken implementation.
		if d.server != nil {
			d.server.Close()
		}
	})
	require.NoError(t, d.Start(adapter.StartStateStart, scope))
	return d, scope
}

func closeDERPTestScope(t *testing.T, scope *adapter.Scope) {
	t.Helper()
	closed := make(chan error, 1)
	go func() { closed <- scope.Close() }()
	select {
	case err := <-closed:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("service cleanup did not stop its connections and workers")
	}
}

func TestDERPServiceCloseDisconnectsClient(t *testing.T) {
	d, scope := newDERPTestService(t)
	clientKey := key.NewNode()
	client, err := derphttp.NewClient(clientKey,
		"https://"+d.listener.TCPListener().Addr().String()+"/derp",
		func(string, ...any) {}, netmon.NewStatic())
	require.NoError(t, err)
	client.TLSConfig = &tls.Config{InsecureSkipVerify: true}
	t.Cleanup(func() { client.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	require.NoError(t, client.Connect(ctx))
	require.Eventually(t, func() bool {
		return d.server.IsClientConnectedForTest(clientKey.Public())
	}, time.Second, time.Millisecond)
	closeDERPTestScope(t, scope)
	require.False(t, d.server.IsClientConnectedForTest(clientKey.Public()), "DERP client survived service cleanup")
}

func TestDERPServiceCloseStopsMesh(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		name := "normal_close"
		if rollback {
			name = "startup_rollback"
		}
		t.Run(name, func(t *testing.T) {
			peer, _ := newDERPTestService(t)
			d, scope := newDERPTestService(t)
			peerAddress := peer.listener.TCPListener().Addr().(*net.TCPAddr)
			d.meshWith = []*option.DERPMeshOptions{{
				ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: uint16(peerAddress.Port)},
				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{
					Enabled: true, Insecure: true,
				}},
			}}
			if rollback {
				d.meshWith = append(d.meshWith, &option.DERPMeshOptions{
					ServerOptions: option.ServerOptions{Server: "127.0.0.1"},
					OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{
						Enabled: true, MinVersion: "invalid-version",
					}},
				})
			}
			err := d.Start(adapter.StartStatePostStart, scope)
			if rollback {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.Eventually(t, func() bool {
				return peer.server.IsClientConnectedForTest(d.server.PublicKey())
			}, 3*time.Second, time.Millisecond, "mesh did not establish its peer connection")
			closeDERPTestScope(t, scope)
			require.Eventually(t, func() bool {
				return !peer.server.IsClientConnectedForTest(d.server.PublicKey())
			}, time.Second, time.Millisecond, "mesh connection survived service cleanup")
		})
	}
}
