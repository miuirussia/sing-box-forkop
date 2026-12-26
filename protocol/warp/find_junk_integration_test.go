//go:build integration && linux && with_wireguard && with_gvisor

package warp

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/cloudflare"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type junkTestNetworkManager struct {
	adapter.NetworkManager
	finder control.InterfaceFinder
}

func (m *junkTestNetworkManager) InterfaceFinder() control.InterfaceFinder    { return m.finder }
func (*junkTestNetworkManager) InterfaceMonitor() tun.DefaultInterfaceMonitor { return nil }
func (*junkTestNetworkManager) DefaultOptions() adapter.NetworkOptions {
	return adapter.NetworkOptions{}
}
func (*junkTestNetworkManager) AutoDetectInterface() bool                { return false }
func (*junkTestNetworkManager) AutoRedirectOutputMark() uint32           { return 0 }
func (*junkTestNetworkManager) AutoRedirectOutputMarkFunc() control.Func { return nil }

func TestJunkScannerRetriesLostHandshakeWithinDialBudget(t *testing.T) {
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	packets := make(chan time.Time, 16)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var packet [2048]byte
		for {
			n, _, err := listener.ReadFrom(packet[:])
			if err != nil {
				return
			}
			if n == 148 && binary.LittleEndian.Uint32(packet[:4]) == 1 {
				select {
				case packets <- time.Now():
				default:
				}
			}
		}
	}()
	t.Cleanup(func() { listener.Close(); <-done })
	client, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	server, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	profile := &Config{PrivateKey: client.String(), Peers: []cloudflare.Peer{{PublicKey: server.PublicKey().String()}}}
	profile.Interface.Addresses.V4 = "172.16.0.2"
	profile.Interface.Addresses.V6 = "fd77::2"
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), &junkTestNetworkManager{finder: control.NewDefaultInterfaceFinder()})
	endpoint := &Endpoint{logger: log.NewNOPFactory().NewLogger("warp"), junkConfigs: []*Config{profile}}
	// An intentionally long user timer must remain unchanged, while scanner
	// retries still fit within three seconds even when every reply is lost.
	timing := &option.Range[uint32]{From: 20, To: 20}
	attempt := adapter.WARPJunkAttempt{Total: 1, Incomplete: true, Parameters: option.OneSidedAmnezia{JC: 10, JMin: 10, JMax: 50, RekeyTimeout: timing}}
	address := M.SocksaddrFromNet(listener.LocalAddr())
	err = endpoint.probeJunk(ctx, []adapter.WARPEndpointState{{Address: address.AddrString(), Port: address.Port}}, &attempt, func(adapter.WARPJunkAttempt) {})
	if err != nil {
		t.Fatal(err)
	}
	if len(packets) < 2 {
		t.Fatalf("only %d handshakes sent before timeout; the first lost packet was never retried", len(packets))
	}
	first, second := <-packets, <-packets
	if retry := second.Sub(first); retry < time.Second || retry >= junkDialTimeout {
		t.Fatalf("handshake retry fell outside the dial budget: %s", retry)
	}
	if attempt.Parameters.RekeyTimeout != timing || timing.From != 20 || timing.To != 20 {
		t.Fatal("scanner retry policy changed the user's tunnel parameters")
	}
	if attempt.Incomplete || attempt.Scanned != 1 || attempt.Working != 0 || attempt.LastError != "WARP connectivity check timed out" {
		t.Fatalf("silent endpoint was not reported as a completed failed check: %+v", attempt)
	}
}
