//go:build with_gvisor

package wireguard

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

func TestAmneziaFlagsReachDevice(t *testing.T) {
	direct, err := dialer.NewDefault(context.Background(), option.DialerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	endpoint, err := NewEndpoint(EndpointOptions{
		Context:    context.Background(),
		Logger:     log.NewNOPFactory().NewLogger("test"),
		Dialer:     direct,
		Address:    []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")},
		PrivateKey: base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32))),
		Peers: []PeerOptions{{
			PublicKey:  base64.StdEncoding.EncodeToString([]byte(strings.Repeat("y", 32))),
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
			RelayKey:   base64.StdEncoding.EncodeToString([]byte(strings.Repeat("z", 32))),
			RelayPath:  "010203FF0000",
		}},
		Amnezia: &AmneziaOptions{
			RandomTrailers: true,
			DisableCookies: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer endpoint.Close()
	if err := endpoint.Start(false); err != nil {
		t.Fatal(err)
	}
	state, err := endpoint.device.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(state, "random_trailers=1\n") || !strings.Contains(state, "disable_cookies=1\n") {
		t.Fatal("AmneziaWG 3.1 flags did not reach the device")
	}
	relayKey := hex.EncodeToString([]byte(strings.Repeat("z", 32)))
	if !strings.Contains(state, "relay_key="+relayKey+"\nrelay_path=010203ff0000\n") {
		t.Fatal("AmneziaWG relay parameters did not reach the device")
	}
}
