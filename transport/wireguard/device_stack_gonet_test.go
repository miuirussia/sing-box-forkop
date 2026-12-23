//go:build with_gvisor

package wireguard

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service/pause"
)

// A silent peer must not outlive the configured TCP connect timeout.
func TestDialTCPWithBindGivesUpOnSilentPeer(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the connect timeout")
	}
	ctx := pause.WithDefaultManager(context.Background())
	private, _ := testKeyPair(t)
	_, remote := testKeyPair(t)
	e := startTestEndpoint(t, EndpointOptions{Context: ctx, Logger: logger.NOP(), Dialer: listenDialer{}, MTU: 1500, Address: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")}, PrivateKey: private, Peers: []PeerOptions{{PublicKey: remote, Endpoint: M.ParseSocksaddr("127.0.0.1:9"), AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}}}, false)
	s := e.tunDevice.(*stackDevice)

	done := make(chan error, 1)
	start := time.Now()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), C.TCPTimeout)
		defer cancel()
		_, err := s.DialContext(ctx, "tcp", M.ParseSocksaddr("203.0.113.5:80"))
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("dial to a silent peer failed with %v, want the connect deadline", err)
		}
		if elapsed := time.Since(start); elapsed < C.TCPTimeout-time.Second {
			t.Fatalf("dial gave up after %v, before the %v connect timeout", elapsed, C.TCPTimeout)
		}
	case <-time.After(C.TCPTimeout + 5*time.Second):
		t.Fatalf("dial to a silent peer still waiting after %v", C.TCPTimeout+5*time.Second)
	}
}
