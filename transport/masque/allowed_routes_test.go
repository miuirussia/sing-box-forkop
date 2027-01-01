//go:build with_quic

package masque

import (
	"context"
	"net/netip"
	"testing"

	"github.com/sagernet/sing/common/logger"
)

func TestServerRequiresAllowedPeerRoutes(t *testing.T) {
	t.Parallel()
	server, err := NewServer(ServerOptions{
		Context: context.Background(),
		Logger:  logger.NOP(),
		Address: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")},
		UserAllowedRoutes: map[string][]netip.Prefix{
			"alice": {netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("10.0.0.0/24")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	requested := []AddressRange{
		{Start: netip.MustParseAddr("198.51.100.0"), End: netip.MustParseAddr("198.51.100.255")},
		{Start: netip.MustParseAddr("203.0.113.0"), End: netip.MustParseAddr("203.0.113.255")},
		{Start: netip.MustParseAddr("10.0.0.0"), End: netip.MustParseAddr("10.0.0.255")},
	}
	for _, test := range []struct {
		user string
		want int
	}{
		{user: "alice", want: 1},
		{user: "bob", want: 0},
	} {
		t.Run(test.user, func(t *testing.T) {
			current := &serverSession{server: server, ctx: context.Background(), user: test.user}
			if err := current.handleRouteAdvertisement(requested); err != nil {
				t.Fatal(err)
			}
			if len(current.peerRoutes) != test.want {
				t.Fatalf("accepted routes = %v, want %d", current.peerRoutes, test.want)
			}
			if test.want != 0 && current.peerRoutes[0] != requested[0] {
				t.Fatalf("accepted an unauthorized route: %v", current.peerRoutes)
			}
		})
	}
}
