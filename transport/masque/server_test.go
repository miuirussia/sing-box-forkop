package masque

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"

	transportHTTP "github.com/sagernet/sing-box/transport/http"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
	"go4.org/netipx"
)

func TestServerSessionPacketSourceOwnership(t *testing.T) {
	for _, family := range []struct {
		name        string
		address     string
		reserved    string
		peer        string
		destination string
	}{
		{"IPv4", "10.0.0.1/24", "10.0.0.128/26", "192.0.2.1", "8.8.8.8"},
		{"IPv6", "fd00::1/120", "fd00::80/122", "2001:db8:1::1", "2001:db8:2::1"},
	} {
		t.Run(family.name, func(t *testing.T) {
			for _, test := range []struct {
				name               string
				source             string
				advertisers        []string
				rejectedAdvertiser string
				withdrawLast       bool
				sameUser           bool
				broadRoute         bool
				allowed            bool
			}{
				{"assigned address", "assigned", nil, "", false, false, false, true},
				{"own assigned address advertisement", "assigned", []string{"current"}, "", false, false, false, true},
				{"assigned address claimed by another session", "assigned", []string{"other"}, "", false, false, false, true},
				{"another session address", "other", []string{"current"}, "", false, false, false, false},
				{"same user assigned address", "other", []string{"current"}, "", false, true, false, false},
				{"advertised peer route", "peer", []string{"current"}, "", false, false, false, true},
				{"unadvertised peer route", "peer", nil, "", false, false, false, false},
				{"reserved user address", "reserved", []string{"current"}, "", false, false, false, false},
				{"unassigned pool address", "unassigned", []string{"current"}, "", false, false, false, false},
				{"conflicting later peer advertisement", "peer", []string{"current", "other"}, "other", false, false, false, true},
				{"conflicting earlier peer advertisement", "peer", []string{"other", "current"}, "current", false, false, false, false},
				{"same user peer advertisements", "peer", []string{"current", "other"}, "", false, true, false, true},
				{"same user peer route owner withdraws", "peer", []string{"current", "other"}, "", true, true, false, true},
				{"sole peer route withdrawn", "peer", []string{"current"}, "", true, false, false, false},
				{"broad peer route", "peer", []string{"current"}, "", false, false, true, true},
				{"conflicting broad peer routes", "peer", []string{"current", "other"}, "other", false, false, true, true},
				{"broad route own assigned source", "assigned", []string{"current"}, "", false, false, true, true},
				{"broad route unassigned source", "unassigned", []string{"current"}, "", false, false, true, false},
				{"broad route server source", "server", []string{"current"}, "", false, false, true, false},
				{"overlap inside assignment pool", "assigned", []string{"current", "other"}, "", false, false, false, true},
			} {
				t.Run(test.name, func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						memoryTun := tun.NewMemoryTun(tun.MemoryTunOptions{MTU: 1280})
						defer memoryTun.Close()
						handler := &sourceTestHandler{memoryTun: memoryTun, packets: make(chan []byte, 1)}
						reserved := netip.MustParsePrefix(family.reserved)
						server, err := newSourceOwnershipServer(ServerOptions{
							Context:          context.Background(),
							Logger:           logger.NOP(),
							Address:          []netip.Prefix{netip.MustParsePrefix(family.address)},
							UserAddressPools: map[string][]netip.Prefix{"reserved": {reserved}},
							Handler:          handler,
						})
						require.NoError(t, err)
						assigned, ok := server.pools[0].allocate("current")
						require.True(t, ok)
						other, ok := server.pools[0].allocate("other")
						require.True(t, ok)
						replies := make(chan []byte, 1)
						current := &serverSession{
							server:    server,
							ctx:       context.Background(),
							user:      "current",
							addresses: []netip.Addr{assigned},
							queue: memoryTun.NewOutboundQueue(func(packets []*buf.Buffer) {
								for _, packet := range packets {
									replies <- append([]byte(nil), packet.Bytes()...)
								}
								buf.ReleaseMulti(packets)
							}),
						}
						defer current.queue.Close()
						server.addresses[assigned] = current
						otherSession := &serverSession{server: server, ctx: context.Background(), user: "other", addresses: []netip.Addr{other}}
						if test.sameUser {
							otherSession.user = current.user
						}
						server.addresses[other] = otherSession
						source := map[string]netip.Addr{
							"assigned":   assigned,
							"other":      other,
							"peer":       netip.MustParseAddr(family.peer),
							"reserved":   reserved.Addr(),
							"unassigned": other.Next(),
							"server":     netip.MustParsePrefix(family.address).Addr(),
						}[test.source]
						route := AddressRange{Start: source, End: source}
						if test.broadRoute {
							if source.Is4() {
								route.Start = netip.IPv4Unspecified()
								route.End = netip.MustParseAddr("255.255.255.255")
							} else {
								route.Start = netip.IPv6Unspecified()
								route.End = netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
							}
						}
						sessions := map[string]*serverSession{"current": current, "other": otherSession}
						for _, advertiser := range test.advertisers {
							err = sessions[advertiser].handleRouteAdvertisement([]AddressRange{route})
							if advertiser == test.rejectedAdvertiser {
								require.Error(t, err)
							} else {
								require.NoError(t, err)
							}
						}
						if test.withdrawLast {
							require.NoError(t, sessions[test.advertisers[len(test.advertisers)-1]].handleRouteAdvertisement(nil))
						}
						destination := netip.MustParseAddr(family.destination)
						if test.broadRoute {
							require.Same(t, current, server.lookup(destination, uint8(header.UDPProtocolNumber)), "broad destination route was lost")
							destination = netip.MustParsePrefix(family.address).Addr()
						}
						current.advertisedRoutes = []AddressRange{{
							Start: destination,
							End:   destination,
						}}
						packet := sourceTestPacket(source, destination)
						current.handlePacket(buf.As(packet))
						synctest.Wait()
						if test.allowed {
							require.Len(t, handler.packets, 1)
							require.Equal(t, packet, <-handler.packets)
							require.Equal(t, "current", server.AuthenticatedUsername(source))
							require.Empty(t, replies)
						} else {
							require.Empty(t, handler.packets, "unauthorized source reached the device")
							require.Len(t, replies, 1)
							reply := <-replies
							if source.Is4() {
								ip := header.IPv4(reply)
								require.Equal(t, source, ip.DestinationAddr())
								require.Equal(t, header.ICMPv4DstUnreachable, header.ICMPv4(ip.Payload()).Type())
								require.Equal(t, header.ICMPv4AdminProhibited, header.ICMPv4(ip.Payload()).Code())
							} else {
								ip := header.IPv6(reply)
								require.Equal(t, source, ip.DestinationAddr())
								require.Equal(t, header.ICMPv6DstUnreachable, header.ICMPv6(ip.Payload()).Type())
								require.Equal(t, header.ICMPv6Policy, header.ICMPv6(ip.Payload()).Code())
							}
						}
					})
				})
			}
		})
	}
}

func TestServerPeerRouteWithinAssignmentPool(t *testing.T) {
	for _, family := range []struct {
		name        string
		address     string
		peerRoute   string
		source      string
		destination string
	}{
		{"IPv4", "10.0.0.1/24", "10.0.0.64/26", "192.0.2.1", "10.0.0.100"},
		{"IPv6", "fd00::1/120", "fd00::80/122", "2001:db8::1", "fd00::90"},
	} {
		t.Run(family.name, func(t *testing.T) {
			memoryTun := tun.NewMemoryTun(tun.MemoryTunOptions{MTU: 1280})
			defer memoryTun.Close()
			server, err := newSourceOwnershipServer(ServerOptions{
				Context: context.Background(),
				Logger:  logger.NOP(),
				Address: []netip.Prefix{netip.MustParsePrefix(family.address)},
				Handler: &sourceTestHandler{memoryTun: memoryTun},
			})
			require.NoError(t, err)
			source := netip.MustParseAddr(family.source)
			destination := netip.MustParseAddr(family.destination)
			current := &serverSession{
				server: server, ctx: context.Background(), user: "current",
				queue:            memoryTun.NewOutboundQueue(buf.ReleaseMulti),
				advertisedRoutes: []AddressRange{{Start: source, End: source}},
			}
			defer current.queue.Close()
			routes, err := RangesFromPrefixes([]netip.Prefix{netip.MustParsePrefix(family.peerRoute)}, 0)
			require.NoError(t, err)
			require.NoError(t, current.handleRouteAdvertisement(routes))
			require.NotContains(t, server.addresses, destination)
			require.Empty(t, server.AuthenticatedUsername(destination), "a destination route must not claim an unassigned pool source")
			packet := sourceTestPacket(source, destination)
			require.Same(t, current.queue, server.RouteOutbound(packet))
			require.True(t, server.Contains(destination), "an active peer destination route must remain discoverable")
			require.NoError(t, current.handleRouteAdvertisement(nil))
			require.Nil(t, server.RouteOutbound(packet), "withdrawn destination route must not remain reachable")
			require.False(t, server.Contains(destination), "withdrawn destination route must not remain discoverable")
		})
	}
}

func TestSourceRangesContain(t *testing.T) {
	ranges := []netipx.IPRange{
		netipx.IPRangeFrom(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.4")),
		netipx.IPRangeFrom(netip.MustParseAddr("192.0.2.8"), netip.MustParseAddr("192.0.2.9")),
		netipx.IPRangeFrom(netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::4")),
	}
	for _, test := range []struct {
		name       string
		start, end string
		contained  bool
	}{
		{"identical", "192.0.2.1", "192.0.2.4", true},
		{"subset", "192.0.2.2", "192.0.2.3", true},
		{"last address", "192.0.2.9", "192.0.2.9", true},
		{"before first range", "192.0.2.0", "192.0.2.1", false},
		{"starts in gap", "192.0.2.5", "192.0.2.8", false},
		{"ends in gap", "192.0.2.3", "192.0.2.5", false},
		{"spans gap", "192.0.2.1", "192.0.2.9", false},
		{"after IPv4 ranges", "192.0.2.10", "192.0.2.10", false},
		{"before IPv6 ranges", "2001:db8::", "2001:db8::", false},
		{"IPv6 subset", "2001:db8::2", "2001:db8::3", true},
		{"after all ranges", "2001:db8::5", "2001:db8::5", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := netipx.IPRangeFrom(netip.MustParseAddr(test.start), netip.MustParseAddr(test.end))
			require.Equal(t, test.contained, sourceRangesContain(ranges, r))
			require.False(t, sourceRangesContain(nil, r))
		})
	}
}

func TestSourceRangesOverlap(t *testing.T) {
	for _, test := range []struct {
		name                 string
		leftStart, leftEnd   string
		rightStart, rightEnd string
		overlap              bool
	}{
		{"identical", "192.0.2.1", "192.0.2.1", "192.0.2.1", "192.0.2.1", true},
		{"shared endpoint", "192.0.2.1", "192.0.2.4", "192.0.2.4", "192.0.2.8", true},
		{"contained", "192.0.2.1", "192.0.2.8", "192.0.2.3", "192.0.2.4", true},
		{"adjacent", "192.0.2.1", "192.0.2.4", "192.0.2.5", "192.0.2.8", false},
		{"different families", "192.0.2.1", "192.0.2.8", "2001:db8::1", "2001:db8::8", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			left := []netipx.IPRange{netipx.IPRangeFrom(netip.MustParseAddr(test.leftStart), netip.MustParseAddr(test.leftEnd))}
			right := []netipx.IPRange{netipx.IPRangeFrom(netip.MustParseAddr(test.rightStart), netip.MustParseAddr(test.rightEnd))}
			require.Equal(t, test.overlap, sourceRangesOverlap(left, right))
			require.Equal(t, test.overlap, sourceRangesOverlap(right, left))
			require.False(t, sourceRangesOverlap(nil, right))
			require.False(t, sourceRangesOverlap(left, nil))
		})
	}
	for _, family := range []struct{ name, first, separate string }{
		{"IPv4", "198.18.0.0", "198.19.0.0"},
		{"IPv6", "2001:db8:1::", "2001:db8:2::"},
	} {
		t.Run(family.name+" large sets", func(t *testing.T) {
			first := netip.MustParseAddr(family.first)
			left := sourceTestRanges(first, 16384)
			disjoint := sourceTestRanges(netip.MustParseAddr(family.separate), len(left))
			interleaved := sourceTestRanges(first.Next(), len(left))
			require.False(t, sourceRangesOverlap(left, disjoint))
			require.False(t, sourceRangesOverlap(disjoint, left))
			require.False(t, sourceRangesOverlap(left, interleaved))
			require.False(t, sourceRangesOverlap(interleaved, left))
			interleaved[len(interleaved)-1] = left[len(left)-1]
			require.True(t, sourceRangesOverlap(left, interleaved), "missed an overlap at the end of large sets")
			require.True(t, sourceRangesOverlap(interleaved, left))
		})
	}
}

func BenchmarkSourceRangesOverlap(b *testing.B) {
	first := netip.MustParseAddr("2001:db8::")
	left := sourceTestRanges(first, 30000)
	right := sourceTestRanges(first.Next(), len(left))
	b.ReportAllocs()
	for b.Loop() {
		if sourceRangesOverlap(left, right) {
			b.Fatal("interleaved ranges overlap")
		}
	}
}

func sourceTestRanges(first netip.Addr, count int) []netipx.IPRange {
	ranges := make([]netipx.IPRange, count)
	for i := range ranges {
		ranges[i] = netipx.IPRangeFrom(first, first)
		first = first.Next().Next()
	}
	return ranges
}

func TestServerRepeatedRouteWithdrawal(t *testing.T) {
	for _, test := range []struct {
		name       string
		routes     []AddressRange
		hasSources bool
	}{
		{"no history", nil, false},
		{"assignment pool only", []AddressRange{{Start: netip.MustParseAddr("10.0.0.64"), End: netip.MustParseAddr("10.0.0.95")}}, false},
		{"peer source", []AddressRange{{Start: netip.MustParseAddr("192.0.2.1"), End: netip.MustParseAddr("192.0.2.1")}}, true},
		{"broad route", []AddressRange{{Start: netip.IPv4Unspecified(), End: netip.MustParseAddr("255.255.255.255")}}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, err := newSourceOwnershipServer(ServerOptions{
				Context: context.Background(),
				Logger:  logger.NOP(),
				Address: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")},
			})
			require.NoError(t, err)
			assigned := netip.MustParseAddr("10.0.0.2")
			current := &serverSession{server: server, ctx: context.Background(), user: "current", addresses: []netip.Addr{assigned}}
			server.addresses[assigned] = current
			require.NoError(t, current.handleRouteAdvertisement(test.routes))
			previousSources := current.peerSources
			for range 3 {
				require.NoError(t, current.handleRouteAdvertisement(nil))
				require.True(t, previousSources == current.peerSources, "withdrawal rebuilt historical sources")
				require.Empty(t, current.peerRoutes)
				if test.hasSources {
					require.Equal(t, []*serverSession{current}, server.advertisements)
					require.Equal(t, "current", server.AuthenticatedUsername(netip.MustParseAddr("192.0.2.1")))
				} else {
					require.Empty(t, server.advertisements, "withdrawal retained an advertiser without historical claims")
				}
				require.Equal(t, "current", server.AuthenticatedUsername(assigned), "withdrawal lost assigned ownership")
				for _, route := range test.routes {
					require.False(t, server.Contains(route.Start), "withdrawal retained a destination route")
					require.Nil(t, server.lookup(route.Start, uint8(header.UDPProtocolNumber)))
				}
				require.NoError(t, current.handleRouteAdvertisement(test.routes))
				require.True(t, previousSources == current.peerSources, "repeated claims rebuilt historical sources")
				for _, route := range test.routes {
					require.True(t, server.Contains(route.Start), "readvertisement lost a destination route")
				}
			}
		})
	}
}

func BenchmarkServerRepeatedRouteWithdrawal(b *testing.B) {
	for _, test := range []struct {
		name  string
		count int
	}{
		{"empty history", 0},
		{"one source", 1},
		{"maximum history", transportHTTP.MaxCapsuleLength / 10},
	} {
		b.Run(test.name, func(b *testing.B) {
			server, err := newSourceOwnershipServer(ServerOptions{
				Context: context.Background(),
				Logger:  logger.NOP(),
				Address: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")},
			})
			require.NoError(b, err)
			current := &serverSession{server: server, ctx: context.Background(), user: "current"}
			routes := make([]AddressRange, test.count)
			source := netip.MustParseAddr("198.18.0.0")
			for i := range routes {
				routes[i] = AddressRange{Start: source, End: source}
				source = source.Next().Next()
			}
			require.NoError(b, current.handleRouteAdvertisement(routes))
			repeated := []AddressRange{{Start: netip.MustParseAddr("10.0.0.64"), End: netip.MustParseAddr("10.0.0.64")}}
			if len(routes) > 0 {
				repeated[0] = routes[len(routes)-1]
			}
			require.NoError(b, current.handleRouteAdvertisement(repeated))
			b.ReportAllocs()
			for b.Loop() {
				if err := current.handleRouteAdvertisement(nil); err != nil {
					b.Fatal(err)
				}
				if err := current.handleRouteAdvertisement(repeated); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestServerHistoricalSourceLimit(t *testing.T) {
	server, err := newSourceOwnershipServer(ServerOptions{
		Context: context.Background(),
		Logger:  logger.NOP(),
		Address: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")},
	})
	require.NoError(t, err)
	current := &serverSession{server: server, ctx: context.Background(), user: "current"}
	const capsuleRoutes = transportHTTP.MaxCapsuleLength / 10
	const limit = capsuleRoutes + 2
	routes := make([]AddressRange, limit+1)
	source := netip.MustParseAddr("198.18.0.0")
	for i := range routes {
		routes[i] = AddressRange{Start: source, End: source}
		source = source.Next().Next()
	}
	// Each update fits in a capsule, but withdrawn claims still count toward
	// the session's historical limit.
	require.NoError(t, current.handleRouteAdvertisement(routes[:capsuleRoutes]))
	require.NoError(t, current.handleRouteAdvertisement(nil))
	require.NoError(t, current.handleRouteAdvertisement(routes[capsuleRoutes:limit]))
	previousSources := current.peerSources
	previousSourceRanges := current.peerSourceRanges
	require.Error(t, current.handleRouteAdvertisement(routes[limit:]))
	require.Same(t, previousSources, current.peerSources, "failed update replaced source ownership")
	require.Equal(t, previousSourceRanges, current.peerSourceRanges, "failed update replaced cached source ranges")
	require.Equal(t, routes[capsuleRoutes:limit], current.peerRoutes, "failed update replaced destination routes")
	require.Equal(t, []*serverSession{current}, server.advertisements)
	require.Equal(t, "current", server.AuthenticatedUsername(routes[0].Start), "withdrawal lost historical attribution")
	require.False(t, server.Contains(routes[0].Start), "withdrawal retained a destination route")
	require.True(t, server.Contains(routes[limit-1].Start), "failed update lost an active destination route")
	require.Empty(t, server.AuthenticatedUsername(routes[limit].Start), "failed update claimed a new source")
	// Count normalized ranges: merging two old claims must free capacity.
	require.NoError(t, current.handleRouteAdvertisement([]AddressRange{{Start: routes[0].Start, End: routes[1].End}}))
	require.NoError(t, current.handleRouteAdvertisement(routes[limit:]))
}

func TestServerSourceOwnershipConcurrentUpdates(t *testing.T) {
	memoryTun := tun.NewMemoryTun(tun.MemoryTunOptions{MTU: 1280})
	defer memoryTun.Close()
	handler := &sourceTestHandler{memoryTun: memoryTun, packets: make(chan []byte, 514)}
	server, err := newSourceOwnershipServer(ServerOptions{
		Context: context.Background(),
		Logger:  logger.NOP(),
		Address: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24"), netip.MustParsePrefix("fd00::1/120")},
		Handler: handler,
	})
	require.NoError(t, err)
	sources := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8:1::1")}
	destinations := []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("2001:db8:2::1")}
	routes := make([]AddressRange, len(sources))
	advertisedRoutes := make([]AddressRange, len(destinations))
	for i, source := range sources {
		routes[i] = AddressRange{Start: source, End: source}
		advertisedRoutes[i] = AddressRange{Start: destinations[i], End: destinations[i]}
	}
	current := &serverSession{
		server: server, ctx: context.Background(), user: "current", advertisedRoutes: advertisedRoutes,
		queue: memoryTun.NewOutboundQueue(buf.ReleaseMulti),
	}
	defer current.queue.Close()
	other := &serverSession{server: server, ctx: context.Background(), user: "other"}
	otherRoutes := make([]AddressRange, len(sources))
	for i, source := range sources {
		otherRoutes[i] = AddressRange{Start: source.Next(), End: source.Next()}
	}
	require.NoError(t, other.handleRouteAdvertisement(otherRoutes))
	require.NoError(t, current.handleRouteAdvertisement(routes))
	for i, source := range sources {
		current.handlePacket(buf.As(sourceTestPacket(source, destinations[i])))
	}
	require.Len(t, handler.packets, 2)
	require.NoError(t, current.handleRouteAdvertisement(nil))
	require.Error(t, other.handleRouteAdvertisement(routes), "withdrawal must not let queued packets acquire another user")
	for _, route := range otherRoutes {
		require.Equal(t, "other", server.AuthenticatedUsername(route.Start))
		require.True(t, server.Contains(route.Start), "failed update must retain the previous routes")
	}
	for i, source := range sources {
		require.Equal(t, "current", server.AuthenticatedUsername(source))
		require.False(t, server.Contains(source), "source reservation must not keep a withdrawn destination route reachable")
		require.Nil(t, server.RouteOutbound(sourceTestPacket(destinations[i], source)))
		current.handlePacket(buf.As(sourceTestPacket(source, destinations[i])))
	}
	require.Len(t, handler.packets, 2, "withdrawn source route admitted a new packet")
	require.NoError(t, current.handleRouteAdvertisement(routes))
	var group sync.WaitGroup
	group.Go(func() {
		for range 256 {
			if err := other.handleRouteAdvertisement(routes); err == nil {
				t.Error("conflicting route advertisement was accepted")
			}
			if err := other.handleRouteAdvertisement(nil); err != nil {
				t.Error(err)
			}
		}
	})
	group.Go(func() {
		for range 256 {
			for i, source := range sources {
				if username := server.AuthenticatedUsername(source); username != "current" {
					t.Errorf("unexpected source owner: %q", username)
				}
				if !server.Contains(source) {
					t.Error("source lost its remaining advertiser")
				}
				current.handlePacket(buf.As(sourceTestPacket(source, destinations[i])))
			}
		}
	})
	group.Wait()
	// The handler queues packets; user attribution happens after route updates.
	require.Len(t, handler.packets, 514)
	for len(handler.packets) > 0 {
		packet := <-handler.packets
		source, _, _, valid := packetAddresses(packet)
		require.True(t, valid)
		require.Equal(t, "current", server.AuthenticatedUsername(source))
	}
	for _, source := range sources {
		require.Equal(t, "current", server.AuthenticatedUsername(source))
	}
	server.releaseSession(current)
	require.NoError(t, other.handleRouteAdvertisement(routes), "session teardown must release source reservations")
	for _, source := range sources {
		require.Equal(t, "other", server.AuthenticatedUsername(source))
		require.True(t, server.Contains(source))
	}
}

type sourceTestHandler struct {
	memoryTun *tun.MemoryTun
	packets   chan []byte
}

func (h *sourceTestHandler) WriteInboundBuffers(packets []*buf.Buffer) error {
	for _, packet := range packets {
		h.packets <- append([]byte(nil), packet.Bytes()...)
	}
	buf.ReleaseMulti(packets)
	return nil
}

func (h *sourceTestHandler) WaitWriteInboundBuffers(packets []*buf.Buffer) error {
	return h.WriteInboundBuffers(packets)
}

func (h *sourceTestHandler) FrontHeadroom() int { return 0 }

func (h *sourceTestHandler) NewOutboundQueue(handler func([]*buf.Buffer)) *tun.OutboundQueue {
	return h.memoryTun.NewOutboundQueue(handler)
}

func sourceTestPacket(source, destination netip.Addr) []byte {
	if source.Is4() {
		packet := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize)
		ip := header.IPv4(packet)
		ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(packet)), TTL: 64, Protocol: uint8(header.UDPProtocolNumber), SrcAddr: source, DstAddr: destination})
		ip.SetChecksum(^ip.CalculateChecksum())
		header.UDP(ip.Payload()).SetLength(header.UDPMinimumSize)
		return packet
	}
	packet := make([]byte, header.IPv6MinimumSize+header.UDPMinimumSize)
	ip := header.IPv6(packet)
	ip.Encode(&header.IPv6Fields{PayloadLength: header.UDPMinimumSize, HopLimit: 64, TransportProtocol: header.UDPProtocolNumber, SrcAddr: source, DstAddr: destination})
	header.UDP(ip.Payload()).SetLength(header.UDPMinimumSize)
	return packet
}

func newSourceOwnershipServer(options ServerOptions) (*Server, error) {
	server, err := NewServer(options)
	if err == nil {
		server.allowedRoutes = nil
	}
	return server, err
}
