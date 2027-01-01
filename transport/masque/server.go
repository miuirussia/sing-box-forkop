package masque

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"

	transportHTTP "github.com/sagernet/sing-box/transport/http"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"

	"go4.org/netipx"
)

type ServerHandler interface {
	WriteInboundBuffers(packetBuffers []*buf.Buffer) error
	WaitWriteInboundBuffers(packetBuffers []*buf.Buffer) error
	FrontHeadroom() int
	NewOutboundQueue(handler func(packetBuffers []*buf.Buffer)) *tun.OutboundQueue
}

type ServerOptions struct {
	Context           context.Context
	Logger            logger.ContextLogger
	Path              string
	Address           []netip.Prefix
	UserAllowedRoutes map[string][]netip.Prefix
	UserAddressPools  map[string][]netip.Prefix
	AdvertiseRoutes   []netip.Prefix
	Resolve           func(ctx context.Context, domain string) ([]netip.Addr, error)
	Handler           ServerHandler
}

type Server struct {
	ctx             context.Context
	logger          logger.ContextLogger
	template        *Template
	pools           []*addressPool
	reserved        *netipx.IPSet
	inet4Address    netip.Addr
	inet6Address    netip.Addr
	allowedRoutes   map[string][]AddressRange
	advertiseRoutes *netipx.IPSet
	resolve         func(ctx context.Context, domain string) ([]netip.Addr, error)
	handler         ServerHandler
	access          sync.RWMutex
	addresses       map[netip.Addr]*serverSession
	advertisements  []*serverSession
}

type serverSession struct {
	*session
	queue            *tun.OutboundQueue
	server           *Server
	ctx              context.Context
	user             string
	addresses        []netip.Addr
	advertisedRoutes []AddressRange
	peerRoutes       []AddressRange
	peerSources      *netipx.IPSet
	peerSourceRanges []netipx.IPRange
}

// An IPv4 route entry takes 10 bytes. Allow one maximum-size capsule's
// worth of historical ranges, plus splits around the two assignment pools.
const maxPeerSourceRanges = transportHTTP.MaxCapsuleLength/10 + 2

func NewServer(options ServerOptions) (*Server, error) {
	template, err := ParseTemplate(options.Path)
	if err != nil {
		return nil, err
	}
	if len(options.Address) == 0 {
		return nil, E.New("missing address")
	}
	server := &Server{
		ctx:           options.Context,
		logger:        options.Logger,
		template:      template,
		resolve:       options.Resolve,
		handler:       options.Handler,
		addresses:     make(map[netip.Addr]*serverSession),
		allowedRoutes: make(map[string][]AddressRange),
	}
	var reserved netipx.IPSetBuilder
	for _, prefixes := range options.UserAddressPools {
		for _, prefix := range prefixes {
			reserved.AddPrefix(prefix)
		}
	}
	server.reserved, err = reserved.IPSet()
	if err != nil {
		return nil, E.Cause(err, "build user address pools")
	}
	var builder netipx.IPSetBuilder
	for _, address := range options.Address {
		builder.AddPrefix(address.Masked())
		if address.Addr().Is4() {
			if server.inet4Address.IsValid() {
				return nil, E.New("multiple IPv4 addresses are not supported")
			}
			server.inet4Address = address.Addr()
		} else {
			if server.inet6Address.IsValid() {
				return nil, E.New("multiple IPv6 addresses are not supported")
			}
			server.inet6Address = address.Addr()
		}
		pool, poolErr := newAddressPool(address, options.UserAddressPools, server.reserved)
		if poolErr != nil {
			return nil, poolErr
		}
		server.pools = append(server.pools, pool)
	}
	for username, prefixes := range options.UserAllowedRoutes {
		var allowedBuilder netipx.IPSetBuilder
		for _, prefix := range prefixes {
			allowedBuilder.AddPrefix(prefix)
		}
		for _, address := range options.Address {
			allowedBuilder.RemovePrefix(address.Masked())
		}
		allowedSet, allowedErr := allowedBuilder.IPSet()
		if allowedErr != nil {
			return nil, E.Cause(allowedErr, "build allowed routes for user ", username)
		}
		server.allowedRoutes[username] = common.Map(allowedSet.Ranges(), func(it netipx.IPRange) AddressRange {
			return AddressRange{Start: it.From(), End: it.To()}
		})
	}
	if len(options.AdvertiseRoutes) == 0 {
		builder.AddPrefix(netip.PrefixFrom(netip.IPv4Unspecified(), 0))
		builder.AddPrefix(netip.PrefixFrom(netip.IPv6Unspecified(), 0))
	}
	for _, route := range options.AdvertiseRoutes {
		builder.AddPrefix(route)
	}
	server.advertiseRoutes, err = builder.IPSet()
	if err != nil {
		return nil, E.Cause(err, "build advertised routes")
	}
	return server, nil
}

func (s *Server) NewTunnelRequest(ctx context.Context, request transportHTTP.TunnelRequest) {
	scope, matched, err := s.template.Match(request.Request().URL)
	if !matched {
		s.logger.ErrorContext(ctx, "process connection from ", request.Source(), ": unexpected path: ", request.Request().URL.Path)
		request.Reject(http.StatusNotFound, nil)
		return
	}
	if err != nil {
		s.logger.ErrorContext(ctx, E.Cause(err, "process connection from ", request.Source()))
		request.Reject(http.StatusBadRequest, nil)
		return
	}
	var builder netipx.IPSetBuilder
	switch {
	case scope.Domain != "":
		addresses, resolveErr := s.resolve(ctx, scope.Domain)
		if resolveErr != nil {
			s.logger.ErrorContext(ctx, E.Cause(resolveErr, "process connection from ", request.Source(), ": resolve ", scope.Domain))
			request.Reject(http.StatusBadGateway, http.Header{"Proxy-Status": []string{"sing-box; error=dns_error"}})
			return
		}
		for _, address := range addresses {
			builder.Add(address)
		}
		builder.Intersect(s.advertiseRoutes)
	case scope.Prefix.IsValid():
		builder.AddPrefix(scope.Prefix)
		builder.Intersect(s.advertiseRoutes)
	default:
		builder.AddSet(s.advertiseRoutes)
	}
	current := &serverSession{
		server: s,
		ctx:    ctx,
	}
	current.user, _ = auth.UserFromContext[string](ctx)
	for _, pool := range s.pools {
		address, allocated := pool.allocate(current.user)
		if !allocated {
			continue
		}
		current.addresses = append(current.addresses, address)
	}
	defer s.releaseSession(current)
	if len(current.addresses) == 0 {
		s.logger.ErrorContext(ctx, "process connection from ", request.Source(), ": address pool exhausted")
		request.Reject(http.StatusServiceUnavailable, nil)
		return
	}
	var familyBuilder netipx.IPSetBuilder
	for _, address := range current.addresses {
		if address.Is4() {
			familyBuilder.AddPrefix(netip.PrefixFrom(netip.IPv4Unspecified(), 0))
		} else {
			familyBuilder.AddPrefix(netip.PrefixFrom(netip.IPv6Unspecified(), 0))
		}
	}
	families, _ := familyBuilder.IPSet()
	builder.Intersect(families)
	routeSet, err := builder.IPSet()
	if err != nil {
		s.logger.ErrorContext(ctx, E.Cause(err, "process connection from ", request.Source(), ": build routes"))
		request.Reject(http.StatusInternalServerError, nil)
		return
	}
	current.advertisedRoutes = common.Map(routeSet.Ranges(), func(it netipx.IPRange) AddressRange {
		return AddressRange{Start: it.From(), End: it.To(), Protocol: scope.Protocol}
	})
	if len(current.advertisedRoutes) == 0 {
		s.logger.ErrorContext(ctx, "process connection from ", request.Source(), ": requested target is not routable")
		request.Reject(http.StatusForbidden, nil)
		return
	}
	stream, err := request.Accept()
	if err != nil {
		s.logger.ErrorContext(ctx, E.Cause(err, "process connection from ", request.Source()))
		return
	}
	current.session = newSession(s.ctx, stream, current, s.receivedPacketHeadroom)
	current.queue = s.handler.NewOutboundQueue(func(packetBuffers []*buf.Buffer) {
		err := current.writePackets(packetBuffers)
		if err != nil {
			current.cancel(err)
		}
	})
	s.access.Lock()
	for _, address := range current.addresses {
		s.addresses[address] = current
	}
	s.access.Unlock()
	assignedAddresses := strings.Join(common.Map(current.addresses, netip.Addr.String), " ")
	if current.user != "" {
		s.logger.InfoContext(ctx, "[", current.user, "] inbound tunnel from ", request.Source(), " assigned ", assignedAddresses)
	} else {
		s.logger.InfoContext(ctx, "inbound tunnel from ", request.Source(), " assigned ", assignedAddresses)
	}
	err = current.writeCapsule(newAddressCapsule(capsuleTypeAddressAssign, current.assignedAddresses(nil)))
	if err == nil {
		err = current.writeCapsule(newRouteCapsule(current.advertisedRoutes))
	}
	if err != nil {
		current.cancel(err)
	}
	err = current.run()
	if err != nil && !E.IsClosedOrCanceled(err) {
		s.logger.ErrorContext(ctx, E.Cause(err, "tunnel from ", request.Source(), " closed"))
	} else {
		s.logger.DebugContext(ctx, "tunnel from ", request.Source(), " closed")
	}
}

func (s *Server) releaseSession(current *serverSession) {
	s.access.Lock()
	for _, address := range current.addresses {
		if s.addresses[address] == current {
			delete(s.addresses, address)
		}
	}
	s.advertisements = slices.DeleteFunc(s.advertisements, func(it *serverSession) bool {
		return it == current
	})
	s.access.Unlock()
	if current.queue != nil {
		current.queue.Close()
	}
	for _, address := range current.addresses {
		for _, pool := range s.pools {
			if pool.prefix.Contains(address) {
				pool.release(address)
			}
		}
	}
}

func (s *Server) lookup(destination netip.Addr, protocol uint8) *serverSession {
	s.access.RLock()
	defer s.access.RUnlock()
	current, loaded := s.addresses[destination]
	if loaded {
		return current
	}
	if destination == s.inet4Address || destination == s.inet6Address || s.reserved.Contains(destination) {
		return nil
	}
	for _, advertisement := range slices.Backward(s.advertisements) {
		if RoutesContain(advertisement.peerRoutes, destination, protocol) {
			return advertisement
		}
	}
	return nil
}

func (s *Server) route(source netip.Addr, destination netip.Addr, protocol uint8) *serverSession {
	target := s.lookup(destination, protocol)
	if target == nil || !target.accepts(source, protocol) {
		return nil
	}
	return target
}

func (s *Server) RouteOutbound(packet []byte) *tun.OutboundQueue {
	source, destination, protocol, valid := packetAddresses(packet)
	if !valid {
		return nil
	}
	target := s.route(source, destination, protocol)
	if target == nil {
		return nil
	}
	return target.queue
}

func (s *Server) Contains(address netip.Addr) bool {
	s.access.RLock()
	defer s.access.RUnlock()
	if s.addresses[address] != nil {
		return true
	}
	if s.reserved.Contains(address) {
		return false
	}
	return slices.ContainsFunc(s.advertisements, func(it *serverSession) bool {
		return rangesContain(it.peerRoutes, address)
	})
}

func (s *Server) AuthenticatedUsername(sourceAddress netip.Addr) string {
	s.access.RLock()
	defer s.access.RUnlock()
	if current := s.sourceOwnerLocked(sourceAddress); current != nil {
		return current.user
	}
	return ""
}

// sourceOwnerLocked keeps packet admission and user attribution consistent.
// The caller must hold s.access.
func (s *Server) sourceOwnerLocked(sourceAddress netip.Addr) *serverSession {
	current, loaded := s.addresses[sourceAddress]
	if loaded {
		return current
	}
	if slices.ContainsFunc(s.pools, func(pool *addressPool) bool {
		return pool.prefix.Contains(sourceAddress)
	}) {
		return nil
	}
	for _, advertisement := range slices.Backward(s.advertisements) {
		if advertisement.peerSources.Contains(sourceAddress) {
			return advertisement
		}
	}
	return nil
}

func (s *Server) WritePacketBuffers(packetBuffers []*buf.Buffer, forwarded bool) error {
	var (
		replies       []*buf.Buffer
		currentTarget *serverSession
	)
	currentBatch := make([]*buf.Buffer, 0, len(packetBuffers))
	for _, packetBuffer := range packetBuffers {
		source, destination, protocol, valid := packetAddresses(packetBuffer.Bytes())
		if !valid {
			packetBuffer.Release()
			continue
		}
		errorType := tun.ICMPErrorNoRoute
		target := s.route(source, destination, protocol)
		if target != nil && forwarded && !decrementHopLimit(packetBuffer.Bytes()) {
			target = nil
			errorType = tun.ICMPErrorHopLimitExceeded
		}
		if target == nil {
			reply, built := buildICMPError(packetBuffer.Bytes(), errorType, s.inet4Address, s.inet6Address, 0, s.handler.FrontHeadroom())
			if built {
				replies = append(replies, reply)
			}
			packetBuffer.Release()
			continue
		}
		if len(currentBatch) > 0 && target != currentTarget {
			currentTarget.queue.WriteBuffers(currentBatch)
			currentBatch = currentBatch[:0]
		}
		currentTarget = target
		currentBatch = append(currentBatch, packetBuffer)
	}
	if len(currentBatch) > 0 {
		currentTarget.queue.WriteBuffers(currentBatch)
	}
	if len(replies) > 0 {
		return s.handler.WriteInboundBuffers(replies)
	}
	return nil
}

func (s *Server) receivedPacketHeadroom() int {
	return max(PacketHeadroom, s.handler.FrontHeadroom())
}

func (s *Server) Close() error {
	s.access.RLock()
	sessions := make([]*serverSession, 0, len(s.addresses))
	for _, current := range s.addresses {
		sessions = append(sessions, current)
	}
	s.access.RUnlock()
	for _, current := range sessions {
		current.cancel(net.ErrClosed)
	}
	return nil
}

func (s *serverSession) accepts(source netip.Addr, protocol uint8) bool {
	return isControlProtocol(protocol) || RoutesContain(s.advertisedRoutes, source, protocol)
}

func (s *serverSession) assignedAddresses(requests []AssignedAddress) []AssignedAddress {
	assigned := make([]AssignedAddress, 0, len(s.addresses)+len(requests))
	answered := make(map[netip.Addr]bool)
	for _, request := range requests {
		index := slices.IndexFunc(s.addresses, func(address netip.Addr) bool {
			return address.Is4() == request.Prefix.Addr().Is4() && !answered[address]
		})
		if index == -1 {
			unspecified := netip.IPv4Unspecified()
			if request.Prefix.Addr().Is6() {
				unspecified = netip.IPv6Unspecified()
			}
			assigned = append(assigned, AssignedAddress{RequestID: request.RequestID, Prefix: netip.PrefixFrom(unspecified, unspecified.BitLen())})
			continue
		}
		address := s.addresses[index]
		answered[address] = true
		assigned = append(assigned, AssignedAddress{RequestID: request.RequestID, Prefix: netip.PrefixFrom(address, address.BitLen())})
	}
	for _, address := range s.addresses {
		if !answered[address] {
			assigned = append(assigned, AssignedAddress{Prefix: netip.PrefixFrom(address, address.BitLen())})
		}
	}
	return assigned
}

func (s *serverSession) handleAddressAssign(addresses []AssignedAddress) error {
	return nil
}

func (s *serverSession) handleAddressRequest(addresses []AssignedAddress) error {
	return s.writeCapsule(newAddressCapsule(capsuleTypeAddressAssign, s.assignedAddresses(addresses)))
}

func (s *serverSession) handleRouteAdvertisement(routes []AddressRange) error {
	if s.server.allowedRoutes != nil {
		accepted := intersectRoutes(routes, s.server.allowedRoutes[s.user])
		if !slices.Equal(accepted, routes) {
			s.server.logger.WarnContext(s.ctx, "ignored advertised routes outside of the allowed routes of the user")
		}
		routes = accepted
	}
	s.server.access.Lock()
	sources := s.peerSources
	sourceRanges := s.peerSourceRanges
	if len(routes) > 0 {
		var builder netipx.IPSetBuilder
		for _, route := range routes {
			builder.AddRange(netipx.IPRangeFrom(route.Start, route.End))
		}
		// Assignment pools have their own ownership. Broad peer routes may cover
		// them for destination routing, but cannot claim them as packet sources.
		for _, pool := range s.server.pools {
			builder.RemovePrefix(pool.prefix)
		}
		incoming, err := builder.IPSet()
		if err != nil {
			s.server.access.Unlock()
			return err
		}
		incomingRanges := incoming.Ranges()
		if sources == nil || slices.ContainsFunc(incomingRanges, func(sourceRange netipx.IPRange) bool {
			return !sourceRangesContain(sourceRanges, sourceRange)
		}) {
			// Retain accepted source claims until session teardown: packets queued
			// before a withdrawal must still resolve to the authenticated sender.
			// Reuse unchanged claims so small updates cannot repeatedly rebuild history.
			if sources != nil {
				var history netipx.IPSetBuilder
				history.AddSet(sources)
				history.AddSet(incoming)
				incoming, err = history.IPSet()
				if err != nil {
					s.server.access.Unlock()
					return err
				}
				incomingRanges = incoming.Ranges()
			}
			if len(incomingRanges) > maxPeerSourceRanges {
				s.server.access.Unlock()
				return E.New("too many peer source ranges: ", len(incomingRanges), " > ", maxPeerSourceRanges)
			}
			for _, advertisement := range s.server.advertisements {
				if advertisement == s || advertisement.user == s.user {
					continue
				}
				if sourceRangesOverlap(incomingRanges, advertisement.peerSourceRanges) {
					s.server.access.Unlock()
					return E.New("peer source routes overlap with another user")
				}
			}
			sources = incoming
			sourceRanges = incomingRanges
		}
	}
	s.peerRoutes = routes
	s.peerSources = sources
	s.peerSourceRanges = sourceRanges
	s.server.advertisements = slices.DeleteFunc(s.server.advertisements, func(it *serverSession) bool {
		return it == s
	})
	if len(routes) > 0 || len(sourceRanges) > 0 {
		s.server.advertisements = append(s.server.advertisements, s)
	}
	s.server.access.Unlock()
	s.server.logger.InfoContext(s.ctx, "peer advertised ", len(routes), " routes")
	return nil
}

// The input must contain disjoint ranges sorted by address, as returned by
// IPSet.Ranges. A containing range must be the last one starting at or before r.
func sourceRangesContain(ranges []netipx.IPRange, r netipx.IPRange) bool {
	index, found := slices.BinarySearchFunc(ranges, r.From(), func(sourceRange netipx.IPRange, address netip.Addr) int {
		return sourceRange.From().Compare(address)
	})
	if !found {
		index--
	}
	return index >= 0 && ranges[index].From().BitLen() == r.From().BitLen() && !ranges[index].To().Less(r.To())
}

// Both inputs must contain disjoint ranges sorted by address, as returned by
// IPSet.Ranges. Advancing past each range once keeps the comparison linear.
func sourceRangesOverlap(left, right []netipx.IPRange) bool {
	for len(left) > 0 && len(right) > 0 {
		switch {
		case left[0].To().Less(right[0].From()):
			left = left[1:]
		case right[0].To().Less(left[0].From()):
			right = right[1:]
		default:
			return true
		}
	}
	return false
}

func (s *serverSession) handlePacket(buffer *buf.Buffer) {
	source, destination, protocol, valid := packetAddresses(buffer.Bytes())
	if !valid {
		buffer.Release()
		return
	}
	s.server.access.RLock()
	sourceOwner := s.server.sourceOwnerLocked(source)
	assignedOwner := s.server.addresses[source]
	allowedSource := assignedOwner == s || assignedOwner == nil && sourceOwner != nil && sourceOwner.user == s.user && rangesContain(s.peerRoutes, source)
	s.server.access.RUnlock()
	errorType := tun.ICMPErrorNoRoute
	switch {
	case !allowedSource:
		errorType = tun.ICMPErrorSourcePolicy
	case destination.IsLinkLocalUnicast() || destination.IsLinkLocalMulticast() || destination.IsInterfaceLocalMulticast():
		buffer.Release()
		return
	case !RoutesContain(s.advertisedRoutes, destination, protocol):
	default:
		target := s.server.lookup(destination, protocol)
		if target == nil && destination != s.server.inet4Address && destination != s.server.inet6Address && slices.ContainsFunc(s.server.pools, func(pool *addressPool) bool {
			return pool.prefix.Contains(destination)
		}) {
			errorType = tun.ICMPErrorAddressUnreachable
			break
		}
		if target == nil {
			err := s.server.handler.WaitWriteInboundBuffers([]*buf.Buffer{buffer})
			if err != nil {
				s.server.logger.DebugContext(s.ctx, E.Cause(err, "write packet to device"))
			}
			return
		}
		if !target.accepts(source, protocol) {
			break
		}
		if !decrementHopLimit(buffer.Bytes()) {
			errorType = tun.ICMPErrorHopLimitExceeded
			break
		}
		target.queue.WriteBuffers([]*buf.Buffer{buffer})
		return
	}
	reply, built := buildICMPError(buffer.Bytes(), errorType, s.server.inet4Address, s.server.inet6Address, 0, transportHTTP.CapsuleHeadroom)
	buffer.Release()
	if built {
		s.queue.WriteBuffers([]*buf.Buffer{reply})
	}
}

func (s *serverSession) handlePacketTooBig(buffer *buf.Buffer, mtu int) {
	reply, built := buildICMPError(buffer.Bytes(), tun.ICMPErrorPacketTooBig, s.server.inet4Address, s.server.inet6Address, mtu, s.server.receivedPacketHeadroom())
	buffer.Release()
	if !built {
		return
	}
	_, destination, protocol, _ := packetAddresses(reply.Bytes())
	target := s.server.lookup(destination, protocol)
	if target != nil {
		target.queue.WriteBuffers([]*buf.Buffer{reply})
		return
	}
	err := s.server.handler.WriteInboundBuffers([]*buf.Buffer{reply})
	if err != nil {
		s.server.logger.DebugContext(s.ctx, E.Cause(err, "write packet to device"))
	}
}
