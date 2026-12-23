package openvpn

import (
	"net/netip"
	"sync"

	"github.com/sagernet/sing-tun/gtcpip/header"
)

type peerRoute struct {
	peerAddress string
	username    string
	session     *tlsPeerSession
	identity    PeerIdentity
	queue       OutboundQueue
}

type peerRouteRegistry struct {
	access sync.RWMutex
	routes map[netip.Addr]peerRoute
}

type peerRouteLookup struct {
	route       peerRoute
	destination netip.Addr
	found       bool
}

type peerSourceOwnership struct {
	sourceAddress netip.Addr
	owned         bool
}

func newPeerRouteRegistry() *peerRouteRegistry {
	return &peerRouteRegistry{
		routes: make(map[netip.Addr]peerRoute),
	}
}

func (r *peerRouteRegistry) Register(address netip.Addr, peerAddress string, session *tlsPeerSession, identity PeerIdentity, queues ...OutboundQueue) {
	if !address.IsValid() || peerAddress == "" {
		return
	}
	r.access.Lock()
	defer r.access.Unlock()
	var queue OutboundQueue
	if len(queues) > 0 {
		queue = queues[0]
	}
	r.routes[address] = peerRoute{
		queue:       queue,
		peerAddress: peerAddress,
		username:    identity.Username,
		session:     session,
		identity:    identity,
	}
}

func (r *peerRouteRegistry) LookupIdentity(address netip.Addr) (PeerIdentity, bool) {
	r.access.RLock()
	defer r.access.RUnlock()
	route, found := r.routes[address]
	if !found || route.session == nil {
		return PeerIdentity{}, false
	}
	return route.identity, true
}

func (r *peerRouteRegistry) Unregister(address netip.Addr) {
	if !address.IsValid() {
		return
	}
	r.access.Lock()
	defer r.access.Unlock()
	delete(r.routes, address)
}

func (r *peerRouteRegistry) Username(address netip.Addr) string {
	r.access.RLock()
	defer r.access.RUnlock()
	return r.routes[address].username
}

func (r *peerRouteRegistry) Lookup(destination netip.Addr) peerRoute {
	r.access.RLock()
	defer r.access.RUnlock()
	return r.routes[destination]
}

func (r *peerRouteRegistry) LookupPackets(ipPackets [][]byte) []peerRouteLookup {
	lookups := make([]peerRouteLookup, len(ipPackets))
	r.access.RLock()
	defer r.access.RUnlock()
	for i, ipPacket := range ipPackets {
		_, destination := header.IPAddresses(ipPacket)
		if !destination.IsValid() {
			continue
		}
		lookups[i].destination = destination
		lookups[i].route, lookups[i].found = r.routes[destination]
	}
	return lookups
}

// Upstream OpenVPN 2.x performs this check with
// multi_get_instance_by_virtual_addr() after decrypting a packet.  It currently
// has no ownership-learning model for IPv6 link-local addresses, so reject them
// rather than accepting an address that cannot be associated with a peer.
func (r *peerRouteRegistry) SourcesOwnedBy(ipPackets [][]byte, session *tlsPeerSession) []peerSourceOwnership {
	ownerships := make([]peerSourceOwnership, len(ipPackets))
	for i, ipPacket := range ipPackets {
		sourceAddress := sourceFromIPPacket(ipPacket)
		ownerships[i].sourceAddress = sourceAddress
		ownerships[i].owned = sourceAddress.IsValid() && session != nil && !(sourceAddress.Is6() && sourceAddress.IsLinkLocalUnicast())
	}
	r.access.RLock()
	defer r.access.RUnlock()
	for i := range ownerships {
		if !ownerships[i].owned {
			continue
		}
		owner, found := r.routes[ownerships[i].sourceAddress]
		ownerships[i].owned = found && owner.session == session
	}
	return ownerships
}

func sourceFromIPPacket(packet []byte) netip.Addr {
	if header.IPPacketLength(packet) != len(packet) {
		return netip.Addr{}
	}
	source, _ := header.IPAddresses(packet)
	return source
}
