package dialer

import (
	"context"
	"io"
	"maps"
	"net"
	"reflect"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/interrupt"
	N "github.com/sagernet/sing/common/network"
)

type detourOwnerKey struct{}

type detourOwner struct {
	access      sync.Mutex
	connections map[*detourConnection]struct{}
	attempts    map[*detourFailure]map[detourOwnerPathKey]*detourOwnerPath
}

type detourConnection struct {
	dialer  *DetourDialer
	network string
	member  adapter.Outbound
	closer  io.Closer
}

type detourOwnerPathKey struct {
	dialer  *DetourDialer
	member  adapter.Outbound
	network string
}

type detourOwnerPath struct {
	member      adapter.Outbound
	network     string
	handlers    []func(error)
	connections int
}

// ContextWithOutboundDetours binds construction-time dialers to their outbound
// without retaining outbound instances in a global registry.
func ContextWithOutboundDetours(ctx context.Context) (context.Context, func(adapter.Outbound)) {
	owner := &detourOwner{
		connections: make(map[*detourConnection]struct{}),
		attempts:    make(map[*detourFailure]map[detourOwnerPathKey]*detourOwnerPath),
	}
	return context.WithValue(ctx, detourOwnerKey{}, owner), func(outbound adapter.Outbound) {
		if tracked, ok := outbound.(interface{ SetDetourFailureTracker(func(context.Context)) }); ok {
			tracked.SetDetourFailureTracker(owner.track)
		}
	}
}

// TrackOutboundDetours snapshots reusable transports before a new stream or
// probe, including transports created on a client lifetime context.
func TrackOutboundDetours(ctx context.Context, outbound N.Dialer) {
	if tracker, ok := outbound.(interface{ TrackDetourFailure(context.Context) }); ok {
		tracker.TrackDetourFailure(ctx)
	}
}

func (o *detourOwner) track(ctx context.Context) {
	failure, _ := ctx.Value(detourFailureKey{}).(*detourFailure)
	if failure == nil {
		return
	}
	failure.access.Lock()
	defer failure.access.Unlock()
	if failure.done.Load() {
		return
	}
	o.access.Lock()
	if _, loaded := o.attempts[failure]; loaded {
		o.access.Unlock()
		return
	}
	paths := make(map[detourOwnerPathKey]*detourOwnerPath)
	for connection := range o.connections {
		var retired bool
		switch conn := connection.closer.(type) {
		case net.Conn:
			retired = interrupt.IsRetired(conn)
		case net.PacketConn:
			retired = interrupt.IsPacketRetired(conn)
		}
		if retired {
			delete(o.connections, connection)
			continue
		}
		if connection.member != nil {
			key := detourOwnerPathKey{connection.dialer, connection.member, connection.network}
			if paths[key] == nil {
				paths[key] = &detourOwnerPath{member: connection.member, network: connection.network}
			}
			paths[key].connections++
		}
	}
	o.attempts[failure] = paths
	initialPaths := maps.Clone(paths)
	o.access.Unlock()
	failure.collectors = append(failure.collectors, func() []func(error) {
		o.access.Lock()
		defer o.access.Unlock()
		delete(o.attempts, failure)
		// A pooled client can hold several sockets. Attribute only when all
		// sockets of one dialer used the same concrete carrier; its stream API
		// cannot identify a socket when different carriers coexist.
		members := make(map[*DetourDialer]*detourOwnerPath)
		ambiguous := make(map[*DetourDialer]bool)
		for key, path := range paths {
			if previous := members[key.dialer]; previous != nil && (previous.member != path.member || previous.network != path.network) {
				ambiguous[key.dialer] = true
			}
			members[key.dialer] = path
		}
		var handlers []func(error)
		for key, path := range paths {
			if !ambiguous[key.dialer] {
				handlers = append(handlers, path.handlers...)
			}
		}
		return handlers
	})
	// Reporter callbacks acquire group locks, so do not hold the owner lock.
	for key, path := range initialPaths {
		handlers := detourFailureHandlers(key.dialer.outboundManager, path.member, path.network)
		o.access.Lock()
		path.handlers = handlers
		o.access.Unlock()
	}
}

func (c *detourConnection) observe(member adapter.Outbound) {
	if !reflect.ValueOf(member).Comparable() {
		return
	}
	o := c.dialer.owner
	o.access.Lock()
	if _, active := o.connections[c]; !active {
		o.access.Unlock()
		return
	}
	previous := c.member
	if previous == member {
		o.access.Unlock()
		return
	}
	c.member = member
	key := detourOwnerPathKey{c.dialer, member, c.network}
	var observed []*detourOwnerPath
	for failure, paths := range o.attempts {
		if failure.done.Load() {
			continue
		}
		// A fallback can replace a candidate within the same connection.
		// Only independently observed connections make its carrier ambiguous.
		if previous != nil {
			previousKey := detourOwnerPathKey{c.dialer, previous, c.network}
			if previousPath := paths[previousKey]; previousPath != nil {
				previousPath.connections--
				if previousPath.connections == 0 {
					delete(paths, previousKey)
				}
			}
		}
		if paths[key] == nil {
			path := &detourOwnerPath{member: member, network: c.network}
			paths[key] = path
			observed = append(observed, path)
		}
		paths[key].connections++
	}
	o.access.Unlock()
	if len(observed) == 0 {
		return
	}
	handlers := detourFailureHandlers(c.dialer.outboundManager, member, c.network)
	o.access.Lock()
	for _, path := range observed {
		path.handlers = handlers
	}
	o.access.Unlock()
}

func (c *detourConnection) close() {
	o := c.dialer.owner
	o.access.Lock()
	// Attempts retain this observation: a failed stream can close its carrier
	// before reporting, and another independent socket may still be in use.
	delete(o.connections, c)
	o.access.Unlock()
}

func (c *detourConnection) track(closer io.Closer) bool {
	if c == nil || c.dialer.owner == nil {
		return false
	}
	if closer == nil {
		c.close()
		return false
	}
	c.dialer.owner.access.Lock()
	c.closer = closer
	c.dialer.owner.access.Unlock()
	return true
}

type detourOwnedConn struct {
	net.Conn
	connection *detourConnection
}

func (c *detourOwnedConn) Close() error {
	c.connection.close()
	return c.Conn.Close()
}

func (c *detourOwnedConn) ReaderReplaceable() bool { return true }
func (c *detourOwnedConn) WriterReplaceable() bool { return true }
func (c *detourOwnedConn) Upstream() any           { return c.Conn }

type detourOwnedPacketConn struct {
	net.PacketConn
	connection *detourConnection
}

func (c *detourOwnedPacketConn) Close() error {
	c.connection.close()
	return c.PacketConn.Close()
}

func (c *detourOwnedPacketConn) ReaderReplaceable() bool { return true }
func (c *detourOwnedPacketConn) WriterReplaceable() bool { return true }
func (c *detourOwnedPacketConn) Upstream() any           { return c.PacketConn }
