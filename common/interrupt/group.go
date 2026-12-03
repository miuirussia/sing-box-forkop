package interrupt

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
)

type Group struct {
	access      sync.Mutex
	connections list.List[*groupConnItem]
}

type groupConnItem struct {
	conn       io.Closer
	socket     io.Closer
	isExternal bool
	retired    atomic.Bool
}

func NewGroup() *Group {
	return &Group{}
}

func (g *Group) Add(closer io.Closer, isExternal bool) (remove func()) {
	socket := nativeSocket(closer)
	g.access.Lock()
	defer g.access.Unlock()
	element := g.connections.PushBack(&groupConnItem{conn: closer, socket: socket, isExternal: isExternal})
	return func() {
		g.access.Lock()
		defer g.access.Unlock()
		g.connections.Remove(element)
	}
}

func (g *Group) NewConn(conn net.Conn, isExternal bool) net.Conn {
	socket := nativeSocket(conn)
	g.access.Lock()
	defer g.access.Unlock()
	item := g.connections.PushBack(&groupConnItem{conn: conn, socket: socket, isExternal: isExternal})
	return &Conn{Conn: conn, group: g, element: item}
}

func (g *Group) NewPacketConn(conn net.PacketConn, isExternal bool) net.PacketConn {
	socket := nativeSocket(conn)
	g.access.Lock()
	defer g.access.Unlock()
	item := g.connections.PushBack(&groupConnItem{conn: conn, socket: socket, isExternal: isExternal})
	return newPacketConn(g, conn, item)
}

func (g *Group) NewSingPacketConn(conn N.PacketConn, isExternal bool) N.PacketConn {
	socket := nativeSocket(conn)
	g.access.Lock()
	defer g.access.Unlock()
	item := g.connections.PushBack(&groupConnItem{conn: conn, socket: socket, isExternal: isExternal})
	return &SingPacketConn{PacketConn: conn, group: g, element: item}
}

func (g *Group) replaceable(element *list.Element[*groupConnItem]) bool {
	g.access.Lock()
	item := element.Value
	if item.socket != nil || item.retired.Load() {
		available := item.socket != nil
		g.access.Unlock()
		return available
	}
	g.access.Unlock()
	// An early handshake may expose its socket only after construction. Register
	// it before a copy loop captures the optimized handle, atomically with retirement.
	socket := nativeSocket(item.conn)
	g.access.Lock()
	defer g.access.Unlock()
	if !item.retired.Load() && item.socket == nil {
		item.socket = socket
	}
	return item.socket != nil
}

// close and detachment transfer ownership under the same lock. Socket teardown
// cannot wait behind a wrapper's Close while a pool retains an unwrapped handle.
func (g *Group) close(element *list.Element[*groupConnItem]) error {
	g.access.Lock()
	if element.Value.retired.Swap(true) {
		g.access.Unlock()
		return nil
	}
	g.connections.Remove(element)
	g.access.Unlock()
	item := element.Value
	err := item.interruptSocket()
	if item.socket == item.conn {
		return err
	}
	expireDeadline(item.conn)
	return item.closePhysical()
}

func (item *groupConnItem) interruptSocket() error {
	if item.socket != nil {
		return item.socket.Close()
	}
	return nil
}

func (item *groupConnItem) closePhysical() error {
	if item.socket == item.conn {
		return nil // Already closed by interruptSocket.
	}
	err := item.conn.Close()
	if item.socket != nil && errors.Is(err, net.ErrClosed) {
		return nil // The wrapper reached the socket we already interrupted.
	}
	return err
}

// Interrupt invokes onClosed after closing an eligible batch. Retained external
// connections and empty batches do not produce cleanup notifications.
func (g *Group) Interrupt(interruptExternalConnections bool, onClosed ...func()) {
	g.InterruptWhere(interruptExternalConnections, nil, onClosed...)
}

// InterruptDeferred retires the batch now and transfers physical cleanup to
// the caller. A non-nil cleanup must be called once. Empty batches return nil.
func (g *Group) InterruptDeferred(interruptExternalConnections bool, onClosed ...func()) func() {
	closers := g.detach(interruptExternalConnections, nil)
	if len(closers) == 0 {
		return nil
	}
	return func() { closeConnections(closers, onClosed) }
}

func (g *Group) InterruptWhere(interruptExternalConnections bool, match func(io.Closer) bool, onClosed ...func()) {
	closeConnections(g.detach(interruptExternalConnections, match), onClosed)
}

// InterruptAsync detaches connections before returning, so cleanup cannot
// block a provider callback or close connections added by its successor.
// The optional callbacks run after the detached batch has actually closed.
func (g *Group) InterruptAsync(interruptExternalConnections bool, onClosed ...func()) {
	g.InterruptWhereAsync(interruptExternalConnections, nil, onClosed...)
}

// InterruptWhereAsync retires only matching connections, detaching them before
// returning. The predicate must not block or call back into this group.
func (g *Group) InterruptWhereAsync(interruptExternalConnections bool, match func(io.Closer) bool, onClosed ...func()) {
	closers := g.detach(interruptExternalConnections, match)
	if len(closers) > 0 {
		go func() {
			closeConnections(closers, onClosed)
		}()
	}
}

func closeConnections(closers []*groupConnItem, onClosed []func()) {
	// Wake session read/write loops before any physical Close can block. Some
	// pools wait for those loops while removing a failed cached session.
	for _, closer := range closers {
		expireDeadline(closer.conn)
	}
	for _, closer := range closers {
		closer.closePhysical()
	}
	if len(closers) > 0 {
		for _, callback := range onClosed {
			if callback != nil {
				callback()
			}
		}
	}
}

func expireDeadline(closer io.Closer) {
	if conn, ok := closer.(interface{ SetDeadline(time.Time) error }); ok {
		_ = conn.SetDeadline(time.Now())
	}
}

func (g *Group) detach(interruptExternalConnections bool, match func(io.Closer) bool) []*groupConnItem {
	g.access.Lock()
	var closers []*groupConnItem
	for element := g.connections.Front(); element != nil; {
		nextElement := element.Next()
		if (!element.Value.isExternal || interruptExternalConnections) && (match == nil || match(element.Value.conn)) {
			element.Value.retired.Store(true)
			closers = append(closers, element.Value)
			g.connections.Remove(element)
		}
		element = nextElement
	}
	g.access.Unlock()
	// This phase only closes proven native sockets, never a potentially slow
	// wrapper. Finish it before returning or starting any physical cleanup.
	for _, item := range closers {
		item.interruptSocket()
	}
	return closers
}
