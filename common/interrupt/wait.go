package interrupt

import (
	"net"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Keep the cipher's optimized buffers behind the retirement fence. Exposing
// its waiter directly would let a session pool retain it across interruption.
func (c *Conn) CreateReadWaiter() (N.ReadWaiter, bool) {
	c.group.replaceable(c.element) // Register a socket exposed by a completed handshake.
	waiter, ok := bufio.CreateReadWaiter(c.Conn)
	if !ok {
		return nil, false
	}
	return &readWaiter{waiter, c.element.Value}, true
}

type readWaiter struct {
	N.ReadWaiter
	item *groupConnItem
}

func (w *readWaiter) WaitReadBuffer() (*buf.Buffer, error) {
	if w.item.retired.Load() {
		return nil, net.ErrClosed
	}
	buffer, err := w.ReadWaiter.WaitReadBuffer()
	if w.item.retired.Load() {
		buffer.Release()
		return nil, net.ErrClosed
	}
	return buffer, err
}

func (c *Conn) CreateVectorisedReadWaiter() (N.VectorisedReadWaiter, bool) {
	c.group.replaceable(c.element)
	waiter, ok := bufio.CreateVectorisedReadWaiter(c.Conn)
	if !ok {
		return nil, false
	}
	return &vectorisedReadWaiter{waiter, c.element.Value}, true
}

type vectorisedReadWaiter struct {
	N.VectorisedReadWaiter
	item *groupConnItem
}

func (w *vectorisedReadWaiter) WaitReadBuffers() ([]*buf.Buffer, error) {
	if w.item.retired.Load() {
		return nil, net.ErrClosed
	}
	buffers, err := w.VectorisedReadWaiter.WaitReadBuffers()
	if w.item.retired.Load() {
		releaseBuffers(buffers)
		return nil, net.ErrClosed
	}
	return buffers, err
}

func (c *PacketConn) CreateReadWaiter() (N.PacketReadWaiter, bool) {
	return newPacketReadWaiter(c.NetPacketConn, c.element.Value)
}

func (c *SingPacketConn) CreateReadWaiter() (N.PacketReadWaiter, bool) {
	return newPacketReadWaiter(c.PacketConn, c.element.Value)
}

func newPacketReadWaiter(conn N.PacketConn, item *groupConnItem) (N.PacketReadWaiter, bool) {
	waiter, ok := bufio.CreatePacketReadWaiter(conn)
	if !ok {
		return nil, false
	}
	return &packetReadWaiter{waiter, item}, true
}

type packetReadWaiter struct {
	N.PacketReadWaiter
	item *groupConnItem
}

func (w *packetReadWaiter) WaitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	if w.item.retired.Load() {
		return nil, M.Socksaddr{}, net.ErrClosed
	}
	buffer, destination, err := w.PacketReadWaiter.WaitReadPacket()
	if w.item.retired.Load() {
		buffer.Release()
		return nil, M.Socksaddr{}, net.ErrClosed
	}
	return buffer, destination, err
}

func (c *PacketConn) CreatePacketBatchReadWaiter() (N.PacketBatchReadWaiter, bool) {
	return newPacketBatchReadWaiter(c.NetPacketConn, c.element.Value)
}

func (c *SingPacketConn) CreatePacketBatchReadWaiter() (N.PacketBatchReadWaiter, bool) {
	return newPacketBatchReadWaiter(c.PacketConn, c.element.Value)
}

func newPacketBatchReadWaiter(conn N.PacketConn, item *groupConnItem) (N.PacketBatchReadWaiter, bool) {
	waiter, ok := bufio.CreatePacketBatchReadWaiter(conn)
	if !ok {
		return nil, false
	}
	return &packetBatchReadWaiter{waiter, item}, true
}

type packetBatchReadWaiter struct {
	N.PacketBatchReadWaiter
	item *groupConnItem
}

func (w *packetBatchReadWaiter) WaitReadPackets() ([]*buf.Buffer, []M.Socksaddr, error) {
	if w.item.retired.Load() {
		return nil, nil, net.ErrClosed
	}
	buffers, destinations, err := w.PacketBatchReadWaiter.WaitReadPackets()
	if w.item.retired.Load() {
		releaseBuffers(buffers)
		return nil, nil, net.ErrClosed
	}
	return buffers, destinations, err
}

func (c *PacketConn) CreateConnectedPacketBatchReadWaiter() (N.ConnectedPacketBatchReadWaiter, bool) {
	return newConnectedPacketBatchReadWaiter(c.NetPacketConn, c.element.Value)
}

func (c *SingPacketConn) CreateConnectedPacketBatchReadWaiter() (N.ConnectedPacketBatchReadWaiter, bool) {
	return newConnectedPacketBatchReadWaiter(c.PacketConn, c.element.Value)
}

func newConnectedPacketBatchReadWaiter(conn N.PacketConn, item *groupConnItem) (N.ConnectedPacketBatchReadWaiter, bool) {
	waiter, ok := bufio.CreateConnectedPacketBatchReadWaiter(conn)
	if !ok {
		return nil, false
	}
	return &connectedPacketBatchReadWaiter{waiter, item}, true
}

type connectedPacketBatchReadWaiter struct {
	N.ConnectedPacketBatchReadWaiter
	item *groupConnItem
}

func (w *connectedPacketBatchReadWaiter) WaitReadConnectedPackets() ([]*buf.Buffer, M.Socksaddr, error) {
	if w.item.retired.Load() {
		return nil, M.Socksaddr{}, net.ErrClosed
	}
	buffers, destination, err := w.ConnectedPacketBatchReadWaiter.WaitReadConnectedPackets()
	if w.item.retired.Load() {
		releaseBuffers(buffers)
		return nil, M.Socksaddr{}, net.ErrClosed
	}
	return buffers, destination, err
}

func releaseBuffers(buffers []*buf.Buffer) {
	for _, buffer := range buffers {
		buffer.Release()
	}
}
