package interrupt

import (
	"io"
	"net"
	"os"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
)

type Conn struct {
	net.Conn
	group   *Group
	element *list.Element[*groupConnItem]
}

// Retirement is a logical close. Session pools must see failed I/O even when
// the underlying Close is slow; an in-flight read must not publish late data.
func (c *Conn) Read(p []byte) (int, error) {
	if c.element.Value.retired.Load() {
		return 0, net.ErrClosed
	}
	n, err := c.Conn.Read(p)
	if c.element.Value.retired.Load() {
		return 0, net.ErrClosed
	}
	return n, err
}

func (c *Conn) Write(p []byte) (int, error) {
	if c.element.Value.retired.Load() {
		return 0, net.ErrClosed
	}
	n, err := c.Conn.Write(p)
	if c.element.Value.retired.Load() {
		return 0, net.ErrClosed
	}
	return n, err
}

func (c *Conn) ReadBuffer(buffer *buf.Buffer) error {
	if c.element.Value.retired.Load() {
		return net.ErrClosed
	}
	length := buffer.Len()
	reader := N.UnwrapReader(c.Conn)
	var err error
	if extended, ok := reader.(N.ExtendedReader); ok {
		err = extended.ReadBuffer(buffer)
	} else {
		wrapper := bufio.ExtendedReaderWrapper{Reader: reader}
		err = wrapper.ReadBuffer(buffer)
	}
	if c.element.Value.retired.Load() {
		buffer.Truncate(length)
		return net.ErrClosed
	}
	return err
}

func (c *Conn) WriteBuffer(buffer *buf.Buffer) error {
	if c.element.Value.retired.Load() {
		buffer.Release()
		return net.ErrClosed
	}
	writer := N.UnwrapWriter(c.Conn)
	var err error
	if extended, ok := writer.(N.ExtendedWriter); ok {
		err = extended.WriteBuffer(buffer)
	} else {
		wrapper := bufio.ExtendedWriterWrapper{Writer: writer}
		err = wrapper.WriteBuffer(buffer)
	}
	if c.element.Value.retired.Load() {
		return net.ErrClosed
	}
	return err
}

func (c *Conn) Close() error {
	return c.group.close(c.element)
}

func (c *Conn) CloseWrite() error {
	if c.element.Value.retired.Load() {
		return net.ErrClosed
	}
	if writer, ok := N.UnwrapWriter(c.Conn).(N.WriteCloser); ok {
		return writer.CloseWrite()
	}
	return os.ErrInvalid
}

// IsRetired includes inner groups: an unchanged selector may still wrap a
// transport retired by its selected URLTest. Retirement precedes a slow Close.
func IsRetired(conn net.Conn) bool {
	tracked, loaded := common.Cast[*Conn](conn)
	return loaded && (tracked.element.Value.retired.Load() || IsRetired(tracked.Conn))
}

func IsPacketRetired(conn net.PacketConn) bool {
	tracked, loaded := common.Cast[*PacketConn](conn)
	return loaded && (tracked.element.Value.retired.Load() || IsPacketRetired(tracked.NetPacketConn))
}

func (c *Conn) ReaderReplaceable() bool {
	// Captured socket handles are safe: retirement closes the socket before
	// waiting for any wrapper. Opaque transports retain the logical I/O fence.
	return c.group.replaceable(c.element)
}

func (c *Conn) WriterReplaceable() bool {
	return c.group.replaceable(c.element)
}

func (c *Conn) Upstream() any {
	return c.Conn
}

type PacketConn struct {
	N.NetPacketConn
	group   *Group
	element *list.Element[*groupConnItem]
}

func newPacketConn(group *Group, conn net.PacketConn, element *list.Element[*groupConnItem]) *PacketConn {
	return &PacketConn{NetPacketConn: bufio.NewPacketConn(conn), group: group, element: element}
}

func (c *PacketConn) Close() error {
	return c.group.close(c.element)
}

func (c *PacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.element.Value.retired.Load() {
		return 0, nil, net.ErrClosed
	}
	n, address, err := c.NetPacketConn.ReadFrom(p)
	if c.element.Value.retired.Load() {
		return 0, nil, net.ErrClosed
	}
	return n, address, err
}

func (c *PacketConn) WriteTo(p []byte, address net.Addr) (int, error) {
	if c.element.Value.retired.Load() {
		return 0, net.ErrClosed
	}
	n, err := c.NetPacketConn.WriteTo(p, address)
	if c.element.Value.retired.Load() {
		return 0, net.ErrClosed
	}
	return n, err
}

func (c *PacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	return readPacket(c.NetPacketConn, buffer, c.element.Value)
}

func (c *PacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	return writePacket(c.NetPacketConn, buffer, destination, c.element.Value)
}

func (c *PacketConn) ReaderReplaceable() bool {
	return c.group.replaceable(c.element)
}

func (c *PacketConn) WriterReplaceable() bool {
	return c.group.replaceable(c.element)
}

func (c *PacketConn) Upstream() any {
	return c.NetPacketConn
}

type SingPacketConn struct {
	N.PacketConn
	group   *Group
	element *list.Element[*groupConnItem]
}

func (c *SingPacketConn) Close() error {
	return c.group.close(c.element)
}

func (c *SingPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	return readPacket(c.PacketConn, buffer, c.element.Value)
}

func (c *SingPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	return writePacket(c.PacketConn, buffer, destination, c.element.Value)
}

func (c *SingPacketConn) ReaderReplaceable() bool {
	return c.group.replaceable(c.element)
}

func (c *SingPacketConn) WriterReplaceable() bool {
	return c.group.replaceable(c.element)
}

func (c *SingPacketConn) Upstream() any {
	return c.PacketConn
}

// Only follow replaceable I/O layers. Following arbitrary Upstream pointers
// could close a shared multiplex transport when retiring just one stream.
func nativeSocket(closer io.Closer) io.Closer {
	if conn, ok := closer.(net.Conn); ok {
		reader, writer := N.UnwrapReader(conn), N.UnwrapWriter(conn)
		switch socket := reader.(type) {
		case *net.TCPConn:
			if writer == socket {
				return socket
			}
		case *net.UDPConn:
			if writer == socket {
				return socket
			}
		case *net.UnixConn:
			if writer == socket {
				return socket
			}
		}
	}
	var packet N.PacketConn
	if conn, ok := closer.(net.PacketConn); ok {
		packet = bufio.NewPacketConn(conn)
	} else {
		packet, _ = closer.(N.PacketConn)
	}
	if packet != nil {
		reader, writer := N.UnwrapPacketReader(packet), N.UnwrapPacketWriter(packet)
		if socket, ok := reader.(*bufio.ExtendedUDPConn); ok && writer == socket {
			return socket.UDPConn
		}
	}
	return nil
}

func readPacket(conn N.PacketConn, buffer *buf.Buffer, item *groupConnItem) (M.Socksaddr, error) {
	if item.retired.Load() {
		return M.Socksaddr{}, net.ErrClosed
	}
	length := buffer.Len()
	address, err := conn.ReadPacket(buffer)
	if item.retired.Load() {
		buffer.Truncate(length)
		return M.Socksaddr{}, net.ErrClosed
	}
	return address, err
}

func writePacket(conn N.PacketConn, buffer *buf.Buffer, destination M.Socksaddr, item *groupConnItem) error {
	if item.retired.Load() {
		buffer.Release()
		return net.ErrClosed
	}
	err := conn.WritePacket(buffer, destination)
	if item.retired.Load() {
		return net.ErrClosed
	}
	return err
}
