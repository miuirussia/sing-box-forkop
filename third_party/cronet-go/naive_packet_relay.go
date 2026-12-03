package cronet

import (
	"encoding/binary"
	"io"
	"net"
	"sync"
)

// framedPacketConn matches ConnectedDatagramClientSocket's stream framing.
type framedPacketConn struct {
	net.Conn
	readAccess  sync.Mutex
	writeAccess sync.Mutex
}

func (c *framedPacketConn) Read(p []byte) (int, error) {
	c.readAccess.Lock()
	defer c.readAccess.Unlock()
	var header [2]byte
	if _, err := io.ReadFull(c.Conn, header[:]); err != nil {
		return 0, err
	}
	length := int(binary.BigEndian.Uint16(header[:]))
	n, err := io.ReadFull(c.Conn, p[:min(length, len(p))])
	if err == nil && length > n {
		// Match a datagram socket: discard the part that did not fit.
		_, err = io.CopyN(io.Discard, c.Conn, int64(length-n))
	}
	return n, err
}

func (c *framedPacketConn) Write(p []byte) (int, error) {
	if len(p) > 65535 {
		return 0, io.ErrShortBuffer
	}
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	var header [2]byte
	binary.BigEndian.PutUint16(header[:], uint16(len(p)))
	buffers := net.Buffers{header[:], p}
	n, err := buffers.WriteTo(c.Conn)
	return max(0, int(n)-len(header)), err
}

func (c *framedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Read(p)
	if err != nil {
		return n, nil, err
	}
	return n, c.RemoteAddr(), nil
}

func (c *framedPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.Write(p)
}
