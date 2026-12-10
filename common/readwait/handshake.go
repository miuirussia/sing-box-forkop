package readwait

import (
	"io"
	"net"
)

// NewQUICStreamConnWithHandshake observes clients whose Read parses a response
// before reading their QUIC stream, but which expose only a write handshake.
// accepted checks a bounded, non-consuming view of the wire response; the
// original client still consumes it and supplies all protocol errors.
func NewQUICStreamConnWithHandshake(conn net.Conn, maxResponseSize int, accepted func(io.Reader) bool) net.Conn {
	stream, loaded := conn.(quicStream)
	if !loaded {
		return NewQUICStreamConn(conn)
	}
	return &quicHandshakeConn{
		Conn: conn, upstream: NewQUICStreamConn(conn), stream: stream,
		maxResponseSize: maxResponseSize, accepted: accepted,
	}
}

type quicHandshakeConn struct {
	net.Conn
	upstream        net.Conn
	stream          quicStream
	maxResponseSize int
	accepted        func(io.Reader) bool
	responseRead    bool
}

func (c *quicHandshakeConn) Read(p []byte) (int, error) {
	if c.responseRead {
		return c.Conn.Read(p)
	}
	accepted := c.accepted(&quicPeekReader{stream: c.stream, limit: c.maxResponseSize})
	_, err := c.Conn.Read(nil)
	// An accepted response followed immediately by FIN is still a successful
	// handshake. An empty Read can report that FIN after consuming the header.
	c.responseRead = accepted || err == nil
	return 0, err
}

func (c *quicHandshakeConn) NeedHandshakeForRead() bool { return !c.responseRead }
func (c *quicHandshakeConn) ReaderReplaceable() bool    { return c.responseRead }
func (c *quicHandshakeConn) WriterReplaceable() bool    { return true }
func (c *quicHandshakeConn) Upstream() any              { return c.upstream }

type quicPeekReader struct {
	stream quicStream
	limit  int
	buffer []byte
	offset int
}

func (r *quicPeekReader) Read(p []byte) (int, error) {
	if len(p) > r.limit-r.offset {
		return 0, io.ErrUnexpectedEOF
	}
	size := r.offset + len(p)
	if size > len(r.buffer) {
		r.buffer = append(r.buffer, make([]byte, size-len(r.buffer))...)
	}
	n, err := r.stream.Peek(r.buffer[:size])
	if n < r.offset {
		return 0, err
	}
	n = copy(p, r.buffer[r.offset:n])
	r.offset += n
	return n, err
}
