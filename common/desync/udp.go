package desync

import (
	"context"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing-box/common/tlsspoof"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

const maxDestinations = 1024

type udpAction struct {
	extension string
	data      []byte
	ttl       int
	repeats   int
}

// UDP programs operate on datagram payloads, just like Zapret2's fake/udplen.
// udplen appends pattern bytes outside QUIC authentication; it does not rewrite
// packet numbers, CRYPTO frames or endpoint-authenticated application data.
func planUDP(b []byte, stages []option.DesyncStage) ([]udpAction, []byte, error) {
	actions := make([]udpAction, 0, len(stages))
	wire := b
	for _, stage := range stages {
		switch stage.Kind {
		case "fake":
			var fake []byte
			var err error
			if stage.Blob == "reasm_data" {
				fake = append([]byte(nil), wire...)
			} else {
				fake, err = resolveStageBlob(wire, stage)
			}
			if err != nil {
				return nil, nil, err
			}
			if len(fake) > 65507 {
				return nil, nil, fmt.Errorf("desync: fake exceeds UDP payload size")
			}
			actions = append(actions, udpAction{data: fake, ttl: stage.IPTTL, extension: stage.IPv6Ext, repeats: max(1, stage.Repeats)})
		case "udplen":
			if len(wire) < stage.Min || stage.Max > 0 && len(wire) > stage.Max {
				continue
			}
			size := len(wire) + stage.Increment
			if size < 1 {
				continue
			}
			if size > 65507 {
				return nil, nil, fmt.Errorf("desync: udplen exceeds UDP payload size")
			}
			if stage.Increment < 0 {
				wire = wire[:size]
				continue
			}
			pattern, err := stagePattern(wire, stage.Pattern)
			if err != nil {
				return nil, nil, err
			}
			wire = append(append([]byte(nil), wire...), repeatPattern(pattern, stage.Increment)...)
		case "stunpad":
			if len(wire) < stage.Min || stage.Max > 0 && len(wire) > stage.Max {
				continue
			}
			var err error
			wire, err = padSTUN(wire, stage)
			if err != nil {
				return nil, nil, err
			}
		}
	}
	return actions, wire, nil
}

// UDPCallbacks observes application sends, injected fakes and received datagrams.
// Select runs under the session write lock; Receive can run concurrently.
type UDPCallbacks struct {
	Select  func([]byte, net.Addr) (option.DesyncOptions, error)
	Receive func(int, net.Addr)
	// ReadStart/ReadDone bracket each caller read, including errors and empty
	// results. ReadDone borrows the returned bytes only for this call.
	ReadStart func()
	ReadDone  func([]byte, net.Addr, error)
	// WriteDone includes early deadline errors, before Select can run. Its
	// payload is the original application datagram, borrowed until return.
	WriteDone func([]byte, net.Addr, int, error)
	// Deadlines reports successfully installed caller read/write deadlines.
	Deadlines func(time.Time, time.Time)
	// ReceivePacket borrows the caller's read buffer for protocol correlation.
	ReceivePacket func([]byte, net.Addr)
	// Fake runs before injection, so a fast decoy response can be excluded.
	Fake func([]byte, net.Addr)
	// Sent reports completion of the application send, including transformations.
	// False includes errors and short/unsent datagrams; fakes never invoke Sent.
	Sent  func([]byte, net.Addr, bool)
	Close func()
}

type udpState struct {
	socket        any
	callbacks     *UDPCallbacks
	deadlineMu    sync.Mutex
	readDeadline  time.Time
	writeDeadline time.Time
	closed        chan struct{}
	mu            sync.Mutex
	opts          option.DesyncOptions
	counts        map[string]uint64
	ctx           context.Context
	stop          func() bool
	closeOnce     sync.Once
	closeErr      error
	close         func() error
}

func newUDPState(ctx context.Context, o option.DesyncOptions, closeConn func() error, callbacks *UDPCallbacks, socket any) (*udpState, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := Validate(o); err != nil {
		return nil, err
	}
	s := &udpState{ctx: ctx, opts: o, callbacks: callbacks, socket: socket, counts: make(map[string]uint64), closed: make(chan struct{}), close: closeConn}
	s.stop = context.AfterFunc(ctx, func() { s.Close() })
	return s, nil
}
func (s *udpState) Close() error {
	s.closeOnce.Do(func() {
		close(s.closed)
		s.closeErr = s.close()
		if s.callbacks != nil && s.callbacks.Close != nil {
			s.callbacks.Close()
		}
	})
	s.mu.Lock()
	s.mu.Unlock()
	return s.closeErr
}

func (s *udpState) write(b []byte, key string, addr net.Addr, send func([]byte) (int, error), ttl func(int, func([]byte) (int, error), func(func([]byte) (int, error)) error) error) (written int, writeErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.callbacks != nil && s.callbacks.WriteDone != nil {
		defer func() { s.callbacks.WriteDone(b, addr, written, writeErr) }()
	}
	if err := s.writeError(); err != nil {
		return 0, err
	}
	opts := s.opts
	if s.callbacks != nil && s.callbacks.Select != nil {
		var err error
		opts, err = s.callbacks.Select(b, addr)
		if err != nil {
			return 0, err
		}
	}
	if s.callbacks != nil && s.callbacks.Sent != nil {
		defer func() { s.callbacks.Sent(b, addr, writeErr == nil && written == len(b)) }()
	}
	// The range counts outgoing datagrams, including earlier payloads that did
	// not match a stage. Ports outside every UDP profile need no flow state.
	if selectProfile(opts, "udp", addr, "") == nil {
		return send(b)
	}
	count, exists := s.counts[key]
	if !exists && len(s.counts) >= maxDestinations {
		return 0, fmt.Errorf("desync: UDP destination limit (%d) reached", maxDestinations)
	}
	count++
	s.counts[key] = count
	p := selectProfile(opts, "udp", addr, udpPayloadType(b))
	if p == nil {
		return send(b)
	}
	first, last, _ := option.ParseDesyncUDPRange(p.OutRange)
	if count < uint64(first) || count > uint64(last) {
		return send(b)
	}
	actions, wire, err := planUDP(b, matchingStages(p.Stages, udpPayloadType(b)))
	if err != nil {
		return 0, err
	}
	injectors := make(map[int]*tlsspoof.UDPInjector)
	defer func() {
		for _, injector := range injectors {
			injector.Close()
		}
	}()
	for i, action := range actions {
		if action.extension == "" {
			continue
		}
		if !M.SocksaddrFromNet(addr).Addr.Is6() {
			return 0, fmt.Errorf("desync: UDP IPv6 extensions require an IPv6 destination")
		}
		injector, err := tlsspoof.NewUDPInjector(s.socket, addr)
		if err != nil {
			return 0, err
		}
		injectors[i] = injector
	}
	for index, action := range actions {
		if s.callbacks != nil && s.callbacks.Fake != nil {
			s.callbacks.Fake(action.data, addr)
		}
		if injector := injectors[index]; injector != nil {
			for range action.repeats {
				if err := s.writeError(); err != nil {
					return 0, err
				}
				if err := injector.SendWithExtension(action.data, action.ttl, action.extension); err != nil {
					return 0, err
				}
			}
			continue
		}
		err = ttl(action.ttl, send, func(write func([]byte) (int, error)) error {
			for range action.repeats {
				if err := s.writeError(); err != nil {
					return err
				}
				n, err := write(action.data)
				if err != nil {
					return err
				}
				if n != len(action.data) {
					return fmt.Errorf("desync: partial fake UDP datagram")
				}
			}
			return nil
		})
		if err != nil {
			return 0, err
		}
	}
	if err := s.writeError(); err != nil {
		return 0, err
	}
	n, err := send(wire)
	if err != nil {
		return 0, err
	}
	if n != len(wire) {
		return 0, fmt.Errorf("desync: partial UDP datagram")
	}
	return len(b), nil
}

type UDPConn struct {
	net.Conn
	state *udpState
}

func NewUDPConn(ctx context.Context, conn net.Conn, o option.DesyncOptions) (net.Conn, error) {
	return NewUDPConnWithCallbacks(ctx, conn, o, nil)
}
func NewUDPConnWithCallbacks(ctx context.Context, conn net.Conn, o option.DesyncOptions, callbacks *UDPCallbacks) (net.Conn, error) {
	s, err := newUDPState(ctx, o, conn.Close, callbacks, conn)
	if err != nil {
		return nil, err
	}
	return &UDPConn{conn, s}, nil
}
func (c *UDPConn) Read(b []byte) (int, error) {
	c.state.beginRead()
	n, err := c.Conn.Read(b)
	if c.state.callbacks != nil && c.state.callbacks.ReadDone != nil {
		c.state.endRead(b[:n], c.RemoteAddr(), err)
	}
	if n > 0 && c.state.callbacks != nil && c.state.callbacks.ReceivePacket != nil {
		c.state.callbacks.ReceivePacket(b[:n], c.RemoteAddr())
	}
	if n > 0 && c.state.callbacks != nil && c.state.callbacks.Receive != nil {
		c.state.callbacks.Receive(n, c.RemoteAddr())
	}
	return n, err
}
func (c *UDPConn) ReaderReplaceable() bool { return false }
func (c *UDPConn) Write(b []byte) (int, error) {
	return c.state.write(b, c.RemoteAddr().String(), c.RemoteAddr(), c.Conn.Write, func(ttl int, send func([]byte) (int, error), burst func(func([]byte) (int, error)) error) error {
		return withUDPTTL(c.Conn, c.RemoteAddr(), ttl, send, burst)
	})
}
func (c *UDPConn) Close() error {
	if c.state.stop != nil {
		c.state.stop()
	}
	return c.state.Close()
}
func (c *UDPConn) Upstream() any           { return c.Conn }
func (c *UDPConn) WriterReplaceable() bool { return false }

type PacketConn struct {
	net.PacketConn
	state *udpState
}

func NewPacketConn(ctx context.Context, conn net.PacketConn, o option.DesyncOptions) (net.PacketConn, error) {
	return NewPacketConnWithCallbacks(ctx, conn, o, nil)
}
func NewPacketConnWithCallbacks(ctx context.Context, conn net.PacketConn, o option.DesyncOptions, callbacks *UDPCallbacks) (net.PacketConn, error) {
	s, err := newUDPState(ctx, o, conn.Close, callbacks, conn)
	if err != nil {
		return nil, err
	}
	return &PacketConn{conn, s}, nil
}
func (c *PacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	c.state.beginRead()
	n, addr, err := c.PacketConn.ReadFrom(b)
	c.state.endRead(b[:n], addr, err)
	if n > 0 && c.state.callbacks != nil && c.state.callbacks.ReceivePacket != nil {
		c.state.callbacks.ReceivePacket(b[:n], addr)
	}
	if n > 0 && c.state.callbacks != nil && c.state.callbacks.Receive != nil {
		c.state.callbacks.Receive(n, addr)
	}
	return n, addr, err
}
func (c *PacketConn) ReaderReplaceable() bool { return false }
func (c *PacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if addr == nil {
		return 0, fmt.Errorf("desync: missing UDP destination")
	}
	return c.state.write(b, udpDestinationKey(addr), addr, func(b []byte) (int, error) { return c.PacketConn.WriteTo(b, addr) }, func(ttl int, send func([]byte) (int, error), burst func(func([]byte) (int, error)) error) error {
		return withUDPTTL(c.PacketConn, addr, ttl, send, burst)
	})
}
func (c *PacketConn) Close() error {
	if c.state.stop != nil {
		c.state.stop()
	}
	return c.state.Close()
}
func (c *PacketConn) Upstream() any           { return c.PacketConn }
func (c *PacketConn) WriterReplaceable() bool { return false }

// Fake and real datagrams share the session socket and source tuple.
var _ net.Conn = (*UDPConn)(nil)
var _ net.PacketConn = (*PacketConn)(nil)

func udpDestinationKey(addr net.Addr) string {
	endpoint := M.AddrPortFromNet(addr)
	if udp, ok := addr.(*net.UDPAddr); ok {
		endpoint = udp.AddrPort()
	}
	if endpoint.IsValid() {
		return M.SocksaddrFrom(endpoint.Addr().Unmap(), endpoint.Port()).String()
	}
	return addr.String()
}

func (s *udpState) writeError() error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	select {
	case <-s.closed:
		return net.ErrClosed
	default:
	}
	s.deadlineMu.Lock()
	deadline := s.writeDeadline
	s.deadlineMu.Unlock()
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return os.ErrDeadlineExceeded
	}
	return nil
}
func (s *udpState) beginRead() {
	if s.callbacks != nil && s.callbacks.ReadStart != nil {
		s.callbacks.ReadStart()
	}
}

func (s *udpState) endRead(payload []byte, addr net.Addr, err error) {
	if s.callbacks != nil && s.callbacks.ReadDone != nil {
		s.callbacks.ReadDone(payload, addr, err)
	}
}

func (s *udpState) setDeadline(t time.Time, read, write bool, set func(time.Time) error) error {
	s.deadlineMu.Lock()
	defer s.deadlineMu.Unlock()
	if err := set(t); err != nil {
		return err
	}
	if read {
		s.readDeadline = t
	}
	if write {
		s.writeDeadline = t
	}
	if s.callbacks != nil && s.callbacks.Deadlines != nil {
		s.callbacks.Deadlines(s.readDeadline, s.writeDeadline)
	}
	return nil
}
func (c *UDPConn) SetReadDeadline(t time.Time) error {
	return c.state.setDeadline(t, true, false, c.Conn.SetReadDeadline)
}
func (c *UDPConn) SetWriteDeadline(t time.Time) error {
	return c.state.setDeadline(t, false, true, c.Conn.SetWriteDeadline)
}
func (c *UDPConn) SetDeadline(t time.Time) error {
	return c.state.setDeadline(t, true, true, c.Conn.SetDeadline)
}
func (c *PacketConn) SetReadDeadline(t time.Time) error {
	return c.state.setDeadline(t, true, false, c.PacketConn.SetReadDeadline)
}
func (c *PacketConn) SetWriteDeadline(t time.Time) error {
	return c.state.setDeadline(t, false, true, c.PacketConn.SetWriteDeadline)
}
func (c *PacketConn) SetDeadline(t time.Time) error {
	return c.state.setDeadline(t, true, true, c.PacketConn.SetDeadline)
}
