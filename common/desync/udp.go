package desync

import (
	"context"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

const maxDestinations = 1024

type udpAction struct {
	data    []byte
	ttl     int
	repeats int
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
				fake, err = resolveBlob(wire, stage.Blob, "")
			}
			if err != nil {
				return nil, nil, err
			}
			if len(fake) > 65507 {
				return nil, nil, fmt.Errorf("desync: fake exceeds UDP payload size")
			}
			actions = append(actions, udpAction{data: fake, ttl: stage.IPTTL, repeats: max(1, stage.Repeats)})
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
		}
	}
	return actions, wire, nil
}

type udpState struct {
	deadlineMu    sync.Mutex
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

func newUDPState(ctx context.Context, o option.DesyncOptions, closeConn func() error) (*udpState, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := Validate(o); err != nil {
		return nil, err
	}
	s := &udpState{ctx: ctx, opts: o, counts: make(map[string]uint64), closed: make(chan struct{}), close: closeConn}
	s.stop = context.AfterFunc(ctx, func() { s.Close() })
	return s, nil
}
func (s *udpState) Close() error {
	s.closeOnce.Do(func() { close(s.closed); s.closeErr = s.close() })
	s.mu.Lock()
	s.mu.Unlock()
	return s.closeErr
}

func (s *udpState) write(b []byte, key string, addr net.Addr, send func([]byte) (int, error), ttl func(int, func([]byte) (int, error), func(func([]byte) (int, error)) error) error) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writeError(); err != nil {
		return 0, err
	}
	// The range counts outgoing datagrams, including earlier payloads that did
	// not match a stage. Ports outside every UDP profile need no flow state.
	if selectProfile(s.opts, "udp", addr, "") == nil {
		return send(b)
	}
	count, exists := s.counts[key]
	if !exists && len(s.counts) >= maxDestinations {
		return 0, fmt.Errorf("desync: UDP destination limit (%d) reached", maxDestinations)
	}
	count++
	s.counts[key] = count
	p := selectProfile(s.opts, "udp", addr, udpPayloadType(b))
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
	for _, action := range actions {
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
	s, err := newUDPState(ctx, o, conn.Close)
	if err != nil {
		return nil, err
	}
	return &UDPConn{conn, s}, nil
}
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
	s, err := newUDPState(ctx, o, conn.Close)
	if err != nil {
		return nil, err
	}
	return &PacketConn{conn, s}, nil
}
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
func (s *udpState) setDeadline(t time.Time, set func(time.Time) error) error {
	s.deadlineMu.Lock()
	defer s.deadlineMu.Unlock()
	if err := set(t); err != nil {
		return err
	}
	s.writeDeadline = t
	return nil
}
func (c *UDPConn) SetWriteDeadline(t time.Time) error {
	return c.state.setDeadline(t, c.Conn.SetWriteDeadline)
}
func (c *UDPConn) SetDeadline(t time.Time) error { return c.state.setDeadline(t, c.Conn.SetDeadline) }
func (c *PacketConn) SetWriteDeadline(t time.Time) error {
	return c.state.setDeadline(t, c.PacketConn.SetWriteDeadline)
}
func (c *PacketConn) SetDeadline(t time.Time) error {
	return c.state.setDeadline(t, c.PacketConn.SetDeadline)
}
