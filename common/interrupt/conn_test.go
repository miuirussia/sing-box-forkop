package interrupt

import (
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func socketTestTCPPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialTCP("tcp", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	peer, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close() })
	return client, peer
}

func TestSocketFastPathsRetireBeforeSlowClose(t *testing.T) {
	for _, external := range []bool{false, true} {
		name := "internal"
		if external {
			name = "external"
		}
		t.Run(name, func(t *testing.T) {
			g := NewGroup()
			release, started, completed := make(chan struct{}), make(chan struct{}), make(chan struct{})
			g.Add(&socketTestSlowCloser{started: started, release: release}, false)
			raw, peer := socketTestTCPPair(t)
			conn := g.NewConn(raw, external)
			// These are the handles a copy loop or session pool retains before a switch.
			reader, writer := N.UnwrapReader(conn), N.UnwrapWriter(conn)
			if reader != raw || writer != raw || !N.SyscallAvailableForRead(conn) || !N.SyscallAvailableForWrite(conn) {
				t.Fatal("healthy socket lost its splice path")
			}
			waiter, ok := bufio.CreateReadWaiter(conn)
			if !ok {
				t.Fatal("healthy socket lost its read waiter")
			}
			waiter.InitializeReadWaiter(N.ReadWaitOptions{})
			g.InterruptAsync(false, func() { close(completed) })
			<-started
			defer func() { close(release); <-completed }()
			if external {
				if _, err := peer.Write([]byte("kept")); err != nil {
					t.Fatal(err)
				}
				buffer, err := waiter.WaitReadBuffer()
				if err != nil {
					t.Fatal(err)
				}
				buffer.Release()
				g.InterruptAsync(true)
			}
			// A captured raw handle cannot revive the retired path by resetting deadlines.
			if err := raw.SetDeadline(time.Time{}); err == nil {
				t.Fatal("retired socket was still open behind slow Close")
			}
			if n, err := writer.Write([]byte("stale")); n != 0 || !errors.Is(err, net.ErrClosed) {
				t.Fatalf("captured writer escaped retirement: n=%d err=%v", n, err)
			}
			if buffer, err := waiter.WaitReadBuffer(); err == nil {
				buffer.Release()
				t.Fatal("captured waiter escaped retirement")
			}
			select {
			case <-completed:
				t.Fatal("cleanup ran before its physical Close owner finished")
			default:
			}
		})
	}
}

type socketTestSlowCloser struct {
	started chan<- struct{}
	release <-chan struct{}
}

func (c *socketTestSlowCloser) Close() error {
	close(c.started)
	<-c.release
	return nil
}

func TestSocketHalfCloseKeepsReply(t *testing.T) {
	raw, peer := socketTestTCPPair(t)
	conn := NewGroup().NewConn(raw, false)
	serverDone := make(chan error, 1)
	go func() {
		upload, err := io.ReadAll(peer)
		if err == nil {
			_, err = peer.Write(append([]byte("REPLY:"), upload...))
		}
		peer.Close()
		serverDone <- err
	}()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, "hello"); err != nil {
		t.Fatal(err)
	}
	// This is how the router discovers half-close support after upload EOF.
	writer, ok := N.UnwrapWriter(conn).(N.WriteCloser)
	if !ok {
		t.Fatal("socket wrapper hid CloseWrite")
	}
	if err := writer.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(conn)
	if err != nil || string(reply) != "REPLY:hello" {
		t.Fatalf("reply after upload EOF = %q, %v", reply, err)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
	if IsRetired(conn) {
		t.Fatal("half-close retired the download side")
	}
	conn.Close()
}

type socketTestTransparentConn struct {
	net.Conn
	started chan<- struct{}
	release <-chan struct{}
	closed  atomic.Int32
	ready   atomic.Bool
}

func (c *socketTestTransparentConn) ReaderReplaceable() bool { return c.ready.Load() }
func (c *socketTestTransparentConn) WriterReplaceable() bool { return c.ready.Load() }
func (c *socketTestTransparentConn) Upstream() any           { return c.Conn }
func (c *socketTestTransparentConn) Close() error {
	c.closed.Add(1)
	close(c.started)
	<-c.release
	return c.Conn.Close()
}

func TestTransparentSocketCloseRetainsOneOwner(t *testing.T) {
	for _, interrupt := range []bool{false, true} {
		name := "close"
		if interrupt {
			name = "interrupt"
		}
		t.Run(name, func(t *testing.T) {
			raw, _ := socketTestTCPPair(t)
			started, release, completed := make(chan struct{}), make(chan struct{}), make(chan struct{})
			wrapper := &socketTestTransparentConn{Conn: raw, started: started, release: release}
			g := NewGroup()
			conn := g.NewConn(wrapper, false)
			if N.UnwrapReader(conn) != conn {
				t.Fatal("an unfinished handshake exposed its socket")
			}
			wrapper.ready.Store(true)
			if N.UnwrapReader(conn) != raw {
				t.Fatal("transparent socket wrapper lost its optimized path")
			}
			if interrupt {
				g.InterruptAsync(false, func() { close(completed) })
			} else {
				go func() { conn.Close(); close(completed) }()
			}
			<-started
			defer func() { close(release); <-completed }()
			if err := raw.SetDeadline(time.Time{}); err == nil {
				t.Fatal("slow wrapper Close left a captured socket usable")
			}
			g.InterruptAsync(false)
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			if wrapper.closed.Load() != 1 {
				t.Fatal("teardown acquired more than one physical Close owner")
			}
			select {
			case <-completed:
				t.Fatal("cleanup escaped its physical Close owner")
			default:
			}
		})
	}
}

func TestPacketSocketWaitersRetireBeforeSlowClose(t *testing.T) {
	for _, kind := range []string{"net_packet", "sing_packet", "nested"} {
		t.Run(kind, func(t *testing.T) {
			raw, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			g := NewGroup()
			started, release, completed := make(chan struct{}), make(chan struct{}), make(chan struct{})
			g.Add(&socketTestSlowCloser{started: started, release: release}, false)
			var conn N.PacketConn
			switch kind {
			case "net_packet":
				conn = g.NewPacketConn(raw, false).(N.PacketConn)
			case "sing_packet":
				conn = g.NewSingPacketConn(bufio.NewPacketConn(raw), false)
			case "nested":
				inner := NewGroup().NewPacketConn(raw, false).(N.PacketConn)
				conn = g.NewSingPacketConn(inner, false)
			}
			waiter, ok := bufio.CreatePacketReadWaiter(conn)
			if !ok {
				close(release)
				t.Fatal("UDP socket lost its read waiter")
			}
			batch, ok := bufio.CreatePacketBatchReadWaiter(conn)
			if !ok {
				close(release)
				t.Fatal("UDP socket lost its batch read waiter")
			}
			waiter.InitializeReadWaiter(N.ReadWaitOptions{})
			batch.InitializeReadWaiter(N.ReadWaitOptions{BatchSize: 2})
			g.InterruptAsync(false, func() { close(completed) })
			<-started
			defer func() { close(release); <-completed }()
			if err := raw.SetDeadline(time.Time{}); err == nil {
				t.Fatal("captured UDP socket could be revived during slow cleanup")
			}
			if buffer, _, err := waiter.WaitReadPacket(); err == nil {
				buffer.Release()
				t.Fatal("captured UDP waiter escaped retirement")
			}
			if buffers, _, err := batch.WaitReadPackets(); err == nil {
				for _, buffer := range buffers {
					buffer.Release()
				}
				t.Fatal("captured UDP batch waiter escaped retirement")
			}
		})
	}
}

// A multiplex stream can expose its transport for inspection without allowing
// its I/O or lifetime to be replaced by that transport.
type socketTestSharedStream struct{ net.Conn }

func (c *socketTestSharedStream) Upstream() any               { return c.Conn }
func (c *socketTestSharedStream) SetDeadline(time.Time) error { return nil }
func (c *socketTestSharedStream) Close() error                { return nil }

func TestOpaqueStreamRetirementKeepsSharedSocket(t *testing.T) {
	raw, peer := socketTestTCPPair(t)
	g := NewGroup()
	stream := g.NewConn(&socketTestSharedStream{raw}, false)
	if N.UnwrapReader(stream) != stream {
		t.Fatal("opaque stream exposed its shared socket")
	}
	g.Interrupt(false)
	if _, err := stream.Write([]byte("stale")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("retired stream write = %v", err)
	}
	_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := peer.Write([]byte("kept")); err != nil {
		t.Fatal(err)
	}
	var reply [4]byte
	if _, err := io.ReadFull(raw, reply[:]); err != nil || string(reply[:]) != "kept" {
		t.Fatalf("retiring one stream affected its shared socket: %q, %v", reply, err)
	}
}

// Every operation succeeds even while physical Close is blocked. This makes
// logical retirement, rather than a socket error, responsible for fencing I/O.
type retirementIOConn struct {
	net.Conn
	closeRelease <-chan struct{}
	ioStarted    chan struct{}
	ioRelease    <-chan struct{}
	calls        atomic.Int32
	closeCalls   atomic.Int32
}

func (c *retirementIOConn) exchange() {
	c.calls.Add(1)
	if c.ioStarted != nil {
		close(c.ioStarted)
		<-c.ioRelease
	}
}

func (c *retirementIOConn) Read(p []byte) (int, error) {
	c.exchange()
	return copy(p, "reply"), nil
}

func (c *retirementIOConn) Write(p []byte) (int, error) {
	c.exchange()
	return len(p), nil
}

func (c *retirementIOConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Read(p)
	return n, &net.UDPAddr{Port: 53}, err
}

func (c *retirementIOConn) WriteTo(p []byte, _ net.Addr) (int, error) { return c.Write(p) }

func (c *retirementIOConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	c.exchange()
	_, _ = buffer.WriteString("reply")
	return M.ParseSocksaddr("127.0.0.1:53"), nil
}

func (c *retirementIOConn) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	defer buffer.Release()
	c.exchange()
	return nil
}

func (c *retirementIOConn) Close() error {
	c.closeCalls.Add(1)
	<-c.closeRelease
	return nil
}

func (c *retirementIOConn) SetDeadline(time.Time) error { return nil }

// Capture the same reader/writer that an optimized session would retain before
// a switch. Unwrapping must not let it bypass subsequent retirement checks.
func retirementIO(t *testing.T, g *Group, raw *retirementIOConn, kind string, external bool) (read, write func() error, closeConn func() error) {
	t.Helper()
	switch kind {
	case "stream":
		conn := g.NewConn(raw, external)
		reader, writer := N.UnwrapReader(conn), N.UnwrapWriter(conn)
		return func() error {
			n, err := reader.Read(make([]byte, 16))
			if err != nil && n != 0 {
				t.Error("retired read exposed bytes")
			}
			return err
		}, func() error { _, err := writer.Write([]byte("request")); return err }, conn.Close
	case "net_packet":
		conn := g.NewPacketConn(raw, external)
		return func() error {
			n, address, err := conn.ReadFrom(make([]byte, 16))
			if err != nil && (n != 0 || address != nil) {
				t.Error("retired read exposed a datagram")
			}
			return err
		}, func() error { _, err := conn.WriteTo([]byte("request"), &net.UDPAddr{Port: 53}); return err }, conn.Close
	default:
		var conn N.PacketConn
		if kind == "extended_packet" {
			conn = g.NewPacketConn(raw, external).(N.PacketConn)
		} else {
			conn = g.NewSingPacketConn(raw, external)
		}
		reader, writer := N.UnwrapPacketReader(conn), N.UnwrapPacketWriter(conn)
		return func() error {
			buffer := buf.NewPacket()
			defer buffer.Release()
			address, err := reader.ReadPacket(buffer)
			if err != nil && (buffer.Len() != 0 || address != (M.Socksaddr{})) {
				t.Error("retired read exposed a buffered datagram")
			}
			return err
		}, func() error { return writer.WritePacket(buf.As([]byte("request")), M.ParseSocksaddr("127.0.0.1:53")) }, conn.Close
	}
}

func TestRetiredTransportRejectsIOBeforeClose(t *testing.T) {
	for _, kind := range []string{"stream", "net_packet", "extended_packet", "sing_packet"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g := NewGroup()
				release := make(chan struct{})
				defer close(release)
				raw := &retirementIOConn{closeRelease: release}
				read, write, closeConn := retirementIO(t, g, raw, kind, false)
				retainedRaw := &retirementIOConn{closeRelease: release}
				retainedRead, retainedWrite, _ := retirementIO(t, g, retainedRaw, kind, true)
				if read() != nil || write() != nil {
					t.Fatal("active transport failed")
				}
				g.InterruptAsync(false)
				synctest.Wait()
				calls := raw.calls.Load()
				if !errors.Is(read(), net.ErrClosed) || !errors.Is(write(), net.ErrClosed) || raw.calls.Load() != calls {
					t.Error("retired transport still reached its live underlying connection")
				}
				// Closing a rejected cached session must not join its transport's
				// slow Close and hold the session pool's lock across recovery.
				closed := make(chan struct{})
				go func() { closeConn(); close(closed) }()
				synctest.Wait()
				select {
				case <-closed:
				default:
					t.Error("cached session Close waited for already-owned transport teardown")
				}
				fresh := &retirementIOConn{closeRelease: release}
				freshRead, freshWrite, _ := retirementIO(t, g, fresh, kind, false)
				if retainedRead() != nil || retainedWrite() != nil || freshRead() != nil || freshWrite() != nil {
					t.Error("retirement affected a retained external or fresh transport")
				}
				g.InterruptAsync(true)
				if !errors.Is(retainedRead(), net.ErrClosed) || !errors.Is(retainedWrite(), net.ErrClosed) {
					t.Error("external transport ignored an explicit interruption")
				}
			})
		})
	}
}

func TestRetirementRejectsInflightIOCompletion(t *testing.T) {
	for _, kind := range []string{"stream", "net_packet", "extended_packet", "sing_packet"} {
		for _, direction := range []string{"read", "write"} {
			t.Run(kind+"/"+direction, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					g := NewGroup()
					closeRelease, ioRelease := make(chan struct{}), make(chan struct{})
					defer close(closeRelease)
					raw := &retirementIOConn{closeRelease: closeRelease, ioStarted: make(chan struct{}), ioRelease: ioRelease}
					read, write, _ := retirementIO(t, g, raw, kind, false)
					operation := read
					if direction == "write" {
						operation = write
					}
					done := make(chan error, 1)
					go func() { done <- operation() }()
					<-raw.ioStarted
					g.InterruptAsync(false)
					close(ioRelease)
					if err := <-done; !errors.Is(err, net.ErrClosed) {
						t.Errorf("late successful I/O escaped retirement: %v", err)
					}
				})
			})
		}
	}
}

func TestRetirementWakesSessionIOBeforeSlowClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := NewGroup()
		first, firstPeer := net.Pipe()
		second, secondPeer := net.Pipe()
		defer firstPeer.Close()
		defer secondPeer.Close()
		release := make(chan struct{})
		defer close(release)
		writer := g.NewConn(&retirementGateConn{Conn: first, release: release}, false)
		reader := g.NewConn(second, false)
		readDone, writeDone := make(chan error, 1), make(chan error, 1)
		go func() { _, err := reader.Read(make([]byte, 1)); readDone <- err }()
		go func() { _, err := writer.Write([]byte("request")); writeDone <- err }()
		synctest.Wait()
		g.InterruptAsync(false)
		synctest.Wait()
		for direction, done := range map[string]<-chan error{"read": readDone, "write": writeDone} {
			select {
			case err := <-done:
				if !errors.Is(err, net.ErrClosed) {
					t.Errorf("retired %s returned %v", direction, err)
				}
			default:
				t.Errorf("session %s loop waited for physical Close", direction)
			}
		}
	})
}

func TestCloseRetiresTransportBeforePhysicalClose(t *testing.T) {
	for _, kind := range []string{"stream", "net_packet", "extended_packet", "sing_packet"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g := NewGroup()
				release := make(chan struct{})
				defer close(release)
				raw := &retirementIOConn{closeRelease: release}
				read, write, closeConn := retirementIO(t, g, raw, kind, false)
				go closeConn()
				synctest.Wait()
				if !errors.Is(read(), net.ErrClosed) || !errors.Is(write(), net.ErrClosed) {
					t.Error("I/O succeeded after Close began")
				}
				g.InterruptAsync(false)
				done := make(chan struct{})
				go func() { closeConn(); close(done) }()
				synctest.Wait()
				select {
				case <-done:
				default:
					t.Error("duplicate Close waited for physical teardown")
				}
				if raw.closeCalls.Load() != 1 {
					t.Error("Close and interruption did not retain a single teardown owner")
				}
			})
		})
	}
}
