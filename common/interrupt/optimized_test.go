package interrupt

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	shadowsocks "github.com/sagernet/sing-shadowsocks2"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Observe the actual buffer produced by the pinned cipher. The group must
// transfer that buffer, or release it if the read completes after retirement.
type observedAEADConn struct {
	net.Conn
	waiter         N.ReadWaiter
	buffer         *buf.Buffer
	ready, release chan struct{}
	closeRelease   chan struct{}
	extendedReads  int
	extendedWrites int
}

func (c *observedAEADConn) InitializeReadWaiter(options N.ReadWaitOptions) bool {
	return c.waiter.InitializeReadWaiter(options)
}

func (c *observedAEADConn) WaitReadBuffer() (*buf.Buffer, error) {
	buffer, err := c.waiter.WaitReadBuffer()
	c.buffer = buffer
	if c.ready != nil {
		close(c.ready)
		<-c.release
	}
	return buffer, err
}

func (c *observedAEADConn) ReadBuffer(buffer *buf.Buffer) error {
	c.extendedReads++
	err := c.Conn.(N.ExtendedReader).ReadBuffer(buffer)
	if c.ready != nil {
		close(c.ready)
		<-c.release
	}
	return err
}

func (c *observedAEADConn) WriteBuffer(buffer *buf.Buffer) error {
	c.extendedWrites++
	return c.Conn.(N.ExtendedWriter).WriteBuffer(buffer)
}

func (c *observedAEADConn) Close() error {
	if c.closeRelease != nil {
		<-c.closeRelease
	}
	return c.Conn.Close()
}

func aeadPair(t *testing.T) (net.Conn, *observedAEADConn) {
	t.Helper()
	method, err := shadowsocks.CreateMethod(context.Background(), "aes-128-gcm", shadowsocks.MethodOptions{Password: "retirement-test"})
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	destination := M.ParseSocksaddr("127.0.0.1:80")
	sender, receiver := method.DialEarlyConn(a, destination), method.DialEarlyConn(b, destination)
	waiter, ok := bufio.CreateReadWaiter(receiver)
	if !ok {
		t.Fatal("pinned AEAD implementation has no read waiter")
	}
	return sender, &observedAEADConn{Conn: receiver, waiter: waiter}
}

func TestAEADWaiterTransfersOriginalBuffer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sender, receiver := aeadPair(t)
		g := NewGroup()
		conn := g.NewConn(receiver, false)
		defer conn.Close()
		waiter, ok := bufio.CreateReadWaiter(conn)
		if !ok {
			t.Fatal("retirement wrapper hid the encrypted read waiter")
		}
		if waiter.InitializeReadWaiter(N.ReadWaitOptions{}) {
			t.Fatal("encrypted read waiter introduced a payload copy")
		}
		go func() { _, _ = sender.Write([]byte("payload")) }()
		buffer, err := waiter.WaitReadBuffer()
		if err != nil {
			t.Fatal(err)
		}
		defer buffer.Release()
		if buffer != receiver.buffer || string(buffer.Bytes()[buffer.Len()-7:]) != "payload" {
			t.Fatal("the cipher's buffer was copied or its payload changed")
		}
		g.Interrupt(false)
		if late, err := waiter.WaitReadBuffer(); late != nil || !errors.Is(err, net.ErrClosed) {
			late.Release()
			t.Fatalf("captured waiter escaped retirement: %v", err)
		}
	})
}

func TestAEADWaiterReleasesLateBuffer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sender, receiver := aeadPair(t)
		receiver.ready, receiver.release, receiver.closeRelease = make(chan struct{}), make(chan struct{}), make(chan struct{})
		defer close(receiver.closeRelease)
		g := NewGroup()
		conn := g.NewConn(receiver, false)
		waiter, ok := bufio.CreateReadWaiter(conn)
		if !ok {
			t.Fatal("retirement wrapper hid the encrypted read waiter")
		}
		waiter.InitializeReadWaiter(N.ReadWaitOptions{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			buffer, err := waiter.WaitReadBuffer()
			if buffer != nil || !errors.Is(err, net.ErrClosed) {
				buffer.Release()
				t.Errorf("retired waiter exposed decrypted data: %v", err)
			}
		}()
		go func() { _, _ = sender.Write([]byte("obsolete")) }()
		<-receiver.ready
		g.InterruptAsync(false)
		close(receiver.release)
		<-done
		if receiver.buffer.Cap() != 0 {
			t.Error("discarded cipher buffer was not released")
		}
	})
}

func TestAEADExtendedIOIsForwardedAndRetired(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sender, receiver := aeadPair(t)
		g := NewGroup()
		conn := g.NewConn(receiver, false)
		extended, ok := conn.(N.ExtendedConn)
		if !ok {
			t.Fatal("retirement wrapper hid encrypted extended I/O")
		}
		go func() { _, _ = sender.Write([]byte("inbound")) }()
		buffer := buf.New()
		defer buffer.Release()
		if err := extended.ReadBuffer(buffer); err != nil || receiver.extendedReads != 1 {
			t.Fatalf("extended reader was not forwarded: %v", err)
		}
		read := make(chan error, 1)
		go func() { _, err := sender.Read(make([]byte, 4096)); read <- err }()
		outgoing := buf.New()
		outgoing.WriteString("outbound")
		if err := extended.WriteBuffer(outgoing); err != nil || receiver.extendedWrites != 1 {
			t.Fatalf("extended writer was not forwarded: %v", err)
		}
		if outgoing.Cap() != 0 {
			t.Error("cipher writer did not take ownership of the supplied buffer")
		}
		if err := <-read; err != nil && !errors.Is(err, io.EOF) {
			t.Fatal(err)
		}
		g.Interrupt(false)
		length := buffer.Len()
		if err := extended.ReadBuffer(buffer); !errors.Is(err, net.ErrClosed) || buffer.Len() != length || receiver.extendedReads != 1 {
			t.Error("retired extended read reached the cipher or exposed data")
		}
		rejected := buf.New()
		rejected.WriteString("rejected")
		if err := extended.WriteBuffer(rejected); !errors.Is(err, net.ErrClosed) || rejected.Cap() != 0 || receiver.extendedWrites != 1 {
			t.Error("retired extended write lost buffer ownership or reached the cipher")
		}
	})
}

func TestAEADExtendedLateReadRetainsCallerBuffer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sender, receiver := aeadPair(t)
		receiver.ready, receiver.release, receiver.closeRelease = make(chan struct{}), make(chan struct{}), make(chan struct{})
		defer close(receiver.closeRelease)
		g := NewGroup()
		conn := g.NewConn(receiver, false)
		extended, ok := conn.(N.ExtendedReader)
		if !ok {
			t.Fatal("retirement wrapper hid extended I/O")
		}
		buffer := buf.New()
		defer buffer.Release()
		done := make(chan error, 1)
		go func() { done <- extended.ReadBuffer(buffer) }()
		go func() { _, _ = sender.Write([]byte("late plaintext")) }()
		<-receiver.ready
		g.InterruptAsync(false)
		close(receiver.release)
		if err := <-done; !errors.Is(err, net.ErrClosed) || buffer.Len() != 0 || buffer.Cap() == 0 {
			t.Errorf("retired read exposed data or released the caller's buffer: %v", err)
		}
	})
}

func TestAEADPacketWaiterCarriesAndRetiresDatagrams(t *testing.T) {
	method, err := shadowsocks.CreateMethod(t.Context(), "aes-128-gcm", shadowsocks.MethodOptions{Password: "packet-retirement"})
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	sender, err := net.DialUDP("udp", nil, receiver.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	g := NewGroup()
	conn := g.NewPacketConn(method.DialPacketConn(receiver), false)
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	waiter, ok := bufio.CreatePacketReadWaiter(conn.(N.PacketConn))
	if !ok {
		t.Fatal("retirement wrapper hid the pinned AEAD packet waiter")
	}
	if waiter.InitializeReadWaiter(N.ReadWaitOptions{}) {
		t.Fatal("packet waiter requires a payload copy")
	}
	destination := M.ParseSocksaddr("127.0.0.1:53")
	packetSender := method.DialPacketConn(sender)
	options := N.NewReadWaitOptions(nil, packetSender)
	payload := options.NewPacketBuffer()
	payload.WriteString("packet")
	options.PostReturn(payload)
	if err := packetSender.WritePacket(payload, destination); err != nil {
		t.Fatal(err)
	}
	buffer, address, err := waiter.WaitReadPacket()
	if err != nil {
		t.Fatal(err)
	}
	defer buffer.Release()
	if string(buffer.Bytes()) != "packet" || address != destination {
		t.Fatal("encrypted datagram changed")
	}
	g.Interrupt(false)
	late, address, err := waiter.WaitReadPacket()
	if late != nil || address.IsValid() || !errors.Is(err, net.ErrClosed) {
		late.Release()
		t.Fatalf("captured AEAD packet waiter escaped retirement: %v", err)
	}
}

func TestOpaqueExtendedIODoesNotAllocateAdapters(t *testing.T) {
	release := make(chan struct{})
	close(release)
	conn := NewGroup().NewConn(&retirementIOConn{closeRelease: release}, false)
	defer conn.Close()
	extended, ok := conn.(N.ExtendedConn)
	if !ok {
		t.Fatal("retirement wrapper hid extended I/O")
	}
	buffer := buf.New()
	defer buffer.Release()
	if allocations := testing.AllocsPerRun(100, func() {
		buffer.Truncate(0)
		if err := extended.ReadBuffer(buffer); err != nil {
			panic(err)
		}
	}); allocations != 0 {
		t.Errorf("opaque ReadBuffer allocated %v adapters per read", allocations)
	}
	// An unmanaged buffer can be reused after ownership transfers to the writer.
	payload := buf.As([]byte("payload"))
	if allocations := testing.AllocsPerRun(100, func() {
		if err := extended.WriteBuffer(payload); err != nil {
			panic(err)
		}
	}); allocations != 0 {
		t.Errorf("opaque WriteBuffer allocated %v adapters per write", allocations)
	}
}
