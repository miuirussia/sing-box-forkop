//go:build linux && integration

package tlsspoof

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/sys/unix"
)

func TestDesyncQueueConstrainedSendBuffer(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("CAP_NET_RAW/CAP_NET_ADMIN required")
	}
	for _, network := range []string{"tcp4", "tcp6"} {
		t.Run(network, func(t *testing.T) {
			client, peer := desyncQueuePair(t, network)
			if err := client.SetWriteBuffer(1024); err != nil {
				t.Fatal(err)
			}
			var counted int64
			countedConn := bufio.NewCounterConn(client, nil, []N.CountFunc{func(n int64) { counted += n }})
			session, err := NewDesyncSession(countedConn)
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			original := bytes.Repeat([]byte("original"), 32*1024)
			_ = client.SetWriteDeadline(time.Now().Add(2 * time.Second))
			// Read concurrently so the pre-fix implementation can transmit to
			// make space. It must queue without any peer ACK or raw Send.
			_ = peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			read := make(chan error, 1)
			go func() {
				b := make([]byte, 1)
				n, e := peer.Read(b)
				if n != 0 || !errors.Is(e, os.ErrDeadlineExceeded) {
					read <- errors.New("original data arrived before raw injection")
					return
				}
				read <- nil
			}()
			if err = session.Queue(original); err != nil {
				t.Fatalf("constrained queue: %v", err)
			}
			if counted != int64(len(original)) {
				t.Fatalf("queued bytes counted %d times, want %d bytes", counted, len(original))
			}
			if err = control.Conn(client, func(fd uintptr) error {
				info, e := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
				if e == nil && info.Bytes_sent != 0 {
					t.Errorf("queue transmitted %d ordinary bytes to make space", info.Bytes_sent)
				}
				return e
			}); err != nil {
				t.Fatal(err)
			}
			if err = <-read; err != nil {
				t.Fatal(err)
			}
			_ = peer.SetReadDeadline(time.Now().Add(3 * time.Second))
			// Lose the entire raw flight. Recovery must still deliver the
			// original bytes and advance the sequence for subsequent writes.
			got := make([]byte, len(original))
			if _, err = io.ReadFull(peer, got); err != nil || !bytes.Equal(got, original) {
				t.Fatalf("constrained recovery: %d bytes, %v", len(got), err)
			}
			if _, err = client.Write([]byte("later")); err != nil {
				t.Fatal(err)
			}
			got = make([]byte, 5)
			if _, err = io.ReadFull(peer, got); err != nil || string(got) != "later" {
				t.Fatalf("later stream: %q, %v", got, err)
			}
		})
	}
}

func TestDesyncQueuePreservesSufficientSendBuffer(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("CAP_NET_RAW/CAP_NET_ADMIN required")
	}
	for _, size := range []int{0, 1024} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			client, _ := desyncQueuePair(t, "tcp4")
			if size != 0 {
				if err := client.SetWriteBuffer(size); err != nil {
					t.Fatal(err)
				}
			}
			before, err := control.Conn0(client, func(fd uintptr) (int, error) {
				return unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF)
			})
			if err != nil {
				t.Fatal(err)
			}
			session, err := NewDesyncSession(client)
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			if err = session.Queue(make([]byte, 128)); err != nil {
				t.Fatal(err)
			}
			after, err := control.Conn0(client, func(fd uintptr) (int, error) {
				return unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF)
			})
			if err != nil || after != before {
				t.Fatalf("sufficient buffer changed from %d to %d: %v", before, after, err)
			}
		})
	}
}

func TestDesyncQueueConstrainedErrors(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("CAP_NET_RAW/CAP_NET_ADMIN required")
	}
	for _, action := range []string{"deadline", "close", "accepted write error"} {
		t.Run(action, func(t *testing.T) {
			client, peer := desyncQueuePair(t, "tcp4")
			if err := client.SetWriteBuffer(1024); err != nil {
				t.Fatal(err)
			}
			paused := &pausedDesyncQueueConn{Conn: client, started: make(chan struct{}), release: make(chan struct{})}
			failure := errors.New("write failed after accepting original bytes")
			if action == "accepted write error" {
				paused.writeError = failure
			}
			release := sync.OnceFunc(func() { close(paused.release) })
			session, err := NewDesyncSession(paused)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				release()
				_ = session.Close()
			}()
			done := make(chan error, 1)
			go func() { done <- session.Queue(make([]byte, 256*1024)) }()
			select {
			case <-paused.started:
			case <-time.After(time.Second):
				t.Fatal("queue did not reach repair mode")
			}
			want := error(os.ErrDeadlineExceeded)
			if action == "close" {
				want = net.ErrClosed
				err = client.Close()
			} else if action == "accepted write error" {
				want = failure
			} else {
				err = client.SetWriteDeadline(time.Now().Add(-time.Second))
			}
			if err != nil {
				t.Fatal(err)
			}
			release()
			select {
			case err = <-done:
				if !errors.Is(err, want) {
					t.Fatalf("queue interruption: %v, want %v", err, want)
				}
			case <-time.After(time.Second):
				t.Fatal("queue did not respond to interruption")
			}
			if action == "deadline" {
				if err = control.Conn(client, func(fd uintptr) error {
					repair, e := unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_REPAIR)
					if e == nil && repair != 0 {
						t.Error("queue left repair mode enabled")
					}
					return e
				}); err != nil {
					t.Fatal(err)
				}
			} else if _, e := client.Write([]byte("later")); !errors.Is(e, net.ErrClosed) {
				t.Fatalf("failed queue left a usable socket: %v", e)
			}
			_ = peer.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
			if n, e := peer.Read(make([]byte, 1)); n != 0 || e == nil {
				t.Fatalf("interrupted queue sent original bytes: %d, %v", n, e)
			}
		})
	}
}

func TestDesyncQueueLossRecovery(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("CAP_NET_RAW/CAP_NET_ADMIN required")
	}
	for _, network := range []string{"tcp4", "tcp6"} {
		t.Run(network, func(t *testing.T) {
			client, peer := desyncQueuePair(t, network)
			session, err := NewDesyncSession(client)
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			original := []byte("original stream retained for TCP loss recovery")
			if err = session.Queue(original); err != nil {
				t.Fatal(err)
			}
			// No raw segment is delivered: simulate loss of the entire raw flight.
			// Queue must not perform an immediate ordinary TCP send.
			_ = peer.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
			got := make([]byte, len(original))
			n, err := peer.Read(got)
			if timeout, ok := err.(net.Error); n != 0 || !ok || !timeout.Timeout() {
				t.Fatalf("queue transmitted immediately: %q, %v", got[:n], err)
			}
			_ = peer.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err = io.ReadFull(peer, got); err != nil || !bytes.Equal(got, original) {
				t.Fatalf("kernel failed to recover lost raw flight: %q, %v", got, err)
			}
			later := []byte("subsequent write")
			if _, err = client.Write(later); err != nil {
				t.Fatal(err)
			}
			got = make([]byte, len(later))
			if _, err = io.ReadFull(peer, got); err != nil || !bytes.Equal(got, later) {
				t.Fatalf("send sequence not advanced: %q, %v", got, err)
			}
		})
	}
}

func TestDesyncQueueRestoresRepairAfterWriteError(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("CAP_NET_RAW/CAP_NET_ADMIN required")
	}
	client, _ := desyncQueuePair(t, "tcp4")
	session, err := NewDesyncSession(client)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	_ = client.SetWriteDeadline(time.Now().Add(-time.Second))
	if err = session.Queue([]byte("not accepted")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expired queue deadline: %v", err)
	}
	err = control.Conn(client, func(raw uintptr) error {
		repair, e := unix.GetsockoptInt(int(raw), unix.IPPROTO_TCP, unix.TCP_REPAIR)
		if e == nil && repair != 0 {
			t.Errorf("socket left in TCP_REPAIR after write failure")
		}
		return e
	})
	if err != nil {
		t.Fatal(err)
	}
}

type pausedDesyncQueueConn struct {
	net.Conn
	started, release chan struct{}
	readErrors       chan error
	writeError       error
}

func (c *pausedDesyncQueueConn) Upstream() any { return c.Conn }
func (c *pausedDesyncQueueConn) SyscallConn() (syscall.RawConn, error) {
	raw, err := c.Conn.(syscall.Conn).SyscallConn()
	if err != nil {
		return nil, err
	}
	return &pausedDesyncQueueRawConn{RawConn: raw, conn: c}, nil
}

type pausedDesyncQueueRawConn struct {
	syscall.RawConn
	conn *pausedDesyncQueueConn
}

func (c *pausedDesyncQueueRawConn) Write(f func(uintptr) bool) error {
	close(c.conn.started)
	<-c.conn.release
	if err := c.RawConn.Write(f); err != nil {
		return err
	}
	return c.conn.writeError
}

func (c *pausedDesyncQueueConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil {
		select {
		case c.readErrors <- err:
		default:
		}
	}
	return n, err
}

func TestDesyncQueueConcurrentRead(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("CAP_NET_RAW/CAP_NET_ADMIN required")
	}
	client, peer := desyncQueuePair(t, "tcp4")
	paused := &pausedDesyncQueueConn{Conn: client, started: make(chan struct{}), release: make(chan struct{}), readErrors: make(chan error, 1)}
	release := sync.OnceFunc(func() { close(paused.release) })
	defer release()
	session, err := NewDesyncSession(paused)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		release()
		_ = session.Close()
	}()
	original := []byte("original stream")
	queued := make(chan error, 1)
	go func() { queued <- session.Queue(original) }()
	select {
	case <-paused.started:
	case <-time.After(time.Second):
		t.Fatal("queue did not reach repair mode")
	}
	read := make(chan error, 1)
	go func() {
		b := make([]byte, 2)
		_, e := io.ReadFull(session, b)
		if e == nil && string(b) != "ok" {
			e = errors.New("unexpected reply")
		}
		read <- e
	}()
	select {
	case e := <-paused.readErrors:
		if !errors.Is(e, unix.EPERM) {
			t.Fatalf("read did not collide with TCP_REPAIR: %v", e)
		}
	case <-time.After(time.Second):
		t.Fatal("read did not reach repair mode")
	}
	release()
	if err = <-queued; err != nil {
		t.Fatal(err)
	}
	if err = session.Send(DesyncPacket{Payload: original}); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(original))
	if _, err = io.ReadFull(peer, got); err != nil || !bytes.Equal(got, original) {
		t.Fatalf("server stream: %q, %v", got, err)
	}
	if _, err = peer.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	if err = <-read; err != nil {
		t.Fatalf("transient repair error escaped to reader: %v", err)
	}
}

func desyncQueuePair(t *testing.T, network string) (*net.TCPConn, net.Conn) {
	t.Helper()
	address := "127.0.0.1:0"
	if network == "tcp6" {
		address = "[::1]:0"
	}
	listener, err := net.Listen(network, address)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialTimeout(network, listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	peer, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	_ = peer.SetDeadline(time.Now().Add(5 * time.Second))
	return client.(*net.TCPConn), peer
}

// Raw disorder must be accepted by TCP, not merely visible in capture while
// only the later ordinary fallback delivers all bytes.
func TestDesyncRawRealDeliveredBeforeKernelWrite(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("CAP_NET_RAW/CAP_NET_ADMIN required")
	}
	for attempt := 0; attempt < 12; attempt++ {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		received := make(chan []byte, 1)
		go func() {
			c, err := listener.Accept()
			if err != nil {
				received <- nil
				return
			}
			defer c.Close()
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			b := make([]byte, 12)
			n, _ := io.ReadFull(c, b)
			received <- b[:n]
		}()
		raw, err := net.Dial("tcp4", listener.Addr().String())
		if err != nil {
			listener.Close()
			t.Fatal(err)
		}
		session, err := NewDesyncSession(raw)
		if err != nil {
			raw.Close()
			listener.Close()
			t.Fatal(err)
		}
		payload := []byte("RAW-REAL-TCP")
		if err = session.Send(DesyncPacket{Payload: payload[4:], Offset: 4}); err == nil {
			err = session.Send(DesyncPacket{Payload: payload[:4]})
		}
		if err != nil {
			session.Close()
			raw.Close()
			listener.Close()
			t.Fatal(err)
		}
		var got []byte
		select {
		case got = <-received:
		case <-time.After(100 * time.Millisecond):
			session.Close()
			raw.Close()
			listener.Close()
			t.Fatalf("raw bytes not delivered before kernel write (attempt %d)", attempt)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("raw stream %q", got)
		}
		_, _ = raw.Write(payload)
		session.Close()
		raw.Close()
		listener.Close()
	}
}

func TestDesyncHostDecoyAlwaysRejectedAtRealSequence(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("CAP_NET_RAW/CAP_NET_ADMIN required")
	}
	for _, network := range []string{"tcp4", "tcp6"} {
		t.Run(network, func(t *testing.T) {
			host := "127.0.0.1:0"
			if network == "tcp6" {
				host = "[::1]:0"
			}
			listener, err := net.Listen(network, host)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			raw, err := net.Dial(network, listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			peer, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			session, err := NewDesyncSession(raw)
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			decoy := []byte("DECOY-MUST-NOT-BE-ACCEPTED")
			if err = session.Send(DesyncPacket{Payload: decoy, Decoy: true, TTL: 64, Fooling: "none"}); err != nil {
				t.Fatal(err)
			}
			if err = peer.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, len(decoy))
			n, err := peer.Read(b)
			if timeout, ok := err.(net.Error); n != 0 || !ok || !timeout.Timeout() {
				t.Fatalf("server consumed decoy: %q, %v", b[:n], err)
			}
			if err = peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			real := []byte("ORIGINAL-SERVER-STREAM")
			if _, err = raw.Write(real); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(real))
			if _, err = io.ReadFull(peer, got); err != nil || !bytes.Equal(got, real) {
				t.Fatalf("server stream changed: %q, %v", got, err)
			}
		})
	}
}
