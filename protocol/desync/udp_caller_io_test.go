package desync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	engine "github.com/sagernet/sing-box/common/desync"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
)

type callerIOSocket struct {
	feedbackPacketConn
}

func (*callerIOSocket) SetDeadline(time.Time) error      { return nil }
func (*callerIOSocket) SetReadDeadline(time.Time) error  { return nil }
func (*callerIOSocket) SetWriteDeadline(time.Time) error { return nil }
func (*callerIOSocket) LocalAddr() net.Addr              { return M.ParseSocksaddr("192.0.2.2:53000").UDPAddr() }

type callerIOConnected struct {
	*callerIOSocket
	target M.Socksaddr
}

func (c callerIOConnected) Read(b []byte) (int, error)  { n, _, err := c.ReadFrom(b); return n, err }
func (c callerIOConnected) Write(b []byte) (int, error) { return c.WriteTo(b, c.target.UDPAddr()) }
func (c callerIOConnected) RemoteAddr() net.Addr        { return c.target.UDPAddr() }

type callerIOPacketAdapter struct {
	net.Conn
	target M.Socksaddr
}

func (c callerIOPacketAdapter) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := c.Read(b)
	return n, c.target.UDPAddr(), err
}
func (c callerIOPacketAdapter) WriteTo(b []byte, _ net.Addr) (int, error) { return c.Write(b) }

type callerIOFixture struct {
	a      *Adaptive
	conn   net.PacketConn
	socket *callerIOSocket
	target M.Socksaddr
	mode   string
}

func newCallerIOFixture(t *testing.T, mode string) *callerIOFixture {
	t.Helper()
	a := multiplexAdaptive(t)
	target := M.ParseSocksaddr("192.0.2.1:443")
	socket := &callerIOSocket{feedbackPacketConn: feedbackPacketConn{
		write: func(b []byte, _ net.Addr) (int, error) { return len(b), nil },
		read:  func([]byte) (int, net.Addr, error) { return 0, nil, os.ErrDeadlineExceeded },
	}}
	h := &Outbound{options: a.options, udpAdaptive: a}
	var conn net.PacketConn
	var err error
	if mode == "connected" {
		var stream net.Conn
		stream, err = engine.NewUDPConnWithCallbacks(context.Background(), callerIOConnected{socket, target}, a.options, h.udpCallbacks(context.Background(), target, target))
		conn = callerIOPacketAdapter{stream, target}
	} else {
		conn, err = engine.NewPacketConnWithCallbacks(context.Background(), socket, a.options, h.udpCallbacks(context.Background(), target, target))
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &callerIOFixture{a, conn, socket, target, mode}
}

func (f *callerIOFixture) write(t *testing.T, p []byte, target M.Socksaddr) error {
	t.Helper()
	saved := append([]byte(nil), p...)
	var err error
	if f.mode == "sing" {
		packet := buf.NewSize(len(p))
		_, _ = packet.Write(p)
		err = bufio.NewPacketConn(f.conn).WritePacket(packet, target)
		if packet.Cap() != 0 {
			t.Fatal("WritePacket did not consume its owned buffer")
		}
	} else {
		var n int
		n, err = f.conn.WriteTo(p, target.UDPAddr())
		if err == nil && n != len(p) {
			t.Fatalf("short send: %d", n)
		}
	}
	if !bytes.Equal(saved, p) {
		t.Fatal("send mutated caller bytes")
	}
	return err
}

func (f *callerIOFixture) read() ([]byte, error) {
	if f.mode == "sing" {
		packet := buf.NewPacket()
		defer packet.Release()
		_, err := bufio.NewPacketConn(f.conn).ReadPacket(packet)
		return append([]byte(nil), packet.Bytes()...), err
	}
	packet := make([]byte, 2048)
	n, _, err := f.conn.ReadFrom(packet)
	return packet[:n], err
}

// Keep a real call to ReadFrom/ReadPacket blocked in the socket double, while
// other calls may receive replies. The channel handshake avoids fixture races.
func (f *callerIOFixture) wait(t *testing.T) {
	t.Helper()
	blockUDPRead(t, &f.socket.feedbackPacketConn, f.read)
}

func blockUDPRead(t *testing.T, socket *feedbackPacketConn, readCall func() ([]byte, error)) {
	t.Helper()
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	read := socket.read
	socket.read = func([]byte) (int, net.Addr, error) { close(started); <-release; return 0, nil, net.ErrClosed }
	go func() { defer close(done); _, _ = readCall() }()
	<-started
	socket.read = read
	t.Cleanup(func() { close(release); <-done })
}

func TestUDPCallerIOAbortsRemainNeutralAcrossReuse(t *testing.T) {
	for _, mode := range []string{"packet", "sing", "connected"} {
		for _, outcome := range []string{"read timeout", "read cancellation", "read closed", "read timeout with bytes", "write timeout", "write cancellation", "write closed", "expired read deadline", "expired write deadline", "expired combined deadline"} {
			t.Run(mode+"/"+outcome, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					f := newCallerIOFixture(t, mode)
					request := multiplexRequest("stun")
					key, _ := udpRequestKey(request)
					f.wait(t)
					if err := f.write(t, request, f.target); err != nil {
						t.Fatal(err)
					}
					switch outcome {
					case "expired read deadline", "expired write deadline", "expired combined deadline":
						set := f.conn.SetReadDeadline
						if outcome == "expired write deadline" {
							set = f.conn.SetWriteDeadline
						}
						if outcome == "expired combined deadline" {
							set = f.conn.SetDeadline
						}
						if err := set(time.Now().Add(100 * time.Millisecond)); err != nil {
							t.Fatal(err)
						}
						time.Sleep(200 * time.Millisecond)
						// Clearing before the adaptive timer fires must not revive it.
						if err := set(time.Time{}); err != nil {
							t.Fatal(err)
						}
					default:
						err := error(os.ErrDeadlineExceeded)
						if outcome == "read cancellation" || outcome == "write cancellation" {
							err = fmt.Errorf("detour: %w", context.Canceled)
						}
						if outcome == "read closed" || outcome == "write closed" {
							err = fmt.Errorf("socket: %w", net.ErrClosed)
						}
						if outcome[:4] == "read" {
							f.socket.read = func(b []byte) (int, net.Addr, error) {
								n := 0
								if outcome == "read timeout with bytes" {
									n = copy(b, replyForTest(key, 32))
								}
								return n, f.target.UDPAddr(), err
							}
							if _, got := f.read(); !errors.Is(got, err) {
								t.Fatalf("read result changed: %v", got)
							}
						} else {
							f.socket.write = func([]byte, net.Addr) (int, error) { return 0, err }
							if got := f.write(t, request, f.target); !errors.Is(got, err) {
								t.Fatalf("write result changed: %v", got)
							}
						}
					}
					time.Sleep(2 * time.Second)
					if score := multiplexScore(f.a, f.target); score.Failure != 0 || score.Verified != 0 || f.a.Stats().Active != 0 {
						t.Fatalf("caller abort changed learning: %+v active=%d", score, f.a.Stats().Active)
					}
					f.socket.read = func(b []byte) (int, net.Addr, error) { return copy(b, replyForTest(key, 32)), f.target.UDPAddr(), nil }
					if got, err := f.read(); err != nil || !bytes.Equal(got, replyForTest(key, 32)) {
						t.Fatalf("late reply changed: %x %v", got, err)
					}
					if score := multiplexScore(f.a, f.target); score.Success != 1 || score.Failure != 0 {
						t.Fatalf("late valid reply lost: %+v", score)
					}
				})
			})
		}
	}
}

func TestUDPReadActivityBoundsTimeoutEvidence(t *testing.T) {
	for _, mode := range []string{"packet", "sing", "connected"} {
		for _, scenario := range []string{"never read", "delayed first read", "blocked read", "fresh send after abort"} {
			t.Run(mode+"/"+scenario, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					f := newCallerIOFixture(t, mode)
					request := multiplexRequest("stun")
					if scenario == "blocked read" {
						f.wait(t)
					}
					if err := f.write(t, request, f.target); err != nil {
						t.Fatal(err)
					}
					time.Sleep(2 * time.Second)
					if scenario == "blocked read" {
						if score := multiplexScore(f.a, f.target); score.Failure != 1 || f.a.Stats().Active != 0 {
							t.Fatalf("unanswered active read lost failure: %+v", score)
						}
						return
					}
					if score := multiplexScore(f.a, f.target); score.Failure != 0 || f.a.Stats().Active != 0 {
						t.Fatalf("paused consumer penalized or held a permit: %+v", score)
					}
					if scenario == "never read" {
						return
					}
					if scenario == "fresh send after abort" {
						if _, err := f.read(); !errors.Is(err, os.ErrDeadlineExceeded) {
							t.Fatal(err)
						}
					}
					f.wait(t)
					if scenario == "fresh send after abort" {
						f.socket.write = func(b []byte, _ net.Addr) (int, error) { return len(b), nil }
						request[8]++ // A new successfully sent transaction, same recipe/socket.
						if err := f.write(t, request, f.target); err != nil {
							t.Fatal(err)
						}
					}
					time.Sleep(2 * time.Second)
					if score := multiplexScore(f.a, f.target); score.Failure != 1 || f.a.Stats().Active != 0 {
						t.Fatalf("fresh active wait lost bounded timeout: %+v", score)
					}
				})
			})
		}
	}
}

func TestUDPWriteAbortIsScopedToEndpointProtocol(t *testing.T) {
	for _, mode := range []string{"packet", "sing"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newCallerIOFixture(t, mode)
				f.wait(t)
				other := M.ParseSocksaddr("198.51.100.1:8443")
				stun := multiplexRequest("stun")
				for _, send := range []struct {
					payload []byte
					target  M.Socksaddr
				}{
					{stun, f.target}, {multiplexRequest("quic"), f.target}, {stun, other},
				} {
					if err := f.write(t, send.payload, send.target); err != nil {
						t.Fatal(err)
					}
				}
				f.socket.write = func([]byte, net.Addr) (int, error) { return 0, os.ErrDeadlineExceeded }
				if err := f.write(t, stun, f.target); !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatal(err)
				}
				time.Sleep(2 * time.Second)
				score := multiplexScore(f.a, f.target)
				if score.forProtocol("stun").Failure != 0 || score.forProtocol("quic").Failure != 1 || multiplexScore(f.a, other).forProtocol("stun").Failure != 1 || f.a.Stats().Active != 0 {
					t.Fatalf("write abort affected unrelated waiters: target=%+v other=%+v", score, multiplexScore(f.a, other))
				}
			})
		})
	}
}

func TestUDPUnreadRequestsDoNotConsumeProbeBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newCallerIOFixture(t, "packet")
		f.a.options.Adaptive.MaxConcurrent = 1
		for i := 1; i <= 64; i++ {
			target := M.ParseSocksaddrHostPort("192.0.2.1", uint16(i))
			if err := f.write(t, multiplexRequest("stun"), target); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(2 * time.Second)
		if stats := f.a.Stats(); stats.Active != 0 || len(stats.Entries) != 0 {
			t.Fatalf("unread traffic consumed budget or learned: %+v", stats)
		}
		f.wait(t)
		if active := f.a.Stats().Active; active != 16 {
			t.Fatalf("waiting receiver escaped global budget: %d", active)
		}
		time.Sleep(2 * time.Second)
		if active := f.a.Stats().Active; active != 0 {
			t.Fatalf("expired probes leaked permits: %d", active)
		}
	})
}

func TestUDPAbortedReadCannotRearmInFlightSend(t *testing.T) {
	for _, mode := range []string{"packet", "sing", "connected"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newCallerIOFixture(t, mode)
				f.wait(t)
				request := multiplexRequest("stun")
				key, _ := udpRequestKey(request)
				reply := replyForTest(key, 32)
				f.socket.write = func(b []byte, _ net.Addr) (int, error) {
					// One fast read accumulates deferred credit; the following
					// aborted read must retire both it and this pending probe.
					f.socket.read = func(p []byte) (int, net.Addr, error) { return copy(p, reply), f.target.UDPAddr(), nil }
					if _, err := f.read(); err != nil {
						t.Fatal(err)
					}
					f.socket.read = func([]byte) (int, net.Addr, error) { return 0, nil, os.ErrDeadlineExceeded }
					if _, err := f.read(); !errors.Is(err, os.ErrDeadlineExceeded) {
						t.Fatal(err)
					}
					return len(b), nil
				}
				if err := f.write(t, request, f.target); err != nil {
					t.Fatal(err)
				}
				time.Sleep(2 * time.Second)
				if score := multiplexScore(f.a, f.target); score.Verified != 0 || score.Failure != 0 || f.a.Stats().Active != 0 {
					t.Fatalf("in-flight send revived an aborted wait: %+v", score)
				}
				f.socket.read = func(b []byte) (int, net.Addr, error) { return copy(b, reply), f.target.UDPAddr(), nil }
				if got, err := f.read(); err != nil || !bytes.Equal(got, reply) {
					t.Fatalf("late read changed: %x %v", got, err)
				}
				if score := multiplexScore(f.a, f.target); score.Verified != 1 || score.Failure != 0 {
					t.Fatalf("actual completed send lost correlation: %+v", score)
				}
			})
		})
	}
}

func TestUDPUnrelatedRepliesDoNotRestartQUICWaitBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newCallerIOFixture(t, "packet")
		stun := multiplexRequest("stun")
		key, _ := udpRequestKey(stun)
		for _, request := range [][]byte{multiplexRequest("quic"), stun} {
			if err := f.write(t, request, f.target); err != nil {
				t.Fatal(err)
			}
		}
		f.socket.read = func(b []byte) (int, net.Addr, error) {
			time.Sleep(80 * time.Millisecond)
			return copy(b, replyForTest(key, 32)), f.target.UDPAddr(), nil
		}
		for range 16 {
			if _, err := f.read(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(20 * time.Millisecond)
		}
		score := multiplexScore(f.a, f.target)
		if score.forProtocol("quic").Failure != 1 || score.forProtocol("stun").Success != 1 || f.a.Stats().Active != 0 {
			t.Fatalf("unrelated replies extended QUIC's independent wait budget: %+v", score)
		}
	})
}
