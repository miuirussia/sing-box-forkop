package interrupt

import (
	"errors"
	"net"
	"testing"
	"testing/synctest"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type bufferedWaitConn struct {
	*retirementIOConn
	buffers []*buf.Buffer
}

func (c *bufferedWaitConn) InitializeReadWaiter(N.ReadWaitOptions) bool { return false }

func (c *bufferedWaitConn) WaitReadBuffers() ([]*buf.Buffer, error) {
	c.exchange()
	return c.buffers, nil
}

func (c *bufferedWaitConn) WaitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	c.exchange()
	return c.buffers[0], M.ParseSocksaddr("127.0.0.1:53"), nil
}

func (c *bufferedWaitConn) WaitReadPackets() ([]*buf.Buffer, []M.Socksaddr, error) {
	c.exchange()
	return c.buffers, []M.Socksaddr{M.ParseSocksaddr("127.0.0.1:53"), M.ParseSocksaddr("127.0.0.1:54")}, nil
}

func (c *bufferedWaitConn) WaitReadConnectedPackets() ([]*buf.Buffer, M.Socksaddr, error) {
	c.exchange()
	return c.buffers, M.ParseSocksaddr("127.0.0.1:53"), nil
}

func TestOptimizedWaitersFenceBuffersAndOwnership(t *testing.T) {
	for _, kind := range []string{"vector", "packet", "batch", "connected"} {
		for _, late := range []bool{false, true} {
			name := kind + "/active"
			if late {
				name = kind + "/late"
			}
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					releaseClose := make(chan struct{})
					defer close(releaseClose)
					raw := &bufferedWaitConn{retirementIOConn: &retirementIOConn{closeRelease: releaseClose}}
					for range 2 {
						buffer := buf.New()
						buffer.WriteString("encrypted payload")
						raw.buffers = append(raw.buffers, buffer)
						defer buffer.Release()
					}
					if late {
						raw.ioStarted = make(chan struct{})
					}
					releaseIO := make(chan struct{})
					raw.ioRelease = releaseIO
					g := NewGroup()
					var read func() ([]*buf.Buffer, error)
					if kind == "vector" {
						waiter, ok := bufio.CreateVectorisedReadWaiter(g.NewConn(raw, false))
						if !ok {
							t.Fatal("vectorised waiter was hidden")
						}
						waiter.InitializeReadWaiter(N.ReadWaitOptions{})
						read = waiter.WaitReadBuffers
					} else {
						// Nested packet wrappers must preserve both retirement fences.
						conn := g.NewSingPacketConn(NewGroup().NewPacketConn(raw, false).(N.PacketConn), false)
						switch kind {
						case "packet":
							waiter, ok := bufio.CreatePacketReadWaiter(conn)
							if !ok {
								t.Fatal("packet waiter was hidden")
							}
							read = func() ([]*buf.Buffer, error) {
								buffer, address, err := waiter.WaitReadPacket()
								if late && address.IsValid() {
									t.Error("retired packet exposed its destination")
								}
								if buffer == nil {
									return nil, err
								}
								return []*buf.Buffer{buffer}, err
							}
						case "batch":
							waiter, ok := bufio.CreatePacketBatchReadWaiter(conn)
							if !ok {
								t.Fatal("batch waiter was hidden")
							}
							read = func() ([]*buf.Buffer, error) {
								buffers, addresses, err := waiter.WaitReadPackets()
								if late && addresses != nil {
									t.Error("retired batch exposed destinations")
								}
								return buffers, err
							}
						case "connected":
							waiter, ok := bufio.CreateConnectedPacketBatchReadWaiter(conn)
							if !ok {
								t.Fatal("connected batch waiter was hidden")
							}
							read = func() ([]*buf.Buffer, error) {
								buffers, address, err := waiter.WaitReadConnectedPackets()
								if late && address.IsValid() {
									t.Error("retired batch exposed its destination")
								}
								return buffers, err
							}
						}
					}
					done := make(chan struct{})
					go func() {
						defer close(done)
						buffers, err := read()
						if late {
							if buffers != nil || !errors.Is(err, net.ErrClosed) {
								t.Errorf("late buffers escaped: %v", err)
							}
						} else if err != nil || len(buffers) == 0 || buffers[0] != raw.buffers[0] {
							t.Errorf("active waiter copied or lost its owned buffers: %v", err)
						}
					}()
					if late {
						<-raw.ioStarted
						g.InterruptAsync(false)
						close(releaseIO)
					}
					<-done
					if late {
						count := len(raw.buffers)
						if kind == "packet" {
							count = 1
						}
						for _, buffer := range raw.buffers[:count] {
							if buffer.Cap() != 0 {
								t.Error("late buffer ownership was lost")
							}
						}
					} else {
						g.InterruptAsync(false)
					}
				})
			})
		}
	}
}
