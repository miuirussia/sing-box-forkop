//go:build integration && with_gvisor

package route

import (
	"context"
	"sync"
	"testing"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
)

// The bounded device drives both full stacks. GVisor owns the endpoint returned
// by NewEndpoint; Mixed creates its own and calls WritePacket instead.
type fragmentGVisorDevice struct {
	*fragmentSystemDevice
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func (d *fragmentGVisorDevice) NewEndpoint() (stack.LinkEndpoint, stack.NICOptions, error) {
	endpoint := channel.New(8, 8192, "")
	ctx, cancel := context.WithCancel(context.Background())
	d.cancel = cancel
	d.wg.Add(2)
	go func() {
		defer d.wg.Done()
		for {
			select {
			case packet := <-d.input:
				protocol := header.IPv4ProtocolNumber
				if header.IPVersion(packet) == header.IPv6Version {
					protocol = header.IPv6ProtocolNumber
				}
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
				endpoint.InjectInbound(tcpip.NetworkProtocolNumber(protocol), pkt)
				pkt.DecRef()
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		defer d.wg.Done()
		for {
			pkt := endpoint.ReadContext(ctx)
			if pkt == nil {
				return
			}
			d.WritePacket(pkt)
			pkt.DecRef()
		}
	}()
	return endpoint, stack.NICOptions{}, nil
}

func (d *fragmentGVisorDevice) WritePacket(pkt *stack.PacketBuffer) (int, error) {
	view := pkt.ToView()
	defer view.Release()
	return d.Write(view.AsSlice())
}

func (d *fragmentGVisorDevice) Close() error {
	d.fragmentSystemDevice.Close()
	if d.cancel != nil {
		d.cancel()
	}
	d.wg.Wait()
	return nil
}

func TestFragmentedQUICGVisorAndMixed(t *testing.T) {
	for _, test := range []struct {
		name   string
		create func(tun.StackOptions) (tun.Stack, error)
	}{
		{name: "GVisor", create: tun.NewGVisor},
		{name: "Mixed", create: tun.NewMixed},
	} {
		t.Run(test.name, func(t *testing.T) {
			testFragmentedQUICStack(t, test.name, func(options tun.StackOptions) (tun.Stack, error) {
				device := &fragmentGVisorDevice{fragmentSystemDevice: options.Tun.(*fragmentSystemDevice)}
				options.Tun = device
				t.Cleanup(func() { device.Close() })
				return test.create(options)
			})
		})
	}
}
