package warpscout

import (
	"context"
	"net"
	"net/netip"
	"sync"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Relay keeps the engine's UDP sockets on loopback while the core owns every
// external socket. This preserves bind controls and detours, including proxies
// without a system interface. One relay represents exactly one sampled peer.
type Relay struct {
	cancel    context.CancelFunc
	group     sync.WaitGroup
	addresses []string
}

func NewRelay(ctx context.Context, dialer N.Dialer, endpoints []string) (*Relay, error) {
	ctx, cancel := context.WithCancel(ctx)
	r := &Relay{cancel: cancel}
	for _, endpoint := range endpoints {
		local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			r.Close()
			return nil, err
		}
		stop := context.AfterFunc(ctx, func() { local.Close() })
		r.addresses = append(r.addresses, local.LocalAddr().String())
		r.group.Go(func() {
			defer stop()
			defer local.Close()
			var buffer [65535]byte
			n, client, err := local.ReadFromUDPAddrPort(buffer[:])
			if err != nil {
				return
			}
			remote, err := dialer.DialContext(ctx, N.NetworkUDP, M.ParseSocksaddr(endpoint))
			if err != nil {
				return
			}
			defer remote.Close()
			stopRemote := context.AfterFunc(ctx, func() { remote.Close() })
			defer stopRemote()
			var reader sync.WaitGroup
			reader.Go(func() {
				defer local.Close()
				var reply [65535]byte
				for {
					n, err := remote.Read(reply[:])
					if err != nil {
						return
					}
					if _, err = local.WriteToUDPAddrPort(reply[:n], client); err != nil {
						return
					}
				}
			})
			defer func() { remote.Close(); reader.Wait() }()
			for {
				if _, err = remote.Write(buffer[:n]); err != nil {
					return
				}
				var from netip.AddrPort
				n, from, err = local.ReadFromUDPAddrPort(buffer[:])
				if err != nil {
					return
				}
				for from != client {
					n, from, err = local.ReadFromUDPAddrPort(buffer[:])
					if err != nil {
						return
					}
				}
			}
		})
	}
	return r, nil
}

func (r *Relay) Addresses() []string { return r.addresses }
func (r *Relay) Close()              { r.cancel(); r.group.Wait() }
