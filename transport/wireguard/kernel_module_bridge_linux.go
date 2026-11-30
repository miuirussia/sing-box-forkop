//go:build linux && !android

package wireguard

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/wireguard-go/conn"
)

// The bridge forwards already encoded packets through the configured outbound.
// FKR1 tags are local metadata from the module, never sent through the outbound.
type kernelModuleBridge struct {
	endpoint *Endpoint
	bind     conn.Bind
	receive  []conn.ReceiveFunc
	detour   *ClientBind
	paths    map[string]*kernelModuleBridgePath
	workers  sync.WaitGroup
	port     uint16
	closed   bool
}

type kernelModuleBridgePath struct {
	socket           *net.UDPConn
	source           netip.AddrPort
	remote           conn.Endpoint
	handshakePending atomic.Bool
}

func (b *kernelModuleBridge) open(paths []*kernelModuleRelayPath) (err error) {
	if standard, ok := b.bind.(*conn.StdNetBind); ok {
		standard.EnableAdaptiveReceiveBuffers()
	}
	if detour, ok := b.bind.(*ClientBind); ok && detour.isConnect {
		b.detour = detour
	}
	for _, path := range paths {
		remote, err := b.bind.ParseEndpoint(path.remote)
		if err != nil {
			return fmt.Errorf("parse forkop-relay bridge peer: %w", err)
		}
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return err
		}
		bridgePath := &kernelModuleBridgePath{socket: socket, remote: remote}
		b.paths[path.remote] = bridgePath
		path.target = socket.LocalAddr().(*net.UDPAddr).AddrPort()
		// Pin the module's source port so local applications cannot inject tags
		// from a different socket or redirect the module's return path.
		reservation, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return err
		}
		bridgePath.source = reservation.LocalAddr().(*net.UDPAddr).AddrPort()
		path.sourcePort = bridgePath.source.Port()
		if err = reservation.Close(); err != nil {
			return err
		}
	}
	b.receive, b.port, err = b.bind.Open(b.endpoint.options.ListenPort)
	return err
}

func (b *kernelModuleBridge) run() {
	for _, path := range b.paths {
		b.workers.Go(func() {
			packet := make([]byte, 65535)
			var bindingRequest []byte
			for {
				n, source, err := path.socket.ReadFromUDPAddrPort(packet)
				if err != nil {
					return
				}
				if source != path.source || n < 8 || !bytes.Equal(packet[:4], []byte("FKR1")) {
					continue
				}
				kind, payload := packet[4], packet[8:n]
				if kind == 0x80 {
					path.handshakePending.Store(false)
					continue
				}
				if kind == 0 && len(payload) >= 20 && payload[0] == 0 && payload[1] == 1 {
					bindingRequest = append(bindingRequest[:0], payload...)
				}
				if kind == 1 && b.detour != nil && path.handshakePending.Swap(true) {
					b.detour.clearPath()
					// The module sent this request before the initiation on the old
					// session. Replay it on the replacement session before the data.
					if len(bindingRequest) != 0 {
						if err = b.bind.Send([][]byte{bindingRequest}, path.remote, 0); err != nil {
							b.endpoint.options.Logger.Debug("send forkop-relay binding request: ", err)
						}
					}
				}
				if err = b.bind.Send([][]byte{payload}, path.remote, 0); err != nil && !errors.Is(err, net.ErrClosed) {
					b.endpoint.options.Logger.Debug("send forkop-relay bridge UDP: ", err)
				}
			}
		})
	}
	for _, receive := range b.receive {
		b.workers.Go(func() {
			packets := make([][]byte, b.bind.BatchSize())
			sizes := make([]int, len(packets))
			sources := make([]conn.Endpoint, len(packets))
			if _, standard := b.bind.(*conn.StdNetBind); !standard {
				for i := range packets {
					packets[i] = make([]byte, 65535)
				}
			}
			for {
				n, err := receive(packets, sizes, sources)
				if err != nil {
					return
				}
				for i := range n {
					if sources[i] == nil || sizes[i] == 0 {
						continue
					}
					path := b.paths[sources[i].DstToString()]
					if path == nil {
						continue
					}
					if _, err = path.socket.WriteToUDPAddrPort(packets[i][:sizes[i]], path.source); err != nil && !errors.Is(err, net.ErrClosed) {
						b.endpoint.options.Logger.Debug("receive forkop-relay bridge UDP: ", err)
					}
				}
			}
		})
	}
}

func (b *kernelModuleBridge) rebind() error {
	var errs []error
	for _, path := range b.paths {
		errs = append(errs, path.socket.SetReadDeadline(time.Now()))
	}
	errs = append(errs, b.bind.Close())
	b.workers.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}
	for _, path := range b.paths {
		if err := path.socket.SetReadDeadline(time.Time{}); err != nil {
			return err
		}
		path.handshakePending.Store(false)
	}
	var err error
	b.receive, b.port, err = b.bind.Open(b.port)
	if err != nil {
		return err
	}
	b.run()
	return nil
}

func (b *kernelModuleBridge) Close() error {
	if b.closed {
		return nil
	}
	b.closed = true
	var errs []error
	for _, path := range b.paths {
		errs = append(errs, path.socket.Close())
	}
	b.endpoint.closeEgressPool()
	errs = append(errs, b.bind.Close())
	b.workers.Wait()
	return errors.Join(errs...)
}
