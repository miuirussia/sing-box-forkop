//go:build linux && !android && with_gvisor

package wireguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type stalledPeerDialer struct{ entered, release chan struct{} }

func (d *stalledPeerDialer) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	close(d.entered)
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-d.release:
		return nil, net.ErrClosed
	}
}
func (d *stalledPeerDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

func TestPeerEndpointCancelledDuringCascadeDial(t *testing.T) {
	for _, deadline := range []bool{false, true} {
		t.Run(map[bool]string{false: "cancel", true: "deadline"}[deadline], func(t *testing.T) {
			private, public := testKeyPair(t)
			proxy := &stalledPeerDialer{make(chan struct{}), make(chan struct{})}
			original := M.ParseSocksaddr("127.0.0.1:2408")
			endpoint := startTestEndpoint(t, EndpointOptions{Context: context.Background(), Logger: logger.NOP(), Dialer: proxy, PrivateKey: private,
				Address: []netip.Prefix{netip.MustParsePrefix("10.77.0.2/32")}, Peers: []PeerOptions{{PublicKey: public, Endpoint: original, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}}}, false)
			if err := endpoint.device.Up(); err != nil {
				t.Fatal(err)
			}
			bind, _ := common.Cast[*ClientBind](endpoint.bind)
			dialDone := make(chan struct{})
			go func() { defer close(dialDone); _, _ = bind.connect() }()
			<-proxy.entered
			ctx, cancel := context.WithCancel(context.Background())
			if deadline {
				cancel()
				ctx, cancel = context.WithTimeout(context.Background(), 30*time.Millisecond)
			}
			defer cancel()
			result := make(chan error, 1)
			go func() { result <- endpoint.SetPeerEndpoint(ctx, M.ParseSocksaddr("127.0.0.2:4500")) }()
			if !deadline {
				for endpoint.stateAccess.TryLock() {
					endpoint.stateAccess.Unlock()
					time.Sleep(time.Millisecond)
				}
				cancel()
			}
			var err error
			received := false
			select {
			case err = <-result:
				received = true
			case <-time.After(time.Second):
				t.Error("update ignored cancellation while cascade dial stalled")
			}
			close(proxy.release)
			<-dialDone
			if !received {
				err = <-result
			}
			if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("update: %v", err)
			}
			if endpoint.peerOverride.Load() != nil {
				t.Error("cancelled update mutated the peer")
			}
			bind.connAccess.Lock()
			got := bind.connectAddr
			bind.connAccess.Unlock()
			if got != original {
				t.Errorf("late cascade address mutation: %v", got)
			}
		})
	}
}

func TestPeerEndpointMovesBetweenNodes(t *testing.T) {
	for _, mode := range []string{"userspace", "detour", "system", "kernel", "kernel-detour"} {
		t.Run(mode, func(t *testing.T) {
			if mode != "userspace" && mode != "detour" && os.Getenv("SING_BOX_TEST_KERNEL_WIREGUARD") == "" {
				t.Skip("requires an isolated Linux network namespace with CAP_NET_ADMIN")
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			clientPrivate, clientPublic := testKeyPair(t)
			serverPrivate, serverPublic := testKeyPair(t)
			staleTraffic := make(chan struct{})
			startNode := func(label string) uint16 {
				probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				port := uint16(probe.LocalAddr().(*net.UDPAddr).Port)
				probe.Close()
				endpoint := startTestEndpoint(t, EndpointOptions{Context: ctx, Logger: logger.NOP(), Dialer: listenDialer{},
					PrivateKey: serverPrivate, ListenPort: port, Address: []netip.Prefix{netip.MustParsePrefix("10.77.0.1/32")},
					Peers: []PeerOptions{{PublicKey: clientPublic, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.0.2/32")}}}}, false)
				stack := endpoint.tunDevice.(*stackDevice).stack
				socket, err := gonet.DialUDP(stack, &tcpip.FullAddress{NIC: tun.DefaultNIC, Addr: tun.AddressFromAddr(netip.MustParseAddr("10.77.0.1")), Port: 12345}, nil, ipv4.ProtocolNumber)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { socket.Close() })
				done := make(chan struct{})
				var stale sync.WaitGroup
				go func() {
					defer close(done)
					var buffer [32]byte
					startedStale := false
					for {
						_, from, err := socket.ReadFrom(buffer[:])
						if err != nil {
							return
						}
						if label == "first" && !startedStale {
							startedStale = true
							stale.Go(func() {
								select {
								case <-ctx.Done():
									return
								case <-staleTraffic:
								}
								ticker := time.NewTicker(time.Millisecond)
								defer ticker.Stop()
								for {
									select {
									case <-ctx.Done():
										return
									case <-ticker.C:
										_, _ = socket.WriteTo([]byte(label), from)
									}
								}
							})
						}
						if _, err = socket.WriteTo([]byte(label), from); err != nil {
							return
						}
					}
				}()
				t.Cleanup(func() { socket.Close(); <-done; stale.Wait() })
				return port
			}
			first, second := startNode("first"), startNode("second")
			var clientDialer N.Dialer = listenDialer{}
			options := EndpointOptions{Context: ctx, Logger: logger.NOP(), Dialer: clientDialer, Name: "wg-hot-swap",
				PrivateKey: clientPrivate, Address: []netip.Prefix{netip.MustParsePrefix("10.77.0.2/32")},
				Peers: []PeerOptions{{PublicKey: serverPublic, Endpoint: M.ParseSocksaddrHostPort("127.0.0.1", first), AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.0.1/32")}}}}
			if mode == "detour" || mode == "kernel-detour" {
				options.Dialer = &proxyDialer{}
				options.KernelDetour = mode == "kernel-detour"
			}
			if mode == "kernel" || mode == "kernel-detour" {
				options.KernelKind = C.TypeWireGuard
			}
			if mode == "system" {
				options.System = true
				finder := control.NewDefaultInterfaceFinder()
				options.Context = service.ContextWith[adapter.NetworkManager](ctx, systemTestNetworkManager{finder: finder})
				options.CreateDialer = func(name string) N.Dialer {
					d, err := dialer.NewDefault(options.Context, option.DialerOptions{AbstractDialerOptions: option.AbstractDialerOptions{
						BindInterface: name, UDPFragmentDefault: true, ConnectTimeout: badoption.Duration(8 * time.Second),
					}})
					if err != nil {
						t.Fatal(err)
					}
					return d
				}
			}
			client := startTestEndpoint(t, options, false)
			if (mode == "kernel" || mode == "kernel-detour") && !client.UsesKernel() {
				t.Fatal("expected actual kernel WireGuard")
			}
			device, tunDevice, kernelDevice := client.device, client.tunDevice, client.kernelDevice
			packet, err := client.ListenPacket(ctx, M.ParseSocksaddr("10.77.0.1:12345"))
			if err != nil {
				t.Fatal(err)
			}
			defer packet.Close()
			exchange := func(want string) {
				t.Helper()
				deadline := time.Now().Add(8 * time.Second)
				for time.Now().Before(deadline) {
					packet.SetDeadline(time.Now().Add(300 * time.Millisecond))
					if _, err := packet.WriteTo([]byte("test"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("10.77.0.1:12345"))); err != nil {
						t.Fatal(err)
					}
					var buffer [32]byte
					count, _, err := packet.ReadFrom(buffer[:])
					if err == nil && string(buffer[:count]) == want {
						return
					}
					if timeout, ok := err.(net.Error); err != nil && (!ok || !timeout.Timeout()) {
						t.Fatal(err)
					}
				}
				if client.device != nil {
					state, _ := client.device.IpcGet()
					for _, line := range strings.Split(state, "\n") {
						if strings.HasPrefix(line, "endpoint=") {
							t.Log(line)
						}
					}
				}
				t.Fatalf("no reply from %s before the deadline (first=%d, second=%d)", want, first, second)
			}
			exchange("first")
			close(staleTraffic)
			if mode == "kernel" {
				for _, deadline := range []bool{false, true} {
					originalResolver := client.options.ResolvePeer
					request, cancelRequest := context.WithCancel(ctx)
					if deadline {
						cancelRequest()
						request, cancelRequest = context.WithTimeout(ctx, 10*time.Millisecond)
					}
					resolve := func(resolveCtx context.Context, _ string) ([]netip.Addr, error) {
						if deadline {
							<-resolveCtx.Done()
						} else {
							cancelRequest()
						}
						// Even a resolver returning an address during cancellation must not commit.
						return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
					}
					client.options.ResolvePeer = resolve
					kernel := client.kernelDevice.(*linuxKernelDevice)
					kernel.resolvePeer = resolve
					before := kernel.peerConfig.endpoint
					err := client.SetPeerEndpoint(request, M.ParseSocksaddrHostPort("cancelled.example", second))
					cancelRequest()
					client.options.ResolvePeer = originalResolver
					kernel.resolvePeer = originalResolver
					if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("cancelled hostname update: %v", err)
					}
					if kernel.peerConfig.endpoint != before {
						t.Fatal("cancelled request changed the kernel peer")
					}
					exchange("first")
				}
			}

			for _, target := range []struct {
				port  uint16
				label string
			}{{second, "second"}, {first, "first"}, {second, "second"}} {
				if err := client.SetPeerEndpoint(ctx, M.ParseSocksaddrHostPort("127.0.0.1", target.port)); err != nil {
					t.Fatal(err)
				}
				exchange(target.label)
				if client.device != device || client.tunDevice != tunDevice || client.kernelDevice != kernelDevice {
					t.Fatal("updating the peer replaced the device")
				}
			}
		})
	}
}
