package wireguard

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

func TestAmneziaIPCSerialization(t *testing.T) {
	keepalive := option.Range[uint32]{From: 15, To: 25}
	lines := (peerConfig{publicKeyHex: "public", keepalive: &keepalive}).GenerateIpcLines()
	if !strings.Contains(lines, "\npersistent_keepalive_interval=15-25") {
		t.Fatalf("unexpected Amnezia keepalive IPC: %q", lines)
	}
}

func TestDefaultMTUMakesRoomForTransportPadding(t *testing.T) {
	for _, test := range []struct {
		amnezia *AmneziaOptions
		mtu     uint32
	}{
		{nil, 1408},
		{&AmneziaOptions{S1: 30}, 1408},
		{&AmneziaOptions{S4: 27}, 1381},
		{&AmneziaOptions{S4: 500}, 1280},
	} {
		if mtu := defaultMTU(test.amnezia); mtu != test.mtu {
			t.Fatalf("default MTU with %+v: %d, want %d", test.amnezia, mtu, test.mtu)
		}
	}
}

func TestAmneziaHeaderProtectionKeyLength(t *testing.T) {
	_, err := NewEndpoint(EndpointOptions{
		PrivateKey: base64.StdEncoding.EncodeToString(make([]byte, 32)),
		Amnezia: &AmneziaOptions{
			HeaderProtectionKey: base64.StdEncoding.EncodeToString(make([]byte, 31)),
		},
	})
	// Without the message the test would also pass on a build with no device to create.
	if err == nil || !strings.Contains(err.Error(), "header protection key length") {
		t.Fatalf("invalid Amnezia header protection key length was accepted: %v", err)
	}
}

func TestAmneziaRelayValidation(t *testing.T) {
	for _, test := range []struct {
		name string
		peer PeerOptions
		want string
	}{
		{name: "invalid key encoding", peer: PeerOptions{RelayKey: "!"}, want: "decode relay key"},
		{
			name: "short key",
			peer: PeerOptions{RelayKey: base64.StdEncoding.EncodeToString(make([]byte, 31))},
			want: "relay key length",
		},
		{name: "invalid path", peer: PeerOptions{RelayPath: "zz"}, want: "decode relay path"},
		{name: "odd path", peer: PeerOptions{RelayPath: "a"}, want: "decode relay path"},
		{name: "long path", peer: PeerOptions{RelayPath: strings.Repeat("ab", 65)}, want: "longer than 64 bytes"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := NewEndpoint(EndpointOptions{
				PrivateKey: base64.StdEncoding.EncodeToString(make([]byte, 32)),
				Peers:      []PeerOptions{test.peer},
			})
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected %q, got %v", test.want, err)
			}
		})
	}
}

type addressFamilyTestDevice struct {
	Device
	calls int
}

func (d *addressFamilyTestDevice) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	d.calls++
	return nil, net.ErrClosed
}

func (d *addressFamilyTestDevice) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	d.calls++
	return nil, net.ErrClosed
}

type addressFamilyTestKernel struct {
	kernelDevice
	*addressFamilyTestDevice
}

func (d *addressFamilyTestKernel) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return d.addressFamilyTestDevice.DialContext(ctx, network, destination)
}

func (d *addressFamilyTestKernel) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return d.addressFamilyTestDevice.ListenPacket(ctx, destination)
}

func TestEndpointRejectsUnconfiguredAddressFamily(t *testing.T) {
	for _, mode := range []string{"userspace", "kernel"} {
		t.Run(mode, func(t *testing.T) {
			for _, test := range []struct {
				name        string
				addresses   []netip.Prefix
				destination string
				supported   bool
			}{
				{"ipv4", []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")}, "192.0.2.1:443", true},
				{"ipv6", []netip.Prefix{netip.MustParsePrefix("fd00::1/128")}, "[2001:db8::1]:443", true},
				{"ipv6_without_local_address", []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")}, "[2001:db8::1]:443", false},
				{"ipv4_without_local_address", []netip.Prefix{netip.MustParsePrefix("fd00::1/128")}, "192.0.2.1:443", false},
				{"dual_stack_ipv4", []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32"), netip.MustParsePrefix("fd00::1/128")}, "192.0.2.1:443", true},
				{"dual_stack_ipv6", []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32"), netip.MustParsePrefix("fd00::1/128")}, "[2001:db8::1]:443", true},
			} {
				t.Run(test.name, func(t *testing.T) {
					device := new(addressFamilyTestDevice)
					endpoint := &Endpoint{options: EndpointOptions{Address: test.addresses}, tunDevice: device}
					if mode == "kernel" {
						endpoint.kernelDevice = &addressFamilyTestKernel{addressFamilyTestDevice: device}
						endpoint.kernelActive.Store(true)
					}
					destination := M.ParseSocksaddr(test.destination)
					for _, operation := range []string{"tcp", "udp", "packet"} {
						var err error
						if operation == "packet" {
							_, err = endpoint.ListenPacket(t.Context(), destination)
						} else {
							_, err = endpoint.DialContext(t.Context(), operation, destination)
						}
						if test.supported && !errors.Is(err, net.ErrClosed) {
							t.Fatalf("%s did not reach the device: %v", operation, err)
						}
						if !test.supported && !errors.Is(err, C.ErrUnsupportedAddressFamily) {
							t.Fatalf("%s did not identify an unsupported address family: %v", operation, err)
						}
					}
					if !test.supported && device.calls != 0 {
						t.Fatal("an unsupported destination reached the device")
					}
				})
			}
		})
	}
}
