package group

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type addressFamilyTestOutbound struct{ *fallbackHealthTestOutbound }

func (o *addressFamilyTestOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if destination.IsIPv6() {
		return nil, fmt.Errorf("missing IPv6 local address: %w", C.ErrUnsupportedAddressFamily)
	}
	return o.fallbackHealthTestOutbound.DialContext(ctx, network, destination)
}

func (o *addressFamilyTestOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, fmt.Errorf("missing IPv6 local address: %w", C.ErrUnsupportedAddressFamily)
}

func TestUnsupportedAddressFamilyPreservesURLTestConnections(t *testing.T) {
	for _, operation := range []string{"tcp", "udp", "packet"} {
		t.Run(operation, func(t *testing.T) {
			first := &addressFamilyTestOutbound{newFallbackHealthTestOutbound("ipv4-tunnel", true)}
			group := newDialTestURLTest(t, first, newFallbackHealthTestOutbound("backup", true))
			if operation != "tcp" {
				enableTestUDPProbe(t, group.group)
				group.group.udpHistory.StoreURLTestHistory(first.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 10})
				group.group.updateSelection(false, true, nil)
			}
			conn, err := group.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:443"))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			destination := M.ParseSocksaddr("[2001:db8::1]:443")
			for range maxDialFailures {
				if operation == "packet" {
					_, err = group.ListenPacket(t.Context(), destination)
				} else {
					_, err = group.DialContext(t.Context(), operation, destination)
				}
				if !errors.Is(err, C.ErrUnsupportedAddressFamily) {
					t.Fatalf("unsupported destination: %v", err)
				}
			}
			if group.Selected(N.NetworkTCP) != first || group.group.history.LoadURLTestHistory(first.Tag()) == nil {
				t.Fatal("an unsupported destination invalidated the healthy TCP tunnel")
			}
			if operation != "tcp" && (group.Selected(N.NetworkUDP) != first || group.group.udpHistory.LoadURLTestHistory(first.Tag()) == nil) {
				t.Fatal("an unsupported destination invalidated the healthy UDP tunnel")
			}
			if err = conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err = conn.Write([]byte("HEAD /dns-query HTTP/1.1\r\nHost: dns.test\r\n\r\n")); err != nil {
				t.Fatalf("existing DNS connection was interrupted: %v", err)
			}
			reply := make([]byte, len("HTTP/1.1 204"))
			if _, err = io.ReadFull(conn, reply); err != nil || string(reply) != "HTTP/1.1 204" {
				t.Fatalf("existing DNS connection stopped answering: %q, %v", reply, err)
			}
		})
	}
}

func TestCountableDialFailurePreservesRealNetworkFailures(t *testing.T) {
	member := newFallbackHealthTestOutbound("tunnel", true)
	for _, test := range []struct {
		name string
		err  error
	}{
		{"network_unreachable", syscall.ENETUNREACH},
		{"host_unreachable", syscall.EHOSTUNREACH},
		{"refused", syscall.ECONNREFUSED},
		{"timeout", context.DeadlineExceeded},
		{"mixed_address_families", errors.Join(C.ErrUnsupportedAddressFamily, syscall.ECONNREFUSED)},
		{"wrapped_mixed_address_families", fmt.Errorf("serial dial: %w", errors.Join(syscall.ENETUNREACH, C.ErrUnsupportedAddressFamily))},
		{"serial_mixed_address_families", E.Errors(C.ErrUnsupportedAddressFamily, syscall.ENETUNREACH)},
	} {
		t.Run(test.name, func(t *testing.T) {
			if !countableDialFailure(member, &net.OpError{Op: "dial", Net: "tcp", Err: test.err}) {
				t.Fatal("a real network failure no longer triggers recovery")
			}
		})
	}
}

func TestCountableDialFailureIgnoresUnsupportedAttempts(t *testing.T) {
	member := newFallbackHealthTestOutbound("tunnel", true)
	for _, test := range []struct {
		name string
		err  error
	}{
		{"success", nil},
		{"address_family", C.ErrUnsupportedAddressFamily},
		{"wrapped", fmt.Errorf("IPv6 destination: %w", C.ErrUnsupportedAddressFamily)},
		{"all_unsupported", fmt.Errorf("serial dial: %w", errors.Join(C.ErrUnsupportedAddressFamily, N.ErrUnknownNetwork))},
	} {
		t.Run(test.name, func(t *testing.T) {
			if countableDialFailure(member, test.err) {
				t.Fatal("an unsupported request was counted as an outbound failure")
			}
		})
	}
}
