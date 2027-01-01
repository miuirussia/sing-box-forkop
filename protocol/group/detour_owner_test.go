package group

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	outboundAdapter "github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	sshOutbound "github.com/sagernet/sing-box/protocol/ssh"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"golang.org/x/crypto/ssh"
)

type detourSessionTestOutbound struct {
	outboundAdapter.Adapter
	ctx           context.Context
	dialer        N.Dialer
	sessions      []net.Conn
	beforeFailure func()
}

func (o *detourSessionTestOutbound) open(destination string) error {
	conn, err := o.dialer.DialContext(o.ctx, N.NetworkTCP, M.ParseSocksaddr(destination+":80"))
	if err == nil {
		o.sessions = append(o.sessions, conn)
	}
	return err
}

func (o *detourSessionTestOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	if len(o.sessions) == 0 {
		if err := o.open("first.test"); err != nil {
			return nil, err
		}
	}
	if o.beforeFailure != nil {
		o.beforeFailure()
	}
	return nil, errors.New("shared transport stream failed")
}

func (*detourSessionTestOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, N.ErrUnknownNetwork
}

type detourDestinationTestOutbound struct {
	*fallbackHealthTestOutbound
	earlyFailure bool
}

func (o *detourDestinationTestOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if destination.Fqdn == "second.test" {
		return nil, errors.New("destination needs the backup")
	}
	conn, err := o.fallbackHealthTestOutbound.DialContext(ctx, network, destination)
	if err == nil && o.earlyFailure {
		conn = &detourHandshakeFailureConn{conn}
	}
	return conn, err
}

func TestDetourFailureOnBackgroundAndReusedTransport(t *testing.T) {
	for _, name := range []string{"new_background", "background_failover", "background_early_failover", "background_ambiguous", "reused_background", "ambiguous", "closed_old", "retired_old", "replacement", "new_observation"} {
		t.Run(name, func(t *testing.T) {
			first := &detourDestinationTestOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("first", true)}
			second := newFallbackHealthTestOutbound("second", true)
			if name == "background_failover" {
				// One physical connection tries the first candidate, then uses
				// only the backup. That carrier is still identifiable.
				first.setAvailable(false)
			}
			first.earlyFailure = name == "background_early_failover"
			group := newDialTestURLTest(t, first, second)
			manager := group.outbound.(*testOutboundManager)
			manager.outbounds[group.Tag()] = group
			carrier := newTestFallback(fallbackCandidate{tag: first.Tag(), outbound: first}, fallbackCandidate{tag: second.Tag(), outbound: second})
			carrier.Adapter = outboundAdapter.NewAdapter("fallback", "carrier", []string{N.NetworkTCP}, nil)
			manager.outbounds[carrier.Tag()] = carrier
			registry := outboundAdapter.NewRegistry()
			outboundAdapter.Register(registry, "test-session", func(ctx context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options option.DialerOptions) (adapter.Outbound, error) {
				d, err := dialer.New(ctx, options, false)
				return &detourSessionTestOutbound{
					Adapter: outboundAdapter.NewAdapter("test-session", tag, []string{N.NetworkTCP}, []string{options.Detour.Tag}),
					ctx:     ctx, dialer: d,
				}, err
			})
			ctx := service.ContextWith[adapter.OutboundManager](t.Context(), manager)
			instance, err := registry.CreateOutbound(ctx, nil, log.NewNOPFactory().NewLogger("test"), "exit", "test-session", &option.DialerOptions{Detour: option.OutboundReference{Tag: carrier.Tag()}})
			if err != nil {
				t.Fatal(err)
			}
			member := instance.(*detourSessionTestOutbound)
			t.Cleanup(func() {
				for _, conn := range member.sessions {
					conn.Close()
				}
			})
			if name != "new_background" && name != "background_failover" && name != "background_early_failover" {
				if err = member.open("first.test"); err != nil {
					t.Fatal(err)
				}
			}
			if name == "retired_old" {
				carrier.interruptGroup.Interrupt(false)
			}
			if name == "ambiguous" || name == "closed_old" || name == "retired_old" {
				if err = member.open("second.test"); err != nil {
					t.Fatal(err)
				}
				if name == "closed_old" {
					member.sessions[0].Close()
				}
			}
			if name == "replacement" {
				fresh := newFallbackHealthTestOutbound(first.Tag(), true)
				manager.outbounds[first.Tag()] = fresh
				group.group.access.Lock()
				group.group.outbounds = []adapter.Outbound{fresh, second}
				group.group.access.Unlock()
				group.group.storeHistory(first.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 1})
				group.group.performUpdateCheck()
			}
			if name == "new_observation" {
				member.beforeFailure = func() { group.group.storeHistory(first.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 1}) }
			}
			if name == "background_ambiguous" {
				// An independent socket still uses first while the new socket
				// falls through it to second during the foreground attempt.
				member.beforeFailure = func() {
					if err := member.open("second.test"); err != nil {
						t.Errorf("open second transport: %v", err)
					}
				}
			}
			if name == "background_early_failover" {
				member.beforeFailure = func() {
					if _, err := member.sessions[0].Write([]byte("request")); err != nil {
						t.Errorf("complete fallback handshake: %v", err)
					}
				}
			}
			if _, err = urltest.URLTest(ctx, "http://health.test/", member); err == nil {
				t.Fatal("expected shared stream failure")
			}
			failedTag := ""
			switch name {
			case "new_background", "reused_background":
				failedTag = first.Tag()
			case "closed_old", "retired_old", "background_failover", "background_early_failover":
				failedTag = second.Tag()
			}
			for _, tag := range []string{first.Tag(), second.Tag()} {
				if (group.group.history.LoadURLTestHistory(tag) == nil) != (tag == failedTag) {
					t.Fatalf("unexpected health for carrier %s", tag)
				}
			}
			if failedTag == first.Tag() && group.Selected(N.NetworkTCP) != second {
				t.Fatal("failed shared carrier did not switch URLTest")
			}
		})
	}
}

type detourSSHTestCarrier struct {
	*fallbackHealthTestOutbound
	address string
	dials   atomic.Int32
}

func (o *detourSSHTestCarrier) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if destination.Fqdn != "ssh.test" {
		return o.fallbackHealthTestOutbound.DialContext(ctx, network, destination)
	}
	o.dials.Add(1)
	return (&net.Dialer{}).DialContext(ctx, network, o.address)
}

func TestDetourFailureOnReusedSSHSession(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(signer)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	var refuse atomic.Bool
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		t.Cleanup(func() { conn.Close() })
		client, channels, requests, handshakeErr := ssh.NewServerConn(conn, config)
		if handshakeErr != nil {
			conn.Close()
			return
		}
		defer client.Close()
		go ssh.DiscardRequests(requests)
		for request := range channels {
			if refuse.Load() {
				_ = request.Reject(ssh.ConnectionFailed, "destination unreachable")
				continue
			}
			stream, requests, openErr := request.Accept()
			if openErr != nil {
				continue
			}
			go ssh.DiscardRequests(requests)
			go func() {
				defer stream.Close()
				if _, readErr := http.ReadRequest(bufio.NewReader(stream)); readErr == nil {
					_, _ = stream.Write([]byte("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"))
				}
			}()
		}
	}()
	first := &detourSSHTestCarrier{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("first", true), address: listener.Addr().String()}
	second := newFallbackHealthTestOutbound("second", true)
	group := newDialTestURLTest(t, first, second)
	manager := group.outbound.(*testOutboundManager)
	manager.outbounds[group.Tag()] = group
	ctx := service.ContextWith[adapter.OutboundManager](t.Context(), manager)
	registry := outboundAdapter.NewRegistry()
	sshOutbound.RegisterOutbound(registry)
	member, err := registry.CreateOutbound(ctx, nil, log.NewNOPFactory().NewLogger("test"), "exit", "ssh", &option.SSHOutboundOptions{
		DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: group.Tag()}},
		ServerOptions: option.ServerOptions{Server: "ssh.test", ServerPort: 22},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = urltest.URLTest(ctx, "http://health.test/", member); err != nil {
		t.Fatal(err)
	}
	refuse.Store(true)
	if _, err = urltest.URLTest(ctx, "http://health.test/", member); err == nil {
		t.Fatal("expected SSH channel failure")
	}
	if first.dials.Load() != 1 {
		t.Fatalf("SSH did not reuse its transport: %d carrier dials", first.dials.Load())
	}
	if group.Selected(N.NetworkTCP) != second || group.group.history.LoadURLTestHistory(first.Tag()) != nil {
		t.Fatal("SSH channel failure left its reused carrier healthy")
	}
}
