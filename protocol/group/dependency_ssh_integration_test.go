//go:build integration

package group_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	outboundAdapter "github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	proxySSH "github.com/sagernet/sing-box/protocol/ssh"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func recoverySSHServer(t *testing.T) uint16 {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := ssh.NewSignerFromKey(key)
	require.NoError(t, err)
	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(signer)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				client, channels, requests, err := ssh.NewServerConn(conn, config)
				if err != nil {
					conn.Close()
					return
				}
				defer client.Close()
				go ssh.DiscardRequests(requests)
				for channel := range channels {
					if channel.ChannelType() != "direct-tcpip" {
						_ = channel.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					var address struct {
						Host       string
						Port       uint32
						Origin     string
						OriginPort uint32
					}
					if ssh.Unmarshal(channel.ExtraData(), &address) != nil {
						_ = channel.Reject(ssh.ConnectionFailed, "invalid address")
						continue
					}
					peer, err := net.Dial("tcp", fmt.Sprintf("%s:%d", address.Host, address.Port))
					if err != nil {
						_ = channel.Reject(ssh.ConnectionFailed, err.Error())
						continue
					}
					stream, requests, err := channel.Accept()
					if err != nil {
						peer.Close()
						continue
					}
					go ssh.DiscardRequests(requests)
					go func() {
						defer stream.Close()
						defer peer.Close()
						go func() { _, _ = io.Copy(peer, stream); peer.Close() }()
						_, _ = io.Copy(stream, peer)
					}()
				}
			}()
		}
	}()
	return M.SocksaddrFromNet(listener.Addr()).Port
}

type retiringSSHCarrier struct {
	outboundAdapter.Adapter
	armed    atomic.Bool
	attempts atomic.Int32
	started  chan struct{}
	release  chan struct{}
	once     sync.Once
}

func (o *retiringSSHCarrier) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	o.attempts.Add(1)
	conn, err := (&net.Dialer{}).DialContext(ctx, network, destination.String())
	if err != nil {
		return nil, err
	}
	return &retiringSSHConn{Conn: conn, carrier: o}, nil
}

func (*retiringSSHCarrier) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, fmt.Errorf("TCP only")
}

type retiringSSHConn struct {
	net.Conn
	carrier *retiringSSHCarrier
	once    sync.Once
	err     error
}

func (c *retiringSSHConn) Close() error {
	c.once.Do(func() {
		if c.carrier.armed.Load() {
			c.carrier.once.Do(func() { close(c.carrier.started) })
			<-c.carrier.release
		}
		c.err = c.Conn.Close()
	})
	return c.err
}

func TestRuntimeSSHRecoveryDuringSupersededClose(t *testing.T) {
	for _, newPathWorks := range []bool{false, true} {
		t.Run(fmt.Sprintf("new_path_works_%t", newPathWorks), func(t *testing.T) {
			health := runtimeHealthServer(t)
			port := recoverySSHServer(t)
			ctx := include.Context(t.Context())
			registry := service.FromContext[adapter.OutboundRegistry](ctx).(*outboundAdapter.Registry)
			proxySSH.RegisterOutbound(registry)
			old := &retiringSSHCarrier{
				Adapter: outboundAdapter.NewAdapter("retiring-ssh", "A", []string{"tcp"}, nil),
				started: make(chan struct{}), release: make(chan struct{}),
			}
			fresh := &retiringSSHCarrier{Adapter: outboundAdapter.NewAdapter("retiring-ssh", "C", []string{"tcp"}, nil)}
			outboundAdapter.Register[struct{}](registry, "retiring-ssh", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, _ struct{}) (adapter.Outbound, error) {
				if tag == "A" {
					return old, nil
				}
				return fresh, nil
			})
			history := urltest.NewHistoryStorage()
			service.MustRegisterPtr(ctx, history)
			third := `{"type":"http","tag":"C","server":"127.0.0.1","server_port":1}`
			if newPathWorks {
				third = `{"type":"retiring-ssh","tag":"C"}`
			}
			content := fmt.Sprintf(`{
			 "log":{"disabled":true},
			 "outbounds":[{"type":"retiring-ssh","tag":"A"},
			  {"type":"http","tag":"B","server":"127.0.0.1","server_port":1},%s,
			  {"type":"selector","tag":"External","outbounds":["A","B","C"]},
			  {"type":"ssh","tag":"tunnel","server":"127.0.0.1","server_port":%d,"detour":"External"},
			  {"type":"urltest","tag":"dependent","outbounds":["tunnel"],"url":%q,"timeout":"1s","interval":"1h","idle_timeout":"1h"}],
			 "route":{"rules":[{"domain":"ssh-health.test","outbound":"tunnel"}],"final":"dependent"}
			}`, third, port, health.URL)
			options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(content))
			require.NoError(t, err)
			instance, err := box.New(box.Options{Context: ctx, Options: options})
			require.NoError(t, err)
			require.NoError(t, instance.Start())
			// Release the delayed close before the box and its SSH server shut down.
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(old.release) }) }
			t.Cleanup(func() { release(); instance.Close() })
			require.Eventually(t, func() bool { return history.LoadURLTestHistory("tunnel") != nil }, 4*time.Second, 10*time.Millisecond)
			// Keep an ordinary application stream open, so this is a real shared
			// session rather than an idle-cache policy race during group startup.
			tunnel, _ := instance.Outbound().Outbound("tunnel")
			stream, err := tunnel.DialContext(t.Context(), "tcp", M.ParseSocksaddr(strings.TrimPrefix(health.URL, "http://")))
			require.NoError(t, err)
			t.Cleanup(func() { release(); stream.Close() })
			old.armed.Store(true)
			external, _ := instance.Outbound().Outbound("External")
			done := make(chan struct{})
			go func() { external.(*group.Selector).SelectOutbound("B"); close(done) }()
			select {
			case <-old.started:
			case <-time.After(3 * time.Second):
				t.Fatal("old shared SSH transport did not start closing")
			}
			time.Sleep(1500 * time.Millisecond)
			require.True(t, external.(*group.Selector).SelectOutbound("C"))
			if newPathWorks {
				require.Eventually(t, func() bool {
					return fresh.attempts.Load() > 0 && history.LoadURLTestHistory("tunnel") != nil
				}, 4*time.Second, 10*time.Millisecond, "probe reused A instead of the current SSH transport C")
			} else {
				time.Sleep(1500 * time.Millisecond)
				require.Nil(t, history.LoadURLTestHistory("tunnel"), "a probe credited the retiring SSH session after A -> B -> C")
			}
			current := history.LoadURLTestHistory("tunnel")
			attempts := fresh.attempts.Load()
			release()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("old Close did not complete")
			}
			if newPathWorks {
				require.Never(t, func() bool {
					return history.LoadURLTestHistory("tunnel") != current || fresh.attempts.Load() != attempts
				}, 2500*time.Millisecond, 10*time.Millisecond, "obsolete cleanup invalidated or remeasured the truly newer SSH session")
			}
		})
	}
}

type lateSSHCarrier struct {
	*retiringSSHCarrier
	dialReady, dialRelease chan struct{}
}

func (o *lateSSHCarrier) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := o.retiringSSHCarrier.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	close(o.dialReady)
	<-o.dialRelease
	return conn, nil
}

func TestRuntimeSSHLateCarrierCannotCreditBrokenSelection(t *testing.T) {
	health := runtimeHealthServer(t)
	port := recoverySSHServer(t)
	ctx := include.Context(t.Context())
	old := &lateSSHCarrier{
		retiringSSHCarrier: &retiringSSHCarrier{
			Adapter: outboundAdapter.NewAdapter("late-ssh", "A", []string{"tcp"}, nil),
			started: make(chan struct{}), release: make(chan struct{}),
		},
		dialReady: make(chan struct{}), dialRelease: make(chan struct{}),
	}
	old.armed.Store(true)
	registry := service.FromContext[adapter.OutboundRegistry](ctx).(*outboundAdapter.Registry)
	proxySSH.RegisterOutbound(registry)
	outboundAdapter.Register[struct{}](registry, "late-ssh", func(context.Context, adapter.Router, log.ContextLogger, string, struct{}) (adapter.Outbound, error) {
		return old, nil
	})
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(fmt.Sprintf(`{
	 "log":{"disabled":true},
	 "outbounds":[{"type":"direct","tag":"direct"},{"type":"late-ssh","tag":"A"},
	  {"type":"http","tag":"B","server":"127.0.0.1","server_port":1},
	  {"type":"selector","tag":"External","outbounds":["A","B"]},
	  {"type":"ssh","tag":"tunnel","server":"127.0.0.1","server_port":%d,"detour":"External"}],
	 "route":{"final":"direct","rules":[{"domain":"ssh-health.test","outbound":"tunnel"}]}
	}`, port)))
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	require.NoError(t, err)
	var dialRelease, closeRelease sync.Once
	resumeDial := func() { dialRelease.Do(func() { close(old.dialRelease) }) }
	resumeClose := func() { closeRelease.Do(func() { close(old.release) }) }
	t.Cleanup(func() { resumeDial(); resumeClose(); instance.Close() })
	require.NoError(t, instance.Start())
	tunnel, _ := instance.Outbound().Outbound("tunnel")
	appContext, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	appDone := make(chan error, 1)
	go func() {
		stream, err := tunnel.DialContext(appContext, "tcp", M.ParseSocksaddr(strings.TrimPrefix(health.URL, "http://")))
		if stream != nil {
			defer stream.Close()
		}
		appDone <- err
	}()
	select {
	case <-old.dialReady:
	case <-time.After(3 * time.Second):
		t.Fatal("SSH did not start its carrier through A")
	}
	external, _ := instance.Outbound().Outbound("External")
	require.True(t, external.(*group.Selector).SelectOutbound("B"))
	resumeDial()
	select {
	case err := <-appDone:
		if err == nil {
			t.Error("late A became a reusable SSH session after selecting broken B")
		}
	case <-time.After(time.Second):
		t.Error("late carrier result waited for its slow Close")
	}
	// This real probe must fail through B even while physical cleanup of A is
	// blocked. It must not open another stream on an obsolete cached SSH client.
	_, _, err = urltest.NewCoordinator().CheckOutbound(t.Context(), health.URL, nil, tunnel.Tag(), tunnel, time.Second, 0)
	if err == nil {
		t.Error("a current health probe credited the obsolete SSH carrier A")
	}
	select {
	case <-old.started:
	case <-time.After(time.Second):
		t.Error("rejected carrier lost its physical Close owner")
	}
	resumeClose()
}
