package group

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	outboundAdapter "github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	httpOutbound "github.com/sagernet/sing-box/protocol/http"
	trojanOutbound "github.com/sagernet/sing-box/protocol/trojan"
	vlessOutbound "github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing-box/route"
	"github.com/sagernet/sing-box/transport/trojan"
	"github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/vless"
	sBufio "github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type detourFailureTestOutbound struct {
	outboundAdapter.Adapter
	detour    N.Dialer
	afterDial func(context.Context, net.Conn) error
	wrapConn  func(net.Conn) net.Conn
}

func (o *detourFailureTestOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := o.detour.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	if o.afterDial != nil {
		if err = o.afterDial(ctx, conn); err != nil {
			conn.Close()
			return nil, err
		}
	}
	if o.wrapConn != nil {
		conn = o.wrapConn(conn)
	}
	return conn, nil
}

func (o *detourFailureTestOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return o.detour.ListenPacket(ctx, destination)
}

func TestDetourFailureSwitchesURLTest(t *testing.T) {
	for _, detourGroup := range []bool{false, true} {
		name := "member"
		if detourGroup {
			name = "group"
		}
		t.Run(name, func(t *testing.T) {
			first := newFallbackHealthTestOutbound("first", true)
			second := newFallbackHealthTestOutbound("second", true)
			group := newDialTestURLTest(t, first, second)
			manager := group.outbound.(*testOutboundManager)
			manager.outbounds[group.Tag()] = group
			tag := first.Tag()
			if detourGroup {
				tag = group.Tag()
			}
			member := &detourFailureTestOutbound{
				Adapter:   outboundAdapter.NewAdapter("test", "exit", []string{N.NetworkTCP}, []string{tag}),
				detour:    dialer.NewDetour(manager, tag, false),
				afterDial: func(context.Context, net.Conn) error { return errors.New("proxy handshake failed") },
			}
			if _, err := urltest.URLTest(t.Context(), "http://health.test/", member); err == nil {
				t.Fatal("expected the exit handshake to fail")
			}
			if group.Selected(N.NetworkTCP) != second {
				t.Fatal("detour failure did not switch the URLTest group")
			}
			if group.group.history.LoadURLTestHistory(first.Tag()) != nil || group.group.sharedHistory.LoadURLTestHistory(first.Tag()) != nil {
				t.Fatal("failed detour still has a delay")
			}
			if detourGroup {
				member.afterDial = nil
				if _, err := urltest.URLTest(t.Context(), "http://health.test/", member); err != nil {
					t.Fatalf("exit did not recover through the replacement: %v", err)
				}
			}
		})
	}
}

type unreachableDetourTestOutbound struct{ *fallbackHealthTestOutbound }

func (*unreachableDetourTestOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, syscall.ENETUNREACH
}

func (*unreachableDetourTestOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, syscall.ENETUNREACH
}

func TestMixedFallbackFailurePreservesUnsupportedDetour(t *testing.T) {
	for _, test := range []struct {
		operation string
		selectors int
	}{
		{"tcp", 0}, {"udp", 0}, {"packet", 0},
		{"tcp", 1}, {"udp", 1}, {"packet", 1},
		{"tcp", 2}, {"udp", 2}, {"packet", 2},
	} {
		t.Run(fmt.Sprintf("%s/selectors_%d", test.operation, test.selectors), func(t *testing.T) {
			first := &unreachableDetourTestOutbound{newFallbackHealthTestOutbound("failed", true)}
			second := &addressFamilyTestOutbound{newFallbackHealthTestOutbound("ipv4-only", true)}
			observer := newDialTestURLTest(t, first, second)
			manager := observer.outbound.(*testOutboundManager)
			manager.outbounds[observer.Tag()] = observer
			var candidates []fallbackCandidate
			for _, leaf := range []adapter.Outbound{first, second} {
				candidate := leaf
				for depth := 0; depth < test.selectors; depth++ {
					selector := &Selector{
						Adapter: outboundAdapter.NewAdapter(C.TypeSelector, fmt.Sprintf("%s-%d", leaf.Tag(), depth), []string{N.NetworkTCP, N.NetworkUDP}, nil),
						ctx:     t.Context(), outbounds: map[string]adapter.Outbound{candidate.Tag(): candidate}, interruptGroup: interrupt.NewGroup(),
					}
					selector.selected.Store(candidate)
					candidate = selector
				}
				candidates = append(candidates, fallbackCandidate{tag: candidate.Tag(), outbound: candidate})
			}
			fallback := newTestFallback(candidates...)
			fallback.Adapter = outboundAdapter.NewAdapter(C.TypeFallback, "carrier", []string{N.NetworkTCP, N.NetworkUDP}, nil)
			defer fallback.Close()
			manager.outbounds[fallback.Tag()] = fallback
			healthy := observer.group.history.LoadURLTestHistory(second.Tag())
			ctx, finish := dialer.ContextWithDetourFailure(t.Context())
			transport := dialer.NewDetour(manager, fallback.Tag(), false)
			destination := M.ParseSocksaddr("[2001:db8::1]:443")
			var err error
			if test.operation == "packet" {
				_, err = transport.ListenPacket(ctx, destination)
			} else {
				_, err = transport.DialContext(ctx, test.operation, destination)
			}
			finish(err)
			if !errors.Is(err, syscall.ENETUNREACH) || !errors.Is(err, C.ErrUnsupportedAddressFamily) {
				t.Fatalf("fallback lost an attempt's error: %v", err)
			}
			if observer.group.history.LoadURLTestHistory(first.Tag()) != nil {
				t.Error("the genuinely failed detour retained its probe")
			}
			if observer.group.history.LoadURLTestHistory(second.Tag()) != healthy {
				t.Fatal("another member's failure invalidated the unsupported but healthy detour")
			}
		})
	}
}

func TestDetourFailurePreservesNewSelection(t *testing.T) {
	first := newFallbackHealthTestOutbound("first", true)
	second := newFallbackHealthTestOutbound("second", true)
	group := newDialTestURLTest(t, first, second)
	manager := group.outbound.(*testOutboundManager)
	manager.outbounds[group.Tag()] = group
	member := &detourFailureTestOutbound{
		Adapter: outboundAdapter.NewAdapter("test", "exit", []string{N.NetworkTCP}, nil),
		detour:  dialer.NewDetour(manager, group.Tag(), false),
		afterDial: func(context.Context, net.Conn) error {
			group.group.storeHistory(second.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 1})
			group.group.tolerance = 1
			group.group.performUpdateCheck()
			return errors.New("old exit handshake failed")
		},
	}
	if _, err := urltest.URLTest(t.Context(), "http://health.test/", member); err == nil {
		t.Fatal("expected the old exit handshake to fail")
	}
	if group.Selected(N.NetworkTCP) != second || group.group.history.LoadURLTestHistory(second.Tag()) == nil {
		t.Fatal("late failure invalidated the replacement detour")
	}
}

type detourHandshakeFailureConn struct{ net.Conn }

func (c *detourHandshakeFailureConn) NeedHandshake() bool { return true }

func (c *detourHandshakeFailureConn) Write([]byte) (int, error) {
	return 0, errors.New("proxy handshake failed on write")
}

func TestDetourFailureAfterSuccessfulDial(t *testing.T) {
	for _, name := range []string{"url_test", "routed_dial", "routed_handshake"} {
		t.Run(name, func(t *testing.T) {
			first := newFallbackHealthTestOutbound("first", true)
			second := newFallbackHealthTestOutbound("second", true)
			group := newDialTestURLTest(t, first, second)
			manager := group.outbound.(*testOutboundManager)
			manager.outbounds[group.Tag()] = group
			member := &detourFailureTestOutbound{
				Adapter:  outboundAdapter.NewAdapter("test", "exit", []string{N.NetworkTCP}, nil),
				detour:   dialer.NewDetour(manager, group.Tag(), false),
				wrapConn: func(conn net.Conn) net.Conn { return &detourHandshakeFailureConn{conn} },
			}
			if name == "url_test" {
				if _, err := urltest.URLTest(t.Context(), "http://health.test/", member); err == nil {
					t.Fatal("expected the HTTP request to fail after dialing")
				}
			} else {
				if name == "routed_dial" {
					member.afterDial = func(context.Context, net.Conn) error { return errors.New("proxy handshake failed") }
				}
				client, server := net.Pipe()
				defer client.Close()
				defer server.Close()
				connections := route.NewConnectionManager(t.Context(), log.NewNOPFactory().NewLogger("test"))
				connections.NewConnection(t.Context(), member, server, adapter.InboundContext{
					Destination: M.ParseSocksaddr("health.test:80"),
				}, nil)
			}
			if group.Selected(N.NetworkTCP) != second {
				t.Fatal("deferred handshake failure did not switch the detour")
			}
		})
	}
}

func TestDetourFailurePreservesHealthyHistory(t *testing.T) {
	for _, name := range []string{"success", "caller_canceled", "unsupported_network", "unsupported_address_family", "new_measurement"} {
		t.Run(name, func(t *testing.T) {
			first := newFallbackHealthTestOutbound("first", true)
			second := newFallbackHealthTestOutbound("second", true)
			group := newDialTestURLTest(t, first, second)
			manager := group.outbound.(*testOutboundManager)
			manager.outbounds[group.Tag()] = group
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			member := &detourFailureTestOutbound{
				Adapter: outboundAdapter.NewAdapter("test", "exit", []string{N.NetworkTCP}, nil),
				detour:  dialer.NewDetour(manager, group.Tag(), false),
				afterDial: func(context.Context, net.Conn) error {
					switch name {
					case "caller_canceled":
						cancel()
						return ctx.Err()
					case "unsupported_network":
						return N.ErrUnknownNetwork
					case "unsupported_address_family":
						return C.ErrUnsupportedAddressFamily
					case "new_measurement":
						group.group.storeHistory(first.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 10})
						return errors.New("stale failure")
					default:
						return nil
					}
				},
			}
			_, err := urltest.URLTest(ctx, "http://health.test/", member)
			if (err == nil) != (name == "success") {
				t.Fatalf("unexpected probe outcome: %v", err)
			}
			if group.Selected(N.NetworkTCP) != first || group.group.history.LoadURLTestHistory(first.Tag()) == nil {
				t.Fatal("healthy detour was invalidated")
			}
		})
	}
}

func TestDetourFailureOnProbeTimeout(t *testing.T) {
	first := newFallbackHealthTestOutbound("first", true)
	second := newFallbackHealthTestOutbound("second", true)
	group := newDialTestURLTest(t, first, second)
	manager := group.outbound.(*testOutboundManager)
	manager.outbounds[group.Tag()] = group
	member := &detourFailureTestOutbound{
		Adapter: outboundAdapter.NewAdapter("test", "exit", []string{N.NetworkTCP}, nil),
		detour:  dialer.NewDetour(manager, group.Tag(), false),
		afterDial: func(ctx context.Context, _ net.Conn) error {
			<-ctx.Done()
			return ctx.Err()
		},
	}
	_, _, err := urltest.NewCoordinator().CheckOutbound(
		t.Context(), "http://health.test/", nil, member.Tag(), member, 10*time.Millisecond, 0,
	)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected probe timeout, got %v", err)
	}
	if group.Selected(N.NetworkTCP) != second {
		t.Fatal("probe timeout did not switch the detour")
	}
}

type detourHTTPEntry struct {
	*fallbackHealthTestOutbound
	refuseCONNECT bool
}

func (o *detourHTTPEntry) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if destination.Fqdn != "exit.test" {
		return o.fallbackHealthTestOutbound.DialContext(ctx, network, destination)
	}
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		reader := bufio.NewReader(server)
		request, err := http.ReadRequest(reader)
		if err != nil || request.Method != http.MethodConnect {
			return
		}
		if o.refuseCONNECT {
			_, _ = server.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
			return
		}
		if _, err = server.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
			return
		}
		if _, err = http.ReadRequest(reader); err != nil {
			return
		}
		_, _ = server.Write([]byte("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"))
	}()
	return client, nil
}

func TestDetourFailureWithHTTPOutbound(t *testing.T) {
	first := &detourHTTPEntry{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("first", true), refuseCONNECT: true}
	second := &detourHTTPEntry{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("second", true)}
	group := newDialTestURLTest(t, first, second)
	manager := group.outbound.(*testOutboundManager)
	manager.outbounds[group.Tag()] = group
	ctx := service.ContextWith[adapter.OutboundManager](t.Context(), manager)
	member, err := httpOutbound.NewOutbound(ctx, nil, log.NewNOPFactory().NewLogger("test"), "exit", option.HTTPOutboundOptions{
		DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: group.Tag()}},
		ServerOptions: option.ServerOptions{Server: "exit.test", ServerPort: 8080},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = urltest.URLTest(ctx, "http://health.test/", member); err == nil {
		t.Fatal("expected CONNECT through first entry to fail")
	}
	if group.Selected(N.NetworkTCP) != second {
		t.Fatal("HTTP proxy failure did not switch entry")
	}
	if _, err = urltest.URLTest(ctx, "http://health.test/", member); err != nil {
		t.Fatalf("HTTP proxy did not recover through second entry: %v", err)
	}
}

func TestDetourFailureUpdatesOtherGroups(t *testing.T) {
	first := newFallbackHealthTestOutbound("first", true)
	second := newFallbackHealthTestOutbound("second", true)
	group := newDialTestURLTest(t, first, second)
	manager := group.outbound.(*testOutboundManager)
	manager.outbounds[group.Tag()] = group
	selector := &Selector{
		Adapter:   outboundAdapter.NewAdapter("selector", "manual", []string{N.NetworkTCP}, nil),
		history:   urltest.NewHistoryStorage(),
		outbounds: map[string]adapter.Outbound{first.Tag(): first},
	}
	selector.history.StoreURLTestHistory(first.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 100})
	selector.initialized.Store(true)
	manager.outbounds[selector.Tag()] = selector
	fallback := newTestFallback(
		fallbackCandidate{tag: first.Tag(), outbound: first},
		fallbackCandidate{tag: second.Tag(), outbound: second},
	)
	fallback.Adapter = outboundAdapter.NewAdapter("fallback", "backup", []string{N.NetworkTCP}, nil)
	fallback.initialized.Store(true)
	manager.outbounds[fallback.Tag()] = fallback
	member := &detourFailureTestOutbound{
		Adapter:   outboundAdapter.NewAdapter("test", "exit", []string{N.NetworkTCP}, nil),
		detour:    dialer.NewDetour(manager, first.Tag(), false),
		afterDial: func(context.Context, net.Conn) error { return errors.New("proxy handshake failed") },
	}
	if _, err := urltest.URLTest(t.Context(), "http://health.test/", member); err == nil {
		t.Fatal("expected exit failure")
	}
	if selector.history.LoadURLTestHistory(first.Tag()) != nil {
		t.Fatal("manual group's member is still reported healthy")
	}
	if selectedTag(fallback) != second.Tag() {
		t.Fatal("fallback did not switch away from failed detour")
	}
}

func TestDetourFailurePreservesReplacementBeforeRegistration(t *testing.T) {
	first := newFallbackHealthTestOutbound("first", true)
	second := newFallbackHealthTestOutbound("second", true)
	group := newDialTestURLTest(t, first, second)
	manager := group.outbound.(*testOutboundManager)
	manager.outbounds[group.Tag()] = group
	detour := dialer.NewDetour(manager, first.Tag(), false)
	if err := dialer.InitializeDetour(detour); err != nil {
		t.Fatal(err)
	}
	fresh := newFallbackHealthTestOutbound(first.Tag(), true)
	manager.outbounds[fresh.Tag()] = fresh
	group.group.access.Lock()
	group.group.outbounds = []adapter.Outbound{fresh, second}
	group.group.access.Unlock()
	group.group.performUpdateCheck()
	history := group.group.history.LoadURLTestHistory(fresh.Tag())
	selector := &Selector{
		Adapter:   outboundAdapter.NewAdapter("selector", "manual", []string{N.NetworkTCP}, nil),
		history:   urltest.NewHistoryStorage(),
		outbounds: map[string]adapter.Outbound{fresh.Tag(): fresh},
	}
	selector.history.StoreURLTestHistory(fresh.Tag(), history)
	selector.initialized.Store(true)
	manager.outbounds[selector.Tag()] = selector
	fallback := newTestFallback(
		fallbackCandidate{tag: fresh.Tag(), outbound: fresh},
		fallbackCandidate{tag: second.Tag(), outbound: second},
	)
	fallback.Adapter = outboundAdapter.NewAdapter("fallback", "backup", []string{N.NetworkTCP}, nil)
	fallback.initialized.Store(true)
	manager.outbounds[fallback.Tag()] = fallback
	member := &detourFailureTestOutbound{
		Adapter:   outboundAdapter.NewAdapter("test", "exit", []string{N.NetworkTCP}, nil),
		detour:    detour,
		afterDial: func(context.Context, net.Conn) error { return errors.New("old carrier failed") },
	}
	if _, err := urltest.URLTest(t.Context(), "http://health.test/", member); err == nil {
		t.Fatal("expected old carrier failure")
	}
	if group.Selected(N.NetworkTCP) != fresh || group.group.history.LoadURLTestHistory(fresh.Tag()) != history {
		t.Fatal("old carrier failure invalidated its healthy replacement")
	}
	if selector.history.LoadURLTestHistory(fresh.Tag()) != history || fallback.Selected(N.NetworkTCP) != fresh {
		t.Fatal("old carrier failure invalidated replacement in another group")
	}
}

type detourPausedProbeLogger struct {
	log.Logger
	tag            string
	ready, release chan struct{}
}

func (l *detourPausedProbeLogger) Debug(args ...any) {
	if len(args) > 2 && args[0] == "outbound " && args[1] == l.tag && args[2] == " available: " {
		close(l.ready)
		<-l.release
	}
}

func TestDetourFailureFencesCompletedProbe(t *testing.T) {
	first := newFallbackHealthTestOutbound("first", true)
	second := newFallbackHealthTestOutbound("second", true)
	group := newDialTestURLTest(t, first, second)
	paused := &detourPausedProbeLogger{
		Logger: group.group.logger,
		tag:    first.Tag(), ready: make(chan struct{}), release: make(chan struct{}),
	}
	group.group.logger = paused
	done := make(chan struct{})
	go func() {
		group.group.checkHTTPOutbounds(t.Context(), true)
		close(done)
	}()
	<-paused.ready
	// This success has completed but has not yet reached either history.
	oldSharedResult := &adapter.URLTestHistory{Time: time.Now(), Delay: 1}
	handler := group.DetourFailureHandler(first, N.NetworkTCP)
	handler(errors.New("dependent handshake failed"))
	// Shared histories can receive a result from another group, without this
	// group's local probe epoch. That publication must also stay fenced.
	group.group.sharedHistory.StoreURLTestHistory(first.Tag(), oldSharedResult)
	sharedStayedEmpty := group.group.sharedHistory.LoadURLTestHistory(first.Tag()) == nil
	close(paused.release)
	<-done
	if !sharedStayedEmpty || group.group.history.LoadURLTestHistory(first.Tag()) != nil ||
		group.group.sharedHistory.LoadURLTestHistory(first.Tag()) != nil {
		t.Fatal("an older completed probe restored the failed carrier")
	}
	if group.Selected(N.NetworkTCP) != second {
		t.Fatal("stale probe selected the failed carrier again")
	}
}

func TestDetourFailurePreservesNewSharedObservation(t *testing.T) {
	first := newFallbackHealthTestOutbound("first", true)
	second := newFallbackHealthTestOutbound("second", true)
	group := newDialTestURLTest(t, first, second)
	handler := group.DetourFailureHandler(first, N.NetworkTCP)
	fresh := &adapter.URLTestHistory{Time: time.Now(), Delay: 1}
	group.group.sharedHistory.StoreURLTestHistory(first.Tag(), fresh)
	handler(errors.New("old dependent handshake failed"))
	if group.group.sharedHistory.LoadURLTestHistory(first.Tag()) != fresh {
		t.Fatal("an old failure removed a newer shared observation")
	}
}

func TestDetourFailurePreservesTCPWhenUDPProbeEnabled(t *testing.T) {
	first := &udpProbeTestOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("first", true)}
	second := &udpProbeTestOutbound{fallbackHealthTestOutbound: newFallbackHealthTestOutbound("second", true)}
	group := newDialTestURLTest(t, first, second)
	enableTestUDPProbe(t, group.group)
	group.group.udpHistory.StoreURLTestHistory(first.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 1})
	group.group.udpHistory.StoreURLTestHistory(second.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 2})
	group.group.performUpdateCheck()
	manager := group.outbound.(*testOutboundManager)
	manager.outbounds[group.Tag()] = group
	tcpHistory := group.group.history.LoadURLTestHistory(first.Tag())
	sharedHistory := group.group.sharedHistory.LoadURLTestHistory(first.Tag())
	ctx, finish := dialer.ContextWithDetourFailure(t.Context())
	conn, err := dialer.NewDetour(manager, first.Tag(), false).ListenPacket(ctx, M.Socksaddr{})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	finish(errors.New("dependent UDP handshake failed"))
	if group.Selected(N.NetworkTCP) != first || group.group.history.LoadURLTestHistory(first.Tag()) != tcpHistory ||
		group.group.sharedHistory.LoadURLTestHistory(first.Tag()) != sharedHistory {
		t.Fatal("UDP carrier failure invalidated TCP health")
	}
	if group.Selected(N.NetworkUDP) != second || group.group.udpHistory.LoadURLTestHistory(first.Tag()) != nil {
		t.Fatal("UDP carrier failure did not switch UDP selection")
	}
}

type detourReadHandshakeEntry struct {
	*fallbackHealthTestOutbound
	serve func(net.Conn)
	wrap  func(net.Conn) net.Conn
}

func (o *detourReadHandshakeEntry) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		o.serve(server)
	}()
	if o.wrap != nil {
		return o.wrap(client), nil
	}
	return client, nil
}

func TestDetourFailureDuringPacketHandshake(t *testing.T) {
	for _, connected := range []bool{false, true} {
		mode := "listen_packet"
		if connected {
			mode = "udp_connect"
		}
		t.Run(mode, func(t *testing.T) {
			for _, name := range []string{"invalid_response", "eof", "write_failure", "later_disconnect", "caller_canceled", "client_closed"} {
				t.Run(name, func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					ready, response, served := make(chan struct{}), make(chan struct{}), make(chan struct{})
					first := &detourReadHandshakeEntry{
						fallbackHealthTestOutbound: newFallbackHealthTestOutbound("first", true),
						serve: func(conn net.Conn) {
							defer close(served)
							if name == "write_failure" {
								<-response
								return
							}
							if _, err := vless.ReadRequest(conn); err != nil {
								return
							}
							var length uint16
							if binary.Read(conn, binary.BigEndian, &length) != nil {
								return
							}
							if _, err := io.ReadFull(conn, make([]byte, length)); err != nil {
								return
							}
							close(ready)
							<-response
							switch name {
							case "invalid_response":
								_, _ = conn.Write([]byte{1, 0})
							case "later_disconnect", "caller_canceled", "client_closed":
								_, _ = conn.Write([]byte{0, 0, 0, 2, 'o', 'k'})
							}
						},
					}
					if name == "write_failure" {
						first.wrap = func(conn net.Conn) net.Conn { return &detourHandshakeFailureConn{conn} }
					}
					second := newFallbackHealthTestOutbound("second", true)
					group := newDialTestURLTest(t, first, second)
					enableTestUDPProbe(t, group.group)
					group.group.udpHistory.StoreURLTestHistory(first.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 1})
					group.group.udpHistory.StoreURLTestHistory(second.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 2})
					group.group.performUpdateCheck()
					udpHistory := group.group.udpHistory.LoadURLTestHistory(first.Tag())
					manager := group.outbound.(*testOutboundManager)
					manager.outbounds[group.Tag()] = group
					ctx = service.ContextWith[adapter.OutboundManager](ctx, manager)
					packetEncoding := ""
					member, err := vlessOutbound.NewOutbound(ctx, nil, log.NewNOPFactory().NewLogger("test"), "exit", option.VLESSOutboundOptions{
						DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: group.Tag()}},
						ServerOptions: option.ServerOptions{Server: "exit.test", ServerPort: 443},
						UUID:          "test", PacketEncoding: &packetEncoding,
					})
					if err != nil {
						t.Fatal(err)
					}
					client, inbound := net.Pipe()
					defer client.Close()
					defer inbound.Close()
					_ = client.SetDeadline(time.Now().Add(time.Second))
					done := make(chan error, 1)
					connections := route.NewConnectionManager(ctx, log.NewNOPFactory().NewLogger("test"))
					connections.NewPacketConnection(ctx, member, sBufio.NewUnbindPacketConn(inbound), adapter.InboundContext{
						Destination: M.ParseSocksaddr("destination.test:53"), UDPConnect: connected,
					}, func(err error) { done <- err })
					if _, err = client.Write([]byte("ping")); err != nil {
						t.Fatal(err)
					}
					if name != "write_failure" {
						select {
						case <-ready:
						case <-time.After(time.Second):
							t.Fatal("VLESS request did not reach the server")
						}
					}
					if name == "caller_canceled" {
						cancel()
					}
					if name == "caller_canceled" || name == "client_closed" {
						client.Close()
					}
					close(response)
					if name == "later_disconnect" {
						var reply [2]byte
						if _, err = io.ReadFull(client, reply[:]); err != nil || string(reply[:]) != "ok" {
							t.Fatalf("read packet reply: %q, %v", reply, err)
						}
					}
					select {
					case <-done:
					case <-time.After(time.Second):
						t.Fatal("packet connection did not close")
					}
					<-served
					failed := name == "invalid_response" || name == "eof" || name == "write_failure"
					want := adapter.Outbound(first)
					if failed {
						want = second
						waitForURLTestSelection(t, group, want)
					}
					if group.Selected(N.NetworkTCP) != want {
						t.Fatalf("unexpected TCP carrier selection: %s", group.Selected(N.NetworkTCP).Tag())
					}
					if group.Selected(N.NetworkUDP) != first || group.group.udpHistory.LoadURLTestHistory(first.Tag()) != udpHistory {
						t.Fatal("UDP payload failure over a TCP carrier invalidated native UDP health")
					}
				})
			}
		})
	}
}

func TestDetourFailureDuringReadHandshake(t *testing.T) {
	for _, name := range []string{"vless_invalid_response", "vless_eof", "vmess_invalid_response", "later_disconnect", "caller_canceled", "client_closed"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			response := make(chan struct{})
			first := &detourReadHandshakeEntry{
				fallbackHealthTestOutbound: newFallbackHealthTestOutbound("first", true),
				serve: func(conn net.Conn) {
					if name == "vmess_invalid_response" {
						_, _ = conn.Read(make([]byte, 4096))
						_, _ = conn.Write(make([]byte, 64))
						return
					}
					if _, err := vless.ReadRequest(conn); err != nil {
						return
					}
					<-response
					if name == "vless_eof" {
						return
					}
					if name == "vless_invalid_response" {
						_, _ = conn.Write([]byte{1, 0})
					} else {
						_, _ = conn.Write([]byte{0, 0, 'o', 'k'})
					}
				},
			}
			second := newFallbackHealthTestOutbound("second", true)
			group := newDialTestURLTest(t, first, second)
			manager := group.outbound.(*testOutboundManager)
			manager.outbounds[group.Tag()] = group
			member := &detourFailureTestOutbound{
				Adapter: outboundAdapter.NewAdapter("test", "exit", []string{N.NetworkTCP}, nil),
				detour:  dialer.NewDetour(manager, group.Tag(), false),
				wrapConn: func(conn net.Conn) net.Conn {
					if name == "vmess_invalid_response" {
						client, err := vmess.NewClient("test", "zero", 0)
						if err != nil {
							t.Fatal(err)
						}
						return client.DialEarlyConn(conn, M.ParseSocksaddr("destination.test:80"))
					}
					return vless.NewConn(conn, [16]byte{}, vmess.CommandTCP, M.ParseSocksaddr("destination.test:80"), "")
				},
			}
			client, inbound := net.Pipe()
			defer client.Close()
			defer inbound.Close()
			done := make(chan struct{}, 1)
			connections := route.NewConnectionManager(ctx, log.NewNOPFactory().NewLogger("test"))
			connections.NewConnection(ctx, member, inbound, adapter.InboundContext{
				Destination: M.ParseSocksaddr("destination.test:80"),
			}, func(error) { done <- struct{}{} })
			if name == "caller_canceled" {
				cancel()
			}
			if name == "caller_canceled" || name == "client_closed" {
				client.Close()
			}
			close(response)
			if name == "later_disconnect" {
				var reply [2]byte
				if _, err := io.ReadFull(client, reply[:]); err != nil || string(reply[:]) != "ok" {
					t.Fatalf("read reply: %q, %v", reply, err)
				}
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("connection did not close")
			}
			failed := name == "vless_invalid_response" || name == "vless_eof" || name == "vmess_invalid_response"
			want := adapter.Outbound(first)
			if failed {
				want = second
			}
			if group.Selected(N.NetworkTCP) != want {
				t.Fatalf("unexpected selection after %s: %s", name, group.Selected(N.NetworkTCP).Tag())
			}
		})
	}
}

func TestDetourFailureDuringTrojanHTTPResponse(t *testing.T) {
	for _, name := range []string{"http503", "eof", "later_disconnect", "caller_canceled", "client_closed"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			response, served := make(chan struct{}), make(chan struct{})
			destination := M.ParseSocksaddr("destination.test:443")
			first := &detourReadHandshakeEntry{
				fallbackHealthTestOutbound: newFallbackHealthTestOutbound("first", true),
				serve: func(conn net.Conn) {
					defer close(served)
					reader := bufio.NewReader(conn)
					if _, err := http.ReadRequest(reader); err != nil {
						return
					}
					headerLen := trojan.KeyLength + M.SocksaddrSerializer.AddrPortLen(destination) + 5
					if _, err := io.CopyN(io.Discard, reader, int64(headerLen)); err != nil {
						return
					}
					<-response
					switch name {
					case "http503":
						_, _ = io.WriteString(conn, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
					case "later_disconnect", "caller_canceled", "client_closed":
						_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\nok")
					}
				},
			}
			second := newFallbackHealthTestOutbound("second", true)
			group := newDialTestURLTest(t, first, second)
			manager := group.outbound.(*testOutboundManager)
			manager.outbounds[group.Tag()] = group
			ctx = service.ContextWith[adapter.OutboundManager](ctx, manager)
			member, err := trojanOutbound.NewOutbound(ctx, nil, log.NewNOPFactory().NewLogger("test"), "exit", option.TrojanOutboundOptions{
				DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: group.Tag()}},
				ServerOptions: option.ServerOptions{Server: "exit.test", ServerPort: 80},
				Password:      "test",
				Transport:     &option.V2RayTransportOptions{Type: "http"},
			})
			if err != nil {
				t.Fatal(err)
			}
			client, inbound := net.Pipe()
			defer client.Close()
			defer inbound.Close()
			_ = client.SetDeadline(time.Now().Add(time.Second))
			done := make(chan struct{}, 1)
			connections := route.NewConnectionManager(ctx, log.NewNOPFactory().NewLogger("test"))
			connections.NewConnection(ctx, member, inbound, adapter.InboundContext{Destination: destination}, func(error) {
				done <- struct{}{}
			})
			if name == "caller_canceled" {
				cancel()
			}
			if name == "caller_canceled" || name == "client_closed" {
				client.Close()
			}
			close(response)
			if name == "later_disconnect" {
				var reply [2]byte
				if _, err = io.ReadFull(client, reply[:]); err != nil || string(reply[:]) != "ok" {
					t.Fatalf("read HTTP transport reply: %q, %v", reply, err)
				}
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("HTTP transport connection did not close")
			}
			<-served
			failed := name == "http503" || name == "eof"
			want := adapter.Outbound(first)
			if failed {
				want = second
			}
			if group.Selected(N.NetworkTCP) != want || (group.group.history.LoadURLTestHistory(first.Tag()) == nil) != failed {
				t.Fatalf("unexpected carrier health after %s", name)
			}
		})
	}
}
