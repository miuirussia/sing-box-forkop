package group

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	outboundAdapter "github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func waitSpeedTestRound(t *testing.T, s *SpeedTest) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		s.access.Lock()
		complete := s.completed && !s.running.Load()
		s.access.Unlock()
		if complete {
			return
		}
		select {
		case <-deadline:
			t.Fatal("SpeedTest round did not complete")
		case <-ticker.C:
		}
	}
}

func TestSpeedTestNestedBootstrap(t *testing.T) {
	for _, carrier := range []bool{false, true} {
		name := "nested-group"
		if carrier {
			name = "proxy-carrier"
		}
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, strings.Repeat("x", 32768)) }))
			t.Cleanup(server.Close)
			leaf := downloadMember("leaf", strings.TrimPrefix(server.URL, "http://"), 0)
			manager := &testOutboundManager{outbounds: map[string]adapter.Outbound{leaf.Tag(): leaf}}
			ctx := service.ContextWith[adapter.OutboundManager](t.Context(), manager)
			makeGroup := func(tag, member string) *SpeedTest {
				result, err := NewSpeedTest(ctx, nil, log.NewNOPFactory().NewLogger(tag), tag, option.SpeedTestOutboundOptions{GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{option.OutboundReference{Tag: member}}}, URL: server.URL, Timeout: badoption.Duration(200 * time.Millisecond), MaxBytes: 32768})
				if err != nil {
					t.Fatal(err)
				}
				s := result.(*SpeedTest)
				manager.outbounds[tag] = s
				if err = s.Start(adapter.StartStateStart, new(adapter.Scope)); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { s.Close() })
				return s
			}
			inner := makeGroup("inner", leaf.Tag())
			member := inner.Tag()
			if carrier {
				proxy := &detourFailureTestOutbound{Adapter: outboundAdapter.NewAdapter("test", "proxy", []string{N.NetworkTCP}, []string{inner.Tag()}), detour: dialer.NewDetour(manager, inner.Tag(), false)}
				manager.outbounds[proxy.Tag()] = proxy
				member = proxy.Tag()
			}
			outer := makeGroup("outer", member)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			conn, err := outer.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(strings.TrimPrefix(server.URL, "http://")))
			if err != nil {
				t.Fatalf("first dial through working nested SpeedTests: %v", err)
			}
			conn.Close()
			if outer.Selected(N.NetworkTCP) == nil || inner.Selected(N.NetworkTCP) != leaf {
				t.Fatal("bootstrap did not measure both groups")
			}
		})
	}
}

func TestSpeedTestDeferredDetourFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, strings.Repeat("x", 32768)) }))
	t.Cleanup(server.Close)
	first := downloadMember("first", strings.TrimPrefix(server.URL, "http://"), 0)
	second := downloadMember("second", strings.TrimPrefix(server.URL, "http://"), 100*time.Millisecond)
	s := newSpeedTestForTest(t, option.SpeedTestOutboundOptions{URL: server.URL, MaxBytes: 32768}, first, second)
	manager := s.selector.outbound.(*testOutboundManager)
	manager.outbounds[s.Tag()] = s
	if err := s.Start(adapter.StartStateStarted, new(adapter.Scope)); err != nil {
		t.Fatal(err)
	}
	waitSpeedTestRound(t, s)
	if s.Selected(N.NetworkTCP) != first {
		t.Fatal("expected faster carrier to be selected")
	}
	member := &detourFailureTestOutbound{Adapter: outboundAdapter.NewAdapter("test", "exit", []string{N.NetworkTCP}, []string{s.Tag()}), detour: dialer.NewDetour(manager, s.Tag(), false), afterDial: func(context.Context, net.Conn) error { return errors.New("proxy handshake failed") }}
	if _, err := urltest.URLTest(t.Context(), server.URL, member); err == nil {
		t.Fatal("expected downstream handshake failure")
	}
	if s.Selected(N.NetworkTCP) != second {
		t.Fatal("failed carrier remains selected after a deferred handshake failure")
	}
}

type speedTestPayloadCarrier struct{ *speedTestOutbound }

func (o *speedTestPayloadCarrier) DetourNetworks(_ string, network string) []string {
	return []string{network}
}

func TestSpeedTestUDPChangePreservesTCP(t *testing.T) {
	var downloads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if downloads.Add(1) > 1 {
			<-r.Context().Done()
			return
		}
		io.WriteString(w, strings.Repeat("x", 32768))
	}))
	t.Cleanup(server.Close)
	member := &speedTestPayloadCarrier{downloadMember("member", strings.TrimPrefix(server.URL, "http://"), 0)}
	member.Adapter = outboundAdapter.NewAdapter("test", member.Tag(), []string{N.NetworkTCP, N.NetworkUDP}, []string{"carrier"})
	s := newSpeedTestForTest(t, option.SpeedTestOutboundOptions{URL: server.URL, MaxBytes: 32768}, member)
	if err := s.Start(adapter.StartStateStarted, new(adapter.Scope)); err != nil {
		t.Fatal(err)
	}
	waitSpeedTestRound(t, s)
	before := s.Status().Results[member.Tag()]
	s.detourUpdated("carrier", map[string]bool{N.NetworkUDP: true})
	if s.Selected(N.NetworkTCP) != member {
		t.Fatal("UDP-only carrier update removed a healthy TCP selection")
	}
	after := s.Status().Results[member.Tag()]
	if after.BytesPerSecond != before.BytesPerSecond || after.Time != before.Time || after.Error != "" {
		t.Fatal("UDP-only update discarded the TCP measurement")
	}
	if s.Selected(N.NetworkUDP) != nil {
		t.Fatal("kept an unverified UDP path")
	}
}

func TestSpeedTestDeferredFailurePreservesNewObservation(t *testing.T) {
	for _, replacement := range []bool{false, true} {
		name := "new-measurement"
		if replacement {
			name = "provider-replacement"
		}
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, strings.Repeat("x", 32768)) }))
			t.Cleanup(server.Close)
			member := downloadMember("member", strings.TrimPrefix(server.URL, "http://"), 0)
			s := newSpeedTestForTest(t, option.SpeedTestOutboundOptions{URL: server.URL, MaxBytes: 32768}, member)
			if err := s.Start(adapter.StartStateStarted, new(adapter.Scope)); err != nil {
				t.Fatal(err)
			}
			waitSpeedTestRound(t, s)
			handler := s.DetourFailureHandler(member, N.NetworkTCP)
			if handler == nil {
				t.Fatal("missing failure handler for measured member")
			}
			current := member
			if replacement {
				current = downloadMember(member.Tag(), member.address, 0)
				s.selector.access.Lock()
				s.selector.outbounds[member.Tag()] = current
				s.selector.access.Unlock()
				s.membersUpdated()
				// Wait for the worker to publish this identity, not merely finish an old round.
				deadline := time.After(3 * time.Second)
				for {
					s.access.Lock()
					sample := s.results[member.Tag()]
					s.access.Unlock()
					if sample.outbound == current && !s.running.Load() {
						break
					}
					select {
					case <-deadline:
						t.Fatal("replacement was not measured")
					case <-time.After(time.Millisecond):
					}
				}
			} else if _, err := s.Run(t.Context()); err != nil {
				t.Fatal(err)
			}
			before := s.Status().Results[current.Tag()]
			handler(errors.New("obsolete handshake failed"))
			after := s.Status().Results[current.Tag()]
			if before != after || s.Selected(N.NetworkTCP) != current {
				t.Fatal("old handshake failure invalidated a newer observation")
			}
		})
	}
}

func TestSpeedTestNestedBootstrapCancellation(t *testing.T) {
	for _, closeGroup := range []bool{false, true} {
		name := "request-cancellation"
		if closeGroup {
			name = "group-close"
		}
		t.Run(name, func(t *testing.T) {
			member := &blockingURLTestOutbound{Adapter: outboundAdapter.NewAdapter("test", "blocked", []string{N.NetworkTCP}, nil), started: make(chan struct{})}
			manager := &testOutboundManager{outbounds: map[string]adapter.Outbound{member.Tag(): member}}
			ctx := service.ContextWith[adapter.OutboundManager](t.Context(), manager)
			makeGroup := func(tag, child string) *SpeedTest {
				result, err := NewSpeedTest(ctx, nil, log.NewNOPFactory().NewLogger(tag), tag, option.SpeedTestOutboundOptions{GroupCommonOption: option.GroupCommonOption{Outbounds: []option.OutboundReference{option.OutboundReference{Tag: child}}}})
				if err != nil {
					t.Fatal(err)
				}
				s := result.(*SpeedTest)
				manager.outbounds[tag] = s
				if err = s.Start(adapter.StartStateStart, new(adapter.Scope)); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { s.Close() })
				return s
			}
			inner := makeGroup("inner", member.Tag())
			outer := makeGroup("outer", inner.Tag())
			requestCtx, cancel := context.WithCancel(t.Context())
			defer cancel()
			finished := make(chan error, 1)
			go func() {
				conn, err := outer.DialContext(requestCtx, N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:80"))
				if conn != nil {
					conn.Close()
				}
				finished <- err
			}()
			select {
			case <-member.started:
			case <-time.After(time.Second):
				t.Fatal("inner worker did not acquire the download slot")
			}
			if closeGroup {
				closed := make(chan struct{})
				go func() { outer.Close(); close(closed) }()
				select {
				case <-closed:
				case <-time.After(time.Second):
					t.Fatal("Close waited for the dependent group's download")
				}
			} else {
				cancel()
			}
			select {
			case err := <-finished:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("unexpected cancellation: %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("nested bootstrap did not cancel")
			}
		})
	}
}
