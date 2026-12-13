package desync

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type fallbackTestManager struct {
	adapter.OutboundManager
	outbounds map[string]adapter.Outbound
}

func (m *fallbackTestManager) Outbound(tag string) (adapter.Outbound, bool) {
	out, loaded := m.outbounds[tag]
	return out, loaded
}

type fallbackTestOutbound struct {
	outbound.Adapter
	dial   func(context.Context, string, M.Socksaddr) (net.Conn, error)
	listen func(context.Context, M.Socksaddr) (net.PacketConn, error)
}

func (o *fallbackTestOutbound) DialContext(ctx context.Context, network string, d M.Socksaddr) (net.Conn, error) {
	return o.dial(ctx, network, d)
}

func (o *fallbackTestOutbound) ListenPacket(ctx context.Context, d M.Socksaddr) (net.PacketConn, error) {
	return o.listen(ctx, d)
}

func newFallbackTestOutbound(t *testing.T, primary, backup *fallbackTestOutbound) *Outbound {
	t.Helper()
	manager := &fallbackTestManager{outbounds: map[string]adapter.Outbound{"primary": primary, "backup": backup}}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), manager)
	on, off := true, false
	result, err := NewOutbound(ctx, nil, log.NewNOPFactory().NewLogger("test"), "desync", option.DesyncOptions{
		Preset: "none", AutoTune: &on, Fallback: "backup",
		DialerOptions: option.DialerOptions{Detour: "primary"},
		Adaptive:      &option.DesyncAdaptiveOptions{Candidates: []string{}, Relearn: &off},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := result.(*Outbound)
	t.Cleanup(func() { _ = h.adaptive.Close(); _ = h.udpAdaptive.Close() })
	return h
}

func TestFallbackInitialConnectionAndHostIsolation(t *testing.T) {
	for _, network := range []string{"tcp", "udp", "packet"} {
		t.Run(network, func(t *testing.T) {
			primaryCalls, backupCalls := 0, 0
			primary := &fallbackTestOutbound{
				dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
					primaryCalls++
					return nil, syscall.ECONNREFUSED
				},
				listen: func(context.Context, M.Socksaddr) (net.PacketConn, error) {
					primaryCalls++
					return nil, syscall.ECONNREFUSED
				},
			}
			backup := &fallbackTestOutbound{
				dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
					backupCalls++
					return &scriptedConn{reader: bytes.NewReader(nil)}, nil
				},
				listen: func(context.Context, M.Socksaddr) (net.PacketConn, error) {
					backupCalls++
					return &learningPacketConn{done: make(chan struct{})}, nil
				},
			}
			h := newFallbackTestOutbound(t, primary, backup)
			connect := func(host string, port uint16, address string) {
				t.Helper()
				target := M.ParseSocksaddrHostPort(address, port)
				metadata := &adapter.InboundContext{Destination: target, Domain: host}
				ctx := adapter.WithContext(context.Background(), metadata)
				var conn io.Closer
				var err error
				if network == "packet" {
					conn, err = h.ListenPacket(ctx, target)
				} else {
					conn, err = h.DialContext(ctx, network, target)
				}
				if err != nil {
					t.Fatal(err)
				}
				_ = conn.Close()
			}
			connect("EXAMPLE.ORG.", 443, "192.0.2.1")
			connect("example.org", 443, "192.0.2.2")
			if primaryCalls != 1 || backupCalls != 2 {
				t.Fatalf("host fallback was not retained: primary=%d backup=%d", primaryCalls, backupCalls)
			}
			connect("other.example.org", 443, "192.0.2.2")
			connect("example.org", 8443, "192.0.2.2")
			if primaryCalls != 3 || backupCalls != 4 {
				t.Fatalf("fallback leaked across destinations: primary=%d backup=%d", primaryCalls, backupCalls)
			}
		})
	}
}

func TestFallbackDialErrors(t *testing.T) {
	for _, scenario := range []string{"cancelled", "caller deadline", "unsupported", "closed", "connect timeout", "both fail"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				backupCalls := 0
				primary := &fallbackTestOutbound{dial: func(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
					switch scenario {
					case "cancelled":
						cancel()
						return nil, context.Canceled
					case "caller deadline":
						<-ctx.Done()
						return nil, ctx.Err()
					case "unsupported":
						return nil, errors.ErrUnsupported
					case "closed":
						return nil, net.ErrClosed
					case "connect timeout":
						return nil, os.ErrDeadlineExceeded
					default:
						return nil, syscall.ECONNREFUSED
					}
				}}
				backup := &fallbackTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
					backupCalls++
					if scenario == "both fail" {
						return nil, syscall.ENETUNREACH
					}
					return &scriptedConn{reader: bytes.NewReader(nil)}, nil
				}}
				h := newFallbackTestOutbound(t, primary, backup)
				destination := M.ParseSocksaddr("example.org:443")
				conn, err := h.DialContext(ctx, "tcp", destination)
				if conn != nil {
					_ = conn.Close()
				}
				wantFallback := scenario == "connect timeout" || scenario == "both fail"
				if (backupCalls == 1) != wantFallback {
					t.Fatalf("backup calls=%d err=%v", backupCalls, err)
				}
				if err == nil && scenario != "connect timeout" {
					t.Fatal("dial error was lost")
				}
				if scenario == "connect timeout" && err != nil {
					t.Fatalf("fallback did not recover connect timeout: %v", err)
				}
				if scenario == "both fail" && (!errors.Is(err, syscall.ECONNREFUSED) || !errors.Is(err, syscall.ENETUNREACH)) {
					t.Fatalf("combined error lost a cause: %v", err)
				}
				if h.adaptive.usesFallback(destination, 0) != wantFallback {
					t.Fatal("fallback state disagrees with transport failure")
				}
			})
		})
	}
}

func TestFallbackAfterAdaptiveAttempts(t *testing.T) {
	primaryCalls, backupCalls := 0, 0
	primary := &fallbackTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		primaryCalls++
		return nil, syscall.ECONNREFUSED
	}}
	backup := &fallbackTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		backupCalls++
		return &scriptedConn{reader: bytes.NewReader(nil)}, nil
	}}
	h := newFallbackTestOutbound(t, primary, backup)
	first := cloneDesyncOptions(h.options)
	first.Profiles = []option.DesyncProfile{{Network: "tcp", Stages: []option.DesyncStage{{Kind: "split", Pos: "1"}}}}
	second := cloneDesyncOptions(first)
	second.Profiles[0].Stages[0].Pos = "2"
	h.adaptive.setCatalog([]option.DesyncOptions{first, second})
	conn, err := h.DialContext(context.Background(), "tcp", M.ParseSocksaddr("example.org:443"))
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if primaryCalls != 2 || backupCalls != 1 || h.adaptive.Stats().Active != 0 {
		t.Fatalf("primary=%d backup=%d active=%d", primaryCalls, backupCalls, h.adaptive.Stats().Active)
	}
}

func TestFallbackAdaptiveRecoveryKeepsDirectRoute(t *testing.T) {
	primaryCalls := 0
	primary := &fallbackTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		primaryCalls++
		if primaryCalls == 1 {
			return nil, syscall.ECONNREFUSED
		}
		return &scriptedConn{reader: bytes.NewReader(nil)}, nil
	}}
	backup := &fallbackTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		t.Fatal("fallback used after adaptive established a connection")
		return nil, net.ErrClosed
	}}
	h := newFallbackTestOutbound(t, primary, backup)
	first := cloneDesyncOptions(h.options)
	first.Profiles = []option.DesyncProfile{{Network: "tcp", Stages: []option.DesyncStage{{Kind: "split", Pos: "1"}}}}
	second := cloneDesyncOptions(first)
	second.Profiles[0].Stages[0].Pos = "2"
	h.adaptive.setCatalog([]option.DesyncOptions{first, second})
	destination := M.ParseSocksaddr("example.org:443")
	for range 2 {
		conn, err := h.DialContext(context.Background(), "tcp", destination)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
	}
}

func TestFallbackEarlyTLSFailure(t *testing.T) {
	primaryCalls, backupCalls := 0, 0
	primary := &fallbackTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		primaryCalls++
		return &scriptedConn{reader: bytes.NewReader(nil)}, nil
	}}
	backup := &fallbackTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		backupCalls++
		return &scriptedConn{reader: bytes.NewReader(nil)}, nil
	}}
	h := newFallbackTestOutbound(t, primary, backup)
	destination := M.ParseSocksaddr("example.org:443")
	conn, err := h.DialContext(context.Background(), "tcp", destination)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Write(helloForTest()); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("early read: %v", err)
	}
	_ = conn.Close()
	conn, err = h.DialContext(context.Background(), "tcp", destination)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if primaryCalls != 1 || backupCalls != 1 {
		t.Fatalf("TLS failure did not switch the host: primary=%d backup=%d", primaryCalls, backupCalls)
	}
}

func TestFallbackUDPTimeoutOverridesQUICRejection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		peer := &learningPacketConn{started: make(chan struct{}), done: make(chan struct{})}
		primary := &fallbackTestOutbound{listen: func(context.Context, M.Socksaddr) (net.PacketConn, error) {
			return peer, nil
		}}
		backupCalls := 0
		backup := &fallbackTestOutbound{listen: func(context.Context, M.Socksaddr) (net.PacketConn, error) {
			backupCalls++
			return &learningPacketConn{done: make(chan struct{})}, nil
		}}
		h := newFallbackTestOutbound(t, primary, backup)
		h.options.Adaptive.QUICFallback = true
		h.udpAdaptive.options.Adaptive.Timeout = badoption.Duration(time.Second)
		destination := M.ParseSocksaddr("192.0.2.1:443")
		metadata := &adapter.InboundContext{Destination: destination, Domain: "example.org"}
		ctx := adapter.WithContext(context.Background(), metadata)
		conn, err := h.ListenPacket(ctx, destination)
		if err != nil {
			t.Fatal(err)
		}
		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			_, _, _ = conn.ReadFrom(make([]byte, 1024))
		}()
		<-peer.started
		defer func() { _ = conn.Close(); <-readDone }()
		if _, err = conn.WriteTo(initialForLearning(), destination.UDPAddr()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second + time.Nanosecond)
		if !h.udpAdaptive.usesFallback(M.ParseSocksaddr("example.org:443"), 0) {
			t.Fatal("UDP timeout did not switch the host")
		}
		if h.adaptive.usesFallback(M.ParseSocksaddr("example.org:443"), 0) {
			t.Fatal("UDP timeout changed TCP routing")
		}
		if h.RejectFlow(metadata, initialForLearning()) {
			t.Fatal("QUIC rejection prevented outbound fallback")
		}
		next, err := h.ListenPacket(ctx, destination)
		if err != nil {
			t.Fatal(err)
		}
		_ = next.Close()
		if backupCalls != 1 {
			t.Fatalf("backup calls=%d", backupCalls)
		}
	})
}

func TestFallbackRecovery(t *testing.T) {
	for _, action := range []string{"pin", "forget", "unban", "verified"} {
		t.Run(action, func(t *testing.T) {
			a := adaptiveForTest(t)
			a.options.Fallback = "backup"
			destination := M.ParseSocksaddr("example.org:443")
			keys := destinationKeys(destination, 0)
			a.markFallback(destination, 0)
			id := a.catalogIDs[0]
			if action == "verified" {
				a.observe(keys, id, "verified transfer", true, time.Millisecond)
			} else {
				if action != "pin" {
					id = ""
				}
				if err := a.control(keys, action, id); err != nil {
					t.Fatal(err)
				}
			}
			if a.usesFallback(destination, 0) {
				t.Fatal("recovery retained fallback")
			}
		})
	}
}

func TestFallbackPersistenceAndExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		options := strategyForTest(t, `{"fallback":"backup","adaptive":{"ttl":"1m"}}`)
		store := new(memoryStore)
		open := func() *Adaptive {
			a := NewAdaptive("test", options)
			a.store = store
			if err := a.Load(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = a.Close() })
			return a
		}
		destination := M.ParseSocksaddr("example.org:443")
		first := open()
		first.markFallback(destination, 0)
		if err := first.Close(); err != nil {
			t.Fatal(err)
		}
		loaded := open()
		if !loaded.usesFallback(destination, 0) || loaded.usesFallback(destination, 1) {
			t.Fatal("fallback did not survive restart or leaked into another network")
		}
		time.Sleep(time.Minute + time.Nanosecond)
		if loaded.usesFallback(destination, 0) {
			t.Fatal("fallback survived its TTL")
		}
		loaded.markFallback(destination, 0)
		if err := loaded.Clear(); err != nil {
			t.Fatal(err)
		}
		if loaded.usesFallback(destination, 0) {
			t.Fatal("clear retained fallback")
		}
	})
}

func TestFallbackDependenciesAndValidation(t *testing.T) {
	h := newFallbackTestOutbound(t, &fallbackTestOutbound{}, &fallbackTestOutbound{})
	if !slices.Equal(h.Dependencies(), []string{"primary", "backup"}) {
		t.Fatalf("fallback missing from dependencies: %v", h.Dependencies())
	}
	manager := service.FromContext[adapter.OutboundManager](h.ctx).(*fallbackTestManager)
	delete(manager.outbounds, "backup")
	if err := h.Start(adapter.StartStateStart, nil); err == nil {
		t.Fatal("missing fallback accepted at startup")
	}
	options := h.options
	options.Fallback = "desync"
	if _, err := NewOutbound(h.ctx, nil, log.NewNOPFactory().NewLogger("test"), "desync", options); err == nil {
		t.Fatal("self-referencing fallback accepted")
	}
}

func TestFallbackRouteResolvedAddresses(t *testing.T) {
	a := netip.MustParseAddr("2001:db8::1")
	b := netip.MustParseAddr("192.0.2.2")
	tests := []struct {
		name          string
		scenario      string
		addresses     []netip.Addr
		wantAddresses []netip.Addr
	}{
		{"second succeeds", "second succeeds", []netip.Addr{a, b}, []netip.Addr{a, b}},
		{"all fail", "all fail", []netip.Addr{a, b}, []netip.Addr{a, b}},
		{"backup unavailable", "backup unavailable", []netip.Addr{a, b}, []netip.Addr{a, b}},
		{"cancelled", "cancelled", []netip.Addr{a, b}, []netip.Addr{a}},
		{"consecutive duplicates all fail", "all fail", []netip.Addr{a, a}, []netip.Addr{a}},
		{"nonconsecutive duplicates second succeeds", "second succeeds", []netip.Addr{a, b, a}, []netip.Addr{a, b}},
		{"nonconsecutive duplicates all fail", "all fail", []netip.Addr{a, b, a}, []netip.Addr{a, b}},
	}
	for _, network := range []string{"tcp", "udp", "packet"} {
		for _, test := range tests {
			t.Run(network+"/"+test.name, func(t *testing.T) {
				scenario := test.scenario
				destination := M.ParseSocksaddr("example.org:443")
				addresses := test.addresses
				metadata := &adapter.InboundContext{Destination: destination, DestinationAddresses: slices.Clone(addresses)}
				ctx, cancel := context.WithCancel(adapter.WithContext(context.Background(), metadata))
				defer cancel()
				var attempted []netip.Addr
				backupCalls := 0
				primaryError := func(d M.Socksaddr) error {
					attempted = append(attempted, d.Addr)
					if scenario == "cancelled" {
						cancel()
						return context.Canceled
					}
					if scenario == "second succeeds" && d.Addr == addresses[1] {
						return nil
					}
					return syscall.ENETUNREACH
				}
				primary := &fallbackTestOutbound{
					dial: func(_ context.Context, _ string, d M.Socksaddr) (net.Conn, error) {
						if err := primaryError(d); err != nil {
							return nil, err
						}
						return &scriptedConn{reader: bytes.NewReader(nil)}, nil
					},
					listen: func(_ context.Context, d M.Socksaddr) (net.PacketConn, error) {
						if err := primaryError(d); err != nil {
							return nil, err
						}
						return &learningPacketConn{done: make(chan struct{})}, nil
					},
				}
				backupError := func() error {
					backupCalls++
					if scenario == "all fail" {
						return nil
					}
					return syscall.ECONNREFUSED
				}
				backup := &fallbackTestOutbound{
					dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
						if err := backupError(); err != nil {
							return nil, err
						}
						return &scriptedConn{reader: bytes.NewReader(nil)}, nil
					},
					listen: func(context.Context, M.Socksaddr) (net.PacketConn, error) {
						if err := backupError(); err != nil {
							return nil, err
						}
						return &learningPacketConn{done: make(chan struct{})}, nil
					},
				}
				h := newFallbackTestOutbound(t, primary, backup)
				var conn io.Closer
				var err error
				switch network {
				case "tcp":
					conn, err = dialer.DialSerialNetwork(ctx, h, network, destination, addresses, nil, nil, nil, 0)
				case "udp":
					conn, err = N.DialSerial(ctx, h, network, destination, addresses)
				case "packet":
					var actual netip.Addr
					conn, actual, err = dialer.ListenSerialNetworkPacket(ctx, h, destination, addresses, nil, nil, nil, 0)
					if err == nil && actual != test.wantAddresses[len(test.wantAddresses)-1] {
						t.Errorf("returned address=%v, want %v", actual, test.wantAddresses[len(test.wantAddresses)-1])
					}
				}
				if conn != nil {
					_ = conn.Close()
				}
				wantAddresses := test.wantAddresses
				if !slices.Equal(attempted, wantAddresses) {
					t.Errorf("primary addresses=%v, want %v", attempted, wantAddresses)
				}
				wantFallback := scenario == "all fail" || scenario == "backup unavailable"
				wantBackupCalls := 0
				if wantFallback {
					wantBackupCalls = 1
				}
				if backupCalls != wantBackupCalls || h.fallbackAdaptive(N.NetworkUDP).usesFallback(destination, 0) != (wantFallback && network != "tcp") || h.adaptive.usesFallback(destination, 0) != (wantFallback && network == "tcp") {
					t.Errorf("fallback activated before address exhaustion: primary=%v backup=%d", attempted, backupCalls)
				}
				if (err == nil) != (scenario == "second succeeds" || scenario == "all fail") {
					t.Errorf("unexpected connection result: %v", err)
				}
				if scenario == "cancelled" && !errors.Is(err, context.Canceled) {
					t.Errorf("cancellation lost: %v", err)
				}
				if metadata.Destination != destination || !slices.Equal(metadata.DestinationAddresses, addresses) {
					t.Fatal("route metadata changed")
				}
			})
		}
	}
}

func TestFallbackTLSRetrySequence(t *testing.T) {
	for _, scenario := range []string{"recovered", "exhausted", "retry dial failed", "retry budget exhausted", "retry cancelled"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				primaryCalls, backupCalls := 0, 0
				primary := &fallbackTestOutbound{dial: func(trial context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
					primaryCalls++
					if primaryCalls == 2 {
						switch scenario {
						case "retry dial failed":
							return nil, syscall.ECONNREFUSED
						case "retry budget exhausted":
							<-trial.Done()
							return nil, trial.Err()
						case "retry cancelled":
							cancel()
							return nil, trial.Err()
						}
					}
					var response []byte
					if scenario == "recovered" && primaryCalls >= 2 {
						response = []byte{22}
					}
					return &scriptedConn{reader: bytes.NewReader(response)}, nil
				}}
				backup := &fallbackTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
					backupCalls++
					return &scriptedConn{reader: bytes.NewReader(nil)}, nil
				}}
				h := newFallbackTestOutbound(t, primary, backup)
				first := cloneDesyncOptions(h.options)
				second := cloneDesyncOptions(first)
				second.Profiles = []option.DesyncProfile{{Network: "tcp", Stages: []option.DesyncStage{{Kind: "split", Pos: "1"}}}}
				h.adaptive.setCatalog([]option.DesyncOptions{first, second})
				destination := M.ParseSocksaddr("example.org:443")
				conn, err := h.DialContext(ctx, "tcp", destination)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if _, err = conn.Write(helloForTest()); err != nil {
					t.Fatal(err)
				}
				n, err := conn.Read(make([]byte, 1))
				if (err == nil && n == 1) != (scenario == "recovered") || primaryCalls != 2 {
					t.Fatalf("TLS retry result: n=%d err=%v primary=%d", n, err, primaryCalls)
				}
				wantFallback := scenario != "recovered" && scenario != "retry cancelled"
				if h.adaptive.usesFallback(destination, 0) != wantFallback {
					t.Errorf("TLS retry %s left fallback=%v, want %v", scenario, !wantFallback, wantFallback)
				}
				entry := h.adaptive.Stats().Entries[destinationKeys(destination, 0)[0]]
				if entry.Strategies[strategyID(first)].Failure != 1 {
					t.Error("retry lost the first strategy's failure evidence")
				}
				next, err := h.DialContext(context.Background(), "tcp", destination)
				if err != nil {
					t.Fatal(err)
				}
				_ = next.Close()
				if (backupCalls == 1) != wantFallback || (!wantFallback && primaryCalls != 3) {
					t.Errorf("next connection took the wrong path: primary=%d backup=%d", primaryCalls, backupCalls)
				}
			})
		})
	}
}

func TestFallbackInitialWriteFailure(t *testing.T) {
	for _, payload := range []string{"hello", "http", "empty"} {
		for _, scenario := range []string{"reset", "broken pipe", "cancelled", "cancel error", "deadline error", "read deadline", "write deadline", "timeout", "closed", "file closed", "bad descriptor", "unsupported"} {
			t.Run(payload+"/"+scenario, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					primaryCalls, backupCalls := 0, 0
					peer := &feedbackWriteConn{scriptedConn: &scriptedConn{reader: bytes.NewReader(nil)}, writeErr: syscall.ECONNRESET}
					primary := &fallbackTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
						primaryCalls++
						if primaryCalls == 1 {
							return peer, nil
						}
						return &scriptedConn{reader: bytes.NewReader(nil)}, nil
					}}
					backup := &fallbackTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
						backupCalls++
						return &scriptedConn{reader: bytes.NewReader(nil)}, nil
					}}
					h := newFallbackTestOutbound(t, primary, backup)
					destination := M.ParseSocksaddr("example.org:443")
					conn, err := h.DialContext(ctx, "tcp", destination)
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
					switch scenario {
					case "broken pipe":
						peer.writeErr = syscall.EPIPE
					case "cancelled":
						cancel()
					case "cancel error":
						peer.writeErr = context.Canceled
					case "deadline error":
						peer.writeErr = context.DeadlineExceeded
					case "read deadline":
						if err := conn.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
							t.Fatal(err)
						}
					case "write deadline":
						if err := conn.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
							t.Fatal(err)
						}
					case "timeout":
						peer.writeErr = os.ErrDeadlineExceeded
					case "closed":
						_ = conn.Close()
					case "file closed":
						peer.writeErr = os.ErrClosed
					case "bad descriptor":
						peer.writeErr = syscall.EBADF
					case "unsupported":
						peer.writeErr = errors.ErrUnsupported
					}
					request := helloForTest()
					if payload == "http" {
						request = []byte("POST / HTTP/1.1\r\nHost: example.org\r\n\r\nbody")
					} else if payload == "empty" {
						request = nil
					}
					if n, err := conn.Write(request); n != 0 || err == nil {
						t.Fatalf("initial write: n=%d err=%v", n, err)
					}
					_ = conn.Close()
					wantFallback := payload != "empty" && (scenario == "reset" || scenario == "broken pipe")
					if got := h.adaptive.usesFallback(destination, 0); got != wantFallback {
						t.Errorf("fallback=%v, want %v", got, wantFallback)
					}
					for _, entry := range h.adaptive.Stats().Entries {
						for _, score := range entry.Strategies {
							if score.Failure != 0 || score.Success != 0 || score.Handshakes != 0 || score.Suspected != 0 {
								t.Errorf("unsent traffic changed learning: %+v", score)
							}
						}
					}
					next, err := h.DialContext(context.Background(), "tcp", destination)
					if err != nil {
						t.Fatal(err)
					}
					_ = next.Close()
					if (backupCalls == 1) != wantFallback || primaryCalls+backupCalls != 2 || peer.written.Len() != 0 {
						t.Errorf("wrong subsequent route or replay: primary=%d backup=%d sent=%d", primaryCalls, backupCalls, peer.written.Len())
					}
				})
			})
		}
	}
}

// Only the split recipe reaches the scripted server; one unsplit send fails.
type fallbackRecipeConn struct {
	*scriptedConn
	writes atomic.Int32
}

func (c *fallbackRecipeConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	return c.scriptedConn.Write(p)
}

func (c *fallbackRecipeConn) Read(p []byte) (int, error) {
	if c.writes.Load() < 2 {
		return 0, io.EOF
	}
	return c.scriptedConn.Read(p)
}

func TestFallbackProbeSaturation(t *testing.T) {
	for _, failure := range []string{"early read", "initial write", "dial"} {
		for _, recovered := range []bool{true, false} {
			name := failure + "/exhausted"
			if recovered {
				name = failure + "/recovered"
			}
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					primaryCalls, backupCalls := 0, 0
					primary := &fallbackTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
						primaryCalls++
						if primaryCalls == 3 {
							switch failure {
							case "initial write":
								return &feedbackWriteConn{scriptedConn: &scriptedConn{reader: bytes.NewReader(nil)}, writeErr: syscall.EPIPE}, nil
							case "dial":
								return nil, syscall.ECONNREFUSED
							}
						}
						var response []byte
						if recovered {
							response = []byte{22}
						}
						return &fallbackRecipeConn{scriptedConn: &scriptedConn{reader: bytes.NewReader(response)}}, nil
					}}
					backup := &fallbackTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
						backupCalls++
						return &scriptedConn{reader: bytes.NewReader(nil)}, nil
					}}
					h := newFallbackTestOutbound(t, primary, backup)
					first := cloneDesyncOptions(h.options)
					second := cloneDesyncOptions(first)
					second.Profiles = []option.DesyncProfile{{Network: "tcp", Stages: []option.DesyncStage{{Kind: "split", Pos: "1"}}}}
					h.adaptive.setCatalog([]option.DesyncOptions{first, second})
					destination := M.ParseSocksaddr("example.org:443")
					probes := make([]net.Conn, 2)
					for i := range probes {
						conn, err := h.DialContext(context.Background(), "tcp", destination)
						if err != nil {
							t.Fatal(err)
						}
						defer conn.Close()
						probes[i] = conn
						if _, err := conn.Write(helloForTest()); err != nil {
							t.Fatal(err)
						}
					}
					reduced, err := h.DialContext(context.Background(), "tcp", destination)
					if err != nil {
						t.Fatal(err)
					}
					if failure != "dial" {
						if reduced.(*adaptiveConn).probe {
							t.Fatal("saturated connection acquired a probe")
						}
						_, err = reduced.Write(helloForTest())
						if failure == "early read" && err == nil {
							_, err = reduced.Read(make([]byte, 1))
						}
						if err == nil {
							t.Fatal("reduced connection did not fail")
						}
					}
					_ = reduced.Close()
					if h.adaptive.usesFallback(destination, 0) {
						t.Error("reduced attempt diverted host while full probes were evaluating")
					}
					for _, conn := range probes {
						n, err := conn.Read(make([]byte, 1))
						if (n == 1 && err == nil) != recovered {
							t.Fatalf("full probe: n=%d err=%v recovered=%v", n, err, recovered)
						}
						if !recovered && !h.adaptive.usesFallback(destination, 0) {
							t.Error("full probe exhaustion did not activate fallback")
						}
					}
					entry := h.adaptive.Stats().Entries[destinationKeys(destination, 0)[0]]
					wantFailures := uint64(3)
					if failure == "initial write" {
						wantFailures = 2
					}
					if entry.Strategies[strategyID(first)].Failure != wantFailures {
						t.Errorf("genuine failures were lost: %+v", entry.Strategies[strategyID(first)])
					}
					for _, score := range entry.Strategies {
						if score.Verified != 0 || score.Success != 0 {
							t.Errorf("opaque response promoted to verified transfer: %+v", score)
						}
					}
					callsBefore := backupCalls
					next, err := h.DialContext(context.Background(), "tcp", destination)
					if err != nil {
						t.Fatal(err)
					}
					_ = next.Close()
					if (backupCalls == callsBefore+1) == recovered || h.adaptive.Stats().Active != 0 {
						t.Errorf("wrong subsequent route or leaked probes: primary=%d backup=%d active=%d", primaryCalls, backupCalls, h.adaptive.Stats().Active)
					}
				})
			})
		}
	}
}
