//go:build integration

package desync

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

func TestUnverifiedWriteResetSchedulesBoundedRelearn(t *testing.T) {
	started, release := make(chan struct{}, 4), make(chan struct{})
	var requests atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		started <- struct{}{}
		select {
		case <-release:
			_, _ = w.Write(bytes.Repeat([]byte("x"), 65536))
		case <-r.Context().Done():
		}
	}))
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx = service.ContextWith[adapter.CertificateStore](ctx, relearnTestRoots{pool: pool})
	ctx = service.ContextWith[adapter.OutboundManager](ctx, relearnTestManager{out: relearnTestOutbound{address: server.Listener.Addr().String()}})
	a := adaptiveForTest(t)
	a.options.Adaptive.MaxConcurrent = 1
	a.options.Adaptive.MaxAttempts = 1
	a.setCatalog([]option.DesyncOptions{{Profiles: []option.DesyncProfile{}, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "local-test"}}}})
	a.relearnContext, a.relearnDone = context.WithCancel(ctx)
	h := &Outbound{ctx: ctx, adaptive: a}
	callbacks := 0
	a.onFailure = func(keys []string) {
		callbacks++
		if err := h.scheduleRelearn(keys, false); err != nil {
			t.Error(err)
		}
	}
	for flow := 0; flow < 2; flow++ {
		peer := &scriptedConn{reader: bytes.NewReader([]byte{22})}
		connection, err := a.DialContext(ctx, M.ParseSocksaddr("example.com:443"), 0,
			func(context.Context, context.Context, M.Socksaddr, option.DesyncOptions) (net.Conn, error) {
				return peer, nil
			})
		if err != nil {
			t.Fatal(err)
		}
		defer connection.Close()
		c := connection.(*adaptiveConn)
		if _, err = c.Write(helloForTest()); err != nil {
			t.Fatal(err)
		}
		if _, err = c.Read(make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
		if _, err = c.Write([]byte{23, 3, 3, 0, 1, 1}); err != nil {
			t.Fatal(err)
		}
		peer.reader = bytes.NewReader(bytes.Repeat([]byte{23}, 16*1024))
		if _, err = c.Read(make([]byte, 16*1024)); err != nil {
			t.Fatal(err)
		}
		c.conn = &feedbackTransportConn{feedbackWriteConn: &feedbackWriteConn{scriptedConn: peer, writeErr: syscall.ECONNRESET}, readErr: syscall.ECONNRESET}
		for range 2 {
			_, _ = c.Write([]byte{23, 3, 3, 0, 1, 1})
		}
		for range 2 {
			_, _ = c.Read(make([]byte, 1))
		}
		if callbacks != flow+1 {
			t.Fatalf("reset did not request exactly one verification: %d", callbacks)
		}
		if flow == 0 {
			select {
			case <-started:
			case <-time.After(2 * time.Second):
				t.Fatal("active verification did not start")
			}
		}
	}
	a.mu.Lock()
	active := a.relearnActive
	a.mu.Unlock()
	if active != 1 || requests.Load() != 1 {
		t.Fatalf("relearning escaped bounds: active=%d requests=%d", active, requests.Load())
	}
	close(release)
	a.relearnWG.Wait()
	keys := destinationKeys(M.ParseSocksaddr("example.com:443"), 0)
	score := a.Stats().Entries[keys[0]].Strategies[a.catalogIDs[0]]
	if score.Failure != 0 || score.Suspected != 2 || score.Verified != 1 || !score.BannedUntil.IsZero() {
		t.Fatalf("neutral errors and verified HTTP body were conflated: %+v", score)
	}
}

type relearnTestOutbound struct {
	adapter.Outbound
	address string
}

func (o relearnTestOutbound) DialContext(ctx context.Context, network string, _ M.Socksaddr) (net.Conn, error) {
	return new(net.Dialer).DialContext(ctx, network, o.address)
}

type relearnTestManager struct {
	adapter.OutboundManager
	out   adapter.Outbound
	byTag map[string]adapter.Outbound
}

func (m relearnTestManager) Outbound(tag string) (adapter.Outbound, bool) {
	if m.byTag != nil {
		out, ok := m.byTag[tag]
		return out, ok
	}
	return m.out, true
}

type relearnTestRoots struct {
	adapter.CertificateStore
	pool *x509.CertPool
}

func (s relearnTestRoots) Pool() *x509.CertPool { return s.pool }

type relearnCountOutbound struct {
	adapter.Outbound
	address string
	calls   *atomic.Int64
}

func (o relearnCountOutbound) DialContext(ctx context.Context, network string, _ M.Socksaddr) (net.Conn, error) {
	o.calls.Add(1)
	return new(net.Dialer).DialContext(ctx, network, o.address)
}

func TestRelearnStableCoverageAfterEarlySuccessAndRestart(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(bytes.Repeat([]byte("x"), 2048)) }))
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	ctx := service.ContextWith[adapter.CertificateStore](context.Background(), relearnTestRoots{pool: pool})
	counts := make([]atomic.Int64, 6)
	byTag := map[string]adapter.Outbound{}
	var catalog []option.DesyncOptions
	for i := range counts {
		tag := fmt.Sprint("candidate", i)
		byTag[tag] = relearnCountOutbound{address: server.Listener.Addr().String(), calls: &counts[i]}
		catalog = append(catalog, option.DesyncOptions{Profiles: []option.DesyncProfile{{Network: "tcp", Stages: []option.DesyncStage{{Kind: "split", Pos: fmt.Sprint(i + 1)}}}}, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: tag}}})
	}
	ctx = service.ContextWith[adapter.OutboundManager](ctx, relearnTestManager{byTag: byTag})
	store := new(memoryStore)
	for round := 0; round < 6; round++ {
		a := adaptiveForTest(t)
		a.options.Adaptive.MaxAttempts = 3
		a.options.Adaptive.VerifyBytes = 1024
		a.setCatalog(catalog)
		a.store = store
		if err := a.Load(); err != nil {
			t.Fatal(err)
		}
		h := &Outbound{ctx: ctx, adaptive: a}
		keys := destinationKeys(M.ParseSocksaddr("example.com:443"), 0)
		if err := h.scheduleRelearn(keys, true); err != nil {
			t.Fatal(err)
		}
		a.relearnWG.Wait()
		// Live observations may reorder rankings between every persisted run.
		a.observe(keys, a.catalogIDs[(round+3)%len(catalog)], "live verified transfer", true, 0)
		if err := a.Close(); err != nil {
			t.Fatal(err)
		}
	}
	for i := range counts {
		if got := counts[i].Load(); got != 1 {
			t.Errorf("candidate %d attempted %d times, want once", i, got)
		}
	}
}

func TestBackgroundRelearnCountsEncodedBodyBytes(t *testing.T) {
	for _, compressed := range []bool{false, true} {
		t.Run(fmt.Sprintf("gzip=%v", compressed), func(t *testing.T) {
			body := bytes.Repeat([]byte("x"), 192*1024)
			if compressed {
				var encoded bytes.Buffer
				writer := gzip.NewWriter(&encoded)
				if _, err := writer.Write(body); err != nil {
					t.Fatal(err)
				}
				if err := writer.Close(); err != nil {
					t.Fatal(err)
				}
				body = encoded.Bytes()
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if got := r.Header.Get("Accept-Encoding"); got != "identity" {
					t.Errorf("Accept-Encoding=%q, want identity", got)
				}
				if compressed {
					w.Header().Set("Content-Encoding", "gzip")
				}
				_, _ = w.Write(body)
			}))
			defer server.Close()
			pool := x509.NewCertPool()
			pool.AddCert(server.Certificate())
			ctx := service.ContextWith[adapter.CertificateStore](context.Background(), relearnTestRoots{pool: pool})
			ctx = service.ContextWith[adapter.OutboundManager](ctx, relearnTestManager{out: relearnTestOutbound{address: server.Listener.Addr().String()}})
			a := adaptiveForTest(t)
			a.options.Adaptive.VerifyBytes = 192 * 1024
			a.setCatalog([]option.DesyncOptions{{Profiles: []option.DesyncProfile{}, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "local-test"}}}})
			h := &Outbound{ctx: ctx, adaptive: a}
			_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
			keys := destinationKeys(M.ParseSocksaddr(net.JoinHostPort("example.com", port)), h.networkPartition())
			if err := h.scheduleRelearn(keys, true); err != nil {
				t.Fatal(err)
			}
			a.relearnWG.Wait()
			entry := a.Stats().Entries[keys[0]]
			if compressed {
				if entry != nil {
					t.Fatalf("compressed short body changed learning: %+v", entry)
				}
			} else if entry == nil || entry.Strategies[a.catalogIDs[0]].Verified != 1 {
				t.Fatalf("large encoded body was not verified: %+v", entry)
			}
		})
	}
}

func TestBackgroundRelearnRecoversStaleSuccessfulStrategy(t *testing.T) {
	for _, scenario := range []string{"stalled", "short", "pinned"} {
		t.Run(scenario, func(t *testing.T) {
			var alternativeRequests atomic.Int64
			oldServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if scenario != "short" {
					w.Header().Set("Content-Length", "65536")
				}
				_, _ = w.Write(bytes.Repeat([]byte("x"), 16384))
				if scenario != "short" {
					w.(http.Flusher).Flush()
					<-r.Context().Done()
				}
			}))
			defer oldServer.Close()
			alternativeServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				alternativeRequests.Add(1)
				_, _ = w.Write(bytes.Repeat([]byte("x"), 65536))
			}))
			defer alternativeServer.Close()
			pool := x509.NewCertPool()
			pool.AddCert(oldServer.Certificate())
			pool.AddCert(alternativeServer.Certificate())
			ctx := service.ContextWith[adapter.CertificateStore](context.Background(), relearnTestRoots{pool: pool})
			ctx = service.ContextWith[adapter.OutboundManager](ctx, relearnTestManager{byTag: map[string]adapter.Outbound{
				"old":         relearnTestOutbound{address: oldServer.Listener.Addr().String()},
				"alternative": relearnTestOutbound{address: alternativeServer.Listener.Addr().String()},
			}})
			a := adaptiveForTest(t)
			a.options.Adaptive.Timeout = badoption.Duration(time.Second)
			a.options.Adaptive.MaxAttempts = 2
			a.setCatalog([]option.DesyncOptions{
				{Profiles: []option.DesyncProfile{}, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "old"}}},
				{Profiles: []option.DesyncProfile{{Network: "tcp", Stages: []option.DesyncStage{{Kind: "split", Pos: "1"}}}}, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "alternative"}}},
			})
			h := &Outbound{ctx: ctx, adaptive: a}
			keys := destinationKeys(M.ParseSocksaddr("example.com:443"), h.networkPartition())
			for range 20 {
				a.observe(keys, a.catalogIDs[0], "previously working", true, 0)
			}
			if scenario == "pinned" {
				if err := a.control(keys, "pin", a.catalogIDs[0]); err != nil {
					t.Fatal(err)
				}
			}
			if err := h.scheduleRelearn(keys, true); err != nil {
				t.Fatal(err)
			}
			a.relearnWG.Wait()
			if scenario == "pinned" {
				if alternativeRequests.Load() != 0 || strategyID(a.ranked(keys, 1)[0]) != a.catalogIDs[0] {
					t.Fatal("background verification overrode the manual pin")
				}
				return
			}
			if alternativeRequests.Load() != 1 {
				t.Fatalf("alternative requests=%d, want 1 after %s response", alternativeRequests.Load(), scenario)
			}
			if strategyID(a.ranked(keys, 1)[0]) != a.catalogIDs[1] {
				t.Fatal("newly verified alternative lost to stale historical successes")
			}
			if scenario == "short" && a.Stats().Entries[keys[0]].Strategies[a.catalogIDs[0]].Failure != 0 {
				t.Fatal("a clean short response was counted as a failure")
			}
			a.observe(keys, a.catalogIDs[1], "later transport failure", false, 0)
			if strategyID(a.ranked(keys, 1)[0]) != a.catalogIDs[0] {
				t.Fatal("fresh transport failure retained the verified preference")
			}
		})
	}
}

func TestBackgroundRelearnDiscardsCancelledOrRetiredRoute(t *testing.T) {
	for _, scenario := range []string{"cancelled", "route changed"} {
		t.Run(scenario, func(t *testing.T) {
			started, release := make(chan struct{}), make(chan struct{})
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				close(started)
				select {
				case <-release:
					_, _ = w.Write(bytes.Repeat([]byte("x"), 65536))
				case <-r.Context().Done():
				}
			}))
			defer server.Close()
			pool := x509.NewCertPool()
			pool.AddCert(server.Certificate())
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ctx = service.ContextWith[adapter.CertificateStore](ctx, relearnTestRoots{pool: pool})
			ctx = service.ContextWith[adapter.OutboundManager](ctx, relearnTestManager{out: relearnTestOutbound{address: server.Listener.Addr().String()}})
			a := adaptiveForTest(t)
			a.setCatalog([]option.DesyncOptions{{Profiles: []option.DesyncProfile{}, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "local-test"}}}})
			h := &Outbound{ctx: ctx, adaptive: a}
			keys := destinationKeys(M.ParseSocksaddr("example.com:443"), h.networkPartition())
			if err := h.scheduleRelearn(keys, true); err != nil {
				t.Fatal(err)
			}
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("background request did not start")
			}
			if scenario == "cancelled" {
				cancel()
			} else {
				h.InterfaceUpdated(ctx)
			}
			close(release)
			a.relearnWG.Wait()
			if len(a.Stats().Entries) != 0 {
				t.Fatal("retired verification changed the learning state")
			}
		})
	}
}

func TestBackgroundRelearnExploresBeyondAttemptLimit(t *testing.T) {
	for _, attempts := range []int{1, 2} {
		for _, stalled := range []bool{false, true} {
			t.Run(fmt.Sprintf("attempts=%d/stalled=%v", attempts, stalled), func(t *testing.T) {
				var oldRequests, workingRequests atomic.Int64
				oldServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					oldRequests.Add(1)
					if stalled {
						w.Header().Set("Content-Length", "65536")
					}
					_, _ = w.Write(bytes.Repeat([]byte("x"), 16384))
					if stalled {
						w.(http.Flusher).Flush()
						<-r.Context().Done()
					}
				}))
				defer oldServer.Close()
				workingServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					workingRequests.Add(1)
					_, _ = w.Write(bytes.Repeat([]byte("x"), 65536))
				}))
				defer workingServer.Close()
				pool := x509.NewCertPool()
				pool.AddCert(oldServer.Certificate())
				pool.AddCert(workingServer.Certificate())
				ctx := service.ContextWith[adapter.CertificateStore](context.Background(), relearnTestRoots{pool: pool})
				ctx = service.ContextWith[adapter.OutboundManager](ctx, relearnTestManager{byTag: map[string]adapter.Outbound{
					"old":     relearnTestOutbound{address: oldServer.Listener.Addr().String()},
					"working": relearnTestOutbound{address: workingServer.Listener.Addr().String()},
				}})
				a := adaptiveForTest(t)
				a.options.Adaptive.Timeout = badoption.Duration(time.Second)
				a.options.Adaptive.MaxAttempts = attempts
				a.setCatalog([]option.DesyncOptions{
					{Profiles: []option.DesyncProfile{}, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "old"}}},
					{Profiles: []option.DesyncProfile{{Network: "tcp", Stages: []option.DesyncStage{{Kind: "split", Pos: "1"}}}}, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "old"}}},
					{Profiles: []option.DesyncProfile{{Network: "tcp", Stages: []option.DesyncStage{{Kind: "split", Pos: "2"}}}}, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "working"}}},
				})
				h := &Outbound{ctx: ctx, adaptive: a}
				keys := destinationKeys(M.ParseSocksaddr("example.com:443"), h.networkPartition())
				a.observe(keys, a.catalogIDs[0], "previously working", true, 0)
				for round := 0; round < len(a.catalog) && workingRequests.Load() == 0; round++ {
					before := oldRequests.Load() + workingRequests.Load()
					if err := h.scheduleRelearn(keys, true); err != nil {
						t.Fatal(err)
					}
					a.relearnWG.Wait()
					if count := oldRequests.Load() + workingRequests.Load() - before; count > int64(attempts) {
						t.Fatalf("round exceeded attempt limit: %d > %d", count, attempts)
					}
				}
				if workingRequests.Load() != 1 || strategyID(a.ranked(keys, 1)[0]) != a.catalogIDs[2] {
					t.Fatalf("relearning never selected working third candidate: working requests=%d", workingRequests.Load())
				}
				for _, id := range a.catalogIDs[:2] {
					if score := a.Stats().Entries[keys[0]].Strategies[id]; score.Failure != 0 || !score.BannedUntil.IsZero() {
						t.Fatalf("inconclusive response penalized strategy: %+v", score)
					}
				}
				// A pin must win even after exploration has advanced past this candidate.
				if err := a.control(keys, "pin", a.catalogIDs[0]); err != nil {
					t.Fatal(err)
				}
				before := oldRequests.Load()
				if err := h.scheduleRelearn(keys, true); err != nil {
					t.Fatal(err)
				}
				a.relearnWG.Wait()
				if oldRequests.Load() != before+1 || workingRequests.Load() != 1 {
					t.Fatal("exploration bypassed the pinned strategy")
				}
			})
		}
	}
}

func TestBackgroundRelearnExploresAcrossRestarts(t *testing.T) {
	var oldRequests, workingRequests atomic.Int64
	oldServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		oldRequests.Add(1)
		_, _ = w.Write(bytes.Repeat([]byte("x"), 16384))
	}))
	defer oldServer.Close()
	workingServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		workingRequests.Add(1)
		_, _ = w.Write(bytes.Repeat([]byte("x"), 65536))
	}))
	defer workingServer.Close()
	pool := x509.NewCertPool()
	pool.AddCert(oldServer.Certificate())
	pool.AddCert(workingServer.Certificate())
	ctx := service.ContextWith[adapter.CertificateStore](context.Background(), relearnTestRoots{pool: pool})
	ctx = service.ContextWith[adapter.OutboundManager](ctx, relearnTestManager{byTag: map[string]adapter.Outbound{
		"old":     relearnTestOutbound{address: oldServer.Listener.Addr().String()},
		"working": relearnTestOutbound{address: workingServer.Listener.Addr().String()},
	}})
	store := new(memoryStore)
	for restart := 0; restart < 3; restart++ {
		a := adaptiveForTest(t)
		a.options.Adaptive.MaxAttempts = 1
		a.setCatalog([]option.DesyncOptions{
			{Profiles: []option.DesyncProfile{}, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "old"}}},
			{Profiles: []option.DesyncProfile{{Network: "tcp", Stages: []option.DesyncStage{{Kind: "split", Pos: "1"}}}}, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "old"}}},
			{Profiles: []option.DesyncProfile{{Network: "tcp", Stages: []option.DesyncStage{{Kind: "split", Pos: "2"}}}}, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "working"}}},
		})
		a.store = store
		if err := a.Load(); err != nil {
			t.Fatal(err)
		}
		h := &Outbound{ctx: ctx, adaptive: a}
		keys := destinationKeys(M.ParseSocksaddr("example.com:443"), h.networkPartition())
		if err := h.scheduleRelearn(keys, true); err != nil {
			t.Fatal(err)
		}
		a.relearnWG.Wait()
		for _, entry := range a.Stats().Entries {
			for _, score := range entry.Strategies {
				if score.Failure != 0 || !score.BannedUntil.IsZero() {
					t.Fatal("inconclusive verification penalized a strategy")
				}
			}
		}
		if err := a.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if oldRequests.Load() != 2 || workingRequests.Load() != 1 {
		t.Fatalf("restart lost exploration progress: short requests=%d, working requests=%d", oldRequests.Load(), workingRequests.Load())
	}
}
