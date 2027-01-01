package group

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	outboundAdapter "github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type speedTestOutbound struct {
	outboundAdapter.Adapter
	address string
	delay   time.Duration
	dials   atomic.Int32
}

func (o *speedTestOutbound) DialContext(ctx context.Context, network string, _ M.Socksaddr) (net.Conn, error) {
	o.dials.Add(1)
	timer := time.NewTimer(o.delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
	}
	return (&net.Dialer{}).DialContext(ctx, network, o.address)
}
func (o *speedTestOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("unused")
}

func newSpeedTestForTest(t *testing.T, options option.SpeedTestOutboundOptions, members ...adapter.Outbound) *SpeedTest {
	t.Helper()
	manager := &testOutboundManager{outbounds: make(map[string]adapter.Outbound)}
	options.Outbounds = []option.OutboundReference{}
	for _, member := range members {
		manager.outbounds[member.Tag()] = member
		options.Outbounds = append(options.Outbounds, option.OutboundReference{Tag: member.Tag()})
	}
	ctx := service.ContextWith[adapter.OutboundManager](t.Context(), manager)
	result, err := NewSpeedTest(ctx, nil, log.NewNOPFactory().NewLogger("speedtest"), "speed", options)
	if err != nil {
		t.Fatal(err)
	}
	speedtest := result.(*SpeedTest)
	if err := speedtest.Start(adapter.StartStateStart, new(adapter.Scope)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { speedtest.Close() })
	return speedtest
}

func downloadMember(tag, address string, delay time.Duration) *speedTestOutbound {
	return &speedTestOutbound{
		Adapter: outboundAdapter.NewAdapter("test", tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
		address: address, delay: delay,
	}
}

type controlledSpeedTestOutbound struct {
	*speedTestOutbound
	started chan<- *controlledSpeedTestOutbound
	release chan bool
	active  *atomic.Int32
	peak    *atomic.Int32
}

func (o *controlledSpeedTestOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	active := o.active.Add(1)
	defer o.active.Add(-1)
	for peak := o.peak.Load(); active > peak; peak = o.peak.Load() {
		if o.peak.CompareAndSwap(peak, active) {
			break
		}
	}
	select {
	case o.started <- o:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case success := <-o.release:
		if !success {
			return nil, errors.New("test download failed")
		}
		return o.speedTestOutbound.DialContext(ctx, network, destination)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestSpeedTestParallelDownloads(t *testing.T) {
	for _, concurrency := range []int{0, 1, 2, 64} {
		t.Run(strconv.Itoa(concurrency), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				io.WriteString(w, strings.Repeat("x", 32768))
			}))
			t.Cleanup(server.Close)
			started := make(chan *controlledSpeedTestOutbound, 5)
			var active, peak atomic.Int32
			members := make([]adapter.Outbound, 5)
			for i := range members {
				members[i] = &controlledSpeedTestOutbound{
					speedTestOutbound: downloadMember(strconv.Itoa(i), strings.TrimPrefix(server.URL, "http://"), 0),
					started:           started, release: make(chan bool, 1), active: &active, peak: &peak,
				}
			}
			s := newSpeedTestForTest(t, option.SpeedTestOutboundOptions{URL: server.URL, Concurrency: concurrency, MaxBytes: 32768}, members...)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			finished := make(chan error, 1)
			go func() { _, err := s.Run(ctx); finished <- err }()
			receive := func() *controlledSpeedTestOutbound {
				t.Helper()
				select {
				case member := <-started:
					return member
				case <-ctx.Done():
					t.Fatal("expected concurrent download did not start")
					return nil
				}
			}
			limit := min(max(1, concurrency), len(members))
			inflight := make([]*controlledSpeedTestOutbound, limit)
			for i := range inflight {
				inflight[i] = receive()
			}
			if !s.Status().Running || len(s.Status().Results) != 0 {
				t.Fatal("blocked round has invalid status")
			}
			inflight[0].release <- true
			if limit < len(members) {
				next := receive()
				if len(s.Status().Results) != 1 || !s.Status().Running || s.Selected(N.NetworkTCP) != inflight[0] {
					t.Fatal("first completed download was not published during the round")
				}
				next.release <- false
			}
			for _, member := range inflight[1:] {
				member.release <- true
			}
			for i := limit + 1; i < len(members); i++ {
				receive().release <- true
			}
			select {
			case err := <-finished:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal("parallel round did not finish")
			}
			if peak.Load() != int32(limit) || active.Load() != 0 || s.Status().Running {
				t.Fatalf("concurrency limit %d: peak=%d active=%d running=%v", limit, peak.Load(), active.Load(), s.Status().Running)
			}
			if len(s.Status().Results) != len(members) || s.Selected(N.NetworkTCP) == nil {
				t.Fatal("one failed download prevented other members from being measured")
			}
		})
	}
}

func TestSpeedTestParallelCancellation(t *testing.T) {
	members := make([]adapter.Outbound, 4)
	for i := range members {
		members[i] = &blockingURLTestOutbound{Adapter: outboundAdapter.NewAdapter("test", strconv.Itoa(i), []string{N.NetworkTCP}, nil), started: make(chan struct{})}
	}
	s := newSpeedTestForTest(t, option.SpeedTestOutboundOptions{Concurrency: 2}, members...)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	finished := make(chan error, 1)
	go func() { _, err := s.Run(ctx); finished <- err }()
	for _, member := range members[:2] {
		select {
		case <-member.(*blockingURLTestOutbound).started:
		case <-time.After(time.Second):
			t.Fatal("parallel download did not start")
		}
	}
	other := newSpeedTestForTest(t, option.SpeedTestOutboundOptions{Concurrency: 2}, newTestOutbound("other"))
	if _, err := other.Run(t.Context()); !errors.Is(err, ErrSpeedTestBusy) {
		t.Fatalf("parallel rounds bypassed global exclusion: %v", err)
	}
	cancel()
	select {
	case err := <-finished:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled round: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("parallel cancellation did not stop all downloads")
	}
	for _, member := range members[2:] {
		select {
		case <-member.(*blockingURLTestOutbound).started:
			t.Fatal("started a queued download after cancellation")
		default:
		}
	}
	if s.Status().Running || len(s.Status().Results) != 0 {
		t.Fatal("cancelled downloads were published")
	}
	if _, err := other.Run(t.Context()); err != nil {
		t.Fatalf("cancelled round did not release its global slot: %v", err)
	}
}

func TestSpeedTestParallelDiscardsInvalidatedRound(t *testing.T) {
	for _, change := range []string{"interface", "provider"} {
		t.Run(change, func(t *testing.T) {
			started := make(chan *controlledSpeedTestOutbound, 4)
			var active, peak atomic.Int32
			members := make([]adapter.Outbound, 4)
			for i := range members {
				members[i] = &controlledSpeedTestOutbound{
					speedTestOutbound: downloadMember(strconv.Itoa(i), "", 0),
					started:           started, release: make(chan bool, 1), active: &active, peak: &peak,
				}
			}
			s := newSpeedTestForTest(t, option.SpeedTestOutboundOptions{Concurrency: 2}, members...)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			finished := make(chan error, 1)
			go func() { _, err := s.Run(ctx); finished <- err }()
			var first *controlledSpeedTestOutbound
			for range 2 {
				select {
				case first = <-started:
				case <-ctx.Done():
					t.Fatal("parallel download did not start")
				}
			}
			if change == "interface" {
				s.InterfaceUpdated(ctx)
			} else {
				s.selector.access.Lock()
				for _, member := range members {
					s.selector.outbounds[member.Tag()] = newTestOutbound(member.Tag())
				}
				s.selector.access.Unlock()
				s.membersUpdated()
			}
			first.release <- false
			select {
			case err := <-finished:
				if err != nil {
					t.Fatalf("invalidated round: %v", err)
				}
			case <-ctx.Done():
				t.Fatal("invalidated round did not cancel its remaining downloads")
			}
			if active.Load() != 0 || s.Status().Running || len(s.Status().Results) != 0 || s.Selected(N.NetworkTCP) != nil {
				t.Fatal("invalidated round retained a download or stale result")
			}
		})
	}
}

func TestSpeedTestDownloadAndSelection(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Error("bandwidth test must GET the body")
		}
		if r.Header.Get("Accept-Encoding") != "identity" {
			t.Error("bandwidth test enabled compression")
		}
		io.WriteString(w, strings.Repeat("x", 128*1024))
	}))
	defer server.Close()
	address := strings.TrimPrefix(server.URL, "http://")
	slow := downloadMember("slow", address, 60*time.Millisecond)
	fast := downloadMember("fast", address, time.Millisecond)
	speedtest := newSpeedTestForTest(t, option.SpeedTestOutboundOptions{URL: server.URL, MaxBytes: 32768, Concurrency: 2}, slow, fast)
	if speedtest.Selected(N.NetworkTCP) != nil {
		t.Fatal("published an unmeasured exit")
	}
	status, err := speedtest.Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if speedtest.Selected(N.NetworkTCP) != fast {
		t.Fatal("did not select the faster download")
	}
	for _, member := range []adapter.Outbound{slow, fast} {
		result := status.Results[member.Tag()]
		if result.Error != "" || result.Bytes != 32768 || result.BytesPerSecond <= 0 {
			t.Fatalf("invalid measurement: %+v", result)
		}
	}
	status.Results[fast.Tag()] = SpeedTestResult{Error: "mutated"}
	if speedtest.Status().Results[fast.Tag()].Error != "" {
		t.Fatal("status leaked mutable results")
	}
}

func TestSpeedTestThresholdSmoothingAndFailure(t *testing.T) {
	a, b := newTestOutbound("a"), newTestOutbound("b")
	s := newSpeedTestForTest(t, option.SpeedTestOutboundOptions{}, a, b)
	set := func(member adapter.Outbound, speed float64, udp bool) {
		s.results[member.Tag()] = speedTestSample{SpeedTestResult: SpeedTestResult{BytesPerSecond: speed, UDP: udp}, outbound: member, path: member.Tag()}
	}
	set(a, 100, true)
	s.choose(false)
	set(b, 110, true)
	s.choose(true)
	if s.Selected(N.NetworkTCP) != b {
		t.Fatal("first complete round applied switching tolerance")
	}
	s.completed = true
	set(a, 125, true)
	s.choose(true)
	if s.Selected(N.NetworkTCP) != b {
		t.Fatal("switched below 20 percent threshold")
	}
	set(a, 140, false)
	s.choose(true)
	if s.Selected(N.NetworkTCP) != a || s.Selected(N.NetworkUDP) != b {
		t.Fatal("TCP and UDP eligibility were not separated")
	}
	s.results[a.Tag()] = speedTestSample{SpeedTestResult: SpeedTestResult{BytesPerSecond: 1000, Error: "failed"}, outbound: a, path: a.Tag()}
	s.choose(true)
	if s.Selected(N.NetworkTCP) != b {
		t.Fatal("kept a failed member")
	}
	sample := speedTestSample{SpeedTestResult: SpeedTestResult{BytesPerSecond: 1000}, samples: []float64{90, 110, 1000}}
	if speedScore(sample) != 110 {
		t.Fatal("did not use median of three results")
	}
}

func TestSpeedTestRejectsEmptyStatusAndBrokenDownloads(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		body   string
	}{
		{name: "empty", status: 200}, {name: "small", status: 200, body: "hello"},
		{name: "error", status: 503, body: strings.Repeat("x", 32768)}, {name: "redirect", status: 302, body: strings.Repeat("x", 32768)},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(test.status); io.WriteString(w, test.body) }))
			defer server.Close()
			member := downloadMember("member", strings.TrimPrefix(server.URL, "http://"), 0)
			s := newSpeedTestForTest(t, option.SpeedTestOutboundOptions{URL: server.URL}, member)
			result := s.measure(t.Context(), member, s.maxBytes)
			if result.Error == "" || result.BytesPerSecond != 0 {
				t.Fatalf("accepted invalid download: %+v", result)
			}
		})
	}
}

func TestSpeedTestCancellationAndGlobalExclusion(t *testing.T) {
	member := &blockingURLTestOutbound{Adapter: outboundAdapter.NewAdapter("test", "blocked", []string{N.NetworkTCP}, nil), started: make(chan struct{})}
	first := newSpeedTestForTest(t, option.SpeedTestOutboundOptions{}, member)
	second := newSpeedTestForTest(t, option.SpeedTestOutboundOptions{}, newTestOutbound("other"))
	ctx, cancel := context.WithCancel(t.Context())
	finished := make(chan error, 1)
	go func() { _, err := first.Run(ctx); finished <- err }()
	<-member.started
	if _, err := first.Run(t.Context()); !errors.Is(err, ErrSpeedTestBusy) {
		t.Fatalf("concurrent same-group test: %v", err)
	}
	if _, err := second.Run(t.Context()); !errors.Is(err, ErrSpeedTestBusy) {
		t.Fatalf("concurrent cross-group test: %v", err)
	}
	cancel()
	select {
	case err := <-finished:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled download did not stop")
	}
	if first.Status().Running {
		t.Fatal("running flag survived cancellation")
	}
}

func TestSpeedTestDiscardsReplacedMembers(t *testing.T) {
	old := newTestOutbound("member")
	s := newSpeedTestForTest(t, option.SpeedTestOutboundOptions{}, old)
	s.results[old.Tag()] = speedTestSample{SpeedTestResult: SpeedTestResult{BytesPerSecond: 100}, outbound: old, path: old.Tag()}
	s.choose(true)
	replacement := newTestOutbound("member")
	s.selector.access.Lock()
	s.selector.outbounds[old.Tag()] = replacement
	s.selector.access.Unlock()
	s.membersUpdated()
	if len(s.Status().Results) != 0 || s.Selected(N.NetworkTCP) != nil {
		t.Fatal("retained speed from an old member identity")
	}
}

func TestSpeedTestValidatesLimits(t *testing.T) {
	for _, options := range []option.SpeedTestOutboundOptions{
		{URL: "ftp://example.com/file"}, {URL: "https://user:pass@example.com/file"}, {MaxBytes: 16383}, {MaxBytes: 4194305},
		{Concurrency: -1}, {Concurrency: 65},
		{MaxTotalBytes: -1}, {MaxTotalBytes: 16383}, {MaxTotalBytes: 9007199254740992},
		{Timeout: badoption.Duration(61 * time.Second)}, {Interval: badoption.Duration(29 * time.Second)},
		{Interval: badoption.Duration(time.Hour), IdleTimeout: badoption.Duration(time.Minute)},
	} {
		_, err := NewSpeedTest(t.Context(), nil, log.NewNOPFactory().NewLogger("test"), "speed", options)
		if err == nil {
			t.Fatalf("accepted invalid options: %+v", options)
		}
	}
}

func TestSpeedTestRoundTrafficLimit(t *testing.T) {
	for _, concurrency := range []int{1, 3} {
		for _, test := range []struct {
			limit int64
			count int
			bytes int64
		}{
			{limit: 0, count: 3, bytes: 32768},
			{limit: 16384, count: 1, bytes: 16384},
			{limit: 32769, count: 2, bytes: 16384},
			{limit: 65537, count: 3, bytes: 21845},
			{limit: 131072, count: 3, bytes: 32768},
			{limit: 9007199254740991, count: 3, bytes: 32768},
		} {
			t.Run(strconv.Itoa(concurrency)+"/"+strconv.FormatInt(test.limit, 10), func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					_, _ = io.WriteString(w, strings.Repeat("x", 32768))
				}))
				defer server.Close()
				address := strings.TrimPrefix(server.URL, "http://")
				members := []adapter.Outbound{
					downloadMember("a", address, 0),
					downloadMember("b", address, 0),
					downloadMember("c", address, 0),
				}
				s := newSpeedTestForTest(t, option.SpeedTestOutboundOptions{
					URL: server.URL, MaxBytes: 32768, MaxTotalBytes: test.limit, Concurrency: concurrency,
				}, members...)
				for range 3 {
					start := time.Now()
					status, err := s.Run(t.Context())
					if err != nil {
						t.Fatal(err)
					}
					var total int64
					var checked int
					for _, result := range status.Results {
						if result.Time.Before(start) {
							continue
						}
						checked++
						total += result.Bytes
						if result.Error != "" || result.Bytes != test.bytes {
							t.Fatalf("unexpected measurement: %+v; want %d bytes", result, test.bytes)
						}
					}
					if checked != test.count || total != int64(test.count)*test.bytes {
						t.Fatalf("round checked %d servers and read %d bytes", checked, total)
					}
					if test.limit > 0 && total > test.limit {
						t.Fatalf("round exceeded its budget: %d > %d", total, test.limit)
					}
				}
				for _, member := range members {
					if member.(*speedTestOutbound).dials.Load() == 0 {
						t.Fatalf("member %s was never checked", member.Tag())
					}
				}
			})
		}
	}
}

func TestSpeedTestPartialDownloadAtTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, strings.Repeat("x", 32768))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer server.Close()
	member := downloadMember("partial", strings.TrimPrefix(server.URL, "http://"), 0)
	s := newSpeedTestForTest(t, option.SpeedTestOutboundOptions{URL: server.URL, Timeout: badoption.Duration(100 * time.Millisecond)}, member)
	result := s.measure(t.Context(), member, s.maxBytes)
	if result.Error != "" || result.Bytes != 32768 || result.BytesPerSecond <= 0 {
		t.Fatalf("discarded bounded partial download: %+v", result)
	}
}

func TestSpeedTestCloseCancelsWorker(t *testing.T) {
	member := &blockingURLTestOutbound{Adapter: outboundAdapter.NewAdapter("test", "blocked", []string{N.NetworkTCP}, nil), started: make(chan struct{})}
	s := newSpeedTestForTest(t, option.SpeedTestOutboundOptions{}, member)
	if err := s.Start(adapter.StartStateStarted, new(adapter.Scope)); err != nil {
		t.Fatal(err)
	}
	<-member.started
	finished := make(chan struct{})
	go func() { s.Close(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("Close did not stop the download worker")
	}
	if err := s.Trigger(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed group accepted a manual check: %v", err)
	}
}

func TestSpeedTestUDPDialFailureKeepsTCPMeasurement(t *testing.T) {
	a, b := newTestOutbound("a"), newTestOutbound("b")
	s := newSpeedTestForTest(t, option.SpeedTestOutboundOptions{}, a, b)
	s.results[a.Tag()] = speedTestSample{SpeedTestResult: SpeedTestResult{BytesPerSecond: 200}, outbound: a, path: a.Tag()}
	s.results[b.Tag()] = speedTestSample{SpeedTestResult: SpeedTestResult{BytesPerSecond: 100, UDP: true}, outbound: b, path: b.Tag()}
	s.choose(true)
	for i := 0; i < maxDialFailures; i++ {
		s.failed(b, N.NetworkUDP, errors.New("UDP transport failed"))
	}
	if s.Selected(N.NetworkTCP) != a || s.Selected(N.NetworkUDP) != nil {
		t.Fatal("UDP failure changed the TCP choice or retained a failed UDP exit")
	}
	if sample := s.Status().Results[b.Tag()]; sample.Error != "" || sample.BytesPerSecond != 100 {
		t.Fatal("UDP failure destroyed a valid TCP speed measurement")
	}
	for i := 0; i < maxDialFailures-1; i++ {
		s.failed(a, N.NetworkTCP, errors.New("temporary error"))
	}
	if s.Selected(N.NetworkTCP) != a {
		t.Fatal("transient errors invalidated a member before the failure threshold")
	}
	s.failed(a, N.NetworkTCP, errors.New("temporary error"))
	if s.Selected(N.NetworkTCP) != b {
		t.Fatal("failed TCP exit did not switch to a measured backup")
	}
}

func TestSpeedTestDialBeforePostStart(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, strings.Repeat("x", 32768)) }))
	defer server.Close()
	member := downloadMember("member", strings.TrimPrefix(server.URL, "http://"), 0)
	s := newSpeedTestForTest(t, option.SpeedTestOutboundOptions{URL: server.URL, MaxBytes: 32768}, member)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	conn, err := s.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(strings.TrimPrefix(server.URL, "http://")))
	if err != nil {
		t.Fatalf("tunnel startup could not bootstrap SpeedTest: %v", err)
	}
	conn.Close()
	if s.Selected(N.NetworkTCP) != member {
		t.Fatal("startup dial bypassed the measured choice")
	}
}
