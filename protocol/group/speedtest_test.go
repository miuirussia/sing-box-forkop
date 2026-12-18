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
	options.Outbounds = []string{}
	for _, member := range members {
		manager.outbounds[member.Tag()] = member
		options.Outbounds = append(options.Outbounds, member.Tag())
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
	speedtest := newSpeedTestForTest(t, option.SpeedTestOutboundOptions{URL: server.URL, MaxBytes: 32768}, slow, fast)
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
			result := s.measure(t.Context(), member)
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
		{Timeout: badoption.Duration(61 * time.Second)}, {Interval: badoption.Duration(29 * time.Second)},
		{Interval: badoption.Duration(time.Hour), IdleTimeout: badoption.Duration(time.Minute)},
	} {
		_, err := NewSpeedTest(t.Context(), nil, log.NewNOPFactory().NewLogger("test"), "speed", options)
		if err == nil {
			t.Fatalf("accepted invalid options: %+v", options)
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
	result := s.measure(t.Context(), member)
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
