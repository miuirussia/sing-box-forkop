package group

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
)

const DefaultSpeedTestURL = "https://speed.cloudflare.com/__down?bytes=4194304"

var ErrSpeedTestBusy = errors.New("a speed test is already running")
var errSpeedTestMembersChanged = errors.New("speedtest members changed")

// Only one group runs at a time; each group controls its own download concurrency.
var speedTestSlot = make(chan struct{}, 1)

func RegisterSpeedTest(registry *outbound.Registry) {
	outbound.Register[option.SpeedTestOutboundOptions](registry, C.TypeSpeedTest, NewSpeedTest)
}

var (
	_ adapter.DialingOutboundGroup    = (*SpeedTest)(nil)
	_ adapter.Referrer                = (*SpeedTest)(nil)
	_ adapter.InterfaceUpdateListener = (*SpeedTest)(nil)
	_ adapter.DetourFailureReporter   = (*SpeedTest)(nil)
)

type SpeedTestResult struct {
	Time           time.Time `json:"time"`
	Bytes          int64     `json:"bytes"`
	Duration       float64   `json:"duration"`
	BytesPerSecond float64   `json:"bytes_per_second"`
	Error          string    `json:"error,omitempty"`
	UDP            bool      `json:"udp"`
}

type speedTestSample struct {
	SpeedTestResult
	outbound adapter.Outbound
	path     string
	samples  []float64
}

type SpeedTestStatus struct {
	Running bool                       `json:"running"`
	Results map[string]SpeedTestResult `json:"results"`
}

// SpeedTest shares provider membership and connection retirement with Selector,
// but owns automatic selection and keeps bandwidth separate from delay history.
type SpeedTest struct {
	outbound.Adapter
	selector      *Selector
	udp           *Selector
	ctx           context.Context
	cancel        context.CancelFunc
	done          chan struct{}
	wake          chan struct{}
	link          string
	interval      time.Duration
	timeout       time.Duration
	idleTimeout   time.Duration
	maxBytes      int64
	maxTotalBytes int64
	nextMember    int
	concurrency   int
	tolerance     float64
	udpProbe      *urltest.UDPProbe
	access        sync.Mutex
	results       map[string]speedTestSample
	failures      map[detourPath]dialFailures
	generation    uint64
	lastActive    time.Time
	running       atomic.Bool
	started       atomic.Bool
	pending       atomic.Bool
	changed       chan struct{}
	completed     bool
	closed        bool
	ready         bool
}

func NewSpeedTest(
	ctx context.Context,
	router adapter.Router,
	logger log.ContextLogger,
	tag string,
	options option.SpeedTestOutboundOptions,
) (adapter.Outbound, error) {
	link := options.URL
	if link == "" {
		link = DefaultSpeedTestURL
	}
	target, err := url.Parse(link)
	if err != nil {
		return nil, errors.New("invalid speedtest URL: " + err.Error())
	}
	validScheme := target.Scheme == "http" || target.Scheme == "https"
	validAuthority := target.Hostname() != "" && target.User == nil
	if !validScheme || !validAuthority {
		return nil, errors.New("speedtest requires an HTTP(S) URL without credentials")
	}
	interval := time.Duration(options.Interval)
	timeout := time.Duration(options.Timeout)
	idle := time.Duration(options.IdleTimeout)
	if interval == 0 {
		interval = 15 * time.Minute
	}
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	if idle == 0 {
		idle = max(30*time.Minute, interval)
	}
	if interval < 30*time.Second || timeout <= 0 || timeout > time.Minute || idle < interval {
		return nil, errors.New("speedtest requires interval >= 30s, timeout in (0, 1m], and idle_timeout >= interval")
	}
	maxBytes := options.MaxBytes
	if maxBytes == 0 {
		maxBytes = 4194304
	}
	if maxBytes < 16384 || maxBytes > 4194304 {
		return nil, errors.New("speedtest max_bytes must be between 16384 and 4194304")
	}
	if options.MaxTotalBytes != 0 && (options.MaxTotalBytes < 16384 || options.MaxTotalBytes > 9007199254740991) {
		return nil, errors.New("speedtest max_total_bytes must be 0 or between 16384 and 9007199254740991")
	}
	if options.Concurrency < 0 || options.Concurrency > 64 {
		return nil, errors.New("speedtest concurrency must be between 1 and 64")
	}
	tolerance := uint8(20)
	if options.TolerancePercent != nil {
		tolerance = *options.TolerancePercent
	}
	if tolerance > 100 {
		return nil, errors.New("speedtest tolerance_percent must be between 0 and 100")
	}
	base, err := NewSelector(ctx, router, logger, tag, option.SelectorOutboundOptions{
		GroupCommonOption:         options.GroupCommonOption,
		InterruptExistConnections: options.InterruptExistConnections,
	})
	if err != nil {
		return nil, err
	}
	selector := base.(*Selector)
	selector.Adapter = outbound.NewAdapter(C.TypeSpeedTest, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.Outbounds)
	// Automatic choices must not restore a persisted manual selector choice.
	selector.history = nil
	selector.automaticSelection = true
	udp := &Selector{
		Adapter: selector.Adapter, ctx: ctx, outbound: selector.outbound, logger: logger,
		outbounds: make(map[string]adapter.Outbound), interruptGroup: interrupt.NewGroup(),
		interruptExternalConnections: options.InterruptExistConnections,
	}
	probeCtx, cancel := context.WithCancel(ctx)
	s := &SpeedTest{
		Adapter: selector.Adapter, selector: selector, udp: udp, ctx: probeCtx, cancel: cancel,
		done: make(chan struct{}), changed: make(chan struct{}), wake: make(chan struct{}, 1), link: link,
		interval: interval, timeout: timeout, idleTimeout: idle, maxBytes: maxBytes,
		maxTotalBytes: options.MaxTotalBytes,
		concurrency:   max(1, options.Concurrency),
		tolerance:     float64(tolerance),
		results:       make(map[string]speedTestSample),
		failures:      make(map[detourPath]dialFailures),
		lastActive:    time.Now(),
	}
	if options.UDPProbe != nil {
		s.udpProbe, err = urltest.NewUDPProbe(options.UDPProbe.Build(), options.UDPProbe.Domain)
		if err != nil {
			cancel()
			return nil, err
		}
	}
	selector.membersUpdated = s.membersUpdated
	return s, nil
}

func (s *SpeedTest) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if err := s.selector.Start(stage, scope); err != nil {
		s.cancel()
		return err
	}
	if stage == adapter.StartStateStart {
		// Selector may initialize an exit before the first measurement. SpeedTest only
		// publishes exits for which it has an actual successful download.
		s.selector.selected.Store(nil)
		scope.Add(s.Close)
		s.access.Lock()
		s.ready = true
		s.access.Unlock()
	}
	if stage == adapter.StartStateStarted {
		s.startWorker()
	}
	return nil
}

// A dependent tunnel may need the group while the core is still starting.
// Start the owned worker on that first dial rather than waiting for PostStart.
func (s *SpeedTest) startWorker() {
	s.access.Lock()
	defer s.access.Unlock()
	if s.closed || !s.ready || s.started.Load() {
		return
	}
	s.started.Store(true)
	go s.loop()
}

func (s *SpeedTest) Close() error {
	s.access.Lock()
	s.closed = true
	s.access.Unlock()
	s.cancel()
	if s.started.Load() {
		<-s.done
	}
	s.udp.Close()
	return s.selector.Close()
}

func (s *SpeedTest) loop() {
	defer close(s.done)
	select {
	case <-s.wake:
	default:
	}
	s.check(s.ctx, false)
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.wake:
		case <-ticker.C:
			s.access.Lock()
			idle := time.Since(s.lastActive) > s.idleTimeout
			s.access.Unlock()
			if idle {
				continue
			}
		}
		s.check(s.ctx, false)
	}
}

func (s *SpeedTest) request() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *SpeedTest) membersUpdated() {
	s.access.Lock()
	s.generation++
	members := s.snapshotMembers()
	current := make(map[string]adapter.Outbound, len(members))
	for _, member := range members {
		current[member.Tag()] = member
	}
	s.failures = make(map[detourPath]dialFailures)
	for tag, sample := range s.results {
		if current[tag] != sample.outbound || sample.path != RealTag(sample.outbound, N.NetworkTCP) {
			delete(s.results, tag)
		}
	}
	s.access.Unlock()
	s.choose(false)
	s.request()
}

// A change of a carrier also invalidates downloads through otherwise unchanged
// members. Identity alone cannot detect a selector switching behind a tunnel.
func (s *SpeedTest) detourUpdated(tag string, changed map[string]bool, guards ...func() bool) {
	if !s.started.Load() {
		return
	}
	members := s.snapshotMembers()
	affectedTCP := make(map[string]adapter.Outbound)
	affectedUDP := make(map[string]adapter.Outbound)
	for _, member := range members {
		for network, affected := range map[string]map[string]adapter.Outbound{N.NetworkTCP: affectedTCP, N.NetworkUDP: affectedUDP} {
			if dependsOnDetour(s.selector.outbound, member, tag, network, changed, make(map[detourPath]bool)) {
				affected[member.Tag()] = member
			}
		}
	}
	if len(affectedTCP)+len(affectedUDP) == 0 {
		return
	}
	s.access.Lock()
	if len(guards) > 0 && !guards[0]() {
		s.access.Unlock()
		return
	}
	s.generation++
	for tag, member := range affectedTCP {
		if sample, exists := s.results[tag]; exists && sample.outbound == member {
			delete(s.results, tag)
		}
	}
	for tag, member := range affectedUDP {
		if sample, exists := s.results[tag]; exists && sample.outbound == member {
			sample.UDP = false
			s.results[tag] = sample
		}
	}
	s.access.Unlock()
	s.choose(false)
	s.request()
}

func (s *SpeedTest) InterfaceUpdated(context.Context) {
	s.access.Lock()
	s.results = make(map[string]speedTestSample)
	s.generation++
	s.access.Unlock()
	s.choose(false)
	s.request()
}
func (s *SpeedTest) DialsMembers() {}
func (s *SpeedTest) All() []string { return s.selector.All() }
func (s *SpeedTest) Selected(network string) adapter.Outbound {
	if network == N.NetworkUDP {
		return s.udp.Selected(network)
	}
	return s.selector.Selected(network)
}
func (s *SpeedTest) References() ([]string, []string) {
	result := []string{}
	for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
		if selected := s.Selected(network); selected != nil && !slices.Contains(result, selected.Tag()) {
			result = append(result, selected.Tag())
		}
	}
	if len(result) == 0 {
		return s.All(), nil
	}
	return result, nil
}
func (s *SpeedTest) ProviderDependencies() []string { return s.selector.ProviderDependencies() }
func (s *SpeedTest) AttachConnection(closer io.Closer) func() {
	return s.selector.AttachConnection(closer)
}
func (s *SpeedTest) AttachConnectionForNetwork(network string, closer io.Closer) func() {
	if network == N.NetworkUDP {
		return s.udp.AttachConnection(closer)
	}
	return s.selector.AttachConnection(closer)
}

func (s *SpeedTest) Status() SpeedTestStatus {
	s.access.Lock()
	defer s.access.Unlock()
	results := make(map[string]SpeedTestResult, len(s.results))
	for tag, sample := range s.results {
		results[tag] = sample.SpeedTestResult
	}
	return SpeedTestStatus{Running: s.running.Load() || s.pending.Load(), Results: results}
}

func (s *SpeedTest) Run(ctx context.Context) (SpeedTestStatus, error) {
	err := s.check(ctx, true)
	return s.Status(), err
}

func (s *SpeedTest) check(ctx context.Context, manual bool) error {
	if !s.running.CompareAndSwap(false, true) {
		return ErrSpeedTestBusy
	}
	defer s.running.Store(false)
	s.pending.Store(false)
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	defer cancel()
	// A carrier may itself need a download before it can dial. Prepare those
	// groups without holding the slot their workers need for that download.
	s.prepareDependencies(ctx)
	if err := ctx.Err(); err != nil {
		return err
	}
	// Manual and automatic rounds share the same exclusion. A caller never waits
	// behind an arbitrarily large group without being able to cancel.
	if manual {
		select {
		case speedTestSlot <- struct{}{}:
		default:
			return ErrSpeedTestBusy
		}
	} else {
		select {
		case speedTestSlot <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	defer func() { <-speedTestSlot }()
	s.access.Lock()
	members := s.snapshotMembers()
	generation := s.generation
	maxBytes := s.maxBytes
	if s.maxTotalBytes > 0 && len(members) > 0 {
		// Give each scheduled member the same budget. Rotate smaller batches so
		// even a limit below 16 KiB per member eventually checks every server.
		count := int(min(int64(len(members)), s.maxTotalBytes/16384))
		maxBytes = min(maxBytes, s.maxTotalBytes/int64(count))
		if count < len(members) {
			batch := make([]adapter.Outbound, 0, count)
			for i := range count {
				batch = append(batch, members[(s.nextMember+i)%len(members)])
			}
			s.nextMember = (s.nextMember + count) % len(members)
			members = batch
		}
	}
	if manual {
		s.lastActive = time.Now()
	}
	s.access.Unlock()
	checks, checkCtx := errgroup.WithContext(ctx)
	checks.SetLimit(s.concurrency)
	for _, member := range members {
		if checkCtx.Err() != nil {
			break
		}
		checks.Go(func() error {
			return s.checkMember(
				checkCtx,
				member,
				generation,
				maxBytes,
			)
		})
	}
	if err := checks.Wait(); err != nil && !errors.Is(err, errSpeedTestMembersChanged) {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.access.Lock()
	stale := generation != s.generation
	s.access.Unlock()
	if stale {
		return nil
	}
	s.choose(true)
	s.access.Lock()
	s.completed = true
	close(s.changed)
	s.changed = make(chan struct{})
	s.access.Unlock()
	return nil
}

func (s *SpeedTest) checkMember(
	ctx context.Context,
	member adapter.Outbound,
	generation uint64,
	maxBytes int64,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	path := RealTag(member, N.NetworkTCP)
	result := s.measure(ctx, member, maxBytes)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	s.access.Lock()
	if generation != s.generation {
		s.access.Unlock()
		return errSpeedTestMembersChanged
	}
	old := s.results[member.Tag()]
	samples := []float64{}
	if old.outbound == member && old.path == path && result.Error == "" {
		samples = append(samples, old.samples...)
	}
	if result.Error == "" {
		samples = append(samples, result.BytesPerSecond)
	}
	if len(samples) > 3 {
		samples = samples[len(samples)-3:]
	}
	s.results[member.Tag()] = speedTestSample{SpeedTestResult: result, outbound: member, path: path, samples: samples}
	// Publish a first usable exit during startup, but compare winners only when
	// all scheduled members have completed their measurement.
	initial := s.selector.selected.Load() == nil
	s.access.Unlock()
	if initial && result.Error == "" {
		s.choose(false)
	}
	return nil
}

func (s *SpeedTest) prepareDependencies(ctx context.Context) {
	visited := map[string]bool{s.Tag(): true}
	var prepare func(adapter.Outbound)
	prepare = func(member adapter.Outbound) {
		if member == nil || visited[member.Tag()] || ctx.Err() != nil {
			return
		}
		visited[member.Tag()] = true
		if dependency, ok := member.(*SpeedTest); ok {
			// A failed backup must not prevent a fallback from trying another path.
			_ = dependency.waitSelection(ctx, N.NetworkTCP)
			return
		}
		tags := append([]string(nil), member.Dependencies()...)
		if group, ok := member.(adapter.OutboundGroup); ok {
			tags = append(tags, group.All()...)
		}
		if referrer, ok := member.(adapter.Referrer); ok {
			references, _ := referrer.References()
			tags = append(tags, references...)
		}
		for _, tag := range tags {
			if dependency, loaded := s.selector.outbound.Outbound(tag); loaded {
				prepare(dependency)
			}
		}
	}
	for _, member := range s.snapshotMembers() {
		prepare(member)
	}
}

func (s *SpeedTest) measure(ctx context.Context, member adapter.Outbound, maxBytes int64) SpeedTestResult {
	parentCtx := ctx
	result := SpeedTestResult{Time: time.Now()}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	ctx = urltest.ContextWithOutbound(ctx, member)
	transport := &http.Transport{
		Proxy: nil, DisableKeepAlives: true, DisableCompression: true,
		TLSClientConfig: &tls.Config{RootCAs: adapter.RootPoolFromContext(ctx), Time: ntp.TimeFuncFromContext(ctx)},
		DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
			return dialGroupMember(ctx, member, network, M.ParseSocksaddr(address))
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, s.link, nil)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	request.Header.Set("Cache-Control", "no-cache")
	request.Header.Set("Accept-Encoding", "identity")
	start := time.Now()
	response, err := client.Do(request)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 || response.StatusCode == http.StatusNoContent {
		result.Error = "download returned " + response.Status
		return result
	}
	// Include connect, TLS and time to first byte: the bounded download measures
	// the user's effective transfer rate and cannot inflate tiny response bodies.
	result.Bytes, err = io.Copy(io.Discard, io.LimitReader(response.Body, maxBytes))
	result.Duration = time.Since(start).Seconds()
	if err != nil && !(errors.Is(ctx.Err(), context.DeadlineExceeded) && parentCtx.Err() == nil && result.Bytes >= 16384) {
		result.Error = err.Error()
		return result
	}
	if result.Bytes < 16384 {
		result.Error = "download body is smaller than 16384 bytes"
		return result
	}
	result.BytesPerSecond = float64(result.Bytes) / result.Duration
	result.UDP = slices.Contains(member.Network(), N.NetworkUDP)
	if result.UDP && s.udpProbe != nil {
		_, err = s.udpProbe.Check(parentCtx, member, min(s.timeout, 5*time.Second))
		result.UDP = err == nil
	}
	return result
}

func speedScore(sample speedTestSample) float64 {
	if sample.Error != "" {
		return 0
	}
	if len(sample.samples) < 3 {
		return sample.BytesPerSecond
	}
	sorted := slices.Clone(sample.samples)
	slices.Sort(sorted)
	return sorted[1]
}

func (s *SpeedTest) choose(complete bool) {
	for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
		selector := s.selector
		if network == N.NetworkUDP {
			selector = s.udp
		}
		s.access.Lock()
		if s.closed {
			s.access.Unlock()
			return
		}
		members := s.snapshotMembers()
		var best adapter.Outbound
		var bestSpeed, currentSpeed float64
		current := selector.selected.Load()
		for _, member := range members {
			sample, exists := s.results[member.Tag()]
			if !exists || sample.outbound != member || sample.path != RealTag(member, N.NetworkTCP) {
				continue
			}
			if !slices.Contains(member.Network(), network) || network == N.NetworkUDP && !sample.UDP {
				continue
			}
			score := speedScore(sample)
			if member == current {
				currentSpeed = score
			}
			if score > bestSpeed {
				best, bestSpeed = member, score
			}
		}
		if currentSpeed > 0 && (!complete || s.completed && bestSpeed <= currentSpeed*(1+s.tolerance/100)) {
			best = current
		}
		// Membership callbacks cannot change generation between choosing and publishing.
		selector.access.Lock()
		previous := selector.selected.Swap(best)
		changed := previous != best
		stamp := selector.cleanupEpoch.advance(changed, changed)
		retired := selector.interruptGroup
		if changed {
			selector.interruptGroup = interrupt.NewGroup()
		}
		selector.access.Unlock()
		if changed {
			close(s.changed)
			s.changed = make(chan struct{})
		}
		s.access.Unlock()
		if changed {
			cleanup := notifyDetourChanged(selector.outbound, s.Tag(), network)
			retired.InterruptAsync(selector.interruptExternalConnections, stamp.after(cleanup, s.ctx))
		}
	}
}

func (s *SpeedTest) active() {
	s.access.Lock()
	expired := time.Since(s.lastActive) > s.idleTimeout
	s.lastActive = time.Now()
	s.access.Unlock()
	if expired {
		s.request()
	}
}

func (s *SpeedTest) snapshotMembers() []adapter.Outbound {
	s.selector.access.RLock()
	defer s.selector.access.RUnlock()
	members := make([]adapter.Outbound, 0, len(s.selector.tags))
	for _, tag := range s.selector.tags {
		if member := s.selector.outbounds[tag]; member != nil {
			members = append(members, member)
		}
	}
	return members
}

func (s *SpeedTest) failed(member adapter.Outbound, network string, err error) {
	if s.ctx.Err() != nil || !countableDialFailure(member, err) {
		return
	}
	s.access.Lock()
	key := detourPath{member.Tag(), network}
	failures := s.failures[key]
	recheck := failures.add(time.Now(), err)
	s.failures[key] = failures
	if !recheck {
		s.access.Unlock()
		return
	}
	if sample, exists := s.results[member.Tag()]; exists && sample.outbound == member {
		if network == N.NetworkUDP {
			sample.UDP = false
		} else {
			sample.Error = "connection failed"
			sample.samples = []float64{}
		}
		s.results[member.Tag()] = sample
		s.generation++
	}
	s.access.Unlock()
	s.choose(true)
	s.request()
}

// Trigger schedules a round on the group's owned worker. HTTP requests return
// immediately, so the router's RPC timeout cannot cut off a large group.
func (s *SpeedTest) Trigger() error {
	s.access.Lock()
	defer s.access.Unlock()
	if s.closed {
		return net.ErrClosed
	}
	if s.running.Load() || !s.pending.CompareAndSwap(false, true) {
		return ErrSpeedTestBusy
	}
	s.lastActive = time.Now()
	s.request()
	return nil
}

func (s *SpeedTest) waitSelection(ctx context.Context, network string) error {
	s.startWorker()
	for {
		s.access.Lock()
		changed := s.changed
		selected := s.Selected(network)
		completed := s.completed
		s.access.Unlock()
		if selected != nil {
			return nil
		}
		if completed {
			s.request()
			return errors.New("no outbound passed the speed test")
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		case <-s.ctx.Done():
			return s.ctx.Err()
		}
	}
}

func (s *SpeedTest) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	s.active()
	selector := s.selector
	if N.NetworkName(network) == N.NetworkUDP {
		selector = s.udp
	}
	if probe := urltest.OutboundFromContext(ctx); probe != nil {
		for _, member := range s.snapshotMembers() {
			if member == probe {
				return dialGroupMember(ctx, member, network, destination)
			}
		}
	}
	if err := s.waitSelection(ctx, N.NetworkName(network)); err != nil {
		return nil, err
	}
	return openSelectorConnection(ctx, selector, N.NetworkName(network), func(member adapter.Outbound) (net.Conn, error) {
		conn, err := dialGroupMember(ctx, member, network, destination)
		if err != nil {
			if ctx.Err() == nil {
				s.failed(member, N.NetworkName(network), err)
			}
		}
		if err == nil {
			s.access.Lock()
			delete(s.failures, detourPath{member.Tag(), N.NetworkName(network)})
			s.access.Unlock()
		}
		return conn, err
	}, (*interrupt.Group).NewConn)
}

func (s *SpeedTest) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	s.active()
	if err := s.waitSelection(ctx, N.NetworkUDP); err != nil {
		return nil, err
	}
	return openSelectorConnection(ctx, s.udp, N.NetworkUDP, func(member adapter.Outbound) (net.PacketConn, error) {
		conn, err := listenPacketGroupMember(ctx, member, destination)
		if err != nil {
			if ctx.Err() == nil {
				s.failed(member, N.NetworkUDP, err)
			}
		}
		if err == nil {
			s.access.Lock()
			delete(s.failures, detourPath{member.Tag(), N.NetworkUDP})
			s.access.Unlock()
		}
		return conn, err
	}, (*interrupt.Group).NewPacketConn)
}
