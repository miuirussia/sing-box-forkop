package group

import (
	"context"
	"io"
	"net"
	"reflect"
	"regexp"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/batch"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

const (
	defaultFallbackAttemptTimeout       = 5 * time.Second
	defaultFallbackStartupRetryInterval = 5 * time.Second
	defaultFallbackStartupRetryCount    = 12
)

func RegisterFallback(registry *outbound.Registry) {
	outbound.Register[option.FallbackOutboundOptions](registry, C.TypeFallback, NewFallback)
}

var (
	_ adapter.DialingOutboundGroup    = (*Fallback)(nil)
	_ adapter.URLTestGroup            = (*Fallback)(nil)
	_ adapter.SelectableOutboundGroup = (*Fallback)(nil)
	_ adapter.InterfaceUpdateListener = (*Fallback)(nil)
)

type fallbackGroup struct {
	outboundTags    []string
	providerTags    []string
	exclude         *regexp.Regexp
	include         *regexp.Regexp
	excludeTypes    map[string]bool
	useAllProviders bool
}

type fallbackCandidate struct {
	tag      string
	outbound adapter.Outbound
	group    int
}

type fallbackHealth struct {
	outbound    adapter.Outbound
	checked     bool
	alive       bool
	invalidated bool
	generation  uint64
	at          time.Time
	failures    dialFailures
}

type fallbackCheckResult struct {
	generation uint64
	tag        string
	exit       adapter.Outbound
	candidate  fallbackCandidate
	delay      uint16
	at         time.Time
	err        error
}

type FallbackGroup struct {
	Outbounds []string `json:"outbounds"`
}

type Fallback struct {
	initialized  atomic.Bool
	cleanupEpoch detourCleanupEpoch
	recoveryCheck
	outbound.Adapter
	ctx                          context.Context
	outbound                     adapter.OutboundManager
	provider                     adapter.ProviderManager
	logger                       logger.ContextLogger
	history                      *urltest.HistoryStorage
	groups                       []fallbackGroup
	providers                    map[string]adapter.Provider
	providerCallbacks            []providerCallbackRegistration
	candidates                   []fallbackCandidate
	health                       map[string]fallbackHealth
	selected                     string
	fixed                        string
	coordinator                  *urltest.Coordinator
	link                         string
	interval                     time.Duration
	timeout                      time.Duration
	expectedStatus               urltest.ExpectedStatus
	attemptTimeout               time.Duration
	idleTimeout                  time.Duration
	interruptExternalConnections bool
	interruptGroup               *interrupt.Group
	switchGeneration             [2]uint64
	lastActive                   time.Time
	access                       sync.RWMutex
	rebuildAccess                sync.Mutex
	wake                         chan struct{}
	cancel                       context.CancelFunc
}

func NewFallback(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.FallbackOutboundOptions) (adapter.Outbound, error) {
	if len(options.Groups) > 0 && (len(options.Outbounds) > 0 || len(options.Providers) > 0 || options.UseAllProviders || options.Include != nil || options.Exclude != nil) {
		return nil, E.New("fallback groups cannot be combined with top-level members")
	}
	groupOptions := options.Groups
	if len(groupOptions) == 0 {
		groupOptions = []option.FallbackGroupOptions{{GroupCommonOption: options.GroupCommonOption}}
	}
	var (
		groups       []fallbackGroup
		dependencies []string
		hasMembers   bool
	)
	for _, currentOptions := range groupOptions {
		tags, err := bindGroupReferences(ctx, currentOptions.Outbounds)
		if err != nil {
			return nil, err
		}
		group := fallbackGroup{
			outboundTags:    tags,
			providerTags:    append([]string(nil), currentOptions.Providers...),
			exclude:         (*regexp.Regexp)(currentOptions.Exclude),
			include:         (*regexp.Regexp)(currentOptions.Include),
			excludeTypes:    excludedOutboundTypes(currentOptions.ExcludeTypes),
			useAllProviders: currentOptions.UseAllProviders,
		}
		if len(group.outboundTags) > 0 || len(group.providerTags) > 0 || group.useAllProviders {
			hasMembers = true
		}
		dependencies = append(dependencies, group.outboundTags...)
		groups = append(groups, group)
	}
	if !hasMembers {
		return nil, E.New("missing fallback members")
	}

	interval := time.Duration(options.Interval)
	if interval == 0 {
		interval = 5 * time.Minute
	}
	timeout := time.Duration(options.Timeout)
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	idleTimeout := time.Duration(options.IdleTimeout)
	if idleTimeout == 0 {
		idleTimeout = interval
	}
	if interval <= 0 || timeout <= 0 || idleTimeout <= 0 {
		return nil, E.New("fallback durations must be positive")
	}
	if interval > idleTimeout {
		return nil, E.New("fallback interval must be less or equal than idle_timeout")
	}
	attemptTimeout := time.Duration(options.AttemptTimeout)
	if attemptTimeout == 0 {
		attemptTimeout = defaultFallbackAttemptTimeout
	}
	if attemptTimeout < 0 {
		return nil, E.New("fallback attempt_timeout must be positive")
	}
	expectedStatus, err := urltest.ParseExpectedStatus(options.ExpectedStatus)
	if err != nil {
		return nil, E.Cause(err, "invalid fallback expected_status")
	}
	coordinator := service.PtrFromContext[urltest.Coordinator](ctx)
	if coordinator == nil {
		coordinator = urltest.NewCoordinator()
	}
	ctx, cancel := context.WithCancel(ctx)
	return &Fallback{
		Adapter:                      outbound.NewAdapter(C.TypeFallback, tag, []string{N.NetworkTCP, N.NetworkUDP}, dependencies),
		ctx:                          ctx,
		cancel:                       cancel,
		outbound:                     service.FromContext[adapter.OutboundManager](ctx),
		provider:                     service.FromContext[adapter.ProviderManager](ctx),
		logger:                       logger,
		coordinator:                  coordinator,
		groups:                       groups,
		providers:                    make(map[string]adapter.Provider),
		health:                       make(map[string]fallbackHealth),
		link:                         options.URL,
		interval:                     interval,
		timeout:                      timeout,
		expectedStatus:               expectedStatus,
		attemptTimeout:               attemptTimeout,
		idleTimeout:                  idleTimeout,
		interruptExternalConnections: options.InterruptExistConnections,
		interruptGroup:               interrupt.NewGroup(),
		lastActive:                   time.Now(),
		wake:                         make(chan struct{}, 1),
	}, nil
}

func (s *Fallback) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateStart:
		scope.Add(s.Close)
		return s.start()
	case adapter.StartStatePostStart:
		s.postStart()
	case adapter.StartStateStarted:
		s.initialized.Store(true)
	}
	return nil
}

func (s *Fallback) start() (err error) {
	defer func() {
		if err != nil {
			unregisterProviderCallbacks(s.providerCallbacks)
			s.providerCallbacks = nil
		}
	}()
	s.history = historyStorage(s.ctx)
	providerTags := make(map[string]bool)
	var allProviders []adapter.Provider
	for _, group := range s.groups {
		if group.useAllProviders {
			if s.provider == nil {
				return E.New("outbound provider manager unavailable")
			}
			allProviders = s.provider.Providers()
			break
		}
	}
	for groupIndex := range s.groups {
		group := &s.groups[groupIndex]
		if group.useAllProviders {
			group.providerTags = group.providerTags[:0]
			for _, provider := range allProviders {
				group.providerTags = append(group.providerTags, provider.Tag())
			}
		}
		for _, providerTag := range group.providerTags {
			providerTags[providerTag] = true
		}
	}
	if len(providerTags) > 0 && s.provider == nil {
		return E.New("outbound provider manager unavailable")
	}
	for providerTag := range providerTags {
		provider, loaded := s.provider.Get(providerTag)
		if !loaded {
			return E.New("outbound provider not found: ", providerTag)
		}
		s.providers[providerTag] = provider
		s.providerCallbacks = append(s.providerCallbacks, registerProviderCallback(provider, s.onProviderUpdated))
	}
	if s.Tag() != "" {
		if cacheFile := service.FromContext[adapter.CacheFile](s.ctx); cacheFile != nil {
			s.fixed = cacheFile.LoadSelected(s.Tag())
		}
	}
	return s.rebuildCandidates()
}

func (s *Fallback) postStart() {
	go s.loopCheck(s.ctx)
}

func (s *Fallback) Close() error {
	s.initialized.Store(false)
	s.cleanupEpoch.closed.Store(true)
	if s.cancel != nil {
		s.cancel()
	}
	s.recoveryCheck.close()
	unregisterProviderCallbacks(s.providerCallbacks)
	s.providerCallbacks = nil
	return nil
}

// Selected is the member a dial of network tries first; the dial goes through the group, which
// moves on to the next member when that one fails.
func (s *Fallback) Selected(network string) adapter.Outbound {
	candidates := s.candidatesForNetwork(network)
	if len(candidates) == 0 {
		return nil
	}
	return candidates[0].outbound
}

func (s *Fallback) AttachConnection(closer io.Closer) func() {
	return s.AttachConnectionForNetwork(N.NetworkTCP, closer)
}

func (s *Fallback) AttachConnectionForNetwork(network string, closer io.Closer) func() {
	// The router attaches the incoming side before dialing. Only the outgoing
	// connection can identify a retired member, including destination backups.
	s.access.RLock()
	defer s.access.RUnlock()
	return s.interruptGroup.Add(&fallbackAttachedConnection{Closer: closer, network: N.NetworkName(network), generation: s.switchGeneration[networkIndex(network)]}, true)
}

func (s *Fallback) DialsMembers() {}

func (s *Fallback) All() []string {
	s.access.RLock()
	defer s.access.RUnlock()
	tags := make([]string, 0, len(s.candidates))
	for _, candidate := range s.candidates {
		tags = append(tags, candidate.tag)
	}
	return tags
}

// References keeps every candidate referenced, not only the selected one: a failed dial moves on
// to the next candidate at once, and a backup without its idle connections would make that slower.
func (s *Fallback) References() ([]string, []string) {
	return s.All(), nil
}

func (s *Fallback) ProviderDependencies() []string {
	var tags []string
	for _, group := range s.groups {
		tags = append(tags, providerDependencies(s.provider, group.providerTags, group.useAllProviders)...)
	}
	return tags
}

func (s *Fallback) Groups() []FallbackGroup {
	s.access.RLock()
	defer s.access.RUnlock()
	groups := make([]FallbackGroup, len(s.groups))
	for _, candidate := range s.candidates {
		groups[candidate.group].Outbounds = append(groups[candidate.group].Outbounds, candidate.tag)
	}
	return groups
}

func (s *Fallback) onProviderUpdated(string) error {
	if err := s.rebuildCandidates(); err != nil {
		return err
	}
	if len(s.All()) == 0 {
		s.logger.Warn("fallback has no members, connections will fail until a member appears")
	}
	s.requestCheck()
	return nil
}

func (s *Fallback) rebuildCandidates() error {
	s.rebuildAccess.Lock()
	defer s.rebuildAccess.Unlock()
	assigned := make(map[string]bool)
	var candidates []fallbackCandidate
	for groupIndex, group := range s.groups {
		for _, tag := range group.outboundTags {
			if assigned[tag] {
				continue
			}
			detour, loaded := s.outbound.Outbound(tag)
			if !loaded {
				return E.New("fallback outbound not found: ", tag)
			}
			assigned[tag] = true
			candidates = append(candidates, fallbackCandidate{tag: tag, outbound: detour, group: groupIndex})
		}
		for _, providerTag := range group.providerTags {
			provider := s.providers[providerTag]
			for _, detour := range provider.Outbounds() {
				tag := detour.Tag()
				filterTag := providerOutboundFilterTag(providerTag, tag)
				if assigned[tag] || group.excludeTypes[detour.Type()] ||
					group.exclude != nil && group.exclude.MatchString(filterTag) ||
					group.include != nil && !group.include.MatchString(filterTag) {
					continue
				}
				assigned[tag] = true
				candidates = append(candidates, fallbackCandidate{tag: tag, outbound: detour, group: groupIndex})
			}
		}
	}

	s.access.RLock()
	previousMembers := common.Map(s.candidates, func(it fallbackCandidate) adapter.Outbound { return it.outbound })
	s.access.RUnlock()
	changedMembers := changedRecoveryMembers(previousMembers, common.Map(candidates, func(it fallbackCandidate) adapter.Outbound { return it.outbound }))
	s.recoveryCheck.refresh(s.ctx, s.checkRecovery, s.hasUsableOutbound, func(scope *recoveryScope) *recoveryScope {
		if !scope.matches(s.outbound, changedMembers, true) {
			return nil
		}
		return s.resolveRecoveryMembers(scope, candidates)
	})
	s.access.Lock()
	oldSelected := s.selected
	previousPaths := s.snapshotPathsLocked()
	oldHealth := s.health
	health := make(map[string]fallbackHealth, len(candidates))
	for _, candidate := range candidates {
		state, loaded := oldHealth[candidate.tag]
		if !loaded || state.outbound != candidate.outbound {
			state = fallbackHealth{outbound: candidate.outbound}
		}
		health[candidate.tag] = state
	}
	s.candidates = candidates
	s.health = health
	s.selected = s.selectAvailableLocked()
	newSelected := s.selected
	currentPaths := s.snapshotPathsLocked()
	networks, _ := previousPaths.changes(currentPaths)
	var reprioritized []string
	for index, network := range []string{N.NetworkTCP, N.NetworkUDP} {
		before, after := previousPaths[index], currentPaths[index]
		// A retained preferred member can lose priority without being retired.
		// Identity replacement still retires only its actual outgoing paths.
		if len(before) > 0 && len(after) > 0 && before[0].tag != after[0].tag && s.candidateActiveLocked(before[0].fallbackCandidate) {
			reprioritized = append(reprioritized, network)
		}
	}
	stamp := s.cleanupEpoch.advance(slices.Contains(networks, N.NetworkTCP), slices.Contains(networks, N.NetworkUDP))
	s.advanceSwitchesLocked(reprioritized)
	// Attach successful dials under the same lock. A retiring provider cannot
	// miss a connection that finished while the replacement was being published.
	selectedReplaced := oldHealth[oldSelected].outbound != s.health[oldSelected].outbound
	retired := false
	for tag, state := range oldHealth {
		if state.outbound != health[tag].outbound {
			retired = true
			break
		}
	}
	var cleanup detourCleanup
	// Notification traverses other groups and must run after releasing access.
	s.access.Unlock()
	if len(networks) > 0 {
		cleanup = s.notifyDetourChanged(networks...)
	}
	if (retired || len(reprioritized) > 0) && oldSelected != "" {
		s.access.RLock()
		s.interruptGroup.InterruptWhereAsync(s.interruptExternalConnections, func(closer io.Closer) bool {
			switch conn := closer.(type) {
			case *fallbackTrackedConn:
				candidate := conn.path.Load()
				return slices.Contains(reprioritized, conn.network) && conn.generation != s.switchGeneration[networkIndex(conn.network)] || candidate != nil && !s.candidateActiveLocked(*candidate)
			case *fallbackTrackedPacketConn:
				return slices.Contains(reprioritized, N.NetworkUDP) && conn.generation != s.switchGeneration[1] || !s.candidateActiveLocked(conn.candidate)
			case *fallbackAttachedConnection:
				// Closing the actual retired outgoing side ends its router relay.
				// This incoming attachment may instead be using an unchanged backup.
				return false
			default:
				// Unclassified internal attachments predate path tracking.
				return selectedReplaced || len(reprioritized) > 0
			}
		}, stamp.after(cleanup, s.ctx, networks...))
		s.access.RUnlock()
	}

	if oldSelected != "" && oldSelected != newSelected {
		s.logger.Info("fallback switched from ", oldSelected, " to ", newSelected)
	}

	return nil
}

func (s *Fallback) usableLocked(candidate fallbackCandidate) bool {
	state := s.health[candidate.tag]
	return !state.checked || state.alive
}

// selectAvailableLocked mirrors Mihomo findAliveProxy: a manually pinned member
// wins while it stays usable, otherwise the first usable member by priority
// wins, and when nothing passed the health check the group still reports its
// highest priority member instead of reporting no selection at all. A pin is
// released only for another member that works, so it outlives a network outage.
func (s *Fallback) selectAvailableLocked() string {
	if s.fixed != "" {
		for _, candidate := range s.candidates {
			if candidate.tag != s.fixed {
				continue
			}
			if s.usableLocked(candidate) {
				return candidate.tag
			}
			if !s.health[candidate.tag].invalidated && common.Any(s.candidates, s.usableLocked) {
				s.clearFixedLocked()
			}
			break
		}
	}
	for _, candidate := range s.candidates {
		if s.usableLocked(candidate) {
			return candidate.tag
		}
	}
	if len(s.candidates) > 0 {
		return s.candidates[0].tag
	}
	return ""
}

func (s *Fallback) clearFixedLocked() {
	if s.fixed == "" {
		return
	}
	s.logger.Info("fallback released pinned outbound ", s.fixed)
	s.fixed = ""
	s.storeFixed("")
}

func (s *Fallback) storeFixed(tag string) {
	if s.Tag() == "" {
		return
	}
	cacheFile := service.FromContext[adapter.CacheFile](s.ctx)
	if cacheFile == nil {
		return
	}
	if err := cacheFile.StoreSelected(s.Tag(), tag); err != nil {
		s.logger.Error("store selected: ", err)
	}
}

// SelectOutbound pins the group to one member, or releases the pin when tag is
// empty. A member the last health check found down is tested again first, as
// Mihomo does, and stays unpinned if it is still down. The pin is released as
// soon as the pinned member fails a health check another member passes.
func (s *Fallback) SelectOutbound(tag string) bool {
	if tag != "" {
		s.access.RLock()
		index := slices.IndexFunc(s.candidates, func(it fallbackCandidate) bool { return it.tag == tag })
		var down []fallbackCandidate
		if index >= 0 && !s.usableLocked(s.candidates[index]) {
			down = append(down, s.candidates[index])
		}
		s.access.RUnlock()
		if index < 0 {
			return false
		}
		if len(down) > 0 {
			_, _ = s.checkCandidates(s.ctx, down, 0)
		}
	}
	s.access.Lock()
	if tag != "" && !common.Any(s.candidates, func(it fallbackCandidate) bool { return it.tag == tag }) {
		s.access.Unlock()
		return false
	}
	if s.fixed == tag {
		s.access.Unlock()
		return true
	}
	oldSelected := s.selected
	previousPaths := s.snapshotPathsLocked()
	s.fixed = tag
	s.storeFixed(tag)
	s.selected = s.selectAvailableLocked()
	newSelected := s.selected
	networks, switched := previousPaths.changes(s.snapshotPathsLocked())
	stamp := s.cleanupEpoch.advance(slices.Contains(networks, N.NetworkTCP), slices.Contains(networks, N.NetworkUDP))
	s.advanceSwitchesLocked(switched)
	s.access.Unlock()
	s.interruptSelectionWithCleanup(oldSelected, newSelected, false, stamp, networks, switched)
	return true
}

func (s *Fallback) Fixed() string {
	s.access.RLock()
	defer s.access.RUnlock()
	return s.fixed
}

// candidatesForNetwork returns the members able to serve network. Healthy
// members come first, followed by the highest priority unhealthy one, so a
// group whose health checks all failed still dials its first member the way
// Mihomo does instead of refusing the connection. Only one unhealthy member is
// kept, otherwise a real outage would make every connection walk the whole
// subscription before failing.
func (s *Fallback) candidatesForNetwork(network string) []fallbackCandidate {
	s.access.RLock()
	defer s.access.RUnlock()
	return s.candidatesForNetworkLocked(network)
}

func (s *Fallback) candidatesForNetworkLocked(network string) []fallbackCandidate {
	var (
		pinned     []fallbackCandidate
		usable     []fallbackCandidate
		lastResort []fallbackCandidate
	)
	for _, candidate := range s.candidates {
		if !common.Contains(candidate.outbound.Network(), N.NetworkName(network)) {
			continue
		}
		switch {
		case !s.usableLocked(candidate):
			if len(lastResort) == 0 {
				lastResort = append(lastResort, candidate)
			}
		case s.fixed != "" && candidate.tag == s.fixed:
			pinned = append(pinned, candidate)
		default:
			usable = append(usable, candidate)
		}
	}
	candidates := make([]fallbackCandidate, 0, len(pinned)+len(usable)+len(lastResort))
	candidates = append(candidates, pinned...)
	candidates = append(candidates, usable...)
	return append(candidates, lastResort...)
}

type fallbackPathState struct {
	fallbackCandidate
	ready bool
}

type fallbackPaths [2][]fallbackPathState

func (s *Fallback) snapshotPathsLocked() (paths fallbackPaths) {
	for index, network := range []string{N.NetworkTCP, N.NetworkUDP} {
		for _, candidate := range s.candidatesForNetworkLocked(network) {
			state := s.health[candidate.tag]
			paths[index] = append(paths[index], fallbackPathState{candidate, state.checked && state.alive})
		}
	}
	return
}

func (previous fallbackPaths) changes(current fallbackPaths) (networks, switched []string) {
	for index, network := range []string{N.NetworkTCP, N.NetworkUDP} {
		before, after := previous[index], current[index]
		if !slices.Equal(before, after) {
			networks = append(networks, network)
		}
		if len(before) > 0 && (len(after) == 0 || before[0].fallbackCandidate != after[0].fallbackCandidate) {
			switched = append(switched, network)
		}
	}
	return
}

func (s *Fallback) candidateActive(candidate fallbackCandidate) bool {
	s.access.RLock()
	defer s.access.RUnlock()
	return s.candidateActiveLocked(candidate)
}

func (s *Fallback) candidateActiveLocked(candidate fallbackCandidate) bool {
	state, loaded := s.health[candidate.tag]
	return loaded && state.outbound == candidate.outbound
}

func (s *Fallback) touch() {
	s.access.Lock()
	wasIdle := time.Since(s.lastActive) > s.idleTimeout
	s.lastActive = time.Now()
	s.access.Unlock()
	if wasIdle {
		s.requestCheck()
	}
}

func (s *Fallback) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	s.touch()
	s.access.RLock()
	candidates := s.candidatesForNetworkLocked(network)
	generation := s.switchGeneration[networkIndex(network)]
	s.access.RUnlock()
	connectionContext, closeCancel := context.WithCancel(ctx)
	tracked := &fallbackTrackedConn{network: N.NetworkName(network), generation: generation}
	conn, candidate, remaining, attempt, err := s.dialCandidates(connectionContext, network, destination, candidates, &tracked.path)
	if err != nil {
		closeCancel()
		return nil, err
	}
	if N.NeedHandshakeForWrite(conn) {
		conn = &fallbackEarlyConn{
			path:        &tracked.path,
			transport:   conn,
			fallback:    s,
			ctx:         withoutUDPDialHistory(connectionContext),
			network:     network,
			destination: destination,
			candidate:   candidate,
			remaining:   remaining,
			attempt:     attempt,
			closeCancel: closeCancel,
			pending:     true,
		}
	} else {
		closeCancel()
	}
	tracked.Conn = conn
	s.access.RLock()
	if err := s.validateDialLocked(ctx, network, generation, candidate); err != nil {
		s.access.RUnlock()
		go conn.Close()
		return nil, err
	}
	result := s.interruptGroup.NewConn(tracked, interrupt.IsExternalConnectionFromContext(ctx))
	s.access.RUnlock()
	return result, nil
}

// dialCandidates dials candidates in order and returns the first connection. A
// connection that still has to complete its handshake comes with its attempt
// running, any other with its attempt kept.
func (s *Fallback) dialCandidates(ctx context.Context, network string, destination M.Socksaddr, candidates []fallbackCandidate, path *atomic.Pointer[fallbackCandidate]) (net.Conn, fallbackCandidate, []fallbackCandidate, *fallbackAttempt, error) {
	var failures []error
	for index, candidate := range candidates {
		s.access.RLock()
		active := s.candidateActiveLocked(candidate)
		if active && path != nil {
			path.Store(&candidate)
		}
		s.access.RUnlock()
		if !active {
			continue
		}
		attempt := s.newAttempt(ctx, len(candidates)-index)
		conn, err := dialGroupMember(attempt.ctx, candidate.outbound, network, destination)
		if err == nil {
			attempt.previousErrors = failures
			if !N.NeedHandshakeForWrite(conn) {
				attempt.keep()
				s.recordDialSuccess(candidate)
			}
			return conn, candidate, candidates[index+1:], attempt, nil
		}
		err = attempt.fail(err)
		failures = append(failures, &memberDialError{candidate.outbound, err})
		if ctx.Err() != nil {
			return nil, fallbackCandidate{}, nil, nil, ctx.Err()
		}
		s.logger.InfoContext(ctx, "fallback outbound ", candidate.tag, " failed: ", err)
		s.recordDialFailure(candidate, err)
	}
	if len(failures) == 0 {
		failures = append(failures, E.New("no available fallback outbounds"))
	}
	return nil, fallbackCandidate{}, nil, nil, E.Errors(failures...)
}

// fallbackAttempt is the context one member is dialed with. It ends when the
// attempt times out or the caller gives up, until keep releases it from both:
// transports such as gRPC and HTTP/2 hold their stream on the context they were
// dialed with for as long as the connection is open.
type fallbackAttempt struct {
	ctx            context.Context
	cancel         context.CancelFunc
	timer          *time.Timer
	unlink         func() bool
	timeout        time.Duration
	timedOut       atomic.Bool
	previousErrors []error
}

func (s *Fallback) newAttempt(ctx context.Context, candidateCount int) *fallbackAttempt {
	timeout := s.attemptTimeout
	if deadline, loaded := ctx.Deadline(); loaded && candidateCount > 0 {
		remaining := time.Until(deadline)
		if shared := remaining / time.Duration(candidateCount); shared < timeout {
			timeout = shared
		}
	}
	attemptContext, cancel := context.WithCancel(context.WithoutCancel(ctx))
	attempt := &fallbackAttempt{
		ctx:     attemptContext,
		cancel:  cancel,
		unlink:  context.AfterFunc(ctx, cancel),
		timeout: timeout,
	}
	attempt.timer = time.AfterFunc(timeout, func() {
		attempt.timedOut.Store(true)
		cancel()
	})
	return attempt
}

func (a *fallbackAttempt) keep() {
	a.timer.Stop()
	a.unlink()
}

// fail ends an attempt whose dial or handshake failed. A dial cut short by the
// attempt timeout only reports a cancelled context, so the timeout is named
// instead.
func (a *fallbackAttempt) fail(err error) error {
	a.keep()
	a.cancel()
	if a.timedOut.Load() {
		return E.New("attempt timed out after ", a.timeout)
	}
	return err
}

func (s *Fallback) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	s.touch()
	var failures []error
	s.access.RLock()
	candidates := s.candidatesForNetworkLocked(N.NetworkUDP)
	generation := s.switchGeneration[1]
	s.access.RUnlock()
	for index, candidate := range candidates {
		if !s.candidateActive(candidate) {
			continue
		}
		attempt := s.newAttempt(ctx, len(candidates)-index)
		conn, err := listenPacketGroupMember(attempt.ctx, candidate.outbound, destination)
		if err == nil {
			attempt.keep()
			s.recordDialSuccess(candidate)
			s.access.RLock()
			if err := s.validateDialLocked(ctx, N.NetworkUDP, generation, candidate); err != nil {
				s.access.RUnlock()
				go conn.Close()
				return nil, err
			}
			result := s.interruptGroup.NewPacketConn(&fallbackTrackedPacketConn{NetPacketConn: bufio.NewPacketConn(conn), candidate: candidate, generation: generation}, interrupt.IsExternalConnectionFromContext(ctx))
			s.access.RUnlock()
			return result, nil
		}
		err = attempt.fail(err)
		failures = append(failures, &memberDialError{candidate.outbound, err})
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		s.logger.InfoContext(ctx, "fallback outbound ", candidate.tag, " failed: ", err)
		s.recordDialFailure(candidate, err)
	}
	if len(failures) == 0 {
		failures = append(failures, E.New("no available fallback outbounds"))
	}
	return nil, E.Errors(failures...)
}

func networkIndex(network string) int {
	if N.NetworkName(network) == N.NetworkUDP {
		return 1
	}
	return 0
}

// Only transitions that interrupt established paths fence in-flight dials.
// A backup becoming ready must not discard an unchanged preferred carrier.
func (s *Fallback) advanceSwitchesLocked(networks []string) {
	for _, network := range networks {
		s.switchGeneration[networkIndex(network)]++
	}
}

func (s *Fallback) validateDialLocked(ctx context.Context, network string, generation uint64, candidate fallbackCandidate) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.cleanupEpoch.closed.Load() || (!interrupt.IsExternalConnectionFromContext(ctx) || s.interruptExternalConnections) && (generation != s.switchGeneration[networkIndex(network)] || !s.candidateActiveLocked(candidate)) {
		return E.Cause(net.ErrClosed, "fallback path changed during dial")
	}
	return nil
}

func (s *Fallback) notifyDetourChanged(networks ...string) detourCleanup {
	if s.initialized.Load() && s.ctx.Err() == nil {
		return notifyDetourChanged(s.outbound, s.Tag(), networks...)
	}
	return nil
}

func (s *Fallback) interruptSelectionWithCleanup(oldSelected, newSelected string, async bool, stamp detourCleanupStamp, networks, switched []string) {
	if len(networks) == 0 {
		return
	}
	cleanup := s.notifyDetourChanged(networks...)
	if oldSelected != "" && oldSelected != newSelected {
		s.logger.Info("fallback switched from ", oldSelected, " to ", newSelected)
	}
	if len(switched) == 0 {
		return
	}
	s.access.RLock()
	generations := s.switchGeneration
	s.access.RUnlock()
	match := func(closer io.Closer) bool {
		switch conn := closer.(type) {
		case *fallbackTrackedConn:
			return slices.Contains(switched, conn.network) && conn.generation < generations[networkIndex(conn.network)]
		case *fallbackTrackedPacketConn:
			return slices.Contains(switched, N.NetworkUDP) && conn.generation < generations[1]
		case *fallbackAttachedConnection:
			return slices.Contains(switched, conn.network) && conn.generation < generations[networkIndex(conn.network)]
		default:
			return true
		}
	}
	onClosed := stamp.after(cleanup, s.ctx, switched...)
	if async {
		s.interruptGroup.InterruptWhereAsync(s.interruptExternalConnections, match, onClosed)
	} else {
		s.interruptGroup.InterruptWhere(s.interruptExternalConnections, match, onClosed)
	}
}

func (s *Fallback) recordDialSuccess(candidate fallbackCandidate) {
	s.access.Lock()
	defer s.access.Unlock()
	state, loaded := s.health[candidate.tag]
	if !loaded || state.outbound != candidate.outbound {
		return
	}
	state.failures = dialFailures{}
	s.health[candidate.tag] = state
}

func (s *Fallback) recordDialFailure(candidate fallbackCandidate, err error) {
	if !countableDialFailure(candidate.outbound, err) {
		return
	}
	s.access.Lock()
	state, loaded := s.health[candidate.tag]
	if !loaded || state.outbound != candidate.outbound {
		s.access.Unlock()
		return
	}
	check := state.failures.add(time.Now(), err)
	s.health[candidate.tag] = state
	s.access.Unlock()
	if check {
		s.requestCheck()
	}
}

// InterfaceUpdated checks the members again after a change of the default
// interface, which may have taken any of them down or brought them back.
func (s *Fallback) InterfaceUpdated(context.Context) {
	s.requestCheck()
}

func (s *Fallback) requestCheck() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *Fallback) loopCheck(ctx context.Context) {
	s.checkOutbounds(ctx, 0)
	go s.startupRetry(ctx)
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
			s.checkOutbounds(ctx, 0)
		case <-ticker.C:
			s.access.RLock()
			active := time.Since(s.lastActive) <= s.idleTimeout
			s.access.RUnlock()
			if active {
				s.periodicCheck(ctx)
			}
		}
	}
}

// startupRetry repeats the health check shortly after start, because the router
// network is often not usable yet when sing-box starts. It runs beside the
// periodic ticker instead of delaying it.
func (s *Fallback) startupRetry(ctx context.Context) {
	for retry := 0; retry < defaultFallbackStartupRetryCount; retry++ {
		if len(s.startupRetryCandidates()) == 0 {
			return
		}
		timer := time.NewTimer(defaultFallbackStartupRetryInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		candidates := s.startupRetryCandidates()
		if len(candidates) == 0 {
			return
		}
		_, _ = s.checkCandidates(ctx, candidates, 0)
	}
}

// startupRetryCandidates retries the whole group while nothing is alive, which
// is what a not yet usable network looks like, and once something works only the
// highest priority member and the members no check has judged yet, so a
// permanently dead first member cannot cause repeated full sweeps on every start.
func (s *Fallback) startupRetryCandidates() []fallbackCandidate {
	s.access.RLock()
	defer s.access.RUnlock()
	if len(s.candidates) == 0 {
		return nil
	}
	for _, candidate := range s.candidates {
		if state := s.health[candidate.tag]; state.checked && state.alive {
			var retry []fallbackCandidate
			if first := s.candidates[0]; !s.usableLocked(first) {
				retry = append(retry, first)
			}
			for _, unjudged := range s.candidates {
				if !s.health[unjudged.tag].checked {
					retry = append(retry, unjudged)
				}
			}
			return retry
		}
	}
	return append([]fallbackCandidate(nil), s.candidates...)
}

func (s *Fallback) periodicCheck(ctx context.Context) {
	s.checkOutbounds(ctx, freshFor(s.interval))
}

func (s *Fallback) checkOutbounds(ctx context.Context, maxAge time.Duration) {
	s.access.RLock()
	candidates := append([]fallbackCandidate(nil), s.candidates...)
	s.access.RUnlock()
	_, _ = s.checkCandidates(ctx, candidates, maxAge)
}

func (s *Fallback) URLTest(ctx context.Context) (map[string]uint16, error) {
	s.access.RLock()
	candidates := append([]fallbackCandidate(nil), s.candidates...)
	s.access.RUnlock()
	return s.checkCandidates(ctx, candidates, 0)
}

// PerformUpdateCheck follows a delay test of a single node. The group selects
// from its own health checks, which that test does not change.
func (s *Fallback) PerformUpdateCheck() {
}

// checkCandidates health checks candidates. Results produced less than maxAge
// ago by another group testing the same member with the same URL are reused;
// pass maxAge 0 to force a fresh test.
func (s *Fallback) checkCandidates(ctx context.Context, candidates []fallbackCandidate, maxAge time.Duration) (map[string]uint16, error) {
	return s.checkCandidatesWithCleanup(ctx, candidates, maxAge, false)
}

func (s *Fallback) checkCandidatesWithCleanup(ctx context.Context, candidates []fallbackCandidate, maxAge time.Duration, async bool) (map[string]uint16, error) {
	candidates = common.Filter(candidates, func(it fallbackCandidate) bool { return selectedByTest(it.outbound) })
	resultMap := make(map[string]uint16)
	results := make([]fallbackCheckResult, len(candidates))
	b, _ := batch.New(ctx, batch.WithConcurrencyNum[any](10))
	for index, candidate := range candidates {
		s.access.RLock()
		generation := s.health[candidate.tag].generation
		s.access.RUnlock()
		exit := urltest.ProbeOutbound(candidate.outbound)
		tag := candidate.outbound.Tag()
		if exit != nil && exit.Tag() != "" {
			tag = exit.Tag()
		}
		results[index] = fallbackCheckResult{candidate: candidate, generation: generation, tag: tag, exit: exit}
		b.Go(candidate.tag, func() (any, error) {
			result := &results[index]
			s.history.BeginProbe(result.tag)
			defer s.history.EndProbe(result.tag)
			result.delay, result.at, result.err = s.coordinator.CheckOutbound(ctx, s.link, s.expectedStatus, result.tag, candidate.outbound, s.timeout, maxAge)
			if async {
				s.applyCheckResults(ctx, results[index:index+1], resultMap, true)
			}
			return nil, nil
		})
	}
	b.Wait()
	// A regular sweep judges every candidate before releasing a pin. During
	// scoped recovery, publish each changed result without waiting for slow peers.
	if !async {
		s.applyCheckResults(ctx, results, resultMap, false)
	}
	return resultMap, nil
}

func (s *Fallback) applyCheckResults(ctx context.Context, results []fallbackCheckResult, resultMap map[string]uint16, async bool) {
	if async && ctx.Err() != nil {
		return
	}
	s.access.Lock()
	oldSelected := s.selected
	var previousPaths fallbackPaths
	var healthChanged bool
	for _, result := range results {
		if result.err != nil && ctx.Err() != nil {
			continue
		}
		state, loaded := s.health[result.candidate.tag]
		if !loaded || state.outbound != result.candidate.outbound || result.generation != state.generation || result.at.Before(state.at) || result.tag != urltest.ProbeOutbound(result.candidate.outbound).Tag() {
			continue
		}
		if result.exit != nil && reflect.ValueOf(result.exit).Comparable() && result.exit != urltest.ProbeOutbound(result.candidate.outbound) {
			continue
		}
		if !healthChanged && (!state.checked || state.alive != (result.err == nil)) {
			previousPaths = s.snapshotPathsLocked()
			healthChanged = true
		}
		state.checked, state.alive, state.at = true, result.err == nil, result.at
		state.invalidated = false
		state.failures = dialFailures{}
		s.health[result.candidate.tag] = state
		if result.err == nil {
			resultMap[result.candidate.tag] = result.delay
			s.history.StoreURLTestHistory(result.tag, &adapter.URLTestHistory{Time: result.at, Delay: result.delay})
			s.logger.Debug("fallback outbound ", result.candidate.tag, " available: ", result.delay, "ms")
		} else {
			s.history.DeleteURLTestHistoryAt(result.tag, result.at)
			s.logger.Debug("fallback outbound ", result.candidate.tag, " unavailable: ", result.err)
		}
	}
	s.selected = s.selectAvailableLocked()
	newSelected := s.selected
	var networks, switched []string
	if healthChanged {
		networks, switched = previousPaths.changes(s.snapshotPathsLocked())
	}
	stamp := s.cleanupEpoch.advance(slices.Contains(networks, N.NetworkTCP), slices.Contains(networks, N.NetworkUDP))
	s.advanceSwitchesLocked(switched)
	s.access.Unlock()
	s.interruptSelectionWithCleanup(oldSelected, newSelected, async, stamp, networks, switched)
}

// selectedByTest reports whether member dials what a test chose: a URLTest that has not tested
// its members yet dials the first of them, so a check through it says nothing about the group.
func selectedByTest(member adapter.Outbound) bool {
	urlTest, isURLTest := member.(*URLTest)
	if !isURLTest {
		return true
	}
	group := urlTest.group
	if group == nil {
		return false
	}
	group.access.RLock()
	defer group.access.RUnlock()
	return group.selectedOutboundTCP != nil
}

// These wrappers retain the actual member rather than the group's advertised
// selection. Early handshakes can fail over to another member before first use.
type fallbackTrackedConn struct {
	net.Conn
	path       atomic.Pointer[fallbackCandidate]
	network    string
	generation uint64
}

func (c *fallbackTrackedConn) Upstream() any           { return c.Conn }
func (c *fallbackTrackedConn) ReaderReplaceable() bool { return true }
func (c *fallbackTrackedConn) WriterReplaceable() bool { return true }

type fallbackAttachedConnection struct {
	io.Closer
	network    string
	generation uint64
}

type fallbackTrackedPacketConn struct {
	N.NetPacketConn
	candidate  fallbackCandidate
	generation uint64
}

func (c *fallbackTrackedPacketConn) Upstream() any           { return c.NetPacketConn }
func (c *fallbackTrackedPacketConn) ReaderReplaceable() bool { return true }
func (c *fallbackTrackedPacketConn) WriterReplaceable() bool { return true }

type fallbackEarlyConn struct {
	transport       net.Conn
	transportAccess sync.Mutex
	closed          bool
	path            *atomic.Pointer[fallbackCandidate]
	fallback        *Fallback
	ctx             context.Context
	network         string
	destination     M.Socksaddr
	candidate       fallbackCandidate
	remaining       []fallbackCandidate
	attempt         *fallbackAttempt
	closeCancel     context.CancelFunc
	pending         bool
	access          sync.Mutex
}

// Transport publication never shares the first Write's lock. Deadlines and
// Close must reach the current connection while that Write is still blocked.
func (c *fallbackEarlyConn) currentTransport() net.Conn {
	c.transportAccess.Lock()
	defer c.transportAccess.Unlock()
	return c.transport
}

func (c *fallbackEarlyConn) replaceTransport(conn net.Conn) error {
	c.transportAccess.Lock()
	defer c.transportAccess.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	if err := c.ctx.Err(); err != nil {
		return err
	}
	c.transport = conn
	return nil
}

func (c *fallbackEarlyConn) Read(buffer []byte) (int, error) {
	return c.currentTransport().Read(buffer)
}

func (c *fallbackEarlyConn) LocalAddr() net.Addr { return c.currentTransport().LocalAddr() }

func (c *fallbackEarlyConn) RemoteAddr() net.Addr { return c.currentTransport().RemoteAddr() }

func (c *fallbackEarlyConn) SetDeadline(deadline time.Time) error {
	return c.currentTransport().SetDeadline(deadline)
}

func (c *fallbackEarlyConn) SetReadDeadline(deadline time.Time) error {
	return c.currentTransport().SetReadDeadline(deadline)
}

func (c *fallbackEarlyConn) SetWriteDeadline(deadline time.Time) error {
	return c.currentTransport().SetWriteDeadline(deadline)
}

func (c *fallbackEarlyConn) Write(buffer []byte) (int, error) {
	c.access.Lock()
	defer c.access.Unlock()
	transport := c.currentTransport()
	if !c.pending {
		return transport.Write(buffer)
	}
	failures := c.attempt.previousErrors
	for {
		n, err := transport.Write(buffer)
		if err == nil {
			c.attempt.keep()
			c.closeCancel()
			c.fallback.recordDialSuccess(c.candidate)
			c.pending = false
			return n, nil
		}
		err = c.attempt.fail(err)
		failures = append(failures, &memberDialError{c.candidate.outbound, err})
		_ = transport.Close()
		c.fallback.recordDialFailure(c.candidate, err)
		if n > 0 || c.ctx.Err() != nil || len(c.remaining) == 0 {
			c.pending = false
			return n, E.Errors(failures...)
		}
		conn, candidate, remaining, attempt, dialErr := c.fallback.dialCandidates(c.ctx, c.network, c.destination, c.remaining, c.path)
		if dialErr != nil {
			c.pending = false
			return 0, E.Errors(append(failures, dialErr)...)
		}
		c.fallback.access.RLock()
		active := c.fallback.candidateActiveLocked(candidate)
		if active && c.path != nil {
			c.path.Store(&candidate)
		}
		c.fallback.access.RUnlock()
		if !active {
			attempt.fail(E.New("fallback outbound replaced during handshake"))
			go conn.Close()
			c.pending = false
			return 0, E.New("fallback outbound replaced during handshake: ", candidate.tag)
		}
		if err := c.replaceTransport(conn); err != nil {
			attempt.fail(err)
			go conn.Close()
			c.pending = false
			return 0, err
		}
		transport = conn
		c.candidate = candidate
		c.remaining = remaining
		c.attempt = attempt
		failures = append(failures, attempt.previousErrors...)
	}
}

func (c *fallbackEarlyConn) Close() error {
	c.closeCancel()
	c.transportAccess.Lock()
	if c.closed {
		c.transportAccess.Unlock()
		return nil
	}
	c.closed = true
	transport := c.transport
	c.transportAccess.Unlock()
	return transport.Close()
}

func (c *fallbackEarlyConn) NeedHandshake() bool {
	c.access.Lock()
	defer c.access.Unlock()
	return c.pending && N.NeedHandshakeForWrite(c.currentTransport())
}

func (c *fallbackEarlyConn) ReaderReplaceable() bool {
	c.access.Lock()
	defer c.access.Unlock()
	return !c.pending
}

func (c *fallbackEarlyConn) WriterReplaceable() bool {
	c.access.Lock()
	defer c.access.Unlock()
	return !c.pending
}

func (c *fallbackEarlyConn) Upstream() any {
	return c.currentTransport()
}

func (s *Fallback) Dependencies() []string {
	var dependencies []string
	for _, group := range s.groups {
		dependencies = append(dependencies, group.outboundTags...)
	}
	return dependencies
}
