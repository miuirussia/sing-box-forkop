package group

import (
	"context"
	"io"
	"net"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
)

// historyStorage returns the URL test history shared with the Clash API, or a
// private one when no Clash API is running.
func historyStorage(ctx context.Context) *urltest.HistoryStorage {
	if history := service.PtrFromContext[urltest.HistoryStorage](ctx); history != nil {
		return history
	}
	return urltest.NewHistoryStorage()
}

func providerOutboundFilterTag(providerTag, outboundTag string) string {
	return strings.TrimPrefix(outboundTag, providerTag+"/")
}

// excludedOutboundTypes indexes the outbound types a group refuses, so its
// provider members can be filtered by protocol as well as by name.
func excludedOutboundTypes(types []string) map[string]bool {
	if len(types) == 0 {
		return nil
	}
	result := make(map[string]bool, len(types))
	for _, outboundType := range types {
		outboundType = strings.ToLower(strings.TrimSpace(outboundType))
		if outboundType != "" {
			result[outboundType] = true
		}
	}
	return result
}

type providerCallbackRegistration struct {
	provider adapter.Provider
	element  *list.Element[adapter.ProviderUpdateCallback]
}

func registerProviderCallback(provider adapter.Provider, callback adapter.ProviderUpdateCallback) providerCallbackRegistration {
	return providerCallbackRegistration{provider: provider, element: provider.RegisterCallback(callback)}
}

func unregisterProviderCallbacks(registrations []providerCallbackRegistration) {
	for _, registration := range registrations {
		if registration.element != nil {
			registration.provider.UnregisterCallback(registration.element)
		}
	}
}

func RegisterSelector(registry *outbound.Registry) {
	outbound.Register[option.SelectorOutboundOptions](registry, C.TypeSelector, NewSelector)
}

var (
	_ adapter.OutboundGroup = (*Selector)(nil)
	_ adapter.Referrer      = (*Selector)(nil)
)

type Selector struct {
	outbound.Adapter
	initialized                  atomic.Bool
	cleanupEpoch                 detourCleanupEpoch
	ctx                          context.Context
	outbound                     adapter.OutboundManager
	logger                       logger.ContextLogger
	tags                         []string
	defaultTag                   string
	manualTag                    string
	outbounds                    map[string]adapter.Outbound
	selected                     common.TypedValue[adapter.Outbound]
	history                      *urltest.HistoryStorage
	interruptGroup               *interrupt.Group
	interruptExternalConnections bool
	access                       sync.RWMutex

	provider           adapter.ProviderManager
	providers          map[string]adapter.Provider
	providerCallbacks  []providerCallbackRegistration
	membersUpdated     func()
	automaticSelection bool
	outboundsCache     map[string][]adapter.Outbound

	providerTags    []string
	exclude         *regexp.Regexp
	include         *regexp.Regexp
	excludeTypes    map[string]bool
	useAllProviders bool
}

func NewSelector(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.SelectorOutboundOptions) (adapter.Outbound, error) {
	outbound := &Selector{
		Adapter:                      outbound.NewAdapter(C.TypeSelector, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.Outbounds),
		ctx:                          ctx,
		outbound:                     service.FromContext[adapter.OutboundManager](ctx),
		logger:                       logger,
		tags:                         append([]string(nil), options.Outbounds...),
		defaultTag:                   options.Default,
		outbounds:                    make(map[string]adapter.Outbound),
		history:                      service.PtrFromContext[urltest.HistoryStorage](ctx),
		interruptGroup:               interrupt.NewGroup(),
		interruptExternalConnections: options.InterruptExistConnections,

		provider:       service.FromContext[adapter.ProviderManager](ctx),
		providers:      make(map[string]adapter.Provider),
		outboundsCache: make(map[string][]adapter.Outbound),

		providerTags:    options.Providers,
		exclude:         (*regexp.Regexp)(options.Exclude),
		include:         (*regexp.Regexp)(options.Include),
		excludeTypes:    excludedOutboundTypes(options.ExcludeTypes),
		useAllProviders: options.UseAllProviders,
	}
	tagSet := make(map[string]struct{}, len(outbound.tags))
	for _, tag := range outbound.tags {
		_, loaded := tagSet[tag]
		if loaded {
			return nil, E.New("duplicate tag: ", tag)
		}
		tagSet[tag] = struct{}{}
	}
	return outbound, nil
}

func (s *Selector) Network() []string {
	selected := s.selected.Load()
	if selected == nil {
		return []string{N.NetworkTCP, N.NetworkUDP}
	}
	return selected.Network()
}

func (s *Selector) Start(stage adapter.StartStage, scope *adapter.Scope) (err error) {
	if stage == adapter.StartStateStarted {
		s.initialized.Store(true)
		return nil
	}
	if stage != adapter.StartStateStart {
		return nil
	}
	if !s.automaticSelection {
		scope.Add(s.Close)
	}
	defer func() {
		if err != nil {
			unregisterProviderCallbacks(s.providerCallbacks)
			s.providerCallbacks = nil
		}
	}()
	if (s.useAllProviders || len(s.providerTags) > 0) && s.provider == nil {
		return E.New("outbound provider manager unavailable")
	}
	if s.useAllProviders {
		var providerTags []string
		for _, provider := range s.provider.Providers() {
			providerTags = append(providerTags, provider.Tag())
			s.providers[provider.Tag()] = provider
			s.providerCallbacks = append(s.providerCallbacks, registerProviderCallback(provider, s.onProviderUpdated))
		}
		s.providerTags = providerTags
	} else {
		for i, tag := range s.providerTags {
			provider, loaded := s.provider.Get(tag)
			if !loaded {
				return E.New("outbound provider ", i, " not found: ", tag)
			}
			s.providers[tag] = provider
			s.providerCallbacks = append(s.providerCallbacks, registerProviderCallback(provider, s.onProviderUpdated))
		}
	}
	if len(s.tags)+len(s.providerTags) == 0 {
		return E.New("missing outbound and provider tags")
	}
	for i, tag := range s.Dependencies() {
		detour, loaded := s.outbound.Outbound(tag)
		if !loaded {
			return E.New("outbound ", i, " not found: ", tag)
		}
		s.outbounds[tag] = detour
	}
	if !s.automaticSelection {
		selected, err := s.outboundSelect()
		if err != nil {
			return err
		}
		s.selected.Store(selected)
	}
	if len(s.providerTags) > 0 {
		return s.onProviderUpdated(s.providerTags[0])
	}
	return nil
}

func (s *Selector) Close() error {
	s.initialized.Store(false)
	s.cleanupEpoch.closed.Store(true)
	unregisterProviderCallbacks(s.providerCallbacks)
	s.providerCallbacks = nil
	return nil
}

func (s *Selector) All() []string {
	s.access.RLock()
	defer s.access.RUnlock()
	return append([]string(nil), s.tags...)
}

func (s *Selector) Selected(network string) adapter.Outbound {
	return s.selected.Load()
}

func (s *Selector) AttachConnection(closer io.Closer) func() {
	s.access.RLock()
	defer s.access.RUnlock()
	return s.interruptGroup.Add(closer, true)
}

func (s *Selector) References() ([]string, []string) {
	selected := s.selected.Load()
	if selected == nil {
		s.access.RLock()
		defer s.access.RUnlock()
		if len(s.tags) == 0 {
			return nil, nil
		}
		return slices.Clone(s.tags[:1]), nil
	}
	return []string{selected.Tag()}, nil
}

func (s *Selector) ProviderDependencies() []string {
	return providerDependencies(s.provider, s.providerTags, s.useAllProviders)
}

func providerDependencies(manager adapter.ProviderManager, tags []string, all bool) []string {
	if !all || manager == nil {
		return append([]string(nil), tags...)
	}
	var result []string
	for _, provider := range manager.Providers() {
		result = append(result, provider.Tag())
	}
	return result
}

func (s *Selector) SelectOutbound(tag string) bool {
	s.access.Lock()
	detour, loaded := s.outbounds[tag]
	if !loaded {
		s.access.Unlock()
		return false
	}
	s.manualTag = tag
	if s.selected.Swap(detour) == detour {
		s.access.Unlock()
		return true
	}
	stamp := s.cleanupEpoch.advance(true, true)
	previous := s.interruptGroup
	s.interruptGroup = interrupt.NewGroup()
	s.access.Unlock()
	cleanup := notifyDetourChanged(s.outbound, s.Tag())
	// Capture this choice's connections before persistence can yield to a
	// provider replacement or another choice that starts new connections.
	finishInterrupt := previous.InterruptDeferred(s.interruptExternalConnections, stamp.after(cleanup, s.ctx))
	if s.Tag() != "" && !s.automaticSelection {
		cacheFile := service.FromContext[adapter.CacheFile](s.ctx)
		if cacheFile != nil {
			err := cacheFile.StoreSelected(s.Tag(), tag)
			if err != nil {
				s.logger.Error("store selected: ", err)
			}
		}
	}
	if finishInterrupt != nil {
		finishInterrupt()
	}
	if s.history != nil {
		s.history.NotifyUpdated()
	}
	return true
}

func (s *Selector) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return openSelectorConnection(ctx, s, N.NetworkName(network), func(selected adapter.Outbound) (net.Conn, error) {
		return dialGroupMember(ctx, selected, network, destination)
	}, (*interrupt.Group).NewConn)
}

func (s *Selector) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return openSelectorConnection(ctx, s, N.NetworkUDP, func(selected adapter.Outbound) (net.PacketConn, error) {
		return listenPacketGroupMember(ctx, selected, destination)
	}, (*interrupt.Group).NewPacketConn)
}

func openSelectorConnection[T io.Closer](ctx context.Context, s *Selector, network string, open func(adapter.Outbound) (T, error), track func(*interrupt.Group, T, bool) T) (T, error) {
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	s.access.RLock()
	selected := s.selected.Load()
	stamp := s.cleanupEpoch.snapshot()
	s.access.RUnlock()
	if selected == nil {
		return zero, E.New("no available outbounds")
	}
	conn, err := open(selected)
	if err != nil {
		return zero, &memberDialError{selected, err}
	}
	isExternal := interrupt.IsExternalConnectionFromContext(ctx)
	s.access.RLock()
	err = ctx.Err()
	if err == nil && (s.cleanupEpoch.closed.Load() || (!isExternal || s.interruptExternalConnections) && !stamp.current(network)) {
		err = E.Cause(net.ErrClosed, "selector path changed during dial")
	}
	if err == nil {
		// Registration and selection publication share the lock. A dial that
		// finishes on A after A -> B (including same-tag replacement) cannot
		// enter B's group and become a reusable current transport.
		conn = track(s.interruptGroup, conn, isExternal)
	}
	s.access.RUnlock()
	if err != nil {
		go conn.Close()
		return zero, err
	}
	return conn, nil
}

func RealTag(detour adapter.Outbound, network string) string {
	if detour = realOutbound(detour, network); detour != nil {
		return detour.Tag()
	}
	return ""
}

func realOutbound(detour adapter.Outbound, network string) adapter.Outbound {
	for detour != nil {
		group, isGroup := detour.(adapter.OutboundGroup)
		// A fallback can use a backup for this destination even while its
		// general health check still prefers the primary. Test and identify
		// that dialable path itself instead of crediting its advertised exit.
		if !isGroup || detour.Type() == C.TypeFallback {
			return detour
		}
		detour = group.Selected(network)
	}
	return nil
}

// MemberTag is the tag the delay of a member is measured and kept under: the outbound the member
// reaches through its groups, or the member itself while a group on the way has nothing selected.
func MemberTag(member adapter.Outbound) string {
	if tag := RealTag(member, N.NetworkTCP); tag != "" {
		return tag
	}
	return member.Tag()
}

func (s *Selector) onProviderUpdated(tag string) error {
	s.access.Lock()
	_, loaded := s.providers[tag]
	if !loaded {
		s.access.Unlock()
		return E.New(s.Tag(), ": ", "outbound provider not found: ", tag)
	}
	var (
		tags          = append([]string(nil), s.Dependencies()...)
		outboundByTag = make(map[string]adapter.Outbound)
	)
	for _, tag := range tags {
		outboundByTag[tag] = s.outbounds[tag]
	}
	for _, providerTag := range s.providerTags {
		if providerTag != tag && s.outboundsCache[providerTag] != nil {
			for _, detour := range s.outboundsCache[providerTag] {
				tags = append(tags, detour.Tag())
				outboundByTag[detour.Tag()] = detour
			}
			continue
		}
		provider := s.providers[providerTag]
		var cache []adapter.Outbound
		for _, detour := range provider.Outbounds() {
			tag := detour.Tag()
			filterTag := providerOutboundFilterTag(providerTag, tag)
			if s.excludeTypes[detour.Type()] {
				continue
			}
			if s.exclude != nil && s.exclude.MatchString(filterTag) {
				continue
			}
			if s.include != nil && !s.include.MatchString(filterTag) {
				continue
			}
			tags = append(tags, tag)
			cache = append(cache, detour)
			outboundByTag[tag] = detour
		}
		s.outboundsCache[providerTag] = cache
	}
	s.tags, s.outbounds = tags, outboundByTag
	var err error
	detour := s.selected.Load()
	if !s.automaticSelection {
		detour, err = s.outboundSelect()
	}
	changed := s.selected.Swap(detour) != detour
	stamp := s.cleanupEpoch.advance(changed, changed)
	previous := s.interruptGroup
	if changed {
		s.interruptGroup = interrupt.NewGroup()
	}
	s.access.Unlock()
	if changed {
		var cleanup detourCleanup
		if s.initialized.Load() && s.ctx.Err() == nil {
			cleanup = notifyDetourChanged(s.outbound, s.Tag())
		}
		previous.InterruptAsync(s.interruptExternalConnections, stamp.after(cleanup, s.ctx))
	}
	if s.membersUpdated != nil {
		s.membersUpdated()
	}
	return err
}

func (s *Selector) outboundSelect() (adapter.Outbound, error) {
	if len(s.tags) == 0 {
		return nil, nil
	}
	// The current manual choice is authoritative while its cache write is
	// pending. Provider refreshes must also resolve it to the latest identity.
	if detour, loaded := s.outbounds[s.manualTag]; loaded {
		return detour, nil
	}
	if s.Tag() != "" && !s.automaticSelection {
		cacheFile := service.FromContext[adapter.CacheFile](s.ctx)
		if cacheFile != nil {
			selected := cacheFile.LoadSelected(s.Tag())
			if selected != "" {
				detour, loaded := s.outbounds[selected]
				if loaded {
					return detour, nil
				}
			}
		}
	}

	if s.defaultTag != "" {
		detour, loaded := s.outbounds[s.defaultTag]
		if !loaded {
			return nil, E.New("default outbound not found: ", s.defaultTag)
		}
		return detour, nil
	}

	return s.outbounds[s.tags[0]], nil
}
