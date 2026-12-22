package group

import (
	"context"
	"maps"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	N "github.com/sagernet/sing/common/network"
)

// A group switch changes the outer path of concrete exits reached through its
// dialing branches. Payload networks and the transport to the next proxy can differ.
func notifyDetourChanged(manager adapter.OutboundManager, tag string, networks ...string) detourCleanup {
	if manager == nil || tag == "" {
		return nil
	}
	if len(networks) == 0 {
		networks = []string{N.NetworkTCP, N.NetworkUDP}
	}
	changed := make(map[string]bool, len(networks))
	for _, network := range networks {
		changed[network] = true
	}
	var updates []func(map[*urltest.Coordinator]*recoveryScope)
	var speedUpdates []func()
	for _, outbound := range manager.Outbounds() {
		if speedtest, ok := outbound.(*SpeedTest); ok && speedtest.Tag() != tag {
			speedUpdates = append(speedUpdates, func() { speedtest.detourUpdated(tag, changed) })
			continue
		}
		if fallback, ok := outbound.(*Fallback); ok && fallback.Tag() != tag && fallback.initialized.Load() {
			if update := fallback.prepareDetourChange(tag, changed); update != nil {
				updates = append(updates, update)
			}
			continue
		}
		dependent, ok := outbound.(*URLTest)
		// Started publishes the initialized group to notification readers.
		if !ok || dependent.Tag() == tag || !dependent.initialized.Load() {
			continue
		}
		if update := dependent.group.prepareDetourChange(tag, changed); update != nil {
			updates = append(updates, update)
		}
	}
	// Compute every dependent against the same candidate topology before changing
	// fallback health; otherwise an earlier group could hide another's old path.
	invalidated := make(map[*urltest.Coordinator]*recoveryScope)
	for _, update := range updates {
		update(invalidated)
	}
	for _, update := range speedUpdates {
		update()
	}
	// Discover current consumers after actual transport teardown, including groups
	// that activated the old shared client while its Close was blocked.
	// Recompute active paths, and validate the source epoch under each target's
	// lock so an obsolete cleanup cannot race a newer path's published health.
	return func(valid func(string) bool) {
		invalidated := make(map[*urltest.Coordinator]*recoveryScope)
		for _, network := range networks {
			if !valid(network) {
				continue
			}
			changed := map[string]bool{network: true}
			guard := func() bool { return valid(network) }
			var updates []func(map[*urltest.Coordinator]*recoveryScope)
			var speedUpdates []func()
			for _, target := range manager.Outbounds() {
				if target.Tag() == tag {
					continue
				}
				var update func(map[*urltest.Coordinator]*recoveryScope)
				switch target := target.(type) {
				case *SpeedTest:
					speedUpdates = append(speedUpdates, func() { target.detourUpdated(tag, changed, guard) })
				case *URLTest:
					if target.initialized.Load() {
						update = target.group.prepareDetourChange(tag, changed, guard)
					}
				case *Fallback:
					if target.initialized.Load() {
						update = target.prepareDetourChange(tag, changed, guard)
					}
				}
				if update != nil {
					updates = append(updates, update)
				}
			}
			for _, update := range updates {
				update(invalidated)
			}
			for _, update := range speedUpdates {
				update()
			}
		}
	}
}

func (group *URLTestGroup) prepareDetourChange(tag string, changed map[string]bool, cleanup ...func() bool) func(map[*urltest.Coordinator]*recoveryScope) {
	affectedTCP, affectedUDP := make(map[string]bool), make(map[string]bool)
	for network, affected := range map[string]map[string]bool{N.NetworkTCP: affectedTCP, N.NetworkUDP: affectedUDP} {
		visited := make(map[string]bool)
		for _, member := range group.snapshotOutbounds() {
			dependentExits(group.outbound, member, tag, network, changed, visited, affected)
		}
	}
	if len(affectedTCP)+len(affectedUDP) == 0 {
		return nil
	}
	affectedHTTP := affectedTCP
	if group.udpProbe == nil && len(affectedUDP) > 0 {
		// UDP selection shares HTTP history without an explicit UDP probe. Check
		// that measurement's carrier separately, even for a UDP-only member.
		affectedHTTP = maps.Clone(affectedTCP)
		for member := range affectedUDP {
			if outbound, loaded := group.outbound.Outbound(member); loaded {
				if _, nested := outbound.(adapter.OutboundGroup); nested {
					affected := make(map[string]bool)
					dependentHTTPExits(group.outbound, outbound, tag, changed, affected)
					if affected[member] {
						affectedHTTP[member] = true
					}
				} else if dependsOnDetour(group.outbound, outbound, tag, N.NetworkTCP, changed, make(map[detourPath]bool)) {
					affectedHTTP[member] = true
				}
			}
		}
	}
	group.access.RLock()
	tcpAffected := affectedSelected(group.selectedOutboundTCP, N.NetworkTCP, affectedTCP, make(map[string]bool))
	udpAffected := affectedSelected(group.selectedOutboundUDP, N.NetworkUDP, affectedUDP, make(map[string]bool))
	group.access.RUnlock()
	members := make(map[string]adapter.Outbound)
	for _, affected := range []map[string]bool{affectedTCP, affectedUDP} {
		for tag := range affected {
			if member, loaded := group.outbound.Outbound(tag); loaded {
				members[tag] = member
			}
		}
	}
	return func(invalidated map[*urltest.Coordinator]*recoveryScope) {
		group.access.Lock()
		if len(cleanup) > 0 {
			if !cleanup[0]() || group.cleanupEpoch.closed.Load() || group.ctx.Err() != nil {
				group.access.Unlock()
				return
			}
			// Fast cleanup before a probe started coalesces with the pending
			// event. Only provisional successes or probes in flight need fencing.
			for member := range affectedHTTP {
				if group.history.LoadURLTestHistory(member) == nil && !group.history.ProbeActive(member) {
					delete(affectedHTTP, member)
				}
			}
			for member := range affectedTCP {
				if !affectedHTTP[member] {
					delete(affectedTCP, member)
				}
			}
			for member := range affectedUDP {
				active := affectedHTTP[member]
				if group.udpProbe != nil {
					checks := group.udpChecks[member]
					active = group.udpHistory.LoadURLTestHistory(member) != nil || checks != nil && checks.active > 0
				}
				if !active {
					delete(affectedUDP, member)
				}
			}
			if len(affectedTCP)+len(affectedUDP) == 0 {
				group.access.Unlock()
				return
			}
			tcpAffected = affectedSelected(group.selectedOutboundTCP, N.NetworkTCP, affectedTCP, make(map[string]bool))
			udpAffected = affectedSelected(group.selectedOutboundUDP, N.NetworkUDP, affectedUDP, make(map[string]bool))
		}
		group.cleanupEpoch.advance(tcpAffected, udpAffected)
		group.probeGeneration++
		if group.probeEpochs == nil {
			group.probeEpochs = make(map[detourPath]uint64)
		}
		for member := range affectedHTTP {
			group.probeEpochs[detourPath{member, N.NetworkTCP}]++
		}
		for member := range affectedUDP {
			group.probeEpochs[detourPath{member, N.NetworkUDP}]++
		}
		if tcpAffected {
			group.tcpSwitchGeneration++
		}
		if udpAffected {
			group.udpSwitchGeneration++
		}
		for member := range affectedHTTP {
			group.history.DeleteURLTestHistory(member)
		}
		if group.udpHistory != nil {
			for member := range affectedUDP {
				group.udpHistory.DeleteURLTestHistory(member)
			}
		}
		invalidateDetourChecks(group.coordinator, &recoveryScope{tcp: affectedHTTP, udp: affectedUDP}, invalidated)
		group.notifyHistoryChangedLocked()
		group.access.Unlock()
		group.recoveryCheck.request(group.ctx, true, &recoveryScope{tcp: affectedTCP, udp: affectedUDP, sources: detourSources(tag, changed), members: members}, group.checkRecovery, group.hasUsableOutbound, cleanup...)
	}
}

// Histories belong to concrete exits or destination-dependent fallback paths.
// Memoize affected branches while following every dialable fallback candidate,
// including provider members.
func dependentExits(manager adapter.OutboundManager, outbound adapter.Outbound, tag, network string, changed, visited, affected map[string]bool) (matches bool) {
	if outbound == nil {
		return false
	}
	if _, group := outbound.(adapter.OutboundGroup); group && outbound.Tag() == tag {
		// A provider can replace the selected exit of a member group without
		// changing that group's identity. Membership is itself a dialing path.
		if changed[network] {
			exits := make(map[string]bool)
			memberExitTags(manager, outbound, network, make(map[string]bool), exits, false)
			if len(exits) == 0 {
				// Keep the event actionable while a group is empty or has lost
				// support for this network; a later readiness event replaces it.
				exits[outbound.Tag()] = true
			}
			maps.Copy(affected, exits)
		}
		return changed[network]
	}
	// This is membership traversal for a payload network. Carrier traversal in
	// dependsOnDetour/detourContains deliberately uses the leg's outer network.
	if !slices.Contains(outbound.Network(), network) {
		return false
	}
	if matches, loaded := visited[outbound.Tag()]; loaded {
		return matches
	}
	visited[outbound.Tag()] = false
	defer func() { visited[outbound.Tag()] = matches }()
	if group, ok := outbound.(adapter.OutboundGroup); ok {
		switch group := group.(type) {
		case *Selector, *URLTest, *SpeedTest:
			return dependentExits(manager, group.Selected(network), tag, network, changed, visited, affected)
		case *Fallback:
			for _, candidate := range group.candidatesForNetwork(network) {
				if dependentExits(manager, candidate.outbound, tag, network, changed, visited, affected) {
					matches = true
				}
			}
			if matches {
				affected[group.Tag()] = true
			}
			return matches
		}
		for _, member := range group.All() {
			if child, loaded := manager.Outbound(member); loaded {
				if dependentExits(manager, child, tag, network, changed, visited, affected) {
					matches = true
				}
			}
		}
	} else if dependsOnDetour(manager, outbound, tag, network, changed, make(map[detourPath]bool)) {
		affected[outbound.Tag()] = true
		matches = true
	}
	return matches
}

type detourPath struct {
	tag     string
	network string
}

func dependsOnDetour(manager adapter.OutboundManager, outbound adapter.Outbound, tag, network string, changed map[string]bool, visited map[detourPath]bool) bool {
	if outbound == nil || visited[detourPath{outbound.Tag(), network}] {
		return false
	}
	visited[detourPath{outbound.Tag(), network}] = true
	dependencies := outbound.Dependencies()
	if referrer, ok := outbound.(adapter.Referrer); ok {
		references, _ := referrer.References()
		dependencies = append(append([]string(nil), dependencies...), references...)
	}
	for _, dependency := range dependencies {
		var carriers []string
		if detour, ok := outbound.(adapter.DetourNetwork); ok {
			carriers = detour.DetourNetworks(dependency, network)
		}
		if carriers == nil {
			carriers = []string{N.NetworkTCP, N.NetworkUDP}
		}
		for _, carrier := range carriers {
			if dependency == tag && changed[carrier] {
				return true
			}
			if upstream, loaded := manager.Outbound(dependency); loaded && detourContains(manager, upstream, tag, carrier, changed, visited) {
				return true
			}
		}
	}
	return false
}

func detourContains(manager adapter.OutboundManager, outbound adapter.Outbound, tag, network string, changed map[string]bool, visited map[detourPath]bool) bool {
	if outbound == nil {
		return false
	}
	if outbound.Tag() == tag {
		return changed[network]
	}
	if group, ok := outbound.(adapter.OutboundGroup); ok {
		path := detourPath{outbound.Tag(), network}
		if visited[path] {
			return false
		}
		visited[path] = true
		if urlTest, ok := outbound.(*URLTest); ok && !urlTest.initialized.Load() {
			return false
		}
		if fallback, ok := outbound.(*Fallback); ok {
			// A failed destination can use a backup even while Selected still
			// advertises the preferred member. Match the actual dial candidates.
			for _, candidate := range fallback.candidatesForNetwork(network) {
				if detourContains(manager, candidate.outbound, tag, network, changed, visited) {
					return true
				}
			}
			return false
		}
		return detourContains(manager, group.Selected(network), tag, network, changed, visited)
	}
	return dependsOnDetour(manager, outbound, tag, network, changed, visited)
}

// A nil scope requests a full check (for explicit/dial-failure checks). Detour
// events retain concrete exits separately for each payload measurement.
type recoveryScope struct {
	tcp, udp map[string]bool
	// Retain the identity of a captured provisioning path until it is measured,
	// even if readiness makes its control dependency inactive in the meantime.
	members map[string]adapter.Outbound
	// Retain the event, not just its exits, across provider topology changes.
	sources map[detourPath]bool
	// Dial failures retry the current members of the failed payload network.
	dialNetworks map[string]bool
}

func (s *recoveryScope) clone() *recoveryScope {
	if s == nil {
		return nil
	}
	return &recoveryScope{tcp: maps.Clone(s.tcp), udp: maps.Clone(s.udp), members: maps.Clone(s.members), sources: maps.Clone(s.sources), dialNetworks: maps.Clone(s.dialNetworks)}
}

// recoveryCheck owns one coalesced worker per group. Superseding requests cancel
// the pause and the sweep, but keep unprocessed exits from earlier events.
type recoveryCheck struct {
	recheckAccess   sync.Mutex
	recheckPending  bool
	recheckFull     bool
	recheckRecovery bool
	rechecking      bool
	recheckCancel   context.CancelFunc
	recheckScope    *recoveryScope
}

func (r *recoveryCheck) request(ctx context.Context, supersede bool, scope *recoveryScope, check func(context.Context, *recoveryScope) bool, usable func(*recoveryScope) bool, valid ...func() bool) {
	r.recheckAccess.Lock()
	if ctx.Err() != nil || len(valid) > 0 && !valid[0]() {
		r.recheckAccess.Unlock()
		return
	}
	dialFailure := scope != nil && len(scope.dialNetworks) > 0
	full := scope == nil
	if dialFailure {
		// A new failed-network goal owes a broad first sweep. Repeated failures
		// join that goal without cancelling a valid probe or repeatedly broadening it.
		for network := range scope.dialNetworks {
			full = full || !r.recheckRecovery || r.recheckScope != nil && !r.recheckScope.dialNetworks[network]
		}
	}
	if !r.recheckRecovery {
		r.recheckScope = scope.clone()
	} else if scope == nil && supersede {
		r.recheckScope = nil
	} else if scope != nil && r.recheckScope != nil {
		maps.Copy(r.recheckScope.tcp, scope.tcp)
		maps.Copy(r.recheckScope.udp, scope.udp)
		if r.recheckScope.members == nil {
			r.recheckScope.members = make(map[string]adapter.Outbound)
		}
		maps.Copy(r.recheckScope.members, scope.members)
		if r.recheckScope.sources == nil {
			r.recheckScope.sources = make(map[detourPath]bool)
		}
		maps.Copy(r.recheckScope.sources, scope.sources)
		if r.recheckScope.dialNetworks == nil {
			r.recheckScope.dialNetworks = make(map[string]bool)
		}
		maps.Copy(r.recheckScope.dialNetworks, scope.dialNetworks)
	}
	// A broad one-off check must not broaden an event's readiness/retry goal.
	r.recheckFull = r.recheckFull || full
	r.recheckPending = true
	r.recheckRecovery = r.recheckRecovery || supersede || dialFailure
	if supersede && r.recheckCancel != nil {
		r.recheckCancel()
	}
	r.startLocked(ctx, check, usable)
	r.recheckAccess.Unlock()
}

// A provider callback supersedes an active sweep and resumes a goal parked
// while its provider had no affected members. Full one-off requests stay owed.
func (r *recoveryCheck) refresh(ctx context.Context, check func(context.Context, *recoveryScope) bool, usable func(*recoveryScope) bool, rebuild func(*recoveryScope) *recoveryScope) {
	r.recheckAccess.Lock()
	defer r.recheckAccess.Unlock()
	if !r.recheckRecovery || r.recheckScope == nil || len(r.recheckScope.sources)+len(r.recheckScope.dialNetworks) == 0 || ctx.Err() != nil {
		return
	}
	scope := rebuild(r.recheckScope)
	if scope == nil {
		return
	}
	r.recheckScope = scope
	r.recheckPending = true
	if r.recheckCancel != nil {
		r.recheckCancel()
	}
	r.startLocked(ctx, check, usable)
}

func (r *recoveryCheck) close() {
	r.recheckAccess.Lock()
	defer r.recheckAccess.Unlock()
	if r.recheckCancel != nil {
		r.recheckCancel()
	}
	r.recheckPending, r.recheckFull, r.recheckRecovery = false, false, false
	r.recheckScope = nil
}

func (r *recoveryCheck) startLocked(ctx context.Context, check func(context.Context, *recoveryScope) bool, usable func(*recoveryScope) bool) {
	if r.rechecking {
		return
	}
	r.rechecking = true
	go func() {
		delay := time.Second
		for {
			r.recheckAccess.Lock()
			if !r.recheckPending || ctx.Err() != nil {
				r.rechecking = false
				r.recheckScope = nil
				r.recheckFull = false
				r.recheckRecovery = false
				r.recheckAccess.Unlock()
				return
			}
			sweepCtx, cancel := context.WithCancel(ctx)
			r.recheckCancel = cancel
			r.recheckAccess.Unlock()
			timer := time.NewTimer(delay)
			select {
			case <-timer.C:
			case <-sweepCtx.Done():
				timer.Stop()
			}
			r.recheckAccess.Lock()
			run := sweepCtx.Err() == nil
			scope := r.recheckScope.clone()
			full := r.recheckFull
			if run {
				r.recheckPending = false
				r.recheckFull = false
			}
			r.recheckAccess.Unlock()
			worked := false
			if run {
				checkScope := scope
				if full {
					checkScope = nil
				}
				worked = check(sweepCtx, checkScope)
			}
			ready := usable(scope)
			r.recheckAccess.Lock()
			if sweepCtx.Err() == nil {
				if r.recheckRecovery && !r.recheckPending && !worked && scope != nil && len(scope.sources)+len(scope.dialNetworks) > 0 {
					// No current affected member: retain the event for repopulation,
					// without polling an empty scope or probing unrelated members.
					r.rechecking = false
					cancel()
					r.recheckCancel = nil
					r.recheckAccess.Unlock()
					return
				}
				if r.recheckRecovery && !ready {
					r.recheckPending = true
					delay = min(2*delay, 30*time.Second)
				} else if !r.recheckPending {
					// A request received during this sweep can add another goal.
					// Judge it on the next sweep before clearing recovery mode.
					r.recheckRecovery = false
					delay = time.Second
				}
			} else {
				// A superseding event still owes any cancelled broad request a sweep.
				r.recheckFull = r.recheckFull || full
				delay = time.Second
			}
			cancel()
			r.recheckCancel = nil
			r.recheckAccess.Unlock()
		}
	}()
}

func (g *URLTestGroup) requestCheck(supersede bool, scopes ...*recoveryScope) {
	var scope *recoveryScope
	if len(scopes) > 0 {
		scope = scopes[0]
	}
	g.recoveryCheck.request(g.ctx, supersede, scope, g.checkRecovery, g.hasUsableOutbound)
}

func (g *URLTestGroup) checkRecovery(ctx context.Context, scope *recoveryScope) bool {
	scope = g.resolveRecoveryScope(scope)
	if scope == nil {
		g.checkOutbounds(ctx, true, true)
		return true
	}
	// Without an explicit UDP probe, both payload networks use HTTP history.
	tcp := scope.tcp
	if g.udpProbe == nil && len(scope.udp) > 0 {
		tcp = make(map[string]bool, len(scope.tcp)+len(scope.udp))
		maps.Copy(tcp, scope.tcp)
		maps.Copy(tcp, scope.udp)
	}
	var udp sync.WaitGroup
	if g.udpProbe != nil && len(scope.udp) > 0 {
		udp.Go(func() { g.checkUDPOutboundsScoped(ctx, true, true, scope.udp) })
	}
	if len(tcp) > 0 {
		g.checkHTTPOutboundsScoped(ctx, true, true, tcp)
	}
	udp.Wait()
	return len(scope.tcp)+len(scope.udp) > 0
}

func (g *URLTestGroup) hasUsableOutbound(scope *recoveryScope) bool {
	scope = g.resolveRecoveryScope(scope)
	if scope != nil && len(scope.sources)+len(scope.dialNetworks) > 0 && len(scope.tcp)+len(scope.udp) == 0 {
		return false
	}
	g.access.RLock()
	defer g.access.RUnlock()
	for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
		if scope != nil && (network == N.NetworkTCP && len(scope.tcp) == 0 || network == N.NetworkUDP && len(scope.udp) == 0) {
			continue
		}
		outbound, tested, _ := g.selectOutbound(network, true, nil)
		if outbound != nil && !tested {
			return false
		}
	}
	return true
}

func (g *URLTestGroup) notifyDetourChanged(tcp, udp bool) detourCleanup {
	var networks []string
	if tcp {
		networks = append(networks, N.NetworkTCP)
	}
	if udp {
		networks = append(networks, N.NetworkUDP)
	}
	if len(networks) == 0 {
		return nil
	}
	g.access.RLock()
	started := g.started
	g.access.RUnlock()
	if started && g.ctx.Err() == nil {
		return notifyDetourChanged(g.outbound, g.tag, networks...)
	}
	return nil
}

// A fallback's shared health measures HTTP over TCP, regardless of the
// candidate's advertised payload networks. A UDP-only path event must not
// poison that measurement. The original event already traverses the fallback's
// UDP candidates when notifying downstream groups.
func (s *Fallback) prepareDetourChange(tag string, changed map[string]bool, cleanup ...func() bool) func(map[*urltest.Coordinator]*recoveryScope) {
	s.access.RLock()
	candidates := append([]fallbackCandidate(nil), s.candidates...)
	s.access.RUnlock()
	scope := &recoveryScope{tcp: make(map[string]bool), udp: make(map[string]bool), sources: detourSources(tag, changed)}
	exits := make(map[string]bool)
	for _, candidate := range candidates {
		affected := make(map[string]bool)
		dependentHTTPExits(s.outbound, candidate.outbound, tag, changed, affected)
		if len(affected) > 0 {
			scope.tcp[candidate.tag] = true
			maps.Copy(exits, affected)
			exits[urltest.ProbeOutbound(candidate.outbound).Tag()] = true
		}
	}
	if len(scope.tcp) == 0 {
		return nil
	}
	return func(invalidated map[*urltest.Coordinator]*recoveryScope) {
		s.access.Lock()
		if len(cleanup) > 0 {
			if !cleanup[0]() || s.cleanupEpoch.closed.Load() || s.ctx.Err() != nil {
				s.access.Unlock()
				return
			}
			for _, candidate := range candidates {
				if scope.tcp[candidate.tag] && !s.health[candidate.tag].alive && !s.history.ProbeActive(urltest.ProbeOutbound(candidate.outbound).Tag()) {
					delete(scope.tcp, candidate.tag)
				}
			}
			if len(scope.tcp) == 0 {
				s.access.Unlock()
				return
			}
		}
		oldSelected := s.selected
		previousPaths := s.snapshotPathsLocked()
		for tag := range scope.tcp {
			state := s.health[tag]
			state.generation++
			state.checked, state.alive = true, false
			// Retire the old path without treating it as a confirmed failed
			// health check. A manual pin survives until a current probe fails.
			state.invalidated = true
			s.health[tag] = state
		}
		// Invalidating health can change the dialable paths before any probe
		// finishes. Publish that transition just like a health-check result.
		s.selected = s.selectAvailableLocked()
		newSelected := s.selected
		networks, switched := previousPaths.changes(s.snapshotPathsLocked())
		stamp := s.cleanupEpoch.advance(slices.Contains(networks, N.NetworkTCP), slices.Contains(networks, N.NetworkUDP))
		s.advanceSwitchesLocked(switched)
		invalidateDetourChecks(s.coordinator, &recoveryScope{tcp: exits}, invalidated)
		s.access.Unlock()
		s.recoveryCheck.request(s.ctx, true, scope, s.checkRecovery, s.hasUsableOutbound, cleanup...)
		s.interruptSelectionWithCleanup(oldSelected, newSelected, true, stamp, networks, switched)
	}
}

func detourSources(tag string, changed map[string]bool) map[detourPath]bool {
	sources := make(map[detourPath]bool, len(changed))
	for network := range changed {
		sources[detourPath{tag, network}] = true
	}
	return sources
}

func dependentHTTPExits(manager adapter.OutboundManager, member adapter.Outbound, tag string, changed, affected map[string]bool) {
	// Selectors forward HTTP's TCP dial even when the selected member advertises
	// only UDP payloads. Other groups still choose TCP-capable dial candidates.
	visited := make(map[string]bool)
	for member != nil {
		selector, ok := member.(*Selector)
		if !ok || selector.Tag() == tag {
			break
		}
		if visited[selector.Tag()] {
			return
		}
		visited[selector.Tag()] = true
		member = selector.Selected(N.NetworkTCP)
	}
	if member == nil {
		return
	}
	if _, group := member.(adapter.OutboundGroup); group {
		dependentExits(manager, member, tag, N.NetworkTCP, changed, make(map[string]bool), affected)
	} else if dependsOnDetour(manager, member, tag, N.NetworkTCP, changed, make(map[detourPath]bool)) {
		affected[member.Tag()] = true
	}
}

// Only a membership change on an event's actual carrier supersedes its sweep.
// In particular, replacing an unrelated UDP member must leave shared TCP probes
// in flight. Removed members are included so an empty goal can park promptly.
func changedRecoveryMembers(previous, current []adapter.Outbound) []adapter.Outbound {
	before := make(map[string]adapter.Outbound, len(previous))
	for _, member := range previous {
		before[member.Tag()] = member
	}
	var changed []adapter.Outbound
	for _, member := range current {
		old := before[member.Tag()]
		if old == nil || !reflect.ValueOf(member).Comparable() || old != member {
			changed = append(changed, member)
			if old != nil {
				changed = append(changed, old)
			}
		}
		delete(before, member.Tag())
	}
	for _, member := range before {
		changed = append(changed, member)
	}
	return changed
}

func (scope *recoveryScope) matches(manager adapter.OutboundManager, members []adapter.Outbound, httpOnly bool) bool {
	for network := range scope.dialNetworks {
		for _, member := range members {
			if slices.Contains(member.Network(), network) {
				return true
			}
		}
	}
	for source := range scope.sources {
		for _, member := range members {
			affected := make(map[string]bool)
			changed := map[string]bool{source.network: true}
			if httpOnly {
				dependentHTTPExits(manager, member, source.tag, changed, affected)
			} else {
				for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
					dependentExits(manager, member, source.tag, network, changed, make(map[string]bool), affected)
				}
			}
			if len(affected) > 0 {
				return true
			}
		}
	}
	return false
}

func (g *URLTestGroup) resolveRecoveryScope(scope *recoveryScope) *recoveryScope {
	if scope == nil || len(scope.sources)+len(scope.dialNetworks) == 0 {
		return scope
	}
	return g.resolveRecoveryMembers(scope, g.snapshotOutbounds())
}

func (g *URLTestGroup) resolveRecoveryMembers(scope *recoveryScope, members []adapter.Outbound) *recoveryScope {
	if scope == nil || len(scope.sources)+len(scope.dialNetworks) == 0 {
		return scope
	}
	current := &recoveryScope{tcp: make(map[string]bool), udp: make(map[string]bool), members: scope.members, sources: scope.sources, dialNetworks: scope.dialNetworks}
	for network := range scope.dialNetworks {
		affected := current.tcp
		if network == N.NetworkUDP {
			affected = current.udp
		}
		visited := make(map[string]bool)
		for _, member := range members {
			memberExitTags(g.outbound, member, network, visited, affected, false)
		}
	}
	// Invalidating a fallback's health can temporarily hide an affected backup
	// behind an earlier unhealthy member. Keep that captured exit while it still
	// belongs to an active membership branch, without adding untested backups.
	reachableTCP, reachableUDP := make(map[string]bool), make(map[string]bool)
	for network, reachable := range map[string]map[string]bool{N.NetworkTCP: reachableTCP, N.NetworkUDP: reachableUDP} {
		visited := make(map[string]bool)
		for _, member := range members {
			memberExitTags(g.outbound, member, network, visited, reachable, true)
		}
	}
	for source := range scope.sources {
		changed := map[string]bool{source.network: true}
		for network, affected := range map[string]map[string]bool{N.NetworkTCP: current.tcp, N.NetworkUDP: current.udp} {
			visited := make(map[string]bool)
			for _, member := range members {
				dependentExits(g.outbound, member, source.tag, network, changed, visited, affected)
			}
			pending, reachable := scope.tcp, reachableTCP
			if network == N.NetworkUDP {
				pending, reachable = scope.udp, reachableUDP
			}
			for tag := range pending {
				if reachable[tag] && !affected[tag] {
					if member, loaded := g.outbound.Outbound(tag); loaded {
						captured := reflect.ValueOf(member).Comparable() && scope.members[tag] == member
						if dependsOnDetour(g.outbound, member, source.tag, network, changed, make(map[detourPath]bool)) || captured && inactiveDetourDependency(member, source.tag, network) {
							affected[tag] = true
						}
					}
				}
			}
		}
	}
	return current
}

func inactiveDetourDependency(member adapter.Outbound, tag, network string) bool {
	carrier, loaded := member.(adapter.DetourNetwork)
	if !loaded {
		return false
	}
	networks := carrier.DetourNetworks(tag, network)
	if networks == nil || len(networks) != 0 {
		return false
	}
	if slices.Contains(member.Dependencies(), tag) {
		return true
	}
	referrer, loaded := member.(adapter.Referrer)
	if !loaded {
		return false
	}
	references, _ := referrer.References()
	return slices.Contains(references, tag)
}

func memberExitTags(manager adapter.OutboundManager, member adapter.Outbound, network string, visited, tags map[string]bool, allFallbacks bool) {
	if member == nil || !slices.Contains(member.Network(), network) || visited[member.Tag()] {
		return
	}
	visited[member.Tag()] = true
	if group, ok := member.(adapter.OutboundGroup); ok {
		if fallback, ok := member.(*Fallback); ok {
			if allFallbacks {
				members := group.All()
				if len(members) > 0 {
					tags[member.Tag()] = true
				}
				for _, tag := range members {
					if child, loaded := manager.Outbound(tag); loaded {
						memberExitTags(manager, child, network, visited, tags, true)
					}
				}
			} else {
				candidates := fallback.candidatesForNetwork(network)
				if len(candidates) > 0 {
					tags[member.Tag()] = true
				}
				for _, candidate := range candidates {
					memberExitTags(manager, candidate.outbound, network, visited, tags, false)
				}
			}
		} else {
			memberExitTags(manager, group.Selected(network), network, visited, tags, allFallbacks)
		}
		return
	}
	tags[member.Tag()] = true
}

func (s *Fallback) resolveRecoveryMembers(scope *recoveryScope, candidates []fallbackCandidate) *recoveryScope {
	if scope == nil || len(scope.sources) == 0 {
		return scope
	}
	current := &recoveryScope{tcp: make(map[string]bool), sources: scope.sources}
	for source := range scope.sources {
		for _, candidate := range candidates {
			affected := make(map[string]bool)
			dependentHTTPExits(s.outbound, candidate.outbound, source.tag, map[string]bool{source.network: true}, affected)
			if len(affected) > 0 {
				current.tcp[candidate.tag] = true
			}
		}
	}
	return current
}

func (s *Fallback) checkRecovery(ctx context.Context, scope *recoveryScope) bool {
	s.access.RLock()
	var candidates []fallbackCandidate
	for _, candidate := range s.candidates {
		state := s.health[candidate.tag]
		if scope == nil || scope.tcp[candidate.tag] && (!state.checked || !state.alive) {
			candidates = append(candidates, candidate)
		}
	}
	s.access.RUnlock()
	s.checkCandidatesWithCleanup(ctx, candidates, 0, true)
	return scope == nil || len(scope.tcp) > 0
}

func (s *Fallback) hasUsableOutbound(scope *recoveryScope) bool {
	s.access.RLock()
	defer s.access.RUnlock()
	if scope != nil {
		for tag := range scope.tcp {
			if state := s.health[tag]; !state.checked || !state.alive {
				return false
			}
		}
		return len(scope.tcp) > 0 || len(scope.sources) == 0
	}
	for _, state := range s.health {
		if state.checked && state.alive {
			return true
		}
	}
	return false
}

// Invalidate a shared question once per event and measurement network. Other
// groups can still join measurements whose actual carrier did not change.
func invalidateDetourChecks(coordinator *urltest.Coordinator, scope *recoveryScope, invalidated map[*urltest.Coordinator]*recoveryScope) {
	seen := invalidated[coordinator]
	if seen == nil {
		seen = &recoveryScope{tcp: make(map[string]bool), udp: make(map[string]bool)}
		invalidated[coordinator] = seen
	}
	fresh := &recoveryScope{tcp: make(map[string]bool), udp: make(map[string]bool)}
	for tag := range scope.tcp {
		if !seen.tcp[tag] {
			fresh.tcp[tag], seen.tcp[tag] = true, true
		}
	}
	for tag := range scope.udp {
		if !seen.udp[tag] {
			fresh.udp[tag], seen.udp[tag] = true, true
		}
	}
	if len(fresh.tcp)+len(fresh.udp) > 0 {
		coordinator.InvalidateNetworks(fresh.tcp, fresh.udp)
	}
}

func affectedSelected(outbound adapter.Outbound, network string, affected, visited map[string]bool) bool {
	if outbound == nil || visited[outbound.Tag()] {
		return false
	}
	visited[outbound.Tag()] = true
	if affected[outbound.Tag()] {
		return true
	}
	if fallback, ok := outbound.(*Fallback); ok {
		for _, candidate := range fallback.candidatesForNetwork(network) {
			if affectedSelected(candidate.outbound, network, affected, visited) {
				return true
			}
		}
		return false
	}
	if group, ok := outbound.(adapter.OutboundGroup); ok {
		return affectedSelected(group.Selected(network), network, affected, visited)
	}
	return affected[outbound.Tag()]
}
