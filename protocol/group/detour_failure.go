package group

import (
	"reflect"
	"time"

	"github.com/sagernet/sing-box/adapter"
	N "github.com/sagernet/sing/common/network"
)

func (s *URLTest) DetourFailureHandler(member adapter.Outbound, network string) func(error) {
	if !s.initialized.Load() || !reflect.ValueOf(member).Comparable() {
		return nil
	}
	g := s.group
	g.access.RLock()
	var found bool
	for _, candidate := range g.outbounds {
		if realOutbound(candidate, network) == member {
			found = true
			break
		}
	}
	if !found {
		g.access.RUnlock()
		return nil
	}
	tag := member.Tag()
	history := g.history
	probeNetwork := N.NetworkTCP
	if network == N.NetworkUDP && g.udpHistory != nil {
		history = g.udpHistory
		probeNetwork = N.NetworkUDP
	}
	local := history.LoadURLTestHistory(tag)
	shared := g.sharedHistory.LoadURLTestHistory(tag)
	epoch := g.probeEpochs[detourPath{tag, probeNetwork}]
	g.access.RUnlock()
	return func(err error) {
		err = dialFailureForMember(member, err)
		if !countableDialFailure(member, err) || g.ctx.Err() != nil {
			return
		}
		g.access.Lock()
		current, loaded := g.outbound.Outbound(tag)
		if epoch != g.probeEpochs[detourPath{tag, probeNetwork}] ||
			!loaded || reflect.ValueOf(member).Comparable() && current != member {
			g.access.Unlock()
			return
		}
		at := time.Now()
		if !history.DeleteURLTestHistoryIfCurrentAt(tag, local, at) {
			g.access.Unlock()
			return
		}
		if probeNetwork == N.NetworkTCP {
			g.sharedHistory.DeleteURLTestHistoryIfCurrentAt(tag, shared, at)
		}
		if g.probeEpochs == nil {
			g.probeEpochs = make(map[detourPath]uint64)
		}
		g.probeEpochs[detourPath{tag, probeNetwork}]++
		// A dependent's failed handshake is a failed observation of this path,
		// even when the member's own test URL is reachable.
		g.coordinator.InvalidateNetworks(map[string]bool{tag: probeNetwork == N.NetworkTCP}, map[string]bool{tag: probeNetwork == N.NetworkUDP})
		g.access.Unlock()
		g.updateSelectionWithInterrupt(probeNetwork == N.NetworkTCP, network == N.NetworkUDP || g.udpProbe == nil, nil, true)
	}
}

func (s *Selector) DetourFailureHandler(member adapter.Outbound, network string) func(error) {
	if !s.initialized.Load() || s.history == nil || !reflect.ValueOf(member).Comparable() {
		return nil
	}
	s.access.RLock()
	var found bool
	for _, candidate := range s.outbounds {
		if realOutbound(candidate, network) == member {
			found = true
			break
		}
	}
	s.access.RUnlock()
	if !found {
		return nil
	}
	tag := member.Tag()
	history := s.history.LoadURLTestHistory(tag)
	return func(err error) {
		err = dialFailureForMember(member, err)
		if countableDialFailure(member, err) {
			s.access.RLock()
			defer s.access.RUnlock()
			for _, candidate := range s.outbounds {
				if realOutbound(candidate, network) == member {
					s.history.DeleteURLTestHistoryIfCurrentAt(tag, history, time.Now())
					return
				}
			}
		}
	}
}

func (s *SpeedTest) DetourFailureHandler(member adapter.Outbound, network string) func(error) {
	if !s.started.Load() || !reflect.ValueOf(member).Comparable() {
		return nil
	}
	s.access.Lock()
	observed := make(map[string]speedTestSample)
	for _, candidate := range s.snapshotMembers() {
		if realOutbound(candidate, network) == member {
			if sample, exists := s.results[candidate.Tag()]; exists && sample.outbound == candidate {
				observed[candidate.Tag()] = sample
			}
		}
	}
	selector := s.selector
	if network == N.NetworkUDP {
		selector = s.udp
	}
	stamp := selector.cleanupEpoch.snapshot()
	generation := s.generation
	s.access.Unlock()
	if len(observed) == 0 {
		return nil
	}
	return func(err error) {
		if !countableDialFailure(member, err) || s.ctx.Err() != nil {
			return
		}
		s.access.Lock()
		if s.closed || generation != s.generation || !stamp.current(network) {
			s.access.Unlock()
			return
		}
		s.selector.access.RLock()
		invalidated := false
		for tag, observation := range observed {
			current, exists := s.results[tag]
			candidate := s.selector.outbounds[tag]
			if !exists || current.outbound != observation.outbound || current.Time != observation.Time ||
				candidate != current.outbound || realOutbound(candidate, network) != member {
				continue
			}
			if network == N.NetworkUDP {
				current.UDP = false
			} else {
				current.Error = err.Error()
				current.samples = nil
			}
			s.results[tag] = current
			invalidated = true
		}
		s.selector.access.RUnlock()
		if invalidated {
			s.generation++
		}
		s.access.Unlock()
		if invalidated {
			// As with URLTest, retain the failed observation until the next round;
			// its own test URL may work while a dependent handshake cannot.
			s.choose(true)
		}
	}
}

func (s *Fallback) DetourFailureHandler(member adapter.Outbound, network string) func(error) {
	if !s.initialized.Load() || !reflect.ValueOf(member).Comparable() {
		return nil
	}
	tag := member.Tag()
	s.access.RLock()
	results := make([]fallbackCheckResult, 0)
	for _, candidate := range s.candidates {
		exit := realOutbound(candidate.outbound, network)
		if exit != member {
			continue
		}
		state := s.health[candidate.tag]
		results = append(results, fallbackCheckResult{
			candidate: candidate, generation: state.generation, tag: tag, exit: exit, at: time.Now(),
		})
	}
	s.access.RUnlock()
	if len(results) == 0 {
		return nil
	}
	return func(err error) {
		for i := range results {
			memberErr := dialFailureForMember(results[i].exit, err)
			if !countableDialFailure(results[i].exit, memberErr) {
				return
			}
			results[i].err = memberErr
		}
		s.applyCheckResults(s.ctx, results, make(map[string]uint16), true)
	}
}
