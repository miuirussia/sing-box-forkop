package desync

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/net/publicsuffix"
)

const maxAdaptiveSnapshotSize = 16 << 20

// Store is optional; without cache.db Adaptive continues learning in memory.
type Store interface {
	LoadDesync(string) ([]byte, error)
	StoreDesync(string, []byte) error
	ClearDesync(string) error
}
type Score struct {
	Protocols           *UDPProtocolScores `json:"protocols,omitempty"`
	Diagnostics         *Diagnostics       `json:"diagnostics,omitempty"`
	Success             uint64             `json:"success"`
	Failure             uint64             `json:"failure"`
	LatencyMS           float64            `json:"latency_ms"`
	LastReason          string             `json:"last_reason"`
	Handshakes          uint64             `json:"handshakes,omitempty"`
	Verified            uint64             `json:"verified,omitempty"`
	Suspected           uint64             `json:"suspected,omitempty"`
	ConsecutiveFailures int                `json:"consecutive_failures,omitempty"`
	BannedUntil         time.Time          `json:"banned_until,omitempty"`
	LastFailure         time.Time          `json:"last_failure,omitempty"`
	LastSuccess         time.Time          `json:"last_success,omitempty"`
	QUICLastFailure     time.Time          `json:"quic_last_failure,omitempty"`
	QUICLastSuccess     time.Time          `json:"quic_last_success,omitempty"`
}
type Entry struct {
	Updated     time.Time        `json:"updated"`
	Strategies  map[string]Score `json:"strategies"`
	Hosts       []string         `json:"hosts,omitempty"`
	Pinned      string           `json:"pinned,omitempty"`
	RelearnNext int              `json:"relearn_next,omitempty"`
	Fallback    bool             `json:"fallback,omitempty"`
}
type Snapshot struct {
	EntryCount          int                               `json:"entry_count"`
	EntriesTruncated    bool                              `json:"entries_truncated"`
	CandidatesTruncated bool                              `json:"candidates_truncated,omitempty"`
	Candidates          map[string]option.DesyncCandidate `json:"candidates,omitempty"`
	UDP                 *Snapshot                         `json:"udp,omitempty"`
	RouteGeneration     uint64                            `json:"route_generation,omitempty"`
	PersistenceError    string                            `json:"persistence_error,omitempty"`
	LastSwitch          string                            `json:"last_switch,omitempty"`
	Version             int                               `json:"version"`
	Partition           string                            `json:"partition"`
	Entries             map[string]*Entry                 `json:"entries"`
	Active              int                               `json:"active"`
	Current             string                            `json:"current,omitempty"`
	Reason              string                            `json:"reason,omitempty"`
}
type Adaptive struct {
	routeGeneration              uint64
	persistenceError, lastSwitch string
	persistMu                    sync.Mutex
	mu                           sync.Mutex
	options                      option.DesyncOptions
	catalog                      []option.DesyncOptions
	catalogIDs                   []string
	partition                    string
	legacyPartition              string
	entries                      map[string]*Entry
	active                       map[string]int
	total                        int
	current, reason              string
	store                        Store
	timer                        *time.Timer
	closed                       bool
	relearning                   map[string]relearnState
	relearnActive                int
	relearnWG                    sync.WaitGroup
	relearnContext               context.Context
	relearnDone                  context.CancelFunc
	onFailure                    func([]string)
}

func NewAdaptive(tag string, o option.DesyncOptions) *Adaptive {
	data, _ := json.Marshal(o)
	sum := sha256.Sum256(append([]byte(tag+"\x00"), data...))
	a := &Adaptive{
		options: cloneDesyncOptions(o), partition: hex.EncodeToString(sum[:16]),
		entries: map[string]*Entry{}, active: map[string]int{}, relearning: map[string]relearnState{},
	}
	// Only the new default verification field changed HEAD's normalized JSON.
	// Explicit new policies/programs are separate partitions, never legacy owners.
	if o.Socket == nil && o.Adaptive != nil && o.Adaptive.VerifyBytes == 32768 && len(o.Adaptive.Programs) == 0 && o.Adaptive.UDP == nil && !o.Adaptive.QUICFallback && o.Adaptive.Relearn == nil {
		legacy := o
		adaptive := *o.Adaptive
		adaptive.VerifyBytes = 0
		legacy.Adaptive = &adaptive
		data, _ := json.Marshal(legacy)
		sum := sha256.Sum256(append([]byte(tag+"\x00"), data...))
		a.legacyPartition = hex.EncodeToString(sum[:16])
	}
	a.setCatalog(adaptiveCatalog(o))
	return a
}

// setCatalog initializes the owned catalogue and its identities together.
// The catalogue is immutable once connections or persistence start using it.
func (a *Adaptive) setCatalog(catalog []option.DesyncOptions) {
	a.catalog = catalog
	a.catalogIDs = make([]string, len(catalog))
	for i, candidate := range catalog {
		a.catalogIDs[i] = strategyID(candidate)
	}
}

func (a *Adaptive) Load() error {
	if a.store == nil {
		return nil
	}
	data, err := a.store.LoadDesync(a.partition)
	if err != nil {
		return err
	}
	sourcePartition := a.partition
	legacy := false
	if len(data) == 0 && a.legacyPartition != "" {
		sourcePartition, legacy = a.legacyPartition, true
		data, err = a.store.LoadDesync(sourcePartition)
		if err != nil {
			return err
		}
	}
	if len(data) == 0 {
		return nil
	}
	if len(data) > maxAdaptiveSnapshotSize {
		return fmt.Errorf("desync cache snapshot exceeds 16 MiB")
	}
	var s Snapshot
	if json.Unmarshal(data, &s) != nil || s.Version != 1 || s.Partition != sourcePartition {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.routeGeneration += s.RouteGeneration
	now := time.Now()
	known := make(map[string]bool, len(a.catalog))
	for _, id := range a.catalogIDs {
		known[id] = true
	}
	for key, e := range s.Entries {
		if e == nil || e.Strategies == nil || len(e.Strategies) > maxAdaptiveStrategies || e.Updated.After(now) || now.Sub(e.Updated) > time.Duration(a.options.Adaptive.TTL) {
			continue
		}
		// Version 1 snapshots may contain mode-only keys. They cannot be
		// attributed to a full configuration, so retain only exact known IDs.
		if e.Pinned != "" && !known[e.Pinned] {
			e.Pinned = ""
		}
		for id := range e.Strategies {
			if !known[id] {
				delete(e.Strategies, id)
			} else if legacy {
				// HEAD called the first server bytes a success. Preserve that
				// observation as a handshake, never verified transfer evidence.
				score := e.Strategies[id]
				e.Strategies[id] = Score{Handshakes: score.Success, Failure: score.Failure, LatencyMS: score.LatencyMS, LastReason: score.LastReason}
			}
		}
		if e.RelearnNext < 0 || e.RelearnNext >= len(a.catalog) {
			e.RelearnNext = 0
		}
		if len(e.Strategies) == 0 && e.RelearnNext == 0 && !e.Fallback {
			continue
		}
		a.entries[key] = e
		if len(a.entries) >= a.options.Adaptive.MaxEntries {
			break
		}
	}
	a.pruneLocked(now)
	if legacy {
		a.scheduleFlushLocked()
	}
	return nil
}
func (a *Adaptive) Stats() Snapshot {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pruneLocked(time.Now())
	snapshot := a.snapshotLocked()
	snapshot.Candidates = a.candidates()
	snapshot.EntryCount = len(snapshot.Entries)
	return snapshot
}
func (a *Adaptive) snapshotLocked() Snapshot {
	s := a.snapshotMetadataLocked()
	for k, e := range a.entries {
		copyEntry := &Entry{
			Updated: e.Updated, Strategies: make(map[string]Score, len(e.Strategies)),
			Hosts: append([]string(nil), e.Hosts...), Pinned: e.Pinned,
			RelearnNext: e.RelearnNext, Fallback: e.Fallback,
		}
		for name, score := range e.Strategies {
			copyEntry.Strategies[name] = cloneScore(score)
		}
		s.Entries[k] = copyEntry
	}
	return s
}

func (a *Adaptive) snapshotMetadataLocked() Snapshot {
	return Snapshot{RouteGeneration: a.routeGeneration, Version: 1, Partition: a.partition, Entries: make(map[string]*Entry, len(a.entries)), Active: a.total, Current: a.current, Reason: a.reason, PersistenceError: a.persistenceError, LastSwitch: a.lastSwitch}
}

// marshalAdaptiveSnapshot consumes an owned snapshot outside the live-state
// lock. Keep complete entries newest-first within the existing byte limit,
// skipping large entries so smaller ones can progress.
func marshalAdaptiveSnapshot(s Snapshot) ([]byte, error) {
	entries := s.Entries
	s.Entries = map[string]*Entry{}
	base, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	remaining := maxAdaptiveSnapshotSize - len(base)
	if remaining < 0 {
		return nil, fmt.Errorf("desync snapshot metadata exceeds 16 MiB")
	}
	s.Entries = entries
	keys := make([]string, 0, len(entries))
	for key := range entries {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		left, right := entries[keys[i]].Updated, entries[keys[j]].Updated
		if left.Equal(right) {
			return keys[i] < keys[j]
		}
		return left.After(right)
	})
	kept := 0
	for _, key := range keys {
		encodedKey, _ := json.Marshal(key)
		encodedEntry, err := json.Marshal(entries[key])
		if err != nil {
			return nil, err
		}
		cost := len(encodedKey) + len(encodedEntry) + 1 // colon
		if kept > 0 {
			cost++ // comma
		}
		if cost > remaining {
			delete(entries, key)
			continue
		}
		kept++
		remaining -= cost
	}
	return json.Marshal(s)
}

func (a *Adaptive) Flush() error {
	a.persistMu.Lock()
	defer a.persistMu.Unlock()
	a.mu.Lock()
	if a.timer != nil {
		a.timer.Stop()
		a.timer = nil
	}
	if a.store == nil {
		a.mu.Unlock()
		return nil
	}
	s := a.snapshotLocked()
	a.mu.Unlock()
	data, err := marshalAdaptiveSnapshot(s)
	if err != nil {
		return err
	}
	err = a.store.StoreDesync(a.partition, data)
	a.mu.Lock()
	if err != nil {
		a.persistenceError = err.Error()
	} else {
		a.persistenceError = ""
	}
	a.mu.Unlock()
	return err
}
func (a *Adaptive) Close() error {
	a.mu.Lock()
	a.closed = true
	cancel := a.relearnDone
	a.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	a.relearnWG.Wait()
	return a.Flush()
}
func (a *Adaptive) Clear() error {
	a.persistMu.Lock()
	defer a.persistMu.Unlock()
	a.mu.Lock()
	a.entries = map[string]*Entry{}
	a.current = ""
	a.reason = "cleared"
	a.lastSwitch = ""
	a.persistenceError = ""
	if a.timer != nil {
		a.timer.Stop()
		a.timer = nil
	}
	// Retain an empty current snapshot when legacy lookup is possible. Removing
	// this key would resurrect the untouched HEAD partition on the next startup.
	cleared := a.snapshotMetadataLocked()
	a.mu.Unlock()
	if a.store != nil {
		if a.legacyPartition != "" {
			data, err := json.Marshal(cleared)
			if err != nil {
				return err
			}
			return a.store.StoreDesync(a.partition, data)
		}
		return a.store.ClearDesync(a.partition)
	}
	return nil
}
func (a *Adaptive) pruneLocked(now time.Time) {
	for k, e := range a.entries {
		if now.Sub(e.Updated) > time.Duration(a.options.Adaptive.TTL) {
			delete(a.entries, k)
		}
	}
	for len(a.entries) > a.options.Adaptive.MaxEntries {
		var oldest string
		var date time.Time
		for k, e := range a.entries {
			if oldest == "" || e.Updated.Before(date) {
				oldest, date = k, e.Updated
			}
		}
		delete(a.entries, oldest)
	}
}
func (a *Adaptive) acquire(key string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	limit := a.options.Adaptive.MaxConcurrent
	if a.closed || a.total >= limit*16 || a.active[key] >= limit {
		return false
	}
	a.total++
	a.active[key]++
	return true
}
func (a *Adaptive) release(key string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.active[key] > 0 {
		a.active[key]--
		a.total--
		if a.active[key] == 0 {
			delete(a.active, key)
		}
	}
}
func destinationKeys(d M.Socksaddr, generation uint64) []string {
	suffix := fmt.Sprintf("|route:%d", generation)
	keys := []string{"host:" + strings.ToLower(d.String()) + suffix}
	if d.IsDomain() {
		host := strings.TrimSuffix(strings.ToLower(d.Fqdn), ".")
		if parent, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil && parent != host {
			keys = append(keys, "parent:"+parent+fmt.Sprintf(":%d", d.Port)+suffix)
		}
	} else if d.Addr.IsValid() {
		bits := 24
		if d.Addr.Is6() {
			bits = 56
		}
		keys = append(keys, "subnet:"+netip.PrefixFrom(d.Addr, bits).Masked().String()+fmt.Sprintf(":%d", d.Port)+suffix)
	}
	return append(keys, "global"+suffix)
}
func (a *Adaptive) ranked(keys []string, limit int) []option.DesyncOptions {
	return a.rankedProtocol(keys, limit, "")
}

func (a *Adaptive) rankedProtocol(keys []string, limit int, protocol string) []option.DesyncOptions {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pruneLocked(time.Now())
	if entry := a.entries[keys[0]]; entry != nil && entry.Pinned != "" {
		for i, id := range a.catalogIDs {
			if id == entry.Pinned {
				return []option.DesyncOptions{cloneDesyncOptions(a.catalog[i])}
			}
		}
	}
	// Fresh exact-host transfer evidence supersedes historical win counts.
	// A subsequent failure or ban removes that preference; pins remain above it.
	latestVerified := ""
	var latestSuccess time.Time
	if entry := a.entries[keys[0]]; entry != nil {
		for id, score := range entry.Strategies {
			score = score.forProtocol(protocol)
			if score.LastSuccess.After(latestSuccess) && score.LastSuccess.After(score.LastFailure) && !score.BannedUntil.After(time.Now()) {
				latestVerified, latestSuccess = id, score.LastSuccess
			}
		}
	}
	weight := func(id string) float64 {
		if entry := a.entries[keys[0]]; entry != nil && entry.Strategies[id].forProtocol(protocol).BannedUntil.After(time.Now()) {
			return -1
		}
		if id == latestVerified {
			return 2
		}
		for i, key := range keys {
			e := a.entries[key]
			if e == nil {
				continue
			}
			s, ok := e.Strategies[id]
			if !ok {
				continue
			}
			s = s.forProtocol(protocol)
			if i > 0 && !strings.HasPrefix(key, "global") && (len(e.Hosts) < 3 || s.Success < 8) {
				continue
			}
			n := s.Success + s.Failure
			return (float64(s.Success)+1)/(float64(n)+2) - float64(i)*0.03 - s.LatencyMS/1e7
		}
		return .5
	}
	type weightedStrategy struct {
		index  int
		weight float64
	}
	weighted := make([]weightedStrategy, len(a.catalog))
	for i, id := range a.catalogIDs {
		weighted[i] = weightedStrategy{index: i, weight: weight(id)}
	}
	sort.SliceStable(weighted, func(i, j int) bool { return weighted[i].weight > weighted[j].weight })
	candidates := make([]option.DesyncOptions, 0, min(limit, len(weighted)))
	for _, candidate := range weighted {
		if len(candidates) == limit {
			break
		}
		if candidate.weight < 0 {
			continue
		}
		candidates = append(candidates, cloneDesyncOptions(a.catalog[candidate.index]))
	}
	// Always allow one recovery attempt if every candidate is cooling down.
	if len(candidates) == 0 && len(weighted) > 0 {
		candidates = append(candidates, cloneDesyncOptions(a.catalog[weighted[0].index]))
	}
	return candidates
}

type observationOutcome int

const (
	outcomeFailure observationOutcome = iota - 1
	outcomeHandshake
	outcomeVerified
	outcomeSuspected
	outcomeRetryFailure
	outcomeReducedFailure
)

func (a *Adaptive) observe(keys []string, id, reason string, success bool, latency time.Duration) {
	outcome := outcomeFailure
	if success {
		outcome = outcomeVerified
	}
	a.record(keys, id, reason, outcome, latency)
}

func (a *Adaptive) record(keys []string, id, reason string, outcome observationOutcome, latency time.Duration) {
	a.recordProtocol(keys, id, reason, outcome, latency, false)
}

func (a *Adaptive) recordProtocol(keys []string, id, reason string, outcome observationOutcome, latency time.Duration, quic bool) {
	protocol := ""
	if quic {
		protocol = "quic"
	}
	a.recordUDP(keys, id, reason, outcome, latency, protocol)
}

func (a *Adaptive) recordUDP(keys []string, id, reason string, outcome observationOutcome, latency time.Duration, protocol string) {
	retrying := outcome == outcomeRetryFailure
	reduced := outcome == outcomeReducedFailure
	if retrying || reduced {
		outcome = outcomeFailure
	}
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	now := time.Now()
	for _, key := range keys {
		e := a.entries[key]
		if e == nil {
			e = &Entry{Strategies: map[string]Score{}}
			a.entries[key] = e
		}
		s := e.Strategies[id]
		if protocol != "" {
			p := s.forProtocol(protocol)
			updateScore(&p, outcome, latency, now)
			updateDiagnostics(&p, reason, outcome)
			s.setProtocol(protocol, p)
		}
		updateScore(&s, outcome, latency, now)
		updateDiagnostics(&s, reason, outcome)
		if protocol == "quic" {
			if outcome == outcomeVerified {
				s.QUICLastSuccess = now
			} else if outcome == outcomeFailure {
				s.QUICLastFailure = now
			}
		}
		s.LastReason = reason
		e.Strategies[id] = s
		e.Updated = now
		if key == keys[0] && a.options.Fallback != "" {
			switch outcome {
			case outcomeFailure:
				// Initial dials and replayable reads switch only after their
				// retries fail; another candidate may still work.
				if !retrying && !strings.HasPrefix(reason, "connect:") && (!reduced || a.active[key] == 0) {
					e.Fallback = true
				}
			case outcomeVerified:
				e.Fallback = false
			}
		}
		if len(e.Hosts) < 8 {
			seen := false
			for _, host := range e.Hosts {
				if host == keys[0] {
					seen = true
				}
			}
			if !seen {
				e.Hosts = append(e.Hosts, keys[0])
			}
		}
	}
	if a.current != "" && a.current != id {
		a.lastSwitch = a.current + " -> " + id + ": " + reason
	}
	a.current = id
	a.reason = reason
	a.pruneLocked(now)
	a.scheduleFlushLocked()
	shouldRelearn := false
	if len(keys) > 0 && (outcome == outcomeFailure || outcome == outcomeSuspected) {
		entry := a.entries[keys[0]]
		shouldRelearn = entry != nil && entry.Pinned == "" &&
			(outcome == outcomeSuspected || entry.Strategies[id].ConsecutiveFailures >= 2)
	}
	callback := a.onFailure
	a.mu.Unlock()
	if shouldRelearn && callback != nil {
		callback(keys)
	}
}

func updateScore(s *Score, outcome observationOutcome, latency time.Duration, now time.Time) {
	switch outcome {
	case outcomeVerified:
		s.LastSuccess = now
		s.Success++
		s.Verified++
		s.ConsecutiveFailures = 0
		s.BannedUntil = time.Time{}
	case outcomeFailure:
		s.Failure++
		if now.Sub(s.LastFailure) > time.Minute {
			s.ConsecutiveFailures = 0
		}
		s.ConsecutiveFailures++
		s.LastFailure = now
		if s.ConsecutiveFailures >= 2 {
			s.BannedUntil = now.Add(time.Minute * time.Duration(min(s.ConsecutiveFailures, 5)))
		}
	case outcomeSuspected:
		s.Suspected++
	case outcomeHandshake:
		s.Handshakes++
	}
	if latency > 0 {
		ms := float64(latency.Microseconds()) / 1000
		if s.LatencyMS == 0 {
			s.LatencyMS = ms
		} else {
			s.LatencyMS = .8*s.LatencyMS + .2*ms
		}
	}
}

func (a *Adaptive) interfaceUpdated() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return
	}
	// Persist the epoch alongside the entries: ordinary restarts restore the
	// current route's learning instead of resurrecting a pre-update epoch.
	a.routeGeneration++
	a.scheduleFlushLocked()
}

func (a *Adaptive) scheduleFlushLocked() {
	if a.store != nil && a.timer == nil && !a.closed {
		a.timer = time.AfterFunc(5*time.Second, func() { _ = a.Flush() })
	}
}

type tcpDial func(context.Context, context.Context, M.Socksaddr, option.DesyncOptions) (net.Conn, error)

func (a *Adaptive) DialContext(ctx context.Context, d M.Socksaddr, generation uint64, dial tcpDial) (net.Conn, error) {
	conn, err, _ := a.dialContext(ctx, d, d, generation, dial)
	return conn, err
}

// identity is the logical route/sniff hostname; d remains the actual dial target
// for every retry, so learning cannot change DNS, destination or socket routing.
func (a *Adaptive) dialContext(ctx context.Context, d, identity M.Socksaddr, generation uint64, dial tcpDial) (net.Conn, error, bool) {
	if err := ctx.Err(); err != nil {
		return nil, err, false
	}
	a.mu.Lock()
	closed := a.closed
	a.mu.Unlock()
	if closed {
		return nil, net.ErrClosed, false
	}
	keys := destinationKeys(identity, generation)
	if identity.IsDomain() && d.IsIP() {
		// Retain the conservative numeric subnet aggregate after the exact host
		// and parent domain; it has the same multi-host evidence gate as before.
		numeric := destinationKeys(d, generation)
		keys = append(keys[:len(keys)-1], numeric[1:]...)
	}
	probe := a.acquire(keys[0])
	attempts := 1
	if probe {
		attempts = a.options.Adaptive.MaxAttempts
	}
	candidates := a.ranked(keys, attempts)
	attempts = len(candidates)
	deadline := time.Now().Add(time.Duration(a.options.Adaptive.Timeout))
	callerDeadline, _ := ctx.Deadline()
	if !callerDeadline.IsZero() && callerDeadline.Before(deadline) {
		deadline = callerDeadline
	}
	var c net.Conn
	var err error
	index := 0
	for ; index < attempts && index < len(candidates); index++ {
		trial, cancel := context.WithDeadline(ctx, deadline)
		start := time.Now()
		c, err = dial(trial, ctx, d, candidates[index])
		cancel()
		if err == nil {
			break
		}
		// A caller-aborted dial says nothing about the selected recipe. A
		// transport's own timeout still counts while the caller has budget.
		aborted := ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed)
		callerExpired := !callerDeadline.IsZero() && !time.Now().Before(callerDeadline)
		if aborted || callerExpired || errors.Is(err, errors.ErrUnsupported) {
			break
		}
		a.observe(keys, strategyID(candidates[index]), "connect: "+err.Error(), false, time.Since(start))
		if !time.Now().Before(deadline) {
			break
		}
	}
	if err != nil {
		if probe {
			a.release(keys[0])
		}
		return nil, err, probe
	}
	connCtx, connCancel := context.WithCancel(ctx)
	conn := &adaptiveConn{conn: c, ctx: connCtx, cancel: connCancel, adaptive: a, keys: keys, destination: d, dial: dial, candidates: candidates, index: index, attempts: attempts, deadline: deadline, started: time.Now(), probe: probe}
	if err = conn.prepareFirstFlightLocked(); err != nil {
		_ = conn.Close()
		return nil, err, probe
	}
	stop := context.AfterFunc(connCtx, func() { _ = conn.Close() })
	conn.mu.Lock()
	conn.stop = stop
	if probe && !conn.closed {
		conn.probeTimer = time.AfterFunc(time.Until(deadline), func() {
			conn.mu.Lock()
			defer conn.mu.Unlock()
			conn.expireProbeLocked()
		})
	}
	conn.mu.Unlock()
	return conn, nil, probe
}
