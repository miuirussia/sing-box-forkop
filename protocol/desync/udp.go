package desync

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	engine "github.com/sagernet/sing-box/common/desync"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

func newUDPAdaptive(tag string, o option.DesyncOptions) *Adaptive {
	a := NewAdaptive(tag, o)
	// TCP keys remain unchanged 32-character hex digests, for every legal tag.
	// Never read or remove the ambiguous, unreleased tag+"/udp" partitions:
	// they can belong to a real TCP outbound with exactly that name.
	a.partition = "udp:" + a.partition
	a.legacyPartition = ""
	a.setCatalog(udpCatalog(o))
	return a
}

func udpCatalog(o option.DesyncOptions) []option.DesyncOptions {
	catalog := []option.DesyncOptions{}
	seen := map[string]bool{}
	add := func(profiles []option.DesyncProfile) {
		onlyUDP := []option.DesyncProfile{}
		for _, profile := range profiles {
			if profile.Network == "udp" {
				onlyUDP = append(onlyUDP, profile)
			}
		}
		candidate := option.DesyncOptions{Profiles: onlyUDP, DialerOptions: o.DialerOptions}
		id := strategyID(candidate)
		if !seen[id] && engine.Validate(candidate) == nil {
			seen[id] = true
			catalog = append(catalog, candidate)
		}
	}
	add(o.Profiles)
	for recipe := 0; recipe < 6; recipe++ {
		stages := []option.DesyncStage{}
		blob := "quic_initial"
		if recipe == 2 {
			blob = "quic_initial_v2"
		}
		if recipe == 1 || recipe == 4 || recipe == 5 {
			blob = "udp_opaque"
		}
		if recipe == 4 {
			for ttl := 2; ttl <= 5; ttl++ {
				stages = append(stages, option.DesyncStage{Kind: "fake", Blob: blob, IPTTL: ttl, Repeats: 2})
			}
		} else {
			fake := option.DesyncStage{Kind: "fake", Blob: blob, IPTTL: 2 + recipe%3, Repeats: 2 + recipe}
			if blob != "udp_opaque" {
				fake.SNIPool = []string{"www.google.com", "fonts.googleapis.com", "dl.google.com"}
			}
			stages = append(stages, fake)
		}
		if recipe == 1 || recipe == 5 {
			stages = append(stages, option.DesyncStage{Kind: "udplen", Increment: 16 + recipe*4})
		}
		add([]option.DesyncProfile{{Name: fmt.Sprintf("udp-%d", recipe), Network: "udp", Payload: []string{"quic_initial", "stun", "discord_ip_discovery"}, Stages: stages}})
	}
	if o.Adaptive != nil {
		for _, candidate := range o.Adaptive.Programs {
			add(candidate.Profiles)
		}
	}
	return catalog
}

type udpLearningFlow struct {
	keys           []string
	options        option.DesyncOptions
	id             string
	quic, reported bool
	protocol       string
	probe          bool
	start          time.Time
	timer          *time.Timer
	requests       []udpLearningRequest
	started        bool
	ambiguous      bool
	aborted        bool
	timerEpoch     uint64
	waitStarted    time.Duration
}

// One opaque slot and three recognized protocols per endpoint. Decoy IDs must
// be shared: a recipe for one protocol can inject a fake of another protocol.
type udpLearningEndpoint struct {
	protocols    [4]*udpLearningFlow
	fakes        []udpReplyKey
	unverifiable [4]bool
}

func udpProtocolIndex(protocol string) int {
	switch protocol {
	case "quic":
		return 1
	case "stun":
		return 2
	case "discord":
		return 3
	default:
		return 0
	}
}

type udpLearningRequest struct {
	key              udpReplyKey
	sent, inFlight   bool
	pendingBytes     uint64
	pendingAmbiguous bool
	pendingError     bool
}

type udpLearning struct {
	mu              sync.Mutex
	adaptive        *Adaptive
	ctx             context.Context
	generation      uint64
	actual, logical M.Socksaddr
	flows           map[string]*udpLearningEndpoint
	// Only eligible, successfully sent flows awaiting caller read activity.
	// Entries share the fixed endpoint/protocol bound; none owns a permit/timer.
	waiting       map[*udpLearningFlow]struct{}
	readers       int
	readStarted   time.Time
	readWait      time.Duration
	readDeadline  time.Time
	writeDeadline time.Time
	closed        bool
	fallback      bool
}

func (h *Outbound) udpCallbacks(ctx context.Context, actual, logical M.Socksaddr) *engine.UDPCallbacks {
	if h.udpAdaptive == nil {
		return nil
	}
	state := &udpLearning{adaptive: h.udpAdaptive, ctx: ctx, generation: h.networkPartition(), actual: actual, logical: logical, flows: map[string]*udpLearningEndpoint{}, fallback: h.options.Adaptive.QUICFallback}
	return &engine.UDPCallbacks{Select: state.selectOptions, ReadStart: state.beginRead, ReadDone: state.endRead,
		WriteDone: state.writeDone, Deadlines: state.setDeadlines, Fake: state.fake, Close: state.close}
}

func udpCallerAborted(err error) bool {
	var timeout net.Error
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed) || errors.Is(err, syscall.EBADF) ||
		(errors.As(err, &timeout) && timeout.Timeout())
}

func (s *udpLearning) deadlineExpired() bool {
	now := time.Now()
	return !s.readDeadline.IsZero() && !now.Before(s.readDeadline) ||
		!s.writeDeadline.IsZero() && !now.Before(s.writeDeadline)
}

func (s *udpLearning) setDeadlines(read, write time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Preserve an elapsed caller abort even if the deadline is cleared before
	// the learner's own timer gets scheduled. Only a new send can rearm it.
	if s.deadlineExpired() {
		s.abortPendingLocked()
	}
	s.readDeadline, s.writeDeadline = read, write
	if s.deadlineExpired() {
		s.abortPendingLocked()
	}
}

func (s *udpLearning) beginRead() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readers == 0 {
		s.readStarted = time.Now()
	}
	s.readers++
	if s.closed || s.ctx.Err() != nil || s.deadlineExpired() {
		s.abortPendingLocked()
		return
	}
	for flow := range s.waiting {
		delete(s.waiting, flow)
		s.startProbeLocked(flow)
	}
}

func (s *udpLearning) endRead(payload []byte, addr net.Addr, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readers > 0 {
		s.readers--
		if s.readers == 0 {
			s.readWait += time.Since(s.readStarted)
		}
	}
	if udpCallerAborted(err) || s.deadlineExpired() {
		s.abortPendingLocked()
		return
	}
	if len(payload) > 0 && addr != nil {
		s.receivePacketLocked(payload, addr)
	}
}

func (s *udpLearning) writeDone(payload []byte, addr net.Addr, n int, err error) {
	s.sent(payload, addr, err == nil && n == len(payload))
	if !udpCallerAborted(err) || addr == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if endpoint := s.flows[udpAddress(addr).String()]; endpoint != nil {
		key, _ := udpRequestKey(payload)
		index := udpProtocolIndex(key.kind)
		if index == 0 && establishedQUICPacket(payload) {
			index = 1
		}
		if flow := endpoint.protocols[index]; flow != nil {
			s.abortFlowLocked(flow)
		}
	}
}

func (s *udpLearning) abortPendingLocked() {
	for _, endpoint := range s.flows {
		for _, flow := range endpoint.protocols {
			if flow != nil && !flow.reported {
				s.abortFlowLocked(flow)
			}
		}
	}
}

func (s *udpLearning) abortFlowLocked(flow *udpLearningFlow) {
	s.releaseProbeLocked(flow)
	flow.aborted, flow.started = true, false
	flow.ambiguous = false
	for i := range flow.requests {
		flow.requests[i].inFlight = false
		flow.requests[i].pendingBytes = 0
		flow.requests[i].pendingAmbiguous = false
		flow.requests[i].pendingError = false
	}
}

func (s *udpLearning) releaseProbeLocked(flow *udpLearningFlow) {
	delete(s.waiting, flow)
	flow.timerEpoch++
	if flow.timer != nil {
		flow.timer.Stop()
		flow.timer = nil
	}
	if flow.probe {
		s.adaptive.release(flow.keys[0])
		flow.probe = false
	}
}

func (s *udpLearning) startProbeLocked(flow *udpLearningFlow) {
	if flow.reported || flow.aborted || flow.probe {
		return
	}
	flow.probe = s.adaptive.acquire(flow.keys[0])
	if !flow.probe {
		flow.reported = true
		return
	}
	remaining := time.Duration(s.adaptive.options.Adaptive.Timeout) - (s.waitedLocked() - flow.waitStarted)
	if remaining <= 0 {
		// A completed read beat the timer while the consumer went idle. It
		// cannot establish a failure; a resumed read gets a fresh wait budget.
		flow.waitStarted = s.waitedLocked()
		remaining = time.Duration(s.adaptive.options.Adaptive.Timeout)
	}
	s.armTimerLocked(flow, remaining)
}

// Measure caller waiting once per socket, including overlapping readers. Each
// protocol starts from its own position in this clock. Other protocols' replies
// do not reset its budget, and idle consumer time never advances it.
func (s *udpLearning) waitedLocked() time.Duration {
	waited := s.readWait
	if s.readers > 0 {
		waited += time.Since(s.readStarted)
	}
	return waited
}

func (s *udpLearning) armTimerLocked(flow *udpLearningFlow, delay time.Duration) {
	flow.timerEpoch++
	epoch := flow.timerEpoch
	flow.timer = time.AfterFunc(delay, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if flow.timerEpoch != epoch {
			return
		}
		// Ignore time outside caller read waits without allowing unrelated
		// protocol traffic to restart this flow's independent budget.
		if s.readers > 0 && !s.deadlineExpired() {
			remaining := time.Duration(s.adaptive.options.Adaptive.Timeout) - (s.waitedLocked() - flow.waitStarted)
			if remaining > 0 {
				s.armTimerLocked(flow, remaining)
				return
			}
		}
		s.expireLocked(flow)
	})
}

func udpAddress(addr net.Addr) M.Socksaddr {
	destination := M.SocksaddrFromNet(addr)
	if destination.Addr.IsValid() {
		destination.Addr = destination.Addr.Unmap()
	}
	return destination
}

func (s *udpLearning) selectOptions(payload []byte, addr net.Addr) (option.DesyncOptions, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return option.DesyncOptions{}, net.ErrClosed
	}
	destination := udpAddress(addr)
	key := destination.String()
	request, recognized := udpRequestKey(payload)
	index := udpProtocolIndex(request.kind)
	endpoint := s.flows[key]
	if endpoint != nil {
		// QUIC continuations retain their established recipe; only Initials
		// register requests. This includes long-header Handshake packets.
		if !recognized && endpoint.protocols[1] != nil && establishedQUICPacket(payload) {
			return endpoint.protocols[1].options, nil
		}
		if flow := endpoint.protocols[index]; flow != nil {
			if recognized && !flow.reported {
				s.addRequestLocked(endpoint, flow, request)
			}
			return flow.options, nil
		}
	}
	if endpoint == nil && len(s.flows) >= 1024 {
		return option.DesyncOptions{}, fmt.Errorf("desync: UDP learning destination limit reached")
	}
	logical := destination
	if s.logical.IsDomain() && s.actual.Port == destination.Port && s.actual.Addr.Unmap() == destination.Addr {
		logical = s.logical
	}
	keys := destinationKeys(logical, s.generation)
	quic := engine.IsQUICInitial(payload)
	if s.fallback && quic && s.adaptive.quicDead(keys) {
		return option.DesyncOptions{}, syscall.ECONNREFUSED
	}
	candidate := s.adaptive.rankedProtocol(keys, 1, request.kind)[0]
	expectsReply := engine.UDPExpectsReply(payload)
	if endpoint == nil {
		endpoint = &udpLearningEndpoint{}
		s.flows[key] = endpoint
	}
	// An unrecognized exchange supplies neither success nor failure evidence.
	flow := &udpLearningFlow{keys: keys, options: candidate, id: strategyID(candidate), quic: quic, protocol: request.kind, reported: !expectsReply || endpoint.unverifiable[index], start: time.Now()}
	if recognized && !flow.reported {
		s.addRequestLocked(endpoint, flow, request)
	}
	endpoint.protocols[index] = flow
	reportAttempt(s.ctx, candidate)
	return candidate, nil
}

func (s *udpLearning) addRequestLocked(endpoint *udpLearningEndpoint, flow *udpLearningFlow, key udpReplyKey) {
	// An empty client CID supplies no reply identity on a multiplexed socket.
	// Keep its recipe for continuations, without success or timeout evidence.
	// A later Initial with a nonempty CID can still start a correlated probe.
	if key.kind == "quic" && key.id == "" {
		return
	}
	for i := range flow.requests {
		if flow.requests[i].key == key {
			flow.requests[i].inFlight = true
			return
		}
	}
	if len(flow.requests) >= 8 || slices.Contains(endpoint.fakes, key) {
		s.stopUnverifiableLocked(flow)
		return
	}
	flow.requests = append(flow.requests, udpLearningRequest{key: key, inFlight: true})
}

func (s *udpLearning) sent(payload []byte, addr net.Addr, success bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	endpoint := s.flows[udpAddress(addr).String()]
	if endpoint == nil || s.closed || s.ctx.Err() != nil {
		return
	}
	key, ok := udpRequestKey(payload)
	if !ok {
		return
	}
	flow := endpoint.protocols[udpProtocolIndex(key.kind)]
	if flow == nil || flow.reported {
		return
	}
	for i := range flow.requests {
		request := &flow.requests[i]
		if request.key != key {
			continue
		}
		inFlight := request.inFlight
		request.inFlight = false
		if !success {
			request.pendingBytes = 0
			request.pendingAmbiguous = false
			request.pendingError = false
			return
		}
		request.sent = true
		if !inFlight {
			// A caller abort while this send was in progress retired its
			// learning wait. Keep only the actual-send ID for a later valid
			// read; its completion must not resurrect the old timer/credit.
			return
		}
		if s.deadlineExpired() {
			s.abortFlowLocked(flow)
			return
		}
		if !flow.started {
			flow.started = true
			flow.aborted = false
			flow.start = time.Now()
			flow.waitStarted = s.waitedLocked()
			if s.readers > 0 {
				s.startProbeLocked(flow)
			} else {
				if s.waiting == nil {
					s.waiting = make(map[*udpLearningFlow]struct{})
				}
				s.waiting[flow] = struct{}{}
			}
		}
		n := request.pendingBytes
		request.pendingBytes = 0
		errorReply := request.pendingError
		request.pendingError = false
		flow.ambiguous = flow.ambiguous || request.pendingAmbiguous
		request.pendingAmbiguous = false
		s.receiveBytesLocked(flow, n, errorReply)
		return
	}
}

func (s *udpLearning) expire(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if endpoint := s.flows[key]; endpoint != nil {
		for _, flow := range endpoint.protocols {
			if flow != nil {
				s.expireLocked(flow)
			}
		}
	}
}

func (s *udpLearning) expireLocked(flow *udpLearningFlow) {
	if s.closed || flow == nil || !flow.started || flow.reported || s.ctx.Err() != nil {
		return
	}
	if s.deadlineExpired() {
		s.abortFlowLocked(flow)
		return
	}
	s.releaseProbeLocked(flow)
	if s.readers == 0 {
		if s.waiting == nil {
			s.waiting = make(map[*udpLearningFlow]struct{})
		}
		s.waiting[flow] = struct{}{}
		return
	}
	if flow.ambiguous {
		return // A decoy's reply is neither handshake nor failure evidence.
	}
	flow.reported = true
	s.adaptive.recordUDP(flow.keys, flow.id, "UDP response timeout", outcomeFailure, 0, flow.protocol)
}

func (s *udpLearning) fake(payload []byte, addr net.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	endpoint := s.flows[udpAddress(addr).String()]
	if endpoint == nil || s.closed {
		return
	}
	request, ok := udpRequestKey(payload)
	if !ok {
		// Opaque fakes supply no public reply ID. Real zero-CID requests
		// already remain unverifiable, including stateless-reset replies.
		return
	}
	index := udpProtocolIndex(request.kind)
	if endpoint.unverifiable[index] || slices.Contains(endpoint.fakes, request) {
		return
	}
	if len(endpoint.fakes) >= 16 {
		endpoint.unverifiable[index] = true
		if flow := endpoint.protocols[index]; flow != nil {
			s.stopUnverifiableLocked(flow)
		}
		return
	}
	endpoint.fakes = append(endpoint.fakes, request)
	for _, flow := range endpoint.protocols {
		if flow != nil && slices.ContainsFunc(flow.requests, func(real udpLearningRequest) bool { return real.key == request }) {
			s.stopUnverifiableLocked(flow)
		}
	}
}

func (s *udpLearning) stopUnverifiableLocked(flow *udpLearningFlow) {
	flow.reported = true
	s.releaseProbeLocked(flow)
}

func (s *udpLearning) receivePacket(payload []byte, addr net.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.receivePacketLocked(payload, addr)
}

func (s *udpLearning) receivePacketLocked(payload []byte, addr net.Addr) {
	endpoint := s.flows[udpAddress(addr).String()]
	if endpoint == nil || s.closed || s.ctx.Err() != nil {
		return
	}
	fakeReply := false
	for _, fake := range endpoint.fakes {
		if fake.matches(payload) {
			fakeReply = true
			break
		}
	}
	for _, flow := range endpoint.protocols {
		if flow == nil || flow.reported {
			continue
		}
		var matched *udpLearningRequest
		for i := range flow.requests {
			request := &flow.requests[i]
			if !request.key.matches(payload) {
				continue
			}
			// Prefer the most specific CID, including while its send is still
			// in flight and must await Sent's result.
			if matched == nil || len(request.key.id) > len(matched.key.id) ||
				(len(request.key.id) == len(matched.key.id) && (request.sent || request.inFlight)) {
				matched = request
			}
		}
		if matched == nil {
			continue
		}
		if fakeReply {
			// Variable-length/empty QUIC CIDs can overlap even when their
			// request keys differ. Ambiguous replies must not cause a timeout
			// failure or promote any protocol's transfer evidence.
			// Keep the flow eligible for a later unambiguous response.
			if matched.sent {
				flow.ambiguous = true
			} else if matched.inFlight {
				matched.pendingAmbiguous = true
			}
		} else if matched.sent {
			s.receiveBytesLocked(flow, uint64(len(payload)), matched.key.errorResponse(payload))
		} else if matched.inFlight {
			// A reply can beat WriteTo's return. Retain only a bounded byte
			// count and apply it once the corresponding actual send succeeds.
			matched.pendingBytes = min(uint64(1<<20), matched.pendingBytes+uint64(len(payload)))
			matched.pendingError = matched.pendingError || matched.key.errorResponse(payload)
		}
	}
}

func (s *udpLearning) receiveBytesLocked(flow *udpLearningFlow, n uint64, errorReply bool) {
	if n == 0 || flow.reported {
		return
	}
	s.stopUnverifiableLocked(flow)
	if flow.quic {
		// Public CIDs, packet types and byte counts cannot authenticate QUIC
		// application delivery. Even a matching large reply stays observed.
		s.adaptive.recordUDP(flow.keys, flow.id, "QUIC response observed; transfer unverified", outcomeHandshake, time.Since(flow.start), flow.protocol)
	} else if errorReply {
		s.adaptive.recordUDP(flow.keys, flow.id, "STUN error response observed; transfer unverified", outcomeHandshake, time.Since(flow.start), flow.protocol)
	} else {
		s.adaptive.recordUDP(flow.keys, flow.id, "verified UDP transfer", outcomeVerified, time.Since(flow.start), flow.protocol)
	}
}

func (s *udpLearning) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	for _, endpoint := range s.flows {
		for _, flow := range endpoint.protocols {
			if flow != nil {
				s.stopUnverifiableLocked(flow)
			}
		}
	}
}

func (a *Adaptive) quicDead(keys []string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	entry := a.entries[keys[0]]
	if entry == nil || entry.Pinned != "" {
		return false
	}
	failed := 0
	for _, score := range entry.Strategies {
		// Other recipes' failures do not invalidate this usable choice. Its
		// own next failure must establish that it stopped working.
		recovered := score.QUICLastSuccess.After(score.QUICLastFailure)
		// Equal timestamps can result from coarse clocks. New snapshots also
		// retain protocol-local failure streaks, which preserve event order.
		if !score.QUICLastSuccess.IsZero() && score.QUICLastSuccess.Equal(score.QUICLastFailure) && score.Protocols != nil && score.Protocols.QUIC != nil {
			recovered = score.Protocols.QUIC.ConsecutiveFailures == 0
		}
		if recovered {
			return false
		}
		if !score.QUICLastFailure.IsZero() && time.Since(score.QUICLastFailure) < 5*time.Minute {
			failed++
		}
	}
	return failed >= min(3, len(a.catalog))
}

// RejectFlow is consulted before a new TUN flow is accepted, so the stack can
// return a real ICMP port-unreachable response using its original IP packet.
func (h *Outbound) RejectFlow(metadata *adapter.InboundContext, packet []byte) bool {
	if h.udpAdaptive == nil || !h.options.Adaptive.QUICFallback || !engine.IsQUICInitial(packet) {
		return false
	}
	destination := learningIdentity(metadata.Destination, metadata)
	if h.fallbackAdaptive("udp") != nil && h.udpAdaptive.usesFallback(destination, h.networkPartition()) {
		return false
	}
	return h.udpAdaptive.quicDead(destinationKeys(destination, h.networkPartition()))
}
