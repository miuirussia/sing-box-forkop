package desync

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/common/tlsspoof"
	"github.com/sagernet/sing-box/option"
)

func chainNeedsTTL(stages []option.DesyncStage) bool {
	for _, stage := range stages {
		if stage.IPAutoTTL != "" {
			return true
		}
	}
	return false
}

// chainPosition uses Zapret2's marker convention. In particular sniext points
// to the extension payload, four bytes after the legacy engine's sniext marker.
// Unresolved and out-of-range markers are skipped by the upstream handlers.
func chainPosition(b []byte, token string) (int, bool) {
	if n, err := strconv.Atoi(token); err == nil {
		if n < 0 {
			n += len(b)
		}
		return n, n >= 0 && n < len(b)
	}
	base, delta := token, 0
	if i := strings.IndexAny(token, "+-"); i >= 0 {
		base = token[:i]
		var err error
		delta, err = strconv.Atoi(token[i:])
		if err != nil {
			return 0, false
		}
	}
	if base == "extlen" {
		n, ok := chainExtensionsPosition(b)
		n += delta
		return n, ok && n >= 0 && n < len(b)
	}
	hp, err := flightHostname(b)
	if err != nil {
		return 0, false
	}
	var n int
	switch base {
	case "sni", "host":
		n = hp.start
	case "endhost":
		n = hp.end
	case "sniext":
		// Map through record headers too when the extension spans records.
		v, complete, e := clientHello(b)
		if e != nil || !complete {
			return 0, false
		}
		i := slices.Index(v.wire, hp.extension)
		if i < 0 || i+4 >= len(v.wire) {
			return 0, false
		}
		n = v.wire[i+4]
	case "midsld":
		v, complete, e := clientHello(b)
		if e != nil || !complete {
			return 0, false
		}
		logical, e := tlsPositions(helloView{handshake: v.handshake, wire: identity(len(v.handshake))})
		if e != nil {
			return 0, false
		}
		host := string(v.handshake[logical.start:logical.end])
		labels := strings.Split(host, ".")
		if len(labels) < 2 {
			return 0, false
		}
		mid := logical.mid
		if len(labels[len(labels)-2]) == 1 {
			mid++
		}
		n = v.wire[mid]
	default:
		return 0, false
	}
	n += delta
	return n, n >= 0 && n < len(b)
}

// The extensions vector exists independently of SNI. Walk the ClientHello's
// variable-length prefix in handshake coordinates, then map back to the wire.
func chainExtensionsPosition(b []byte) (int, bool) {
	v, complete, err := clientHello(b)
	if err != nil || !complete || len(v.handshake) < 39 {
		return 0, false
	}
	h := v.handshake
	p := 39 + int(h[38])
	if len(h)-p < 2 {
		return 0, false
	}
	p += 2 + int(binary.BigEndian.Uint16(h[p:]))
	if p >= len(h) {
		return 0, false
	}
	p += 1 + int(h[p])
	if len(h)-p < 2 || int(binary.BigEndian.Uint16(h[p:])) > len(h)-p-2 {
		return 0, false
	}
	return v.wire[p], true
}

func chainCuts(b []byte, spec string) []int {
	var cuts []int
	for _, token := range strings.Split(spec, ",") {
		if n, ok := chainPosition(b, token); ok && n > 0 {
			cuts = append(cuts, n)
		}
	}
	sort.Ints(cuts)
	return slices.Compact(cuts)
}

// chainTTL follows Zapret2 autottl: unknown or implausible reverse paths keep
// the stage's fixed fallback (or the socket TTL), rather than inventing a route.
func chainTTL(stage option.DesyncStage, incomingTTL int) int {
	if stage.IPAutoTTL == "" || incomingTTL == 0 {
		return stage.IPTTL
	}
	initial := 0
	switch {
	case incomingTTL > 223:
		initial = 255
	case incomingTTL > 96 && incomingTTL <= 128:
		initial = 128
	case incomingTTL > 32 && incomingTTL <= 64:
		initial = 64
	default:
		return stage.IPTTL
	}
	var delta, low, high int
	if _, err := fmt.Sscanf(stage.IPAutoTTL, "%d,%d-%d", &delta, &low, &high); err != nil {
		return stage.IPTTL // ValidateDesyncChain rejects malformed expressions.
	}
	hops := initial - incomingTTL
	ttl := max(low, min(high, hops+delta))
	if delta < 0 && ttl >= hops || delta >= 0 && ttl < hops {
		return stage.IPTTL
	}
	return ttl
}

func chainHost(n int, template string) ([]byte, error) {
	if template != "" && n <= len(template) {
		return []byte(template[len(template)-n:]), nil
	}
	if template != "" && n == len(template)+1 {
		return []byte("." + template), nil
	}
	if template == "" && n >= 7 {
		var choice [1]byte
		if _, err := rand.Read(choice[:]); err != nil {
			return nil, err
		}
		template = []string{"com", "org", "net", "edu", "gov", "biz"}[int(choice[0])%6]
	}
	prefix := n
	if template != "" {
		prefix -= len(template) + 1
	}
	value := make([]byte, prefix)
	if _, err := rand.Read(value); err != nil {
		return nil, err
	}
	for i := range value {
		alphabet := "abcdefghijklmnopqrstuvwxyz0123456789"
		if i == 0 {
			alphabet = alphabet[:26]
		}
		value[i] = alphabet[int(value[i])%len(alphabet)]
	}
	if template != "" {
		value = append(append(value, '.'), template...)
	}
	return value, nil
}

func chainHostPart(data []byte, hp hostPositions, template string) ([]byte, error) {
	v, complete, err := clientHello(data)
	if err != nil || !complete {
		return nil, fmt.Errorf("desync: incomplete host fake ClientHello")
	}
	logical, err := tlsPositions(helloView{handshake: v.handshake, wire: identity(len(v.handshake))})
	if err != nil {
		return nil, err
	}
	host, err := chainHost(logical.end-logical.start, template)
	if err != nil {
		return nil, err
	}
	part := slices.Clone(data[hp.start:hp.end])
	for i, c := range host {
		part[v.wire[logical.start+i]-hp.start] = c
	}
	return part, nil
}

func chainFlags(spec string) uint8 {
	var flags uint8
	for _, flag := range strings.Split(spec, ",") {
		flags |= map[string]uint8{"FIN": 1, "SYN": 2, "RST": 4, "PSH": 8, "ACK": 16, "URG": 32, "ECE": 64, "CWR": 128}[flag]
	}
	return flags
}

// chainPlan constructs the whole first flight before any injection. Stages
// retain their own packet modifiers and run in source order. Legacy Fake's
// protected sequence range is deliberately separate from this explicit chain.
// The second result is the original prefix replaced by a consuming stage.
func chainPlan(b []byte, stages []option.DesyncStage, incomingTTL int) ([]tlsspoof.DesyncPacket, int, error) {
	if err := option.ValidateDesyncChain(stages); err != nil {
		return nil, 0, err
	}
	if !initialTLSRecord(b) {
		return nil, 0, nil
	}
	v, complete, err := clientHello(b)
	if err != nil || !complete {
		return nil, 0, err
	}
	b = b[:v.end]
	var packets []tlsspoof.DesyncPacket
	consumed := 0
	for _, stage := range stages {
		data := b
		if stage.Blob != "" {
			data, err = chainTLSBlob(b, stage.Blob, stage.TLSMod)
			if err != nil {
				return nil, 0, err
			}
		}
		mods := &tlsspoof.DesyncPacketModifiers{
			Sequence: stage.TCPSeq, Ack: stage.TCPAck, Timestamp: stage.TCPTS,
			TimestampFirst: stage.TCPTSUp, MD5: stage.TCPMD5, BadSum: stage.BadSum,
			RandomIPID: stage.IPID == "rnd",
			FlagsSet:   chainFlags(stage.FlagsSet), FlagsUnset: chainFlags(stage.FlagsUnset),
		}
		realMods := &tlsspoof.DesyncPacketModifiers{TimestampFirst: stage.TCPTSUp, RandomIPID: stage.IPID == "rnd"}
		ttl := chainTTL(stage, incomingTTL)
		add := func(payload []byte, offset int, fake bool) {
			if len(payload) == 0 {
				return
			}
			m, hopLimit, repeats := mods, ttl, max(1, stage.Repeats)
			if !fake && (stage.Kind == "hostfakesplit" || stage.Kind == "fakedsplit" || stage.Kind == "fakeddisorder") {
				m, hopLimit, repeats = realMods, 0, 1
			}
			// Keep allocation and raw payloads bounded even for the largest
			// reassembled ClientHello. The raw sender further respects path MTU.
			for start := 0; start < len(payload); start += 60000 {
				part := payload[start:min(start+60000, len(payload))]
				for repeat := 0; repeat < repeats; repeat++ {
					packets = append(packets, tlsspoof.DesyncPacket{Payload: part, Offset: offset + start, TTL: hopLimit, Modifiers: m})
				}
			}
		}
		handled := false
		switch stage.Kind {
		case "fake":
			add(data, 0, true)
		case "multisplit", "multidisorder":
			cuts := chainCuts(data, stage.Pos)
			if len(cuts) == 0 {
				continue
			}
			bounds := append(append([]int{0}, cuts...), len(data))
			for step := 0; step < len(bounds)-1; step++ {
				idx := step
				if stage.Kind == "multidisorder" {
					idx = len(bounds) - 2 - step
				}
				start, end := bounds[idx], bounds[idx+1]
				part, offset := data[start:end], start
				overlap := 0
				if stage.Kind == "multisplit" && idx == 0 {
					overlap = stage.SeqOvl
				} else if stage.Kind == "multidisorder" && idx == 1 && stage.SeqOvl < cuts[0] {
					overlap = stage.SeqOvl
				}
				if overlap > 0 {
					part = append(make([]byte, overlap), part...)
					offset -= overlap
				}
				add(part, offset, stage.Blob != "")
			}
			handled = true
		case "fakedsplit", "fakeddisorder":
			// Upstream resolve_pos uses atoi for numeric markers: "1,midsld"
			// selects 1 here, while multisplit resolves the full marker list.
			pos, ok := chainPosition(data, strings.Split(stage.Pos, ",")[0])
			if !ok || pos == 0 {
				continue
			}
			bounds, order := []int{0, pos, len(data)}, []int{0, 1}
			if stage.Kind == "fakeddisorder" {
				order = []int{1, 0}
			}
			for step, idx := range order {
				start, end := bounds[idx], bounds[idx+1]
				zero := make([]byte, end-start)
				add(zero, start, true)
				part, offset := data[start:end], start
				if stage.SeqOvl > 0 && (stage.Kind == "fakedsplit" && idx == 0 || stage.Kind == "fakeddisorder" && idx == 1 && stage.SeqOvl < pos) {
					part = append(make([]byte, stage.SeqOvl), part...)
					offset -= stage.SeqOvl
				}
				add(part, offset, false)
				if step != 0 || !stage.NoFake2 {
					add(zero, start, true)
				}
			}
			handled = true
		case "hostfakesplit":
			hp, e := flightHostname(data)
			if e != nil {
				continue
			}
			host, e := chainHostPart(data, hp, stage.Host)
			if e != nil {
				return nil, 0, e
			}
			add(data[:hp.start], 0, false)
			add(host, hp.start, true)
			if mid, ok := chainPosition(data, stage.MidHost); stage.MidHost != "" && ok && mid > hp.start && mid < hp.end {
				add(data[hp.start:mid], hp.start, false)
				add(data[mid:hp.end], mid, false)
			} else {
				add(data[hp.start:hp.end], hp.start, false)
			}
			if !stage.NoFake2 {
				add(host, hp.start, true)
			}
			if stage.DisorderAfter && len(data)-1 > hp.end {
				add(data[len(data)-1:], len(data)-1, false)
				add(data[hp.end:len(data)-1], hp.end, false)
			} else {
				add(data[hp.end:], hp.end, false)
			}
			handled = true
		case "tcpseg":
			parts := strings.Split(stage.Pos, ",")
			start, first := chainPosition(data, parts[0])
			end, last := chainPosition(data, parts[1])
			if !first && !last {
				continue
			}
			if !first {
				start = 0
			}
			if !last {
				end = len(data) - 1
			}
			if start <= end {
				part, offset := data[start:end+1], start
				if stage.SeqOvl > 0 {
					part = append(make([]byte, stage.SeqOvl), part...)
					offset -= stage.SeqOvl
				}
				add(part, offset, stage.Blob != "")
			}
		}
		if handled && !stage.NoDrop {
			consumed = len(b)
			break
		}
	}
	return packets, consumed, nil
}

func (c *Conn) flushChain(b []byte) error {
	packets, consumed, err := chainPlan(b, c.opts.Chain, c.incomingTTL)
	if err != nil {
		return err
	}
	requireTimestamps := false
	for _, packet := range packets {
		requireTimestamps = requireTimestamps || packet.Modifiers.Timestamp != 0
	}
	if len(packets) > 0 {
		if err = c.raw.Prepare(requireTimestamps); err != nil {
			return err
		}
	}
	if consumed > 0 {
		if err = c.check(); err != nil {
			return err
		}
		if err = c.raw.Queue(b[:consumed]); err != nil {
			return err
		}
	}
	for _, packet := range packets {
		if err = c.check(); err != nil {
			return err
		}
		if err = c.raw.Send(packet); err != nil {
			return err
		}
		if err = c.pause(time.Duration(c.opts.Delay)); err != nil {
			return err
		}
	}
	// Consuming stages replace the ClientHello on the wire. Only the suffix
	// following it (or the entire flight for non-consuming stages) is sent here.
	if err = c.check(); err != nil {
		return err
	}
	return writeAll(c.Conn, b[consumed:])
}
