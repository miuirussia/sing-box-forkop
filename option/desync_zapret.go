package option

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/sagernet/sing/common/json/badoption"
	"io"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DesyncStage describes one supported Zapret2 operation. Zero repeats means one
// transmission. Packet modifiers apply to the fakes of faked* and hostfakesplit.
type DesyncStage struct {
	Kind          string             `json:"kind"`
	Delay         badoption.Duration `json:"delay,omitempty"`
	Payload       []string           `json:"payload,omitempty"`
	SeqOvlPattern string             `json:"seqovl_pattern,omitempty"`
	Increment     int                `json:"increment,omitempty"`
	Min           int                `json:"min,omitempty"`
	Max           int                `json:"max,omitempty"`
	Pattern       string             `json:"pattern,omitempty"`
	Blob          string             `json:"blob,omitempty"`
	Pos           string             `json:"pos,omitempty"`
	TLSMod        string             `json:"tls_mod,omitempty"`
	Host          string             `json:"host,omitempty"`
	MidHost       string             `json:"midhost,omitempty"`
	DisorderAfter bool               `json:"disorder_after,omitempty"`
	NoFake2       bool               `json:"nofake2,omitempty"`
	NoDrop        bool               `json:"nodrop,omitempty"`
	SeqOvl        int                `json:"seqovl,omitempty"`
	Repeats       int                `json:"repeats,omitempty"`
	TCPSeq        int32              `json:"tcp_seq,omitempty"`
	TCPAck        int32              `json:"tcp_ack,omitempty"`
	TCPTS         int32              `json:"tcp_ts,omitempty"`
	TCPTSUp       bool               `json:"tcp_ts_up,omitempty"`
	TCPMD5        bool               `json:"tcp_md5,omitempty"`
	FlagsSet      string             `json:"tcp_flags_set,omitempty"`
	FlagsUnset    string             `json:"tcp_flags_unset,omitempty"`
	BadSum        bool               `json:"badsum,omitempty"`
	IPTTL         int                `json:"ip_ttl,omitempty"`
	IPAutoTTL     string             `json:"ip_autottl,omitempty"`
	IPID          string             `json:"ip_id,omitempty"`
	IPFragment    int                `json:"ip_fragment,omitempty"`
	IPv6Ext       string             `json:"ipv6_ext,omitempty"`
	SNIPool       []string           `json:"sni_pool,omitempty"`
}

type desyncStageJSON DesyncStage

func (s *DesyncStage) UnmarshalJSON(data []byte) error {
	var value desyncStageJSON
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&value); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("unexpected trailing stage JSON")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	if fields == nil {
		return fmt.Errorf("desync stage must be an object")
	}
	for key, raw := range fields {
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return fmt.Errorf("stage %s cannot be null", key)
		}
		if !desyncStageArgument(value.Kind, key) {
			return fmt.Errorf("%s does not support %s", value.Kind, key)
		}
	}
	stage := DesyncStage(value)
	if err := ValidateDesyncChain([]DesyncStage{stage}); err != nil {
		return err
	}
	*s = stage
	return nil
}

var desyncChainKinds = []string{"fake", "multisplit", "multidisorder", "hostfakesplit", "fakeddisorder", "fakedsplit", "tcpseg", "split", "tlsrec", "udplen", "oob", "disoob", "stunpad"}

// desyncStageArgument is the supported subset of Zapret2, rather than a pass
// through for arbitrary Lua arguments. The same check covers JSON and source Args.
func desyncStageArgument(kind, key string) bool {
	if !desyncContains(desyncChainKinds, kind) {
		return false
	}
	if kind == "oob" || kind == "disoob" {
		return key == "kind" || key == "pos" || key == "delay" || key == "payload"
	}
	if kind == "stunpad" {
		return key == "kind" || key == "payload" || key == "increment" || key == "min" || key == "max" || key == "pattern"
	}
	switch key {
	case "sni_pool":
		return kind == "fake" || kind == "multisplit"
	case "ip_fragment", "ipv6_ext":
		return kind != "split" && kind != "tlsrec" && kind != "udplen" && kind != "oob"
	case "delay":
		return kind != "udplen" && kind != "tlsrec"
	case "payload":
		return true
	case "seqovl_pattern":
		return kind == "multisplit" || kind == "multidisorder" || kind == "fakedsplit" || kind == "fakeddisorder" || kind == "tcpseg"
	case "increment", "min", "max", "pattern":
		return kind == "udplen"
	case "kind":
		return true
	case "blob", "repeats", "tcp_seq", "tcp_ack", "tcp_ts", "tcp_ts_up", "tcp_md5", "tcp_flags_set", "tcp_flags_unset", "badsum", "ip_ttl", "ip_autottl", "ip_id":
		return kind != "split" && kind != "tlsrec" && kind != "udplen"
	case "tls_mod":
		// A named TLS blob initializer also applies before segmentation.
		return kind == "fake" || kind == "multisplit"
	case "pos":
		return kind != "fake" && kind != "hostfakesplit" && kind != "udplen"
	case "seqovl":
		if kind == "split" || kind == "tlsrec" {
			return false
		}
		return kind != "fake" && kind != "hostfakesplit" && kind != "udplen"
	case "host", "midhost", "disorder_after":
		return kind == "hostfakesplit"
	case "nofake2":
		return kind == "hostfakesplit" || kind == "fakedsplit" || kind == "fakeddisorder"
	case "nodrop":
		return kind != "fake" && kind != "tcpseg" && kind != "split" && kind != "tlsrec" && kind != "udplen"
	default:
		return false
	}
}

var desyncChainAutoTTL = regexp.MustCompile(`^(-?[0-9]+),([0-9]+)-([0-9]+)$`)

// ValidateDesyncChain validates the portable chain format; socket and platform
// requirements are enforced by the engine when the strategy is used.
func ValidateDesyncChain(chain []DesyncStage) error {
	if len(chain) < 1 || len(chain) > 16 {
		return fmt.Errorf("chain must contain 1..16 stages")
	}
	for i, stage := range chain {
		if err := validateDesyncStage(stage); err != nil {
			return fmt.Errorf("chain stage %d: %w", i+1, err)
		}
	}
	return nil
}

func validateDesyncStage(s DesyncStage) error {
	if !desyncContains(desyncChainKinds, s.Kind) {
		return fmt.Errorf("unsupported kind %q", s.Kind)
	}
	v, t := reflect.ValueOf(s), reflect.TypeOf(s)
	for i := 1; i < t.NumField(); i++ {
		key := strings.Split(t.Field(i).Tag.Get("json"), ",")[0]
		if !v.Field(i).IsZero() && !desyncStageArgument(s.Kind, key) {
			return fmt.Errorf("%s does not support %s", s.Kind, key)
		}
	}
	if s.Blob != "" && !ValidDesyncBlob(s.Blob) {
		return fmt.Errorf("unsupported blob %q", s.Blob)
	}
	if s.Kind == "fake" && s.Blob == "" {
		return fmt.Errorf("fake requires blob")
	}
	if s.Kind != "fake" && s.Kind != "hostfakesplit" && s.Kind != "udplen" && s.Kind != "stunpad" && s.Pos == "" {
		return fmt.Errorf("%s requires pos", s.Kind)
	}
	if s.Pos != "" {
		if err := validateDesyncStagePositions(s.Pos, s.Kind == "tcpseg"); err != nil {
			return err
		}
	}
	if s.MidHost != "" {
		if strings.Contains(s.MidHost, ",") {
			return fmt.Errorf("midhost requires one marker")
		}
		if err := validateDesyncStagePositions(s.MidHost, false); err != nil {
			return err
		}
	}
	if s.Host != "" && !validDesyncStageHost(s.Host) {
		return fmt.Errorf("invalid host %q", s.Host)
	}
	if s.TLSMod != "" {
		if !strings.HasPrefix(s.Blob, "tls_") && s.Blob != "fake_default_tls" && s.Blob != "reasm_data" {
			return fmt.Errorf("tls_mod requires a TLS blob")
		}
		seen := make(map[string]bool)
		for _, mod := range strings.Split(s.TLSMod, ",") {
			key := mod
			if strings.HasPrefix(mod, "sni=") {
				key = "sni"
				if !validDesyncStageHost(strings.TrimPrefix(mod, "sni=")) {
					return fmt.Errorf("invalid tls_mod SNI")
				}
			} else if !desyncContains([]string{"rnd", "dupsid", "padencap", "sni_del"}, mod) {
				return fmt.Errorf("unsupported tls_mod %q", mod)
			}
			if seen[key] {
				return fmt.Errorf("duplicate tls_mod %q", key)
			}
			seen[key] = true
		}
		if (seen["sni_del"] && (seen["sni"] || len(s.SNIPool) > 0)) || (seen["sni"] && len(s.SNIPool) > 0) {
			return fmt.Errorf("sni_del cannot be combined with SNI replacement")
		}
	}
	if len(s.SNIPool) > 32 {
		return fmt.Errorf("sni_pool supports at most 32 hosts")
	}
	for _, host := range s.SNIPool {
		if !validDesyncStageHost(host) {
			return fmt.Errorf("invalid sni_pool host %q", host)
		}
	}
	if len(s.SNIPool) > 0 && !strings.HasPrefix(s.Blob, "tls_") && s.Blob != "reasm_data" && s.Blob != "fake_default_tls" && s.Blob != "quic_initial" && s.Blob != "quic_initial_v2" {
		return fmt.Errorf("sni_pool requires a TLS or generated QUIC blob")
	}
	if s.IPFragment != 0 && (s.IPFragment < 8 || s.IPFragment > 65528 || s.IPFragment%8 != 0) {
		return fmt.Errorf("ip_fragment must be a multiple of 8 in 8..65528")
	}
	if !desyncContains([]string{"", "hopbyhop", "hopbyhop2", "destopt", "destopt2", "ah"}, s.IPv6Ext) {
		return fmt.Errorf("unsupported ipv6_ext %q", s.IPv6Ext)
	}
	if err := validateDesyncPayloads(s.Payload); err != nil {
		return err
	}
	for _, name := range []string{s.SeqOvlPattern, s.Pattern} {
		if name != "" && !ValidDesyncBlob(name) {
			return fmt.Errorf("unknown pattern %q", name)
		}
	}
	if s.SeqOvlPattern != "" && s.SeqOvl == 0 {
		return fmt.Errorf("seqovl_pattern requires seqovl")
	}
	if s.Kind == "udplen" && (s.Increment < -64000 || s.Increment > 64000 || s.Increment == 0 || s.Min < 0 || s.Max < 0 || s.Min > 65507 || s.Max > 65507 || s.Max != 0 && s.Min > s.Max) {
		return fmt.Errorf("invalid udplen bounds")
	}
	if s.Kind == "stunpad" && (s.Increment < 1 || s.Increment > 64000 || s.Min < 0 || s.Max < 0 || s.Min > 65507 || s.Max > 65507 || s.Max != 0 && s.Min > s.Max) {
		return fmt.Errorf("invalid stunpad bounds")
	}
	if s.Delay < 0 || time.Duration(s.Delay) > 10*time.Second {
		return fmt.Errorf("stage delay must be 0..10s")
	}
	if s.SeqOvl < 0 || s.SeqOvl > 65535 || s.Repeats < 0 || s.Repeats > 16 || s.IPTTL < 0 || s.IPTTL > 255 {
		return fmt.Errorf("stage numeric parameter outside bounds")
	}
	if s.IPAutoTTL != "" {
		parts := desyncChainAutoTTL.FindStringSubmatch(s.IPAutoTTL)
		if parts == nil {
			return fmt.Errorf("ip_autottl must be delta,min-max")
		}
		delta, e1 := strconv.Atoi(parts[1])
		min, e2 := strconv.Atoi(parts[2])
		max, e3 := strconv.Atoi(parts[3])
		if e1 != nil || e2 != nil || e3 != nil || delta < -255 || delta > 255 || min < 1 || max > 255 || min > max {
			return fmt.Errorf("ip_autottl outside TTL bounds")
		}
	}
	if !desyncContains([]string{"", "rnd", "zero"}, s.IPID) {
		return fmt.Errorf("unsupported ip_id %q", s.IPID)
	}
	flags := make(map[string]bool)
	for _, list := range []string{s.FlagsSet, s.FlagsUnset} {
		if list == "" {
			continue
		}
		for _, flag := range strings.Split(list, ",") {
			if !desyncContains([]string{"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"}, flag) || flags[flag] {
				return fmt.Errorf("invalid, duplicate or conflicting TCP flag %q", flag)
			}
			flags[flag] = true
		}
	}
	return nil
}

func validDesyncStageHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func validateDesyncStagePositions(spec string, tcpRange bool) error {
	parts := strings.Split(spec, ",")
	if len(spec) > 1024 || len(parts) > 16 || (tcpRange && len(parts) != 2) {
		return fmt.Errorf("invalid pos list or tcpseg range")
	}
	for i, part := range parts {
		if tcpRange && i == 0 && part == "0" {
			continue
		}
		if !desyncPosition.MatchString(part) {
			return fmt.Errorf("unsupported pos %q", part)
		}
		if n, err := strconv.Atoi(part); err == nil {
			if n == 0 || n < -65535 || n > 65535 {
				return fmt.Errorf("pos outside payload bounds")
			}
		} else if offset := strings.IndexAny(part, "+-"); offset >= 0 {
			n, err := strconv.Atoi(part[offset:])
			if err != nil || n < -65535 || n > 65535 {
				return fmt.Errorf("pos offset outside payload bounds")
			}
		} else if part[0] >= '0' && part[0] <= '9' {
			return fmt.Errorf("pos outside payload bounds")
		}
	}
	return nil
}

// Named blobs are pinned Flowseal fixtures; custom data uses hex: or base64:.
var DesyncBlobs = []string{"fake_default_tls", "reasm_data", "0x00000000", "zero4", "tls_google", "tls_4pda", "tls_sferum", "quic_google", "quic_google2", "quic_google3", "quic_initial", "quic_initial_v2", "udp_opaque", "discord", "stun"}

func ValidDesyncBlob(name string) bool {
	if desyncContains(DesyncBlobs, name) {
		return true
	}
	var data []byte
	var err error
	if strings.HasPrefix(name, "hex:") {
		data, err = hex.DecodeString(strings.TrimPrefix(name, "hex:"))
	} else if strings.HasPrefix(name, "base64:") {
		data, err = base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(name, "base64:"))
	} else {
		return false
	}
	return err == nil && len(data) > 0 && len(data) <= 60000
}
