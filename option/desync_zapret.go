package option

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// DesyncStage describes one supported Zapret2 operation. Zero repeats means one
// transmission. Packet modifiers apply to the fakes of faked* and hostfakesplit.
type DesyncStage struct {
	Kind          string `json:"kind"`
	Blob          string `json:"blob,omitempty"`
	Pos           string `json:"pos,omitempty"`
	TLSMod        string `json:"tls_mod,omitempty"`
	Host          string `json:"host,omitempty"`
	MidHost       string `json:"midhost,omitempty"`
	DisorderAfter bool   `json:"disorder_after,omitempty"`
	NoFake2       bool   `json:"nofake2,omitempty"`
	NoDrop        bool   `json:"nodrop,omitempty"`
	SeqOvl        int    `json:"seqovl,omitempty"`
	Repeats       int    `json:"repeats,omitempty"`
	TCPSeq        int32  `json:"tcp_seq,omitempty"`
	TCPAck        int32  `json:"tcp_ack,omitempty"`
	TCPTS         int32  `json:"tcp_ts,omitempty"`
	TCPTSUp       bool   `json:"tcp_ts_up,omitempty"`
	TCPMD5        bool   `json:"tcp_md5,omitempty"`
	FlagsSet      string `json:"tcp_flags_set,omitempty"`
	FlagsUnset    string `json:"tcp_flags_unset,omitempty"`
	BadSum        bool   `json:"badsum,omitempty"`
	IPTTL         int    `json:"ip_ttl,omitempty"`
	IPAutoTTL     string `json:"ip_autottl,omitempty"`
	IPID          string `json:"ip_id,omitempty"`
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

// DesyncProfile retains the upstream profile identity alongside its compiled chain.
type DesyncProfile struct {
	Number int           `json:"number"`
	Family int           `json:"family"`
	Name   string        `json:"name"`
	Preset string        `json:"preset"`
	Chain  []DesyncStage `json:"chain"`
}

// Source: igareck/anti-dpi-for-russia, linux/data/catalogue.json at
// fb5049517f69ece3dd1499f8a507d9a2ef9fdfdf. Args and Init remain embedded so every
// operation can be checked against the pinned source, including SNI initializers.
//
//go:embed zapret_catalogue.json
var desyncZapretCatalogue []byte

type desyncZapretRow struct {
	Number int
	Family int
	Name   string
	Args   []string
	Init   string
}

var desyncZapretProfiles = func() []DesyncProfile {
	var catalogue struct {
		CatalogueInfo struct {
			ProfileCount int
			FamilyCount  int
		}
		ProfileRows []desyncZapretRow
	}
	if err := json.Unmarshal(desyncZapretCatalogue, &catalogue); err != nil {
		panic(fmt.Sprintf("invalid embedded Zapret catalogue: %v", err))
	}
	if catalogue.CatalogueInfo.ProfileCount < 1 || catalogue.CatalogueInfo.FamilyCount < 1 || len(catalogue.ProfileRows) != catalogue.CatalogueInfo.ProfileCount {
		panic("embedded Zapret catalogue does not match its declared profile/family counts")
	}
	profiles := make([]DesyncProfile, len(catalogue.ProfileRows))
	for i, row := range catalogue.ProfileRows {
		chain, err := compileDesyncZapret(row)
		if err != nil || row.Number != i+1 || row.Family < 1 || row.Family > catalogue.CatalogueInfo.FamilyCount || row.Name == "" {
			panic(fmt.Sprintf("invalid embedded Zapret profile %d: %v", row.Number, err))
		}
		profiles[i] = DesyncProfile{row.Number, row.Family, row.Name, "zapret-" + strconv.Itoa(row.Number), chain}
	}
	return profiles
}()

// DesyncZapretProfiles returns the complete pinned catalogue, in profile order.
// The caller owns both the returned slice and every profile's chain.
func DesyncZapretProfiles() []DesyncProfile {
	profiles := slices.Clone(desyncZapretProfiles)
	for i := range profiles {
		profiles[i].Chain = slices.Clone(profiles[i].Chain)
	}
	return profiles
}

func desyncZapretPresetNames() []string {
	names := make([]string, len(desyncZapretProfiles))
	for i, profile := range desyncZapretProfiles {
		names[i] = profile.Preset
	}
	return names
}

func desyncZapretPreset(name string) ([]DesyncStage, bool) {
	for _, profile := range desyncZapretProfiles {
		if profile.Preset == name {
			return slices.Clone(profile.Chain), true
		}
	}
	return nil, false
}

var desyncChainKinds = []string{"fake", "multisplit", "multidisorder", "hostfakesplit", "fakeddisorder", "fakedsplit", "tcpseg"}

// desyncStageArgument is the supported subset of Zapret2, rather than a pass
// through for arbitrary Lua arguments. The same check covers JSON and source Args.
func desyncStageArgument(kind, key string) bool {
	if !desyncContains(desyncChainKinds, kind) {
		return false
	}
	switch key {
	case "kind", "blob", "repeats", "tcp_seq", "tcp_ack", "tcp_ts", "tcp_ts_up", "tcp_md5", "tcp_flags_set", "tcp_flags_unset", "badsum", "ip_ttl", "ip_autottl", "ip_id":
		return true
	case "tls_mod":
		// A named TLS blob initializer also applies before segmentation.
		return kind == "fake" || kind == "multisplit"
	case "pos", "seqovl":
		return kind != "fake" && kind != "hostfakesplit"
	case "host", "midhost", "disorder_after":
		return kind == "hostfakesplit"
	case "nofake2":
		return kind == "hostfakesplit" || kind == "fakedsplit" || kind == "fakeddisorder"
	case "nodrop":
		return kind != "fake" && kind != "tcpseg"
	default:
		return false
	}
}

var desyncChainAutoTTL = regexp.MustCompile(`^(-?[0-9]+),([0-9]+)-([0-9]+)$`)

// ValidateDesyncChain validates the portable chain format; socket and platform
// requirements are enforced by the engine when the strategy is used.
func ValidateDesyncChain(chain []DesyncStage) error {
	if len(chain) < 1 || len(chain) > 8 {
		return fmt.Errorf("chain must contain 1..8 stages")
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
	if !desyncContains([]string{"", "fake_default_tls", "reasm_data", "0x00000000"}, s.Blob) {
		return fmt.Errorf("unsupported blob %q", s.Blob)
	}
	if s.Kind == "fake" && s.Blob == "" {
		return fmt.Errorf("fake requires blob")
	}
	if s.Kind != "fake" && s.Kind != "hostfakesplit" && s.Pos == "" {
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
		if s.Blob != "fake_default_tls" && s.Blob != "reasm_data" {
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
			} else if !desyncContains([]string{"rnd", "dupsid", "padencap"}, mod) {
				return fmt.Errorf("unsupported tls_mod %q", mod)
			}
			if seen[key] {
				return fmt.Errorf("duplicate tls_mod %q", key)
			}
			seen[key] = true
		}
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
	if !desyncContains([]string{"", "rnd"}, s.IPID) {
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
			if n < 1 || n > 65535 {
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

var desyncZapretInit = regexp.MustCompile(`^public_tls_pattern=assert\(tls_mod\(fake_default_tls,'sni=([^']+)'\),'experimental TLS SNI failed'\)$`)

func compileDesyncZapret(row desyncZapretRow) ([]DesyncStage, error) {
	var initializer string
	if row.Init != "" {
		match := desyncZapretInit.FindStringSubmatch(row.Init)
		if match == nil || !validDesyncStageHost(match[1]) {
			return nil, fmt.Errorf("unsupported initializer %q", row.Init)
		}
		initializer = "sni=" + match[1]
	}
	if len(row.Args) < 2 || row.Args[0] != "--payload=tls_client_hello" {
		return nil, fmt.Errorf("expected TLS ClientHello payload selector")
	}
	var chain []DesyncStage
	usedInit := false
	for _, arg := range row.Args[1:] {
		if !strings.HasPrefix(arg, "--lua-desync=") {
			return nil, fmt.Errorf("unsupported catalogue argument %q", arg)
		}
		parts := strings.Split(strings.TrimPrefix(arg, "--lua-desync="), ":")
		values := map[string]any{"kind": parts[0]}
		for _, token := range parts[1:] {
			key, value, hasValue := strings.Cut(token, "=")
			if !desyncStageArgument(parts[0], key) || key == "kind" {
				return nil, fmt.Errorf("unsupported stage argument %q", token)
			}
			if _, duplicate := values[key]; duplicate {
				return nil, fmt.Errorf("duplicate stage argument %q", key)
			}
			switch key {
			case "disorder_after", "nofake2", "nodrop", "tcp_ts_up", "tcp_md5", "badsum":
				if hasValue {
					return nil, fmt.Errorf("%s must be a flag", key)
				}
				values[key] = true
			case "seqovl", "repeats", "tcp_seq", "tcp_ack", "tcp_ts", "ip_ttl":
				if !hasValue {
					return nil, fmt.Errorf("%s requires an integer", key)
				}
				n, err := strconv.ParseInt(value, 10, 32)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", key, err)
				}
				values[key] = n
			default:
				if !hasValue || value == "" {
					return nil, fmt.Errorf("%s requires a value", key)
				}
				values[key] = value
			}
		}
		if values["blob"] == "public_tls_pattern" {
			if initializer == "" {
				return nil, fmt.Errorf("public_tls_pattern requires initializer")
			}
			values["blob"] = "fake_default_tls"
			mods, _ := values["tls_mod"].(string)
			if mods == "" {
				values["tls_mod"] = initializer
			} else {
				values["tls_mod"] = initializer + "," + mods
			}
			usedInit = true
		}
		data, err := json.Marshal(values)
		if err != nil {
			return nil, err
		}
		var stage DesyncStage
		if err = json.Unmarshal(data, &stage); err != nil {
			return nil, err
		}
		chain = append(chain, stage)
	}
	if initializer != "" && !usedInit {
		return nil, fmt.Errorf("unused catalogue initializer")
	}
	return chain, ValidateDesyncChain(chain)
}
