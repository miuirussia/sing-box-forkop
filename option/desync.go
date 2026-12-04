package option

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing/common/json/badoption"
)

// DesyncOptions is an ordered, protocol-filtered program. Dialer and learning
// settings are independent of the packets emitted by its profiles.
type DesyncOptions struct {
	DialerOptions
	Preset   string                 `json:"preset,omitempty"`
	Profiles []DesyncProfile        `json:"profiles,omitempty"`
	AutoTune *bool                  `json:"auto_tune,omitempty"`
	Adaptive *DesyncAdaptiveOptions `json:"adaptive,omitempty"`
}

type DesyncProfile struct {
	Name     string        `json:"name,omitempty"`
	Network  string        `json:"network"`
	Ports    []string      `json:"ports,omitempty"`
	Payload  []string      `json:"payload,omitempty"`
	OutRange string        `json:"out_range,omitempty"`
	Stages   []DesyncStage `json:"stages"`
}

type DesyncAdaptiveOptions struct {
	MaxAttempts   int                `json:"max_attempts,omitempty"`
	MaxConcurrent int                `json:"max_concurrent,omitempty"`
	MaxEntries    int                `json:"max_entries,omitempty"`
	TTL           badoption.Duration `json:"ttl,omitempty"`
	Timeout       badoption.Duration `json:"timeout,omitempty"`
	MaxBuffer     int                `json:"max_buffer,omitempty"`
	NetworkID     string             `json:"network_id,omitempty"`
	Candidates    []string           `json:"candidates,omitempty"`
	present       map[string]json.RawMessage
}

type desyncAdaptiveJSON DesyncAdaptiveOptions

func (a *DesyncAdaptiveOptions) UnmarshalJSON(data []byte) error {
	var value desyncAdaptiveJSON
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&value); err != nil {
		return err
	}
	*a = DesyncAdaptiveOptions(value)
	if err := json.Unmarshal(data, &a.present); err != nil {
		return err
	}
	for key, value := range a.present {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fmt.Errorf("adaptive %s cannot be null", key)
		}
	}
	return nil
}

type desyncOptionsJSON DesyncOptions

func decodeDesyncObject(data []byte, target any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("unexpected trailing JSON")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	if fields == nil {
		return fmt.Errorf("desync requires an object")
	}
	for key, raw := range fields {
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return fmt.Errorf("%s cannot be null", key)
		}
	}
	return nil
}

// Preserve explicitly empty programs, which disable packet transformations.
func (o DesyncOptions) MarshalJSON() ([]byte, error) {
	data, err := json.Marshal(desyncOptionsJSON(o))
	if err != nil {
		return nil, err
	}
	if o.Profiles == nil || len(o.Profiles) > 0 {
		return data, nil
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(data, &fields); err != nil {
		return nil, err
	}
	fields["profiles"] = json.RawMessage("[]")
	return json.Marshal(fields)
}

func (a DesyncAdaptiveOptions) MarshalJSON() ([]byte, error) {
	data, err := json.Marshal(desyncAdaptiveJSON(a))
	if err != nil {
		return nil, err
	}
	if a.Candidates == nil || len(a.Candidates) > 0 {
		return data, nil
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(data, &fields); err != nil {
		return nil, err
	}
	fields["candidates"] = json.RawMessage("[]")
	return json.Marshal(fields)
}

func (o *DesyncOptions) UnmarshalJSON(data []byte) error {
	var value desyncOptionsJSON
	if err := decodeDesyncObject(data, &value); err != nil {
		return err
	}
	*o = DesyncOptions(value)
	return nil
}

type desyncProfileJSON DesyncProfile

func (p *DesyncProfile) UnmarshalJSON(data []byte) error {
	var value desyncProfileJSON
	if err := decodeDesyncObject(data, &value); err != nil {
		return err
	}
	*p = DesyncProfile(value)
	return nil
}

var desyncPosition = regexp.MustCompile(`^(?:-?[0-9]+|(?:sni|host|midsld|sniext|endhost|extlen)(?:[+-][0-9]+)?)$`)
var DesyncPayloads = []string{"all", "tls_client_hello", "http_req", "quic_initial", "stun", "discord_ip_discovery", "unknown"}

func desyncContains(values []string, value string) bool { return slices.Contains(values, value) }

// NormalizeDesyncOptions resolves a preset exactly once. Explicit profiles replace
// the preset program as a whole; packet modifiers never leak between stages.
func NormalizeDesyncOptions(o DesyncOptions) (DesyncOptions, error) {
	defaultAuto := o.Profiles == nil && (o.Preset == "" || o.Preset == "auto")
	if o.Profiles == nil {
		preset := o.Preset
		if preset == "" {
			preset = "auto"
		}
		profiles, ok := desyncPreset(preset)
		if !ok {
			return o, fmt.Errorf("unknown desync preset %q", preset)
		}
		o.Profiles = profiles
	} else if o.Preset != "" && !slices.Contains(DesyncPresets, o.Preset) {
		return o, fmt.Errorf("unknown desync preset %q", o.Preset)
	}
	if o.AutoTune == nil {
		enabled := defaultAuto
		o.AutoTune = &enabled
	}
	if len(o.Profiles) > 32 {
		return o, fmt.Errorf("desync supports at most 32 profiles")
	}
	for i, p := range o.Profiles {
		if err := ValidateDesyncProfile(p); err != nil {
			return o, fmt.Errorf("profile %d: %w", i+1, err)
		}
	}
	if o.Adaptive != nil && !*o.AutoTune {
		return o, fmt.Errorf("adaptive requires auto_tune=true")
	}
	if *o.AutoTune {
		a := DesyncAdaptiveOptions{}
		if o.Adaptive != nil {
			a = *o.Adaptive
		}
		for key, zero := range map[string]bool{"max_attempts": a.MaxAttempts == 0, "max_concurrent": a.MaxConcurrent == 0, "max_entries": a.MaxEntries == 0, "ttl": a.TTL == 0, "timeout": a.Timeout == 0, "max_buffer": a.MaxBuffer == 0} {
			if _, explicit := a.present[key]; explicit && zero {
				return o, fmt.Errorf("adaptive %s must be positive", key)
			}
		}
		if a.MaxAttempts == 0 {
			a.MaxAttempts = 3
		}
		if a.MaxConcurrent == 0 {
			a.MaxConcurrent = 2
		}
		if a.MaxEntries == 0 {
			a.MaxEntries = 1024
		}
		if a.TTL == 0 {
			a.TTL = badoption.Duration(24 * time.Hour)
		}
		if a.Timeout == 0 {
			a.Timeout = badoption.Duration(10 * time.Second)
		}
		if a.MaxBuffer == 0 {
			a.MaxBuffer = 32768
		}
		if a.MaxAttempts < 1 || a.MaxAttempts > 8 || a.MaxConcurrent < 1 || a.MaxConcurrent > 16 || a.MaxEntries < 16 || a.MaxEntries > 16384 || time.Duration(a.TTL) < time.Minute || time.Duration(a.TTL) > 7*24*time.Hour || time.Duration(a.Timeout) < time.Second || time.Duration(a.Timeout) > time.Minute || a.MaxBuffer < 512 || a.MaxBuffer > 65536 || len(a.NetworkID) > 256 {
			return o, fmt.Errorf("adaptive limits out of bounds")
		}
		if len(a.Candidates) > 32 {
			return o, fmt.Errorf("adaptive supports at most 32 candidates")
		}
		for _, name := range a.Candidates {
			if !slices.Contains(DesyncPresets, name) || name == "auto" {
				return o, fmt.Errorf("invalid adaptive candidate %q", name)
			}
		}
		a.Candidates = slices.Clone(a.Candidates)
		o.Adaptive = &a
	}
	return o, nil
}

func ValidateDesyncProfile(p DesyncProfile) error {
	if len(p.Name) > 128 {
		return fmt.Errorf("profile name exceeds 128 bytes")
	}
	if p.Network != "tcp" && p.Network != "udp" {
		return fmt.Errorf("network must be tcp or udp")
	}
	if len(p.Ports) > 64 {
		return fmt.Errorf("too many port ranges")
	}
	for _, port := range p.Ports {
		if _, _, err := ParseDesyncPorts(port); err != nil {
			return err
		}
	}
	if err := validateDesyncPayloads(p.Payload); err != nil {
		return err
	}
	if p.OutRange != "" {
		if _, _, err := ParseDesyncUDPRange(p.OutRange); err != nil {
			return err
		}
	}
	if p.Network == "tcp" && p.OutRange != "" {
		return fmt.Errorf("out_range is only supported for UDP datagrams")
	}
	if err := ValidateDesyncChain(p.Stages); err != nil {
		return err
	}
	for i, s := range p.Stages {
		if s.Kind == "tlsrec" && i != 0 {
			return fmt.Errorf("tlsrec must be the first stage")
		}
		if s.Kind == "split" && i != len(p.Stages)-1 {
			return fmt.Errorf("split must be the last stage")
		}
		if p.Network == "udp" && s.Kind != "fake" && s.Kind != "udplen" {
			return fmt.Errorf("%s requires TCP", s.Kind)
		}
		if p.Network == "tcp" && s.Kind == "udplen" {
			return fmt.Errorf("udplen requires UDP")
		}
		if p.Network == "udp" && (s.TCPSeq != 0 || s.TCPAck != 0 || s.TCPTS != 0 || s.TCPTSUp || s.TCPMD5 || s.BadSum || s.FlagsSet != "" || s.FlagsUnset != "" || s.IPID != "" || s.TLSMod != "" || s.IPAutoTTL != "" || s.Delay != 0) {
			return fmt.Errorf("TCP packet modifiers are not supported for UDP")
		}
	}
	return nil
}

func validateDesyncPayloads(values []string) error {
	if len(values) > len(DesyncPayloads) {
		return fmt.Errorf("too many payload filters")
	}
	seen := map[string]bool{}
	for _, value := range values {
		if !slices.Contains(DesyncPayloads, value) || seen[value] {
			return fmt.Errorf("invalid or duplicate payload %q", value)
		}
		seen[value] = true
	}
	return nil
}

func ParseDesyncPorts(spec string) (int, int, error) {
	a, b, ok := strings.Cut(spec, "-")
	if !ok {
		b = a
	}
	first, e1 := strconv.Atoi(a)
	last, e2 := strconv.Atoi(b)
	if e1 != nil || e2 != nil || first < 1 || last < first || last > 65535 {
		return 0, 0, fmt.Errorf("invalid port range %q", spec)
	}
	return first, last, nil
}

func ParseDesyncUDPRange(spec string) (int, int, error) {
	if spec == "" {
		return 1, 1, nil
	}
	a, b, ok := strings.Cut(spec, ":")
	first, e1 := strconv.Atoi(a)
	last, e2 := strconv.Atoi(b)
	if !ok || e1 != nil || e2 != nil || first < 1 || last < first || last > 1024 {
		return 0, 0, fmt.Errorf("out_range requires 1 <= start <= end <= 1024")
	}
	return first, last, nil
}

func ParseDesyncStrategy(s string) (DesyncOptions, error) {
	values := map[string]json.RawMessage{}
	fields := DesyncStrategyFields()
	s = strings.TrimSpace(s)
	if len(s) > 131072 {
		return DesyncOptions{}, fmt.Errorf("strategy exceeds 128 KiB")
	}
	for s != "" {
		eq := strings.IndexByte(s, '=')
		if eq <= 0 || strings.ContainsAny(s[:eq], " \t\r\n") {
			return DesyncOptions{}, fmt.Errorf("expected key=value")
		}
		key := s[:eq]
		s = s[eq+1:]
		if _, ok := values[key]; ok {
			return DesyncOptions{}, fmt.Errorf("duplicate strategy key %q", key)
		}
		field, allowed := fields[key]
		if !allowed {
			return DesyncOptions{}, fmt.Errorf("%s is not a strategy token", key)
		}
		valueType := field.Type
		for valueType.Kind() == reflect.Pointer {
			valueType = valueType.Elem()
		}
		structured := valueType.Kind() == reflect.Struct || valueType.Kind() == reflect.Map || valueType.Kind() == reflect.Slice || valueType.Kind() == reflect.Array
		if structured && (valueType.Kind() != reflect.Slice || strings.HasPrefix(s, "[")) {
			dec := json.NewDecoder(strings.NewReader(s))
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return DesyncOptions{}, fmt.Errorf("%s: %w", key, err)
			}
			s = s[dec.InputOffset():]
			if s != "" && !strings.ContainsAny(s[:1], " \r\n\t") {
				return DesyncOptions{}, fmt.Errorf("expected whitespace after %s JSON", key)
			}
			values[key] = raw
			s = strings.TrimSpace(s)
			continue
		}
		var token string
		if strings.HasPrefix(s, "\"") {
			dec := json.NewDecoder(strings.NewReader(s))
			if err := dec.Decode(&token); err != nil {
				return DesyncOptions{}, err
			}
			s = s[dec.InputOffset():]
			if s != "" && !strings.ContainsAny(s[:1], " \r\n\t") {
				return DesyncOptions{}, fmt.Errorf("expected space after quoted value")
			}
		} else {
			end := strings.IndexAny(s, " \t\r\n")
			if end < 0 {
				end = len(s)
			}
			token = s[:end]
			s = s[end:]
		}
		switch {
		case valueType == reflect.TypeFor[badoption.Duration]():
			b, _ := json.Marshal(token)
			values[key] = b
		case valueType.Kind() >= reflect.Int && valueType.Kind() <= reflect.Int64:
			if _, err := strconv.ParseInt(token, 10, valueType.Bits()); err != nil {
				return DesyncOptions{}, fmt.Errorf("%s must be an integer", key)
			}
			values[key] = json.RawMessage(token)
		case valueType.Kind() >= reflect.Uint && valueType.Kind() <= reflect.Uint64:
			if _, err := strconv.ParseUint(token, 10, valueType.Bits()); err != nil {
				return DesyncOptions{}, fmt.Errorf("%s must be an unsigned integer", key)
			}
			values[key] = json.RawMessage(token)
		case valueType.Kind() == reflect.Float32 || valueType.Kind() == reflect.Float64:
			if _, err := strconv.ParseFloat(token, valueType.Bits()); err != nil {
				return DesyncOptions{}, fmt.Errorf("%s must be a number", key)
			}
			values[key] = json.RawMessage(token)
		case valueType.Kind() == reflect.Bool:
			if token != "true" && token != "false" {
				return DesyncOptions{}, fmt.Errorf("%s must be true or false", key)
			}
			values[key] = json.RawMessage(token)
		case valueType.Kind() == reflect.Slice && valueType.Elem().Kind() == reflect.String:
			b, _ := json.Marshal(strings.Split(token, ","))
			values[key] = b
		default:
			b, _ := json.Marshal(token)
			values[key] = b
		}
		s = strings.TrimSpace(s)
	}
	b, _ := json.Marshal(values)
	var result DesyncOptions
	err := json.Unmarshal(b, &result)
	return result, err
}

func ExportDesyncStrategy(o DesyncOptions) (string, error) {
	o.DialerOptions = DialerOptions{}
	data, err := json.Marshal(o)
	return string(data), err
}
