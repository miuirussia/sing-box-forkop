package option

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/sagernet/sing-box/schema"
)

// DesyncStrategyFields excludes dialer controls owned by the embedding application.
func DesyncStrategyFields() map[string]reflect.StructField {
	fields := make(map[string]reflect.StructField)
	t := reflect.TypeFor[DesyncOptions]()
	for i := range t.NumField() {
		field := t.Field(i)
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if field.IsExported() && !field.Anonymous && name != "" && name != "-" {
			fields[name] = field
		}
	}
	return fields
}

// DecodeDesyncStrategy accepts only strategy fields, including in JSON input.
// A complete outbound configuration still uses DesyncOptions.UnmarshalJSON.
func DecodeDesyncStrategy(input string) (DesyncOptions, error) {
	if !strings.HasPrefix(strings.TrimSpace(input), "{") {
		return ParseDesyncStrategy(input)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(input), &fields); err != nil {
		return DesyncOptions{}, err
	}
	allowed := DesyncStrategyFields()
	for key := range fields {
		if _, ok := allowed[key]; !ok {
			return DesyncOptions{}, fmt.Errorf("%s is not a strategy parameter", key)
		}
	}
	var options DesyncOptions
	err := json.Unmarshal([]byte(input), &options)
	return options, err
}

type desyncStrategySchema struct{}

func (desyncStrategySchema) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	full, err := (DesyncOptions{}).DescribeSchema(builder)
	if err != nil {
		return nil, err
	}
	strategy := schema.StrictObject()
	names := make([]string, 0, len(DesyncStrategyFields()))
	for key := range DesyncStrategyFields() {
		names = append(names, key)
	}
	sort.Strings(names)
	for _, key := range names {
		if node, ok := full.Properties.Get(key); ok {
			strategy.Properties.Put(key, node)
		}
	}
	return strategy, nil
}

// DesyncStrategySchema describes portable field types and bounds. Cross-field
// and platform constraints remain authoritative in NormalizeDesyncOptions/Validate.
func DesyncStrategySchema() (json.RawMessage, error) {
	return schema.Generate(context.Background(), reflect.TypeFor[desyncStrategySchema]())
}

type DesyncPresetDescription struct {
	Name    string        `json:"name"`
	Title   string        `json:"title"`
	Options DesyncOptions `json:"options"`
}

// DesyncPresetDescriptions gives editors the exact defaults for every preset;
// callers never need to know a preset's spelling, count, or implementation.
func DesyncPresetDescriptions() ([]DesyncPresetDescription, error) {
	descriptions := make([]DesyncPresetDescription, 0, len(DesyncPresets))
	for _, name := range DesyncPresets {
		options, err := NormalizeDesyncOptions(DesyncOptions{Preset: name})
		if err != nil {
			return nil, fmt.Errorf("describe preset %s: %w", name, err)
		}
		entry := DesyncPresetDescription{Name: name, Title: name, Options: options}
		descriptions = append(descriptions, entry)
	}
	return descriptions, nil
}

// DesyncProbePresets supplies bounded default candidates for each probe kind.
func DesyncProbePresets() map[string][]string {
	return map[string][]string{
		"tls":        {"split", "tlsrec", "flowseal-general"},
		"http":       {"split", "tlsrec", "flowseal-general"},
		"http_plain": {"split", "flowseal-general", "flowseal-fake-tls-auto"},
		"quic":       {"flowseal-general", "flowseal-fake-tls-auto"},
	}
}

// DesyncStageParameters lets editors show only arguments accepted by each operation.
// Validation remains authoritative when an explicit program is imported or saved.
func DesyncStageParameters() map[string][]string {
	result := make(map[string][]string, len(desyncChainKinds))
	t := reflect.TypeFor[DesyncStage]()
	for _, kind := range desyncChainKinds {
		for i := range t.NumField() {
			key, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
			if key != "" && desyncStageArgument(kind, key) {
				result[kind] = append(result[kind], key)
			}
		}
	}
	return result
}
