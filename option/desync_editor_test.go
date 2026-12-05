package option

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestDesyncStrategySchema(t *testing.T) {
	t.Parallel()
	data, err := DesyncStrategySchema()
	if err != nil {
		t.Fatal(err)
	}
	var root struct {
		Properties           map[string]json.RawMessage `json:"properties"`
		AdditionalProperties bool                       `json:"additionalProperties"`
	}
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	if len(root.Properties) != len(DesyncStrategyFields()) || root.AdditionalProperties {
		t.Fatal("strategy schema must contain exactly the portable fields")
	}
	for _, name := range []string{"routing_mark", "bind_interface", "detour", "domain_resolver"} {
		if _, exists := root.Properties[name]; exists {
			t.Fatalf("dialer control %s leaked into the editor contract", name)
		}
	}
	for name := range DesyncStrategyFields() {
		if _, exists := root.Properties[name]; !exists {
			t.Fatalf("strategy field %s is missing from the editor schema", name)
		}
	}
}

func TestDecodeDesyncStrategy(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name  string
		input string
		valid bool
	}{
		{"explicit values", `{"preset":"split","auto_tune":false,"profiles":[]}`, true},
		{"typed string", `preset=flowseal-general auto_tune=false`, true},
		{"stage array", `profiles=[{"network":"tcp","stages":[{"kind":"tcpseg","pos":"0,1"}]}]`, true},
		{"STUN padding", `profiles=[{"network":"udp","payload":["stun"],"stages":[{"kind":"stunpad","increment":32,"pattern":"hex:abcd"}]}]`, true},
		{"mark JSON", `{"routing_mark":123}`, false},
		{"interface JSON", `{"bind_interface":"wan"}`, false},
		{"detour token", `detour=proxy`, false},
		{"recursive token", `strategy=mode=split`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := DecodeDesyncStrategy(test.input)
			if (err == nil) != test.valid {
				t.Fatalf("valid=%v: %v", test.valid, err)
			}
		})
	}
}

func TestDesyncPresetDescriptions(t *testing.T) {
	t.Parallel()
	entries, err := DesyncPresetDescriptions()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(DesyncPresets) {
		t.Fatal("editor catalogue must cover every advertised preset")
	}
	for i, entry := range entries {
		t.Run(entry.Name, func(t *testing.T) {
			if entry.Name != DesyncPresets[i] || entry.Title == "" {
				t.Fatal("missing preset identity")
			}
			want, err := NormalizeDesyncOptions(DesyncOptions{Preset: entry.Name})
			if err != nil {
				t.Fatal(err)
			}
			gotJSON, _ := json.Marshal(entry.Options)
			wantJSON, _ := json.Marshal(want)
			var got, expected map[string]any
			_ = json.Unmarshal(gotJSON, &got)
			_ = json.Unmarshal(wantJSON, &expected)
			if !reflect.DeepEqual(got, expected) {
				t.Fatal("editor recipe differs from effective core defaults")
			}
		})
	}
}
