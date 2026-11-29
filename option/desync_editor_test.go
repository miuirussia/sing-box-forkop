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
		{"explicit values", `{"preset":"custom","auto_tune":false,"seqovl":0}`, true},
		{"typed string", `mode=fake_split auto_tune=false repeats=2`, true},
		{"stage array", `mode=chain chain=[{"kind":"tcpseg","pos":"0,1"}]`, true},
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

func TestDesyncCompositePresence(t *testing.T) {
	t.Parallel()
	input := `{"mode":"chain","chain":[{"kind":"tcpseg","pos":"0,1","tcp_seq":0,"badsum":false}]}`
	options, err := DecodeDesyncStrategy(input)
	if err != nil {
		t.Fatal(err)
	}
	for _, normalize := range []bool{false, true} {
		if normalize {
			options, err = NormalizeDesyncOptions(options)
			if err != nil {
				t.Fatal(err)
			}
		}
		data, err := json.Marshal(options)
		if err != nil {
			t.Fatal(err)
		}
		var value struct {
			Chain []map[string]any `json:"chain"`
		}
		if err = json.Unmarshal(data, &value); err != nil {
			t.Fatal(err)
		}
		if value.Chain[0]["tcp_seq"] != float64(0) || value.Chain[0]["badsum"] != false {
			t.Fatalf("lost explicit stage values: %s", data)
		}
	}
}
