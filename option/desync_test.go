package option

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestDesyncPrograms(t *testing.T) {
	for _, name := range DesyncPresets {
		t.Run(name, func(t *testing.T) {
			o, err := NormalizeDesyncOptions(DesyncOptions{Preset: name})
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := ExportDesyncStrategy(o)
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := DecodeDesyncStrategy(encoded)
			if err != nil {
				t.Fatal(err)
			}
			normalized, err := NormalizeDesyncOptions(decoded)
			if err != nil {
				t.Fatal(err)
			}
			a, _ := json.Marshal(o)
			b, _ := json.Marshal(normalized)
			if string(a) != string(b) {
				t.Fatalf("normalization changed program: %s -> %s", a, b)
			}
		})
	}
}

func TestDesyncRejectsInvalidPrograms(t *testing.T) {
	for _, input := range []string{
		`{"mode":"split"}`, `{"preset":"zapret-21"}`, `{"split_pos":"1"}`, `{"chain":[]}`,
		`null`, `{"profiles":null}`, `{"profiles":[null]}`,
		`{"profiles":[{"network":"tcp","stages":[{"kind":"magic"}]}]}`,
		`{"profiles":[{"network":"udp","stages":[{"kind":"multisplit","pos":"1"}]}]}`,
		`{"profiles":[{"network":"tcp","stages":[{"kind":"udplen","increment":32}]}]}`,
		`{"profiles":[{"network":"tcp","stages":[{"kind":"split","pos":"1","seqovl":4}]}]}`,
		`{"profiles":[{"network":"udp","ports":["0"],"stages":[{"kind":"fake","blob":"zero4"}]}]}`,
		`{"profiles":[{"network":"udp","stages":[{"kind":"fake","blob":"zero4","tcp_ack":-10}]}]}`,
		`{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":"zero4"},{"kind":"tlsrec","pos":"6"}]}]}`,
		`{"profiles":[{"network":"tcp","stages":[{"kind":"split","pos":"1"},{"kind":"fake","blob":"zero4"}]}]}`,
		`{"profiles":[{"network":"udp","stages":[{"kind":"udplen","increment":65508}]}]}`,
		`{"auto_tune":false,"adaptive":{}}`, `{"adaptive":{"max_attempts":0}}`,
		`{"adaptive":{"candidates":["zapret-1"]}}`,
	} {
		t.Run(input, func(t *testing.T) {
			var o DesyncOptions
			err := json.Unmarshal([]byte(input), &o)
			if err == nil {
				_, err = NormalizeDesyncOptions(o)
			}
			if err == nil {
				t.Fatal("invalid program accepted")
			}
		})
	}
}

func TestDesyncCustomProfilesReplacePreset(t *testing.T) {
	input := `{"preset":"flowseal-general","profiles":[{"network":"tcp","stages":[{"kind":"split","pos":"2"}]}],"auto_tune":false}`
	var o DesyncOptions
	if err := json.Unmarshal([]byte(input), &o); err != nil {
		t.Fatal(err)
	}
	o, err := NormalizeDesyncOptions(o)
	if err != nil {
		t.Fatal(err)
	}
	if len(o.Profiles) != 1 || o.Profiles[0].Stages[0].Pos != "2" || *o.AutoTune {
		t.Fatal("preset leaked into explicit program")
	}
	for _, input := range []string{`{"profiles":[]}`, `{"preset":"auto","profiles":[],"auto_tune":false}`} {
		var o DesyncOptions
		if err := json.Unmarshal([]byte(input), &o); err != nil {
			t.Fatal(err)
		}
		o, err = NormalizeDesyncOptions(o)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(o)
		if !strings.Contains(string(data), `"profiles":[]`) {
			t.Fatalf("empty program lost: %s", data)
		}
		var decoded DesyncOptions
		if err = json.Unmarshal(data, &decoded); err != nil {
			t.Fatal(err)
		}
		decoded, err = NormalizeDesyncOptions(decoded)
		if err != nil || len(decoded.Profiles) != 0 {
			t.Fatal("empty program became default program")
		}
	}
}

func TestDesyncAutoDefaultsAndIsolation(t *testing.T) {
	o, err := NormalizeDesyncOptions(DesyncOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if o.AutoTune == nil || !*o.AutoTune || o.Adaptive == nil || o.Adaptive.MaxAttempts != 3 {
		t.Fatal("default auto learning missing")
	}
	o.Profiles[0].Stages[0].Pos = "99"
	another, err := NormalizeDesyncOptions(DesyncOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(o.Profiles, another.Profiles) {
		t.Fatal("preset storage aliases instances")
	}
}
