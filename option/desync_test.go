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
		`{"profiles":[{"network":"tcp","stages":[{"kind":"stunpad","increment":32}]}]}`,
		`{"profiles":[{"network":"udp","stages":[{"kind":"stunpad","increment":0}]}]}`,
		`{"profiles":[{"network":"udp","stages":[{"kind":"stunpad","increment":-1}]}]}`,
		`{"profiles":[{"network":"udp","stages":[{"kind":"stunpad","increment":64001}]}]}`,
		`{"profiles":[{"network":"udp","stages":[{"kind":"stunpad","increment":32,"tcp_md5":true}]}]}`,
		`{"profiles":[{"network":"udp","stages":[{"kind":"stunpad","increment":32,"min":100,"max":50}]}]}`,
		`{"auto_tune":false,"adaptive":{}}`, `{"adaptive":{"max_attempts":0}}`,
		`{"auto_tune":false,"fallback":"backup"}`,
		`{"adaptive":{"candidates":["zapret-1"]}}`,
		`{"adaptive":{"candidates":["stun-padding"]}}`,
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

func TestDesyncExtendedProgramsValidateAndRoundTrip(t *testing.T) {
	for _, test := range []struct {
		name, input string
		valid       bool
	}{
		{name: "custom TCP and UDP", input: `{"preset":"auto","adaptive":{"programs":[{"name":"custom","socket":{"wsize":64,"wscale":1},"profiles":[{"network":"tcp","stages":[{"kind":"oob","pos":"midsld"}]},{"network":"udp","stages":[{"kind":"fake","blob":"quic_initial","sni_pool":["example.org"],"ip_ttl":3}]}]}]}}`, valid: true},
		{name: "SNI deletion", input: `{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":"reasm_data","tls_mod":"sni_del","tcp_md5":true}]}]}`, valid: true},
		{name: "conflicting SNI", input: `{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":"reasm_data","tls_mod":"sni_del","sni_pool":["example.org"]}]}]}`},
		{name: "invalid window scale", input: `{"socket":{"wscale":15}}`},
		{name: "invalid fragment alignment", input: `{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":"zero4","ip_fragment":9}]}]}`},
		{name: "ignored OOB modifier", input: `{"profiles":[{"network":"tcp","stages":[{"kind":"oob","pos":"1","tcp_md5":true}]}]}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			var options DesyncOptions
			err := json.Unmarshal([]byte(test.input), &options)
			if err == nil {
				options, err = NormalizeDesyncOptions(options)
			}
			if (err == nil) != test.valid {
				t.Fatalf("valid=%v err=%v", test.valid, err)
			}
			if err == nil {
				data, err := json.Marshal(options)
				if err != nil {
					t.Fatal(err)
				}
				var roundtrip DesyncOptions
				if err = json.Unmarshal(data, &roundtrip); err != nil {
					t.Fatal(err)
				}
				if _, err = NormalizeDesyncOptions(roundtrip); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestDesyncSYNDataRejectedBeforeConnect(t *testing.T) {
	for _, blob := range []string{"quic_initial", "quic_initial_v2", "udp_opaque", "quic_google2", "hex:" + strings.Repeat("aa", 1201)} {
		t.Run(blob[:min(len(blob), 32)], func(t *testing.T) {
			if _, err := NormalizeDesyncOptions(DesyncOptions{Socket: &DesyncSocketOptions{SYNData: blob}}); err == nil {
				t.Fatal("unsupported or oversized SYN payload accepted")
			}
		})
	}
	for _, input := range []string{`{"socket":{"wscale":null}}`, `{"socket":{"ignored":true}}`, `{"preset":"auto","adaptive":{"programs":[{"profiles":null}]}}`} {
		var decoded DesyncOptions
		if err := json.Unmarshal([]byte(input), &decoded); err == nil {
			t.Fatalf("invalid socket/program accepted: %s", input)
		}
	}
}

func TestDesyncSocketControlsRejectDetour(t *testing.T) {
	for _, control := range []struct{ name, socket string }{
		{"window", `{"wsize":4096}`},
		{"scale", `{"wscale":1}`},
		{"SYN payload", `{"syndata":"zero4","syn_ttl":2}`},
		{"TTL observation", `{"observe_ttl":true}`},
	} {
		for _, mode := range []struct{ name, config string }{
			{"manual", `{"preset":"none","socket":` + control.socket + `}`},
			{"adaptive base", `{"preset":"auto","socket":` + control.socket + `}`},
			{"adaptive program", `{"preset":"auto","adaptive":{"programs":[{"profiles":[],"socket":` + control.socket + `}]}}`},
		} {
			t.Run(control.name+"/"+mode.name, func(t *testing.T) {
				var options DesyncOptions
				if err := json.Unmarshal([]byte(mode.config), &options); err != nil {
					t.Fatal(err)
				}
				if _, err := NormalizeDesyncOptions(options); err != nil {
					t.Fatalf("direct socket controls rejected: %v", err)
				}
				options.Detour = OutboundReference{Tag: "base"}
				if _, err := NormalizeDesyncOptions(options); err == nil || !strings.Contains(err.Error(), "socket") || !strings.Contains(err.Error(), "detour") {
					t.Fatalf("silently ignored socket controls need a clear validation error, got %v", err)
				}
			})
		}
	}
	if _, err := NormalizeDesyncOptions(DesyncOptions{Preset: "auto", DialerOptions: DialerOptions{Detour: OutboundReference{Tag: "base"}}}); err != nil {
		t.Fatalf("detour without socket controls rejected: %v", err)
	}
}
