package option

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/schema"
)

func TestDesyncZapretProfiles(t *testing.T) {
	t.Parallel()
	var source struct {
		Source        struct{ Repository, Commit, Path, SHA256 string }
		CatalogueInfo struct{ ProfileCount, FamilyCount int }
		FamilyRows    []struct {
			Number, Count, First, Last int
		}
		ProfileRows []desyncZapretRow
	}
	if err := json.Unmarshal(desyncZapretCatalogue, &source); err != nil {
		t.Fatal(err)
	}
	if source.Source.Repository != "igareck/anti-dpi-for-russia" || source.Source.Commit != "fb5049517f69ece3dd1499f8a507d9a2ef9fdfdf" || source.Source.Path != "linux/data/catalogue.json" || source.Source.SHA256 != "6790030c69ab74255003e4c7e5a331edb3bb6d5dfac4efaf3bfb004dc358d029" {
		t.Fatalf("unexpected source provenance: %+v", source.Source)
	}
	profiles := DesyncZapretProfiles()
	if len(profiles) != 484 || len(source.ProfileRows) != 484 || source.CatalogueInfo.ProfileCount != 484 || source.CatalogueInfo.FamilyCount != 23 || len(source.FamilyRows) != 23 {
		t.Fatal("incomplete catalogue")
	}
	// Digest of Number, Family, Name, every Args token and Init from the pinned
	// upstream file, independent of whitespace and added provenance metadata.
	hash := sha256.New()
	families := make(map[int]int)
	kinds := make(map[string]int)
	covered := make(map[string]bool)
	for i, row := range source.ProfileRows {
		fmt.Fprintf(hash, "%d\x00%d\x00%s\x00", row.Number, row.Family, row.Name)
		for _, arg := range row.Args {
			fmt.Fprintf(hash, "%s\x00", arg)
		}
		fmt.Fprintf(hash, "%s\n", row.Init)
		profile := profiles[i]
		if profile.Number != i+1 || profile.Number != row.Number || profile.Family != row.Family || profile.Name != row.Name || profile.Preset != fmt.Sprintf("zapret-%d", i+1) || !slices.Contains(DesyncPresets, profile.Preset) {
			t.Fatalf("identity mismatch at profile %d: %+v", i+1, profile)
		}
		families[row.Family]++
		t.Run(profile.Preset, func(t *testing.T) {
			if err := ValidateDesyncChain(profile.Chain); err != nil {
				t.Fatal(err)
			}
			if len(profile.Chain) != len(row.Args)-1 || row.Args[0] != "--payload=tls_client_hello" {
				t.Fatal("stage count or payload selector changed")
			}
			for j, stage := range profile.Chain {
				// Reconstruct the exact source arguments without using the compiler.
				parts := strings.Split(strings.TrimPrefix(row.Args[j+1], "--lua-desync="), ":")
				want := map[string]any{"kind": parts[0]}
				for _, token := range parts[1:] {
					key, value, hasValue := strings.Cut(token, "=")
					if !hasValue {
						want[key] = true
					} else if n, err := strconv.ParseInt(value, 10, 32); err == nil && key != "pos" {
						want[key] = float64(n)
					} else {
						want[key] = value
					}
				}
				if want["blob"] == "public_tls_pattern" {
					sni := strings.TrimSuffix(strings.TrimPrefix(row.Init, "public_tls_pattern=assert(tls_mod(fake_default_tls,'"), "'),'experimental TLS SNI failed')")
					if !strings.HasPrefix(sni, "sni=") || strings.Contains(sni, "'") {
						t.Fatal("unrecognized SNI initializer")
					}
					want["blob"] = "fake_default_tls"
					if mods, ok := want["tls_mod"].(string); ok {
						want["tls_mod"] = sni + "," + mods
					} else {
						want["tls_mod"] = sni
					}
				}
				data, err := json.Marshal(stage)
				if err != nil {
					t.Fatal(err)
				}
				var got map[string]any
				if err = json.Unmarshal(data, &got); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(want, got) {
					t.Fatalf("stage %d diverges from source:\nwant %#v\ngot  %#v", j+1, want, got)
				}
				kinds[stage.Kind]++
				for key := range got {
					covered[key] = true
				}
			}
		})
	}
	if got := fmt.Sprintf("%x", hash.Sum(nil)); got != "f1f2d8ece61aa11cb96e56f5754949f9d884d3e7a1525ec276774e90dd8dca0c" {
		t.Fatalf("source recipes changed: %s", got)
	}
	previous := 0
	for i, family := range source.FamilyRows {
		if family.Number != i+1 || family.First != previous+1 || family.Count != family.Last-family.First+1 || families[family.Number] != family.Count {
			t.Fatalf("family continuity changed: %+v", family)
		}
		for _, profile := range profiles[family.First-1 : family.Last] {
			if profile.Family != family.Number {
				t.Fatalf("profile %d belongs to wrong family", profile.Number)
			}
		}
		previous = family.Last
	}
	wantKinds := map[string]int{"fake": 369, "multisplit": 160, "multidisorder": 10, "hostfakesplit": 89, "fakeddisorder": 174, "fakedsplit": 85, "tcpseg": 3}
	if previous != 484 || !reflect.DeepEqual(kinds, wantKinds) {
		t.Fatalf("stage coverage changed: %+v", kinds)
	}
	stageType := reflect.TypeFor[DesyncStage]()
	for i := 0; i < stageType.NumField(); i++ {
		key := strings.Split(stageType.Field(i).Tag.Get("json"), ",")[0]
		if !covered[key] {
			t.Errorf("stage field %s has no catalogue coverage", key)
		}
	}
}

func TestDesyncZapretRoundTrip(t *testing.T) {
	t.Parallel()
	for _, profile := range DesyncZapretProfiles() {
		t.Run(profile.Preset, func(t *testing.T) {
			o, err := NormalizeDesyncOptions(DesyncOptions{Preset: profile.Preset})
			if err != nil {
				t.Fatal(err)
			}
			if o.Mode != "chain" || o.SplitPos != "" || o.AutoTTL || !reflect.DeepEqual(o.Chain, profile.Chain) {
				t.Fatalf("wrong normalized profile: %+v", o)
			}
			encoded, err := json.Marshal(o)
			if err != nil {
				t.Fatal(err)
			}
			var decoded DesyncOptions
			if err = json.Unmarshal(encoded, &decoded); err != nil {
				t.Fatal(err)
			}
			decoded, err = NormalizeDesyncOptions(decoded)
			if err != nil || !reflect.DeepEqual(decoded.Chain, profile.Chain) {
				t.Fatalf("JSON round trip lost chain: %s, %v", encoded, err)
			}
			exported, err := ExportDesyncStrategy(o)
			if err != nil {
				t.Fatal(err)
			}
			again, err := ParseDesyncStrategy(exported)
			if err != nil {
				t.Fatal(err)
			}
			again, err = NormalizeDesyncOptions(again)
			if err != nil || !reflect.DeepEqual(again.Chain, profile.Chain) || again.Mode != "chain" || again.AutoTTL {
				t.Fatalf("strategy round trip lost chain: %s, %v", exported, err)
			}
			stable, err := ExportDesyncStrategy(again)
			if err != nil || stable != exported {
				t.Fatalf("unstable export: %s -> %s, %v", exported, stable, err)
			}
		})
	}
}

func TestDesyncZapretCopies(t *testing.T) {
	t.Parallel()
	first := DesyncZapretProfiles()
	want := first[0].Chain[0]
	first[0].Number = -1
	first[0].Chain[0].Blob = "changed"
	second := DesyncZapretProfiles()
	if second[0].Number != 1 || second[0].Chain[0] != want {
		t.Fatal("catalogue exposes mutable state")
	}
	a, err := NormalizeDesyncOptions(DesyncOptions{Preset: "zapret-1"})
	if err != nil {
		t.Fatal(err)
	}
	a.Chain[0].Blob = "changed"
	b, err := NormalizeDesyncOptions(DesyncOptions{Preset: "zapret-1"})
	if err != nil || b.Chain[0] != want {
		t.Fatal("preset chains share storage")
	}
	input := DesyncOptions{Mode: "chain", Chain: []DesyncStage{{Kind: "tcpseg", Pos: "0,midsld"}}}
	a, err = NormalizeDesyncOptions(input)
	if err != nil {
		t.Fatal(err)
	}
	a.Chain[0].Pos = "0,1"
	if input.Chain[0].Pos != "0,midsld" {
		t.Fatal("normalized chain aliases caller's slice")
	}
	b, err = NormalizeDesyncOptions(input)
	if err != nil {
		t.Fatal(err)
	}
	input.Chain[0].Pos = "0,2"
	if b.Chain[0].Pos != "0,midsld" {
		t.Fatal("caller can mutate normalized chain")
	}
}

func TestValidateDesyncChain(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		chain []DesyncStage
	}{
		{"empty", nil},
		{"too many stages", slices.Repeat([]DesyncStage{{Kind: "fake", Blob: "reasm_data"}}, 9)},
		{"unknown kind", []DesyncStage{{Kind: "lua"}}},
		{"unknown blob", []DesyncStage{{Kind: "fake", Blob: "custom"}}},
		{"uncompiled public blob", []DesyncStage{{Kind: "fake", Blob: "public_tls_pattern"}}},
		{"missing blob", []DesyncStage{{Kind: "fake"}}},
		{"missing pos", []DesyncStage{{Kind: "multisplit"}}},
		{"ignored pos", []DesyncStage{{Kind: "fake", Blob: "reasm_data", Pos: "1"}}},
		{"ignored host", []DesyncStage{{Kind: "fake", Blob: "reasm_data", Host: "example.org"}}},
		{"ignored tls mod", []DesyncStage{{Kind: "tcpseg", Pos: "0,1", TLSMod: "rnd"}}},
		{"ignored nodrop", []DesyncStage{{Kind: "tcpseg", Pos: "0,1", NoDrop: true}}},
		{"bad pos", []DesyncStage{{Kind: "multisplit", Pos: "sni+++1"}}},
		{"zero split", []DesyncStage{{Kind: "multisplit", Pos: "0"}}},
		{"oversize split", []DesyncStage{{Kind: "multisplit", Pos: "65536"}}},
		{"overflow split", []DesyncStage{{Kind: "multisplit", Pos: strings.Repeat("9", 100)}}},
		{"overflow offset", []DesyncStage{{Kind: "multisplit", Pos: "sni+9999999999999999999999999"}}},
		{"too many markers", []DesyncStage{{Kind: "multisplit", Pos: strings.Repeat("1,", 16) + "2"}}},
		{"tcp range missing end", []DesyncStage{{Kind: "tcpseg", Pos: "0"}}},
		{"tcp range extra marker", []DesyncStage{{Kind: "tcpseg", Pos: "0,1,2"}}},
		{"invalid midhost", []DesyncStage{{Kind: "hostfakesplit", MidHost: "midsld,host"}}},
		{"invalid host", []DesyncStage{{Kind: "hostfakesplit", Host: "bad\nhost"}}},
		{"invalid tls sni", []DesyncStage{{Kind: "fake", Blob: "fake_default_tls", TLSMod: "sni="}}},
		{"invalid tls mod", []DesyncStage{{Kind: "fake", Blob: "fake_default_tls", TLSMod: "unknown"}}},
		{"unsupported random sni", []DesyncStage{{Kind: "fake", Blob: "fake_default_tls", TLSMod: "rndsni"}}},
		{"duplicate tls mod", []DesyncStage{{Kind: "fake", Blob: "fake_default_tls", TLSMod: "rnd,rnd"}}},
		{"tls on zero blob", []DesyncStage{{Kind: "fake", Blob: "0x00000000", TLSMod: "rnd"}}},
		{"negative overlap", []DesyncStage{{Kind: "multisplit", Pos: "1", SeqOvl: -1}}},
		{"oversize overlap", []DesyncStage{{Kind: "multisplit", Pos: "1", SeqOvl: 65536}}},
		{"negative repeats", []DesyncStage{{Kind: "fake", Blob: "reasm_data", Repeats: -1}}},
		{"too many repeats", []DesyncStage{{Kind: "fake", Blob: "reasm_data", Repeats: 17}}},
		{"invalid ttl", []DesyncStage{{Kind: "fake", Blob: "reasm_data", IPTTL: 256}}},
		{"invalid autottl format", []DesyncStage{{Kind: "fake", Blob: "reasm_data", IPAutoTTL: "-1,3:20"}}},
		{"invalid autottl range", []DesyncStage{{Kind: "fake", Blob: "reasm_data", IPAutoTTL: "-1,20-3"}}},
		{"invalid autottl delta", []DesyncStage{{Kind: "fake", Blob: "reasm_data", IPAutoTTL: "-256,3-20"}}},
		{"invalid ip id", []DesyncStage{{Kind: "fake", Blob: "reasm_data", IPID: "arbitrary"}}},
		{"unknown flag", []DesyncStage{{Kind: "fake", Blob: "reasm_data", FlagsSet: "BOGUS"}}},
		{"duplicate flag", []DesyncStage{{Kind: "fake", Blob: "reasm_data", FlagsSet: "SYN,SYN"}}},
		{"conflicting flags", []DesyncStage{{Kind: "fake", Blob: "reasm_data", FlagsSet: "ACK", FlagsUnset: "ACK"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateDesyncChain(tc.chain); err == nil {
				t.Fatal("accepted invalid chain")
			}
		})
	}
	valid := slices.Repeat([]DesyncStage{{Kind: "fake", Blob: "reasm_data", TCPSeq: -2147483648, TCPAck: 2147483647, TCPTS: -1000, TCPTSUp: true, TCPMD5: true, IPTTL: 255, IPAutoTTL: "-5,3-20", FlagsSet: "SYN", FlagsUnset: "ACK", BadSum: true, Repeats: 16}}, 8)
	if err := ValidateDesyncChain(valid); err != nil {
		t.Fatalf("rejected supported bounds: %v", err)
	}
}

func TestDesyncChainJSON(t *testing.T) {
	t.Parallel()
	for _, input := range []string{
		`null`, `[]`, `{"kind":"fake","blob":"reasm_data","unknown":1}`,
		`{"kind":"fake","blob":"reasm_data","pos":""}`,
		`{"kind":"fake","blob":null}`,
		`{"kind":"fake","blob":"reasm_data","tcp_md5":null}`,
		`{"kind":"fake","blob":"reasm_data","tcp_seq":2147483648}`,
		`{"kind":"fake","blob":"reasm_data","tcp_ack":-2147483649}`,
		`{"kind":"fake","blob":"reasm_data","tcp_ts":1.5}`,
	} {
		t.Run(input, func(t *testing.T) {
			var stage DesyncStage
			if err := json.Unmarshal([]byte(input), &stage); err == nil {
				t.Fatal("accepted invalid stage JSON")
			}
		})
	}
}

func TestDesyncChainOverrides(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, input, kind, pos string }{
		{"explicit chain overrides preset", `{"preset":"zapret-1","chain":[{"kind":"tcpseg","pos":"0,1"}]}`, "tcpseg", "0,1"},
		{"strategy chain overrides preset", `{"preset":"zapret-1","strategy":"chain=[{\"kind\":\"multisplit\",\"pos\":\"midsld\"}]"}`, "multisplit", "midsld"},
		{"explicit chain overrides strategy", `{"preset":"zapret-1","strategy":"chain=[{\"kind\":\"multisplit\",\"pos\":\"midsld\"}]","chain":[{"kind":"tcpseg","pos":"0,2"}]}`, "tcpseg", "0,2"},
		{"explicit mode and chain override split preset", `{"preset":"split","mode":"chain","chain":[{"kind":"tcpseg","pos":"0,1"}]}`, "tcpseg", "0,1"},
		{"manual chain", `{"mode":"chain","chain":[{"kind":"multisplit","pos":"midsld"}]}`, "multisplit", "midsld"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var raw DesyncOptions
			if err := json.Unmarshal([]byte(tc.input), &raw); err != nil {
				t.Fatal(err)
			}
			o, err := NormalizeDesyncOptions(raw)
			if err != nil {
				t.Fatal(err)
			}
			if o.Mode != "chain" || o.SplitPos != "" || len(o.Chain) != 1 || o.Chain[0].Kind != tc.kind || o.Chain[0].Pos != tc.pos {
				t.Fatalf("wrong precedence: %+v", o)
			}
		})
	}
	o, err := ParseDesyncStrategy(`preset=zapret-484`)
	if err != nil {
		t.Fatal(err)
	}
	o, err = NormalizeDesyncOptions(o)
	if err != nil || o.Mode != "chain" || len(o.Chain) == 0 {
		t.Fatalf("imported preset was not applied: %+v, %v", o, err)
	}
	var raw DesyncOptions
	if err = json.Unmarshal([]byte(`{"preset":"custom","strategy":"preset=zapret-1"}`), &raw); err != nil {
		t.Fatal(err)
	}
	o, err = NormalizeDesyncOptions(raw)
	if err != nil || o.Mode != "split" || len(o.Chain) != 0 {
		t.Fatalf("explicit preset did not override imported preset: %+v, %v", o, err)
	}
}

func TestDesyncChainNormalization(t *testing.T) {
	t.Parallel()
	if _, err := NormalizeDesyncOptions(DesyncOptions{Mode: "none", Chain: []DesyncStage{}}); err == nil {
		t.Fatal("accepted a programmatic empty chain outside chain mode")
	}
	for _, input := range []string{
		`mode=chain`, `mode=chain chain=[]`, `mode=chain chain=null`, `mode=chain chain={}`,
		`mode=chain chain="fake"`, `mode=split chain=[{"kind":"multisplit","pos":"1"}]`,
		`mode=chain chain=[{"kind":"fake","blob":"reasm_data","unknown":true}]`,
		`mode=chain chain=[{"kind":"fake","blob":"reasm_data"}]garbage`,
		`mode=chain chain=[{"kind":"fake","blob":"reasm_data"}] chain=[]`,
		`preset=zapret-0`, `preset=zapret-485`, `preset=zapret-01`,
		`{"preset":"zapret-1","chain":[]}`, `{"preset":"zapret-1","chain":null}`,
	} {
		t.Run(input, func(t *testing.T) {
			var o DesyncOptions
			var err error
			if strings.HasPrefix(input, "{") {
				err = json.Unmarshal([]byte(input), &o)
			} else {
				o, err = ParseDesyncStrategy(input)
			}
			if err == nil {
				_, err = NormalizeDesyncOptions(o)
			}
			if err == nil {
				t.Fatal("accepted invalid chain configuration")
			}
		})
	}
	for _, token := range []string{
		"split_pos=midsld", "tlsrec_pos=midsld", "segment_order=reverse", "fake_placement=before", "fake_delay=1ms", "fake_tls_random=true", "fake_tls_size=512", "fake_tls_template=compact", "http_mod=hcsmix", "hostfake_mode=legacy", "fake_sni=example.org", "fake_host=example.org", "fake_payload=YWJj", "fake_sni_pool=a.example", "repeats=1", "ttl=3", "fooling=badseq", "tlsrec_first=true", "seqovl=1", "autottl=true", "ipfrag=32", "syndata=YWJj", "wsize=1", "wscale=0",
	} {
		t.Run(token, func(t *testing.T) {
			o, err := ParseDesyncStrategy("preset=zapret-1 " + token)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = NormalizeDesyncOptions(o); err == nil {
				t.Fatal("accepted conflicting TCP transformation")
			}
		})
	}
	o, err := ParseDesyncStrategy(`mode=chain chain=[{"kind":"fake", "blob":"reasm_data", "ip_autottl":"-1,3-20"}] delay=1ms udp_mode=auto udp_repeats=2 quic_split_pos=midsld quic_order=reverse auto_tune=true adaptive={"max_attempts":2, "network_id":"home network"}`)
	if err != nil {
		t.Fatal(err)
	}
	o.BindInterface = "test-interface"
	o, err = NormalizeDesyncOptions(o)
	if err != nil || o.AutoTTL || o.BindInterface != "test-interface" || o.Adaptive == nil || o.Adaptive.MaxAttempts != 2 || o.Delay == 0 || o.UDPMode != "auto" {
		t.Fatalf("allowed chain settings failed: %+v, %v", o, err)
	}
}

func TestCompileDesyncZapretStrict(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, arg, init string }{
		{"unknown stage", "unknown:blob=reasm_data", ""},
		{"unknown argument", "fake:blob=reasm_data:ignored=1", ""},
		{"duplicate argument", "fake:blob=reasm_data:repeats=1:repeats=2", ""},
		{"valued flag", "fake:blob=reasm_data:tcp_md5=true", ""},
		{"missing value", "fake:blob", ""},
		{"empty value", "fake:blob=", ""},
		{"missing numeric value", "fake:blob=reasm_data:tcp_seq", ""},
		{"overflow numeric value", "fake:blob=reasm_data:tcp_seq=2147483648", ""},
		{"missing initializer", "fake:blob=public_tls_pattern", ""},
		{"unknown initializer", "fake:blob=public_tls_pattern", "arbitrary Lua"},
		{"unused initializer", "fake:blob=reasm_data", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=dl.google.com'),'experimental TLS SNI failed')"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := compileDesyncZapret(desyncZapretRow{Args: []string{"--payload=tls_client_hello", "--lua-desync=" + tc.arg}, Init: tc.init})
			if err == nil {
				t.Fatal("accepted unsupported source recipe")
			}
		})
	}
	for _, args := range [][]string{{"--payload=http_req", "--lua-desync=fake:blob=reasm_data"}, {"--payload=tls_client_hello", "--ignored=value"}} {
		if _, err := compileDesyncZapret(desyncZapretRow{Args: args}); err == nil {
			t.Fatalf("ignored a top-level argument: %v", args)
		}
	}
	chain, err := compileDesyncZapret(desyncZapretRow{
		Args: []string{"--payload=tls_client_hello", "--lua-desync=fake:blob=public_tls_pattern:tls_mod=rnd,dupsid"},
		Init: "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=dl.google.com'),'experimental TLS SNI failed')",
	})
	if err != nil || chain[0].TLSMod != "sni=dl.google.com,rnd,dupsid" || chain[0].Blob != "fake_default_tls" {
		t.Fatalf("initializer discarded TLS mods: %+v, %v", chain, err)
	}
}

func TestDesyncZapretSchema(t *testing.T) {
	t.Parallel()
	data, err := schema.Generate(context.Background(), reflect.TypeFor[DesyncOptions]())
	if err != nil {
		t.Fatal(err)
	}
	var object struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err = json.Unmarshal(data, &object); err != nil {
		t.Fatal(err)
	}
	var chain struct {
		Type  string `json:"type"`
		Items struct {
			AdditionalProperties bool                       `json:"additionalProperties"`
			Required             []string                   `json:"required"`
			Properties           map[string]json.RawMessage `json:"properties"`
		} `json:"items"`
	}
	if err = json.Unmarshal(object.Properties["chain"], &chain); err != nil {
		t.Fatal(err)
	}
	if chain.Type != "array" || chain.Items.AdditionalProperties || !slices.Contains(chain.Items.Required, "kind") || len(chain.Items.Properties) != reflect.TypeFor[DesyncStage]().NumField() {
		t.Fatalf("incomplete chain schema: %s", object.Properties["chain"])
	}
	for _, tc := range []struct{ name, field, value string }{{"mode", "mode", "chain"}, {"last preset", "preset", "zapret-484"}} {
		t.Run(tc.name, func(t *testing.T) {
			var field struct {
				Enum []string `json:"enum"`
			}
			if err := json.Unmarshal(object.Properties[tc.field], &field); err != nil || !slices.Contains(field.Enum, tc.value) {
				t.Fatalf("schema omits %s: %s", tc.value, object.Properties[tc.field])
			}
		})
	}
}
