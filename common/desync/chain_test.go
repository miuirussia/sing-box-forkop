package desync

import (
	"bytes"
	"fmt"
	"slices"
	"testing"

	"github.com/sagernet/sing-box/option"
)

func TestZapretAllProfilePlans(t *testing.T) {
	real := testHello(t, "www.example.com")
	before := bytes.Clone(real)
	for _, name := range []string{"flowseal-general", "flowseal-youtube", "flowseal-simple", "flowseal-fake-tls-auto"} {
		off := false
		options, err := option.NormalizeDesyncOptions(option.DesyncOptions{Preset: name, AutoTune: &off})
		if err != nil {
			t.Fatal(err)
		}
		for _, profile := range options.Profiles {
			if profile.Network != "tcp" {
				continue
			}
			t.Run(name+"/"+profile.Name, func(t *testing.T) {
				packets, _, err := chainPlan(real, profile.Stages, 52)
				if err != nil {
					t.Fatal(err)
				}
				if len(packets) == 0 {
					t.Fatal("profile produced no packets")
				}
				for _, packet := range packets {
					if len(packet.Payload) == 0 || len(packet.Payload) > 60000 || packet.Modifiers == nil || packet.Fake || packet.Decoy {
						t.Fatalf("invalid exact chain packet: %+v", packet)
					}
				}
				if !bytes.Equal(real, before) {
					t.Fatal("profile modified the application ClientHello")
				}
			})
		}
	}
}

func TestZapretSNILessProfilePlans(t *testing.T) {
	real := testHello(t, "")
	before := bytes.Clone(real)
	for _, name := range []string{"flowseal-general", "flowseal-youtube", "flowseal-simple", "flowseal-fake-tls-auto"} {
		off := false
		options, err := option.NormalizeDesyncOptions(option.DesyncOptions{Preset: name, AutoTune: &off})
		if err != nil {
			t.Fatal(err)
		}
		for _, profile := range options.Profiles {
			if profile.Network != "tcp" {
				continue
			}
			if _, _, err := chainPlan(real, profile.Stages, 52); err != nil {
				t.Errorf("%s rejected a valid SNI-less ClientHello: %v", name, err)
			}
		}
	}
	if !bytes.Equal(real, before) {
		t.Fatal("SNI-less original was modified")
	}
}

func TestChainConsumedFlight(t *testing.T) {
	hello := testHello(t, "www.example.com")
	flight := append(bytes.Clone(hello), []byte("following application bytes")...)
	for _, tc := range []struct {
		name   string
		stages []option.DesyncStage
		want   int
	}{
		{"split", []option.DesyncStage{{Kind: "multisplit", Pos: "1"}}, len(hello)},
		{"disorder", []option.DesyncStage{{Kind: "multidisorder", Pos: "1"}}, len(hello)},
		{"fake only", []option.DesyncStage{{Kind: "fake", Blob: "fake_default_tls", BadSum: true}}, 0},
		{"additional range", []option.DesyncStage{{Kind: "tcpseg", Pos: "0,1"}}, 0},
		{"nodrop", []option.DesyncStage{{Kind: "multisplit", Pos: "1", NoDrop: true}}, 0},
		{"unresolved marker", []option.DesyncStage{{Kind: "multisplit", Pos: "9999"}}, 0},
		{"nodrop then consuming", []option.DesyncStage{{Kind: "multisplit", Pos: "1", NoDrop: true}, {Kind: "multidisorder", Pos: "2"}}, len(hello)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, consumed, err := chainPlan(flight, tc.stages, 0)
			if err != nil {
				t.Fatal(err)
			}
			if consumed != tc.want {
				t.Fatalf("consumed %d bytes, want %d", consumed, tc.want)
			}
		})
	}
}

func TestChainFakedPacketOrder(t *testing.T) {
	real := testHello(t, "www.example.com")
	for _, kind := range []string{"fakedsplit", "fakeddisorder"} {
		t.Run(kind, func(t *testing.T) {
			packets, _, err := chainPlan(real, []option.DesyncStage{{Kind: kind, Pos: "1,midsld", TCPSeq: 1000000, TCPTSUp: true}}, 0)
			if err != nil {
				t.Fatal(err)
			}
			if len(packets) != 6 {
				t.Fatalf("got %d packets, want fake/real/fake for each of two parts", len(packets))
			}
			starts, ends := []int{0, 1}, []int{1, len(real)}
			if kind == "fakeddisorder" {
				slices.Reverse(starts)
				slices.Reverse(ends)
			}
			for group := 0; group < 2; group++ {
				for step := 0; step < 3; step++ {
					packet := packets[group*3+step]
					if packet.Offset != starts[group] || !packet.Modifiers.TimestampFirst {
						t.Fatalf("wrong offset or timestamp placement: %+v", packet)
					}
					if step == 1 {
						if packet.Modifiers.Sequence != 0 || !bytes.Equal(packet.Payload, real[starts[group]:ends[group]]) {
							t.Fatal("real segment inherited fake modifiers or changed bytes")
						}
					} else if packet.Modifiers.Sequence != 1000000 || !bytes.Equal(packet.Payload, make([]byte, ends[group]-starts[group])) {
						t.Fatal("fake segment lost its zero fill or exact sequence increment")
					}
				}
			}
		})
	}
}

func TestChainHostFakeOrder(t *testing.T) {
	real := testHello(t, "www.example.com")
	hp, err := flightHostname(real)
	if err != nil {
		t.Fatal(err)
	}
	packets, _, err := chainPlan(real, []option.DesyncStage{{Kind: "hostfakesplit", Host: "vk.com", MidHost: "midsld", NoFake2: true, DisorderAfter: true, TCPMD5: true, Repeats: 2}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	wantOffsets := []int{0, hp.start, hp.start, hp.start, hp.mid, len(real) - 1, hp.end}
	if len(packets) != len(wantOffsets) {
		t.Fatalf("got %d packets, want %d", len(packets), len(wantOffsets))
	}
	for i, packet := range packets {
		if packet.Offset != wantOffsets[i] || packet.Modifiers.MD5 != (i == 1 || i == 2) {
			t.Fatalf("packet %d has wrong position or fake-only MD5: %+v", i, packet)
		}
	}
	if !bytes.Equal(packets[1].Payload, packets[2].Payload) || !bytes.HasSuffix(packets[1].Payload, []byte(".vk.com")) {
		t.Fatal("host repeats regenerated the name or ignored its template")
	}
	if !bytes.Equal(packets[3].Payload, real[hp.start:hp.mid]) || !bytes.Equal(packets[4].Payload, real[hp.mid:hp.end]) {
		t.Fatal("midhost changed original hostname bytes")
	}
}

func TestChainPrefixOverlapAndTCPRange(t *testing.T) {
	real := testHello(t, "www.example.com")
	packets, _, err := chainPlan(real, []option.DesyncStage{{Kind: "multisplit", Pos: "1,midsld", SeqOvl: 2048}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if packets[0].Offset != -2048 || !bytes.Equal(packets[0].Payload[:2048], make([]byte, 2048)) || packets[0].Payload[2048] != real[0] {
		t.Fatal("multisplit overlap must prepend zeros before the initial sequence")
	}
	if packets[1].Offset != 1 {
		t.Fatal("multisplit overlap leaked into subsequent segments")
	}
	packets, _, err = chainPlan(real, []option.DesyncStage{{Kind: "tcpseg", Pos: "0,1", IPID: "rnd"}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(packets) != 1 || !bytes.Equal(packets[0].Payload, real[:2]) || !packets[0].Modifiers.RandomIPID {
		t.Fatal("tcpseg must send an inclusive additional range with random IPv4 ID")
	}
}

func TestChainMarkersAndUnrelatedTraffic(t *testing.T) {
	real := testHello(t, "www.a.com")
	hp, err := flightHostname(real)
	if err != nil {
		t.Fatal(err)
	}
	for token, want := range map[string]int{"sniext": hp.extension + 4, "midsld": hp.mid + 1, "endhost-1": hp.end - 1, "0": 0, "-1": len(real) - 1} {
		if n, ok := chainPosition(real, token); !ok || n != want {
			t.Errorf("%s = %d/%v, want %d", token, n, ok, want)
		}
	}
	input := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	packets, _, err := chainPlan(input, []option.DesyncStage{{Kind: "multisplit", Pos: "midsld"}}, 0)
	if err != nil || len(packets) != 2 {
		t.Fatalf("HTTP markers not applied: %v", err)
	}
	cuts := chainCuts(real, fmt.Sprintf("1,1,122000,midsld,%d", hp.mid+1))
	if !slices.Equal(cuts, []int{1, hp.mid + 1}) {
		t.Fatalf("unresolved positions were not omitted and deduplicated: %v", cuts)
	}
}

func TestChainExtlenWithoutSNI(t *testing.T) {
	// Minimal TLS 1.2 ClientHello: no SID or SNI, one cipher suite,
	// null compression, and an empty unknown extension. The extensions
	// vector's length starts at wire byte 50 (handshake byte 45).
	hello := append([]byte{22, 3, 1, 0, 51, 1, 0, 0, 47, 3, 3}, make([]byte, 32)...)
	hello = append(hello, 0, 0, 2, 0xc0, 0x2f, 1, 0, 0, 4, 0x12, 0x34, 0, 0)
	for _, tc := range []struct {
		name string
		cuts []int
		want int
	}{
		{"single record", nil, 50},
		{"fragmented fixed fields", []int{6, 43}, 60},
		{"fragmented vector length", []int{6, 43, 51}, 60},
		{"vector starts a record", []int{6, 50}, 60},
	} {
		t.Run(tc.name, func(t *testing.T) {
			real, err := recordSplit(hello, tc.cuts)
			if err != nil {
				t.Fatal(err)
			}
			packets, _, err := chainPlan(real, []option.DesyncStage{{Kind: "multisplit", Pos: "extlen"}}, 0)
			if err != nil {
				t.Fatal(err)
			}
			if len(packets) != 2 {
				t.Fatalf("got %d packets, want a real split at %d", len(packets), tc.want)
			}
			if packets[0].Offset != 0 || packets[1].Offset != tc.want ||
				!bytes.Equal(packets[0].Payload, real[:tc.want]) || !bytes.Equal(packets[1].Payload, real[tc.want:]) {
				t.Fatal("extlen split changed application bytes or used a logical instead of wire offset")
			}
			for _, marker := range []string{"host", "endhost", "sniext", "midsld"} {
				if _, ok := chainPosition(real, marker); ok {
					t.Errorf("SNI-less ClientHello unexpectedly resolved %s", marker)
				}
			}
		})
	}
}

func TestChainStagesAndApplicationTail(t *testing.T) {
	real := testHello(t, "www.example.com")
	tail := []byte("APPLICATION-TAIL-MUST-NOT-BE-INJECTED")
	input := append(bytes.Clone(real), tail...)
	stages := []option.DesyncStage{
		{Kind: "multisplit", Blob: "0x00000000", Pos: "2", NoDrop: true, IPTTL: 1},
		{Kind: "multisplit", Pos: "1"},
		{Kind: "fake", Blob: "0x00000000", TCPSeq: 42},
	}
	packets, _, err := chainPlan(input, stages, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(packets) != 4 || packets[0].TTL != 1 || packets[1].TTL != 1 || packets[2].TTL != 0 {
		t.Fatal("nodrop did not retain data for the next stage or a consuming stage failed to stop the chain")
	}
	for _, packet := range packets {
		if bytes.Contains(packet.Payload, tail) || packet.Modifiers.Sequence == 42 {
			t.Fatal("chain copied application tail or ran after a consuming stage")
		}
	}
}

func TestChainTTLRules(t *testing.T) {
	for _, tc := range []struct {
		incoming int
		spec     string
		fallback int
		want     int
	}{
		{52, "-1,3-20", 0, 11}, {52, "-5,3-20", 0, 7},
		{60, "-5,3-20", 0, 3}, {62, "-1,3-20", 6, 6},
		{110, "-2,3-20", 0, 16}, {240, "-3,3-20", 0, 12},
		{0, "-1,3-20", 6, 6}, {80, "-1,3-20", 0, 0},
	} {
		stage := option.DesyncStage{IPAutoTTL: tc.spec, IPTTL: tc.fallback}
		if got := chainTTL(stage, tc.incoming); got != tc.want {
			t.Errorf("incoming %d/%s fallback %d: got %d, want %d", tc.incoming, tc.spec, tc.fallback, got, tc.want)
		}
	}
}
