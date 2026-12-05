package desync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

func strategyForTest(t *testing.T, raw string) option.DesyncOptions {
	t.Helper()
	var o option.DesyncOptions
	if err := json.Unmarshal([]byte(raw), &o); err != nil {
		t.Fatal(err)
	}
	o, err := option.NormalizeDesyncOptions(o)
	if err != nil {
		t.Fatal(err)
	}
	return o
}
func TestAdaptiveSameModeLearningAndReload(t *testing.T) {
	a := adaptiveForTest(t)
	a.setCatalog([]option.DesyncOptions{
		strategyForTest(t, `{"profiles":[{"network":"tcp","stages":[{"kind":"split","pos":"1"}]}]}`),
		strategyForTest(t, `{"profiles":[{"network":"tcp","stages":[{"kind":"split","pos":"2","delay":"5ms"}]}]}`),
	})
	first, second := strategyID(a.catalog[0]), strategyID(a.catalog[1])
	keys := destinationKeys(M.ParseSocksaddr("example.com:443"), 0)
	dials := 0
	conn, err := a.DialContext(context.Background(), M.ParseSocksaddr("example.com:443"), 0,
		func(context.Context, context.Context, M.Socksaddr, option.DesyncOptions) (net.Conn, error) {
			dials++
			if dials == 1 {
				return nil, errors.New("connect failed")
			}
			return &scriptedConn{reader: bytes.NewReader([]byte("response"))}, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = conn.Read(make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	snapshot := a.Stats()
	if snapshot.Current != second || !strings.Contains(snapshot.LastSwitch, first+" -> "+second) {
		t.Fatalf("diagnostics do not distinguish same-mode strategies: %+v", snapshot)
	}
	for _, key := range keys {
		scores := snapshot.Entries[key].Strategies
		if len(scores) != 2 || scores[first].Failure != 1 || scores[second].Handshakes != 1 {
			t.Fatalf("observations shared a mode-only score: %+v", scores)
		}
	}
	if strategyID(a.ranked(keys, 3)[0]) != second {
		t.Fatal("same-mode winner was not ranked first")
	}
	a.store = new(memoryStore)
	if err = a.Flush(); err != nil {
		t.Fatal(err)
	}
	b := adaptiveForTest(t)
	b.setCatalog(a.catalog)
	b.store = a.store
	if err = b.Load(); err != nil {
		t.Fatal(err)
	}
	beforeJSON, _ := json.Marshal(snapshot.Entries)
	afterJSON, _ := json.Marshal(b.Stats().Entries)
	if strategyID(b.ranked(keys, 3)[0]) != second || !bytes.Equal(beforeJSON, afterJSON) {
		t.Fatal("reload lost independent same-mode learning")
	}
}

func TestAdaptiveSameModeReplayObservations(t *testing.T) {
	a := adaptiveForTest(t)
	a.setCatalog([]option.DesyncOptions{
		strategyForTest(t, `{"profiles":[{"network":"tcp","stages":[{"kind":"split","pos":"1"}]}]}`),
		strategyForTest(t, `{"profiles":[{"network":"tcp","stages":[{"kind":"split","pos":"2"}]}]}`),
	})
	first, second := strategyID(a.catalog[0]), strategyID(a.catalog[1])
	dials := 0
	conn, err := a.DialContext(context.Background(), M.ParseSocksaddr("example.com:443"), 0,
		func(context.Context, context.Context, M.Socksaddr, option.DesyncOptions) (net.Conn, error) {
			dials++
			var response []byte
			if dials > 1 {
				response = []byte("server hello")
			}
			return &scriptedConn{reader: bytes.NewReader(response)}, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = conn.Write(helloForTest()); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Read(make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	snapshot := a.Stats()
	if dials != 2 || snapshot.Current != second {
		t.Fatal("same-mode replay did not switch to the second configuration")
	}
	for _, entry := range snapshot.Entries {
		if len(entry.Strategies) != 2 || entry.Strategies[first].Failure != 1 || entry.Strategies[second].Handshakes != 1 {
			t.Fatalf("read/replay observations conflated configurations: %+v", entry.Strategies)
		}
	}
}

func TestAdaptiveLoadIgnoresLegacyModeScores(t *testing.T) {
	a := adaptiveForTest(t)
	keys := destinationKeys(M.ParseSocksaddr("example.com:443"), 0)
	id := strategyID(a.catalog[2])
	snapshot := Snapshot{
		Version: 1, Partition: a.partition, RouteGeneration: 3,
		Entries: map[string]*Entry{
			keys[0]: {Updated: time.Now(), Strategies: map[string]Score{
				"tlsrec": {Success: 1000}, id: {Success: 5},
			}},
			"legacy only": {Updated: time.Now(), Strategies: map[string]Score{"split": {Success: 1000}}},
		},
	}
	data, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	a.store = &memoryStore{data: data}
	if err = a.Load(); err != nil {
		t.Fatal(err)
	}
	loaded := a.Stats()
	if loaded.Version != 1 || loaded.RouteGeneration != 3 || len(loaded.Entries) != 1 || len(loaded.Entries[keys[0]].Strategies) != 1 {
		t.Fatalf("legacy snapshot was migrated or misattributed: %+v", loaded)
	}
	if strategyID(a.ranked(keys, 3)[0]) != id {
		t.Fatal("legacy mode-only score overrode an exact configuration")
	}
}

func TestProgramIdentityAndOwnership(t *testing.T) {
	original := strategyForTest(t, `{"preset":"flowseal-general","auto_tune":true}`)
	copied := cloneDesyncOptions(original)
	copied.Preset = "flowseal-youtube"
	copied.Profiles[0].Name = "renamed"
	copied.DialerOptions.BindInterface = "other"
	if strategyID(original) != strategyID(copied) {
		t.Fatal("presentation/dialer metadata changed strategy identity")
	}
	copied.Profiles[0].Stages[0].Repeats++
	if strategyID(original) == strategyID(copied) || original.Profiles[0].Stages[0].Repeats != 6 {
		t.Fatal("packet parameters not isolated/identified")
	}
	copied = cloneDesyncOptions(original)
	copied.Profiles[0].Ports[0] = "8443"
	copied.Profiles[0].Payload[0] = "unknown"
	copied.Profiles[1].Stages[0].Payload = []string{"stun"}
	if original.Profiles[0].Ports[0] != "443" || original.Profiles[0].Payload[0] != "quic_initial" || len(original.Profiles[1].Stages[0].Payload) != 0 {
		t.Fatal("clone aliases profile slices")
	}
}

func TestExtendedAdaptiveProgramsKeepOriginalAndCustomCandidates(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("extended raw TCP programmes require Linux")
	}
	original := strategyForTest(t, `{"preset":"auto"}`)
	catalog := adaptiveCatalog(original)
	if strategyID(catalog[0]) != strategyID(original) {
		t.Fatal("extended catalogue replaced the original first attempt")
	}
	ids := map[string]bool{}
	for _, candidate := range catalog {
		id := strategyID(candidate)
		if ids[id] {
			t.Fatal("extended catalogue repeats an effective program")
		}
		ids[id] = true
	}
	for _, name := range []string{"fake-md5-badack", "fake-badack", "fake-badsum", "fake-noack", "fake-finrst", "split-overlap"} {
		candidate := strategyForTest(t, `{"preset":"`+name+`","auto_tune":false}`)
		if !ids[strategyID(candidate)] {
			t.Fatalf("new program %s is missing from default learning", name)
		}
	}
	limited := strategyForTest(t, `{"preset":"auto","adaptive":{"candidates":["split","fake-badsum"]}}`)
	if got := adaptiveCatalog(limited); len(got) != 2 {
		t.Fatalf("default additions escaped an explicit candidate list: %d", len(got))
	}
}

func TestAdaptiveCatalogKeepsUDPAndCandidates(t *testing.T) {
	original := strategyForTest(t, `{"preset":"flowseal-general","auto_tune":true,"adaptive":{"candidates":["split","tlsrec"]}}`)
	catalog := adaptiveCatalog(original)
	if len(catalog) != 3 {
		t.Fatalf("unexpected candidate count %d", len(catalog))
	}
	udp := func(o option.DesyncOptions) []byte {
		profiles := []option.DesyncProfile{}
		for _, p := range o.Profiles {
			if p.Network == "udp" {
				profiles = append(profiles, p)
			}
		}
		data, _ := json.Marshal(profiles)
		return data
	}
	want := udp(original)
	seen := map[string]bool{}
	for _, candidate := range catalog {
		if !bytes.Equal(udp(candidate), want) {
			t.Fatal("TCP learning changed UDP program")
		}
		if seen[strategyID(candidate)] {
			t.Fatal("duplicate effective candidate")
		}
		seen[strategyID(candidate)] = true
	}
	one := strategyForTest(t, `{"preset":"auto","adaptive":{"candidates":[]}}`)
	if len(adaptiveCatalog(one)) != 1 || len(adaptiveCatalog(cloneDesyncOptions(one))) != 1 {
		t.Fatal("empty candidate constraint lost in copy")
	}
}

func TestAdaptiveCatalogDeduplicatesNetworkInterleaving(t *testing.T) {
	o := strategyForTest(t, `{"preset":"flowseal-general","auto_tune":true,"adaptive":{"candidates":["flowseal-general"]}}`)
	if len(adaptiveCatalog(o)) != 1 {
		t.Fatal("same TCP/UDP programs retried because profiles were interleaved differently")
	}
	swapped := cloneDesyncOptions(o)
	swapped.Profiles[0], swapped.Profiles[1] = swapped.Profiles[1], swapped.Profiles[0]
	if strategyID(o) == strategyID(swapped) {
		t.Fatal("order within one network was omitted from identity")
	}
}

func TestAdaptiveCatalogIncludesYouTube(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("raw TCP requires Linux")
	}
	o := strategyForTest(t, `{"preset":"auto"}`)
	off := false
	youtube, err := option.NormalizeDesyncOptions(option.DesyncOptions{Preset: "flowseal-youtube", AutoTune: &off})
	if err != nil {
		t.Fatal(err)
	}
	youtube.Profiles = youtube.Profiles[2:]
	found := false
	for _, candidate := range adaptiveCatalog(o) {
		if strategyID(candidate) == strategyID(youtube) {
			found = true
		}
	}
	if !found {
		t.Fatal("default TCP learning does not explore YouTube recipe")
	}
}
