package desync

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

func largeAdaptiveForTest(t *testing.T) *Adaptive {
	t.Helper()
	a := adaptiveForTest(t)
	catalog := a.catalog
	for _, profile := range option.DesyncZapretProfiles() {
		o, err := option.NormalizeDesyncOptions(option.DesyncOptions{Preset: profile.Preset})
		if err != nil {
			t.Fatal(err)
		}
		catalog = append(catalog, o)
	}
	a.setCatalog(catalog)
	return a
}

func TestAdaptiveRankingAllocations(t *testing.T) {
	small, large := adaptiveForTest(t), largeAdaptiveForTest(t)
	keys := []string{"host:allocation-test"}
	smallAllocs := testing.AllocsPerRun(5, func() { _ = small.ranked(keys, 1) })
	largeAllocs := testing.AllocsPerRun(5, func() { _ = large.ranked(keys, 1) })
	t.Logf("ranking one candidate: small %.0f allocations, full catalogue %.0f", smallAllocs, largeAllocs)
	// The retained candidate is identical. Enlarging the immutable catalogue
	// may grow the index allocation, but must not serialize every strategy.
	if largeAllocs > smallAllocs+32 {
		t.Fatalf("ranking allocations grow with catalogue size: %.0f -> %.0f", smallAllocs, largeAllocs)
	}
}

func TestAdaptiveConnectionCandidateBounds(t *testing.T) {
	for _, tc := range []struct {
		name     string
		attempts int
		busy     bool
	}{
		{"single attempt", 1, false},
		{"default attempts", 3, false},
		{"maximum attempts", 8, false},
		{"probe permits exhausted", 8, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := largeAdaptiveForTest(t)
			a.options.Adaptive.MaxAttempts = tc.attempts
			a.options.Adaptive.MaxConcurrent = 1
			destination := M.ParseSocksaddr("example.com:443")
			keys := destinationKeys(destination, 0)
			winner := len(a.catalog) - 1
			a.catalog[winner].DomainResolver = &option.DomainResolveOptions{Server: "dns"}
			a.observe(keys, strategyID(a.catalog[winner]), "response", true, time.Millisecond)
			if tc.busy {
				if !a.acquire(keys[0]) {
					t.Fatal("could not occupy the probe permit")
				}
				defer a.release(keys[0])
			}
			before, err := json.Marshal(a.catalog)
			if err != nil {
				t.Fatal(err)
			}
			conn, err := a.DialContext(context.Background(), destination, 0,
				func(_ context.Context, _ context.Context, _ M.Socksaddr, o option.DesyncOptions) (net.Conn, error) {
					if strategyID(o) != strategyID(a.catalog[winner]) || o.DomainResolver.Server != "dns" {
						t.Fatal("ranking lost the learned winner or its dialer options")
					}
					return &scriptedConn{reader: bytes.NewReader([]byte("response"))}, nil
				})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			current := conn.(*adaptiveConn)
			want := tc.attempts
			if tc.busy {
				want = 1
			}
			if len(current.candidates) != want || cap(current.candidates) != want {
				t.Fatalf("connection retains %d candidates (capacity %d), want %d of %d", len(current.candidates), cap(current.candidates), want, len(a.catalog))
			}
			current.candidates[0].Chain[0].TCPSeq++
			current.candidates[0].DomainResolver.Server = "changed"
			after, err := json.Marshal(a.catalog)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("connection candidate aliases the shared catalogue")
			}
		})
	}
}

type boundedAdaptiveStore struct{ memoryStore }

func (s *boundedAdaptiveStore) StoreDesync(partition string, data []byte) error {
	if len(data) > 16<<20 {
		return fmt.Errorf("snapshot exceeds the existing 16 MiB store limit: %d", len(data))
	}
	return s.memoryStore.StoreDesync(partition, data)
}

func TestAdaptiveLargeSnapshotRoundTrip(t *testing.T) {
	a := largeAdaptiveForTest(t)
	a.routeGeneration = 3
	now := time.Now()
	ids := make([]string, 160)
	for i := range ids {
		ids[i] = strategyID(a.catalog[i+3])
	}
	for i := 0; i < a.options.Adaptive.MaxEntries; i++ {
		scores := make(map[string]Score, len(ids))
		for _, id := range ids {
			scores[id] = Score{Success: 1, Failure: 2, LatencyMS: 1, LastReason: "early read: " + strings.Repeat("failed ", 12)}
		}
		a.entries[fmt.Sprintf("host:%04d.example.com:443|route:0", i)] = &Entry{
			Updated: now.Add(-time.Duration(i) * time.Second), Strategies: scores,
			Hosts: []string{fmt.Sprintf("host:%04d.example.com:443|route:0", i)},
		}
	}
	raw, err := json.Marshal(Snapshot{Version: 1, Partition: a.partition, Entries: a.entries})
	if err != nil || len(raw) <= 16<<20 {
		t.Fatalf("fixture must exceed the store limit: %d bytes, %v", len(raw), err)
	}
	t.Logf("unbounded learned state: %d bytes", len(raw))
	store := new(boundedAdaptiveStore)
	a.store = store
	if err = a.Flush(); err != nil {
		t.Fatal(err)
	}
	data, err := store.LoadDesync(a.partition)
	if err != nil {
		t.Fatal(err)
	}
	var saved Snapshot
	if err = json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	newest, oldest := "host:0000.example.com:443|route:0", "host:1023.example.com:443|route:0"
	if len(saved.Entries) == 0 || len(saved.Entries) >= len(a.entries) || saved.Entries[newest] == nil || saved.Entries[oldest] != nil {
		t.Fatal("bounded persistence did not retain the newest entries")
	}
	if len(saved.Entries[newest].Strategies) != len(ids) || len(a.entries) != a.options.Adaptive.MaxEntries {
		t.Fatal("persistence changed complete score tables or the in-memory entry limit")
	}
	b := largeAdaptiveForTest(t)
	b.store = store
	if err = b.Load(); err != nil {
		t.Fatal(err)
	}
	loaded, err := json.Marshal(b.Stats().Entries)
	want, _ := json.Marshal(saved.Entries)
	if err != nil || !bytes.Equal(loaded, want) || b.routeGeneration != 3 || saved.Version != 1 {
		t.Fatal("bounded snapshot did not preserve compatible version-1 learning")
	}
	// A fresh observation must make progress even when previous flushes filled
	// the budget. Preserve all of that entry's existing scores as well.
	a.observe([]string{oldest}, ids[0], "new response", true, time.Millisecond)
	if err = a.Flush(); err != nil {
		t.Fatal(err)
	}
	data, err = store.LoadDesync(a.partition)
	if err != nil {
		t.Fatal(err)
	}
	saved = Snapshot{}
	if err = json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if entry := saved.Entries[oldest]; entry == nil || len(entry.Strategies) != len(ids) || entry.Strategies[ids[0]].Success != 2 {
		t.Fatal("recent learning was rejected instead of replacing older persisted entries")
	}
	t.Logf("bounded snapshot: %d bytes, %d entries", len(data), len(saved.Entries))
}

func TestAdaptiveSnapshotSkipsOversizedEntry(t *testing.T) {
	a := adaptiveForTest(t)
	id := strategyID(a.catalog[0])
	now := time.Now()
	a.entries["large"] = &Entry{Updated: now, Strategies: map[string]Score{
		id: {Failure: 1, LastReason: strings.Repeat("x", 16<<20)},
	}}
	a.entries["smaller\"\nentry"] = &Entry{Updated: now.Add(-time.Second), Strategies: map[string]Score{
		id: {Success: 10, LastReason: "response"},
	}}
	store := new(boundedAdaptiveStore)
	a.store = store
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	data, err := store.LoadDesync(a.partition)
	if err != nil {
		t.Fatal(err)
	}
	var saved Snapshot
	if err = json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if len(saved.Entries) != 1 || saved.Entries["smaller\"\nentry"] == nil || len(a.entries) != 2 {
		t.Fatal("oversized entry blocked smaller learning or changed live entries")
	}
}

func TestAdaptiveSnapshotConcurrentOwnership(t *testing.T) {
	a := adaptiveForTest(t)
	id := a.catalogIDs[0]
	a.entries["host:test"] = &Entry{
		Updated: time.Now(), Hosts: []string{"original host"},
		Strategies: map[string]Score{id: {Success: 1, LastReason: strings.Repeat("original ", 1024)}},
	}
	a.current, a.reason = id, "original reason"
	a.mu.Lock()
	snapshot := a.snapshotLocked()
	a.mu.Unlock()
	want, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	// Mutate every mutable part of the live entry after capture. Encoding the
	// owned snapshot must remain independent while ranking and learning run.
	a.mu.Lock()
	a.entries["host:test"].Hosts[0] = "changed host"
	a.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100; i++ {
			a.observe([]string{"host:test"}, id, "new response", true, time.Millisecond)
			_ = a.ranked([]string{"host:test"}, 1)
		}
	}()
	got, err := marshalAdaptiveSnapshot(snapshot)
	<-done
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("concurrent learning changed the captured snapshot: %v", err)
	}
	if a.Stats().Entries["host:test"].Strategies[id].Success != 101 {
		t.Fatal("snapshot encoding lost concurrent learning")
	}
}
