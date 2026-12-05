package desync

import (
	"encoding/json"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

func TestRelearnCursorSnapshotLifecycle(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cursor any
		empty  bool
		action string
		want   int
		drop   bool
	}{
		{name: "legacy snapshot"},
		{name: "cursor without scores", cursor: 1, empty: true, want: 1},
		{name: "pinned", cursor: 2, action: "pin", want: 2},
		{name: "negative cursor", cursor: -1},
		{name: "cursor outside catalogue", cursor: 3},
		{name: "expired", cursor: 1, action: "expire", drop: true},
		{name: "forget", cursor: 1, action: "forget", drop: true},
		{name: "clear", cursor: 1, action: "clear", drop: true},
		{name: "route isolation", cursor: 1, action: "route", want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := adaptiveForTest(t)
			a.store = new(memoryStore)
			destination := M.ParseSocksaddr("example.org:443")
			keys := destinationKeys(destination, 0)
			strategies := map[string]Score{}
			if !tc.empty {
				strategies[a.catalogIDs[0]] = Score{Success: 1}
			}
			entry := map[string]any{"updated": time.Now(), "strategies": strategies}
			if tc.cursor != nil {
				entry["relearn_next"] = tc.cursor
			}
			if tc.action == "expire" {
				entry["updated"] = time.Now().Add(-time.Duration(a.options.Adaptive.TTL) - time.Second)
			}
			data, err := json.Marshal(map[string]any{"version": 1, "partition": a.partition, "entries": map[string]any{keys[0]: entry}})
			if err != nil {
				t.Fatal(err)
			}
			if err = a.store.StoreDesync(a.partition, data); err != nil {
				t.Fatal(err)
			}
			if err = a.Load(); err != nil {
				t.Fatal(err)
			}
			switch tc.action {
			case "pin", "forget":
				err = a.control(keys, tc.action, a.catalogIDs[1])
			case "clear":
				err = a.Clear()
			case "route":
				a.interfaceUpdated()
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = a.Close(); err != nil {
				t.Fatal(err)
			}
			b := adaptiveForTest(t)
			b.store = a.store
			if err = b.Load(); err != nil {
				t.Fatal(err)
			}
			got := b.Stats().Entries[keys[0]]
			if tc.drop {
				if got != nil {
					t.Fatal("discarded host retained its exploration cursor")
				}
				return
			}
			if got == nil || got.RelearnNext != tc.want {
				t.Fatalf("cursor after close/load: %+v, want %d", got, tc.want)
			}
			if tc.empty && len(got.Strategies) != 0 {
				t.Fatal("inconclusive exploration created strategy evidence")
			}
			if tc.action == "pin" && (got.Pinned != b.catalogIDs[1] || strategyID(b.ranked(keys, 3)[0]) != got.Pinned) {
				t.Fatal("persisting exploration lost the manual pin")
			}
			if tc.action == "route" && b.Stats().Entries[destinationKeys(destination, b.routeGeneration)[0]] != nil {
				t.Fatal("new route inherited an old exploration cursor")
			}
		})
	}
}

func TestRelearnCursorsShareEntryPruning(t *testing.T) {
	a := adaptiveForTest(t)
	a.store = new(memoryStore)
	now := time.Now()
	a.mu.Lock()
	for i := 0; i <= a.options.Adaptive.MaxEntries; i++ {
		key := destinationKeys(M.ParseSocksaddrHostPort("example.org", uint16(i+1)), 0)[0]
		a.entries[key] = &Entry{Updated: now.Add(time.Duration(i) * time.Nanosecond), Strategies: map[string]Score{}, RelearnNext: 1}
	}
	a.pruneLocked(now)
	a.mu.Unlock()
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	b := adaptiveForTest(t)
	b.store = a.store
	if err := b.Load(); err != nil {
		t.Fatal(err)
	}
	if got := b.Stats(); len(got.Entries) != a.options.Adaptive.MaxEntries || got.Entries[destinationKeys(M.ParseSocksaddr("example.org:1"), 0)[0]] != nil {
		t.Fatal("cursor-only entries escaped the entry bound or oldest-entry eviction")
	}
}
