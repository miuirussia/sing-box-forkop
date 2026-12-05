package desync

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

type partitionStore struct {
	mu   sync.Mutex
	data map[string][]byte
}

func (s *partitionStore) LoadDesync(key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.data[key]...), nil
}
func (s *partitionStore) StoreDesync(key string, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data[key] = append([]byte(nil), data...)
	return nil
}
func (s *partitionStore) ClearDesync(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, key)
	return nil
}

func TestAdaptiveLoadsHEADDefaultPartition(t *testing.T) {
	o, err := option.NormalizeDesyncOptions(option.DesyncOptions{Preset: "auto"})
	if err != nil {
		t.Fatal(err)
	}
	// This ordered JSON is the normalized HEAD configuration for preset=auto.
	legacyJSON := `{"preset":"auto","profiles":[{"network":"tcp","payload":["tls_client_hello","http_req"],"stages":[{"kind":"split","pos":"1,midsld"}]}],"auto_tune":true,"adaptive":{"max_attempts":3,"max_concurrent":2,"max_entries":1024,"ttl":"24h0m0s","timeout":"10s","max_buffer":32768}}`
	sum := sha256.Sum256(append([]byte("dpi\x00"), legacyJSON...))
	legacyPartition := hex.EncodeToString(sum[:16])
	a := NewAdaptive("dpi", o)
	defer a.Close()
	keys := destinationKeys(M.ParseSocksaddr("example.org:443"), 7)
	id := a.catalogIDs[0]
	legacyData, _ := json.Marshal(Snapshot{Version: 1, Partition: legacyPartition, RouteGeneration: 7, Entries: map[string]*Entry{keys[0]: {Updated: time.Now(), Strategies: map[string]Score{id: {Success: 8, Failure: 2, LatencyMS: 12, LastReason: "server response"}}}}})
	store := &partitionStore{data: map[string][]byte{legacyPartition: legacyData, "unrelated": []byte(`{}`)}}
	a.store = store
	if err = a.Load(); err != nil {
		t.Fatal(err)
	}
	stats := a.Stats()
	entry := stats.Entries[keys[0]]
	if stats.RouteGeneration != 7 || entry == nil {
		t.Fatalf("HEAD cache not restored: route=%d hosts=%d legacy=%s", stats.RouteGeneration, len(stats.Entries), legacyPartition)
	}
	score := entry.Strategies[id]
	if score.Handshakes != 8 || score.Success != 0 || score.Verified != 0 || score.Failure != 2 || score.LatencyMS != 12 || !score.LastSuccess.IsZero() {
		t.Fatalf("legacy handshake promoted or evidence lost: %+v", score)
	}
	if err = a.Flush(); err != nil {
		t.Fatal(err)
	}
	if got, _ := store.LoadDesync(legacyPartition); string(got) != string(legacyData) {
		t.Fatal("migration modified another partition's data")
	}
	if got, _ := store.LoadDesync("unrelated"); string(got) != `{}` {
		t.Fatal("unrelated partition changed")
	}
	b := NewAdaptive("dpi", o)
	defer b.Close()
	b.store = store
	if err = b.Load(); err != nil {
		t.Fatal(err)
	}
	if got := b.Stats().Entries[keys[0]]; got == nil || got.Strategies[id].Handshakes != 8 {
		t.Fatal("migrated current partition not reloadable")
	}
	changed := cloneDesyncOptions(o)
	changed.Adaptive.VerifyBytes = 192 * 1024
	c := NewAdaptive("dpi", changed)
	defer c.Close()
	c.store = store
	if err = c.Load(); err != nil {
		t.Fatal(err)
	}
	if len(c.Stats().Entries) != 0 {
		t.Fatal("changed verification policy inherited legacy partition")
	}
	if err = b.Clear(); err != nil {
		t.Fatal(err)
	}
	d := NewAdaptive("dpi", o)
	defer d.Close()
	d.store = store
	if err = d.Load(); err != nil {
		t.Fatal(err)
	}
	if len(d.Stats().Entries) != 0 {
		t.Fatal("clear resurrected legacy learning on restart")
	}
}
