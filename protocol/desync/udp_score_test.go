package desync

import (
	"encoding/json"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

func TestUDPProtocolScoresPersistAndUnban(t *testing.T) {
	a := adaptiveForTest(t)
	a.setCatalog(udpCatalog(a.options))
	a.store = &partitionStore{data: map[string][]byte{}}
	keys := destinationKeys(M.ParseSocksaddr("example.org:443"), 0)
	id := a.catalogIDs[0]
	for _, protocol := range []string{"quic", "stun", "discord"} {
		for range 2 {
			a.recordUDP(keys, id, "timeout", outcomeFailure, 0, protocol)
		}
	}
	// An unrelated success clears only that protocol's ban/preference.
	a.recordUDP(keys, id, "STUN reply", outcomeVerified, time.Millisecond, "stun")
	old := a.Stats()
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	b := adaptiveForTest(t)
	b.setCatalog(udpCatalog(b.options))
	b.store = a.store
	if err := b.Load(); err != nil {
		t.Fatal(err)
	}
	for _, protocol := range []string{"quic", "stun", "discord"} {
		got := strategyID(b.rankedProtocol(keys, 1, protocol)[0])
		if (got == id) != (protocol == "stun") {
			t.Errorf("persisted %s ranking used another protocol's result: %s", protocol, got)
		}
	}
	// Snapshots own every nested score; callers may edit diagnostics safely.
	old.Entries[keys[0]].Strategies[id].Protocols.QUIC.Failure = 999
	if a.Stats().Entries[keys[0]].Strategies[id].Protocols.QUIC.Failure != 2 {
		t.Fatal("diagnostic snapshot aliases live protocol scores")
	}
	if err := b.control(keys, "pin", id); err != nil {
		t.Fatal(err)
	}
	for _, protocol := range []string{"quic", "stun", "discord"} {
		if strategyID(b.rankedProtocol(keys, 1, protocol)[0]) != id {
			t.Fatalf("%s ranking ignored pin", protocol)
		}
	}
	if err := b.control(keys, "unpin", ""); err != nil {
		t.Fatal(err)
	}
	if err := b.control(keys, "unban", id); err != nil {
		t.Fatal(err)
	}
	score := b.Stats().Entries[keys[0]].Strategies[id]
	for _, protocol := range []string{"quic", "stun", "discord"} {
		p := score.forProtocol(protocol)
		if p.Failure != 2 || p.ConsecutiveFailures != 0 || !p.BannedUntil.IsZero() || !p.LastFailure.IsZero() {
			t.Errorf("unban lost %s counts or retained its ban: %+v", protocol, p)
		}
	}
}

func TestUDPProtocolRankingLoadsLegacyTimestamps(t *testing.T) {
	a := adaptiveForTest(t)
	a.setCatalog(udpCatalog(a.options))
	a.store = &partitionStore{data: map[string][]byte{}}
	keys := destinationKeys(M.ParseSocksaddr("example.org:443"), 0)
	id := a.catalogIDs[0]
	// Old aggregate successes cannot identify STUN/Discord/QUIC. Only the
	// explicit QUIC timestamp can affect QUIC selection or fallback.
	snapshot := Snapshot{Version: 1, Partition: a.partition, Entries: map[string]*Entry{
		keys[0]: {Updated: time.Now(), Strategies: map[string]Score{
			id: {Success: 100, LastSuccess: time.Now(), QUICLastFailure: time.Now()},
		}},
	}}
	data, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.store.StoreDesync(a.partition, data); err != nil {
		t.Fatal(err)
	}
	if err = a.Load(); err != nil {
		t.Fatal(err)
	}
	if strategyID(a.rankedProtocol(keys, 1, "quic")[0]) == id {
		t.Fatal("mixed legacy successes erased a known QUIC failure")
	}
	for _, protocol := range []string{"stun", "discord"} {
		p := a.Stats().Entries[keys[0]].Strategies[id].forProtocol(protocol)
		if p.Success != 0 || p.Failure != 0 || !p.LastSuccess.IsZero() || !p.LastFailure.IsZero() {
			t.Fatalf("legacy aggregate attributed to %s: %+v", protocol, p)
		}
	}
}
