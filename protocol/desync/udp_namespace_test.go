package desync

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

type namespaceOutboundManager struct{ adapter.OutboundManager }

func namespaceOutbound(t *testing.T, tag string) *Outbound {
	t.Helper()
	on := true
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), namespaceOutboundManager{})
	out, err := NewOutbound(ctx, nil, log.NewNOPFactory().NewLogger("test"), tag, option.DesyncOptions{
		Preset: "none", AutoTune: &on, Adaptive: &option.DesyncAdaptiveOptions{Candidates: []string{}},
		DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "unused"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := out.(*Outbound)
	t.Cleanup(func() { _ = h.adaptive.Close(); _ = h.udpAdaptive.Close() })
	return h
}

func TestUDPPersistenceNamespaceIsolation(t *testing.T) {
	for _, tag := range []string{"dpi", "dpi/udp", "udp:dpi", "dpi\x00/udp|route:7"} {
		t.Run(tag, func(t *testing.T) {
			first, second := namespaceOutbound(t, tag), namespaceOutbound(t, tag+"/udp")
			udp, tcp := first.udpAdaptive, second.adaptive
			if _, err := hex.DecodeString(tcp.partition); err != nil || len(tcp.partition) != 32 {
				t.Fatalf("TCP key format changed: %q", tcp.partition)
			}
			if udp.partition == tcp.partition || !strings.HasPrefix(udp.partition, "udp:") {
				t.Fatalf("UDP %q overlaps TCP %q", udp.partition, tcp.partition)
			}
			store := &partitionStore{data: map[string][]byte{}}
			udp.store, tcp.store = store, store
			keys := destinationKeys(M.ParseSocksaddr("example.org:443"), 7)
			id := udp.catalogIDs[0] // Direct is a legitimate shared strategy ID.
			udp.recordUDP(keys, id, "STUN reply", outcomeVerified, 0, "stun")
			if err := udp.Flush(); err != nil {
				t.Fatal(err)
			}
			if err := tcp.Load(); err != nil {
				t.Fatal(err)
			}
			if len(tcp.Stats().Entries) != 0 {
				t.Fatal("TCP imported UDP evidence")
			}
			if err := tcp.control(keys, "pin", id); err != nil {
				t.Fatal(err)
			}
			if err := tcp.Flush(); err != nil {
				t.Fatal(err)
			}
			if err := udp.Clear(); err != nil {
				t.Fatal(err)
			}
			reloaded := namespaceOutbound(t, tag+"/udp").adaptive
			reloaded.store = store
			if err := reloaded.Load(); err != nil {
				t.Fatal(err)
			}
			if e := reloaded.Stats().Entries[keys[0]]; e == nil || e.Pinned != id {
				t.Fatal("UDP clear removed TCP pin")
			}
			udp.recordUDP(keys, id, "STUN reply", outcomeVerified, 0, "stun")
			if err := udp.Flush(); err != nil {
				t.Fatal(err)
			}
			if err := tcp.Clear(); err != nil {
				t.Fatal(err)
			}
			loadedUDP := namespaceOutbound(t, tag).udpAdaptive
			loadedUDP.store = store
			if err := loadedUDP.Load(); err != nil {
				t.Fatal(err)
			}
			if e := loadedUDP.Stats().Entries[keys[0]]; e == nil || e.Strategies[id].forProtocol("stun").Success != 1 {
				t.Fatal("TCP clear removed UDP evidence or route")
			}
		})
	}
}

func TestUDPPersistenceLeavesAmbiguousKeysUntouched(t *testing.T) {
	h := namespaceOutbound(t, "dpi")
	ambiguous := NewAdaptive("dpi/udp", h.options)
	defer ambiguous.Close()
	keys := destinationKeys(M.ParseSocksaddr("example.org:443"), 0)
	data, err := json.Marshal(Snapshot{Version: 1, Partition: ambiguous.partition, Entries: map[string]*Entry{
		keys[0]: {Updated: time.Now(), Strategies: map[string]Score{h.udpAdaptive.catalogIDs[0]: {Success: 10, Verified: 10}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	store := &partitionStore{data: map[string][]byte{ambiguous.partition: data}}
	h.udpAdaptive.store = store
	if err := h.udpAdaptive.Load(); err != nil {
		t.Fatal(err)
	}
	if len(h.udpAdaptive.Stats().Entries) != 0 {
		t.Fatal("ambiguous old key was imported as UDP")
	}
	if err := h.udpAdaptive.Clear(); err != nil {
		t.Fatal(err)
	}
	got, err := store.LoadDesync(ambiguous.partition)
	if err != nil || string(got) != string(data) {
		t.Fatal("UDP clear touched a possibly TCP-owned key")
	}
}
