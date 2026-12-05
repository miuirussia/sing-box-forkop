package desync

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

func TestDiagnosticsFromConnectionOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name, phase, cause string
		dialError          error
		response           []byte
	}{
		{name: "refused", phase: "connect", cause: "refused", dialError: syscall.ECONNREFUSED},
		{name: "permission", phase: "connect", cause: "permission", dialError: syscall.EPERM},
		{name: "early EOF", phase: "first_flight", cause: "eof"},
		{name: "TLS alert", phase: "first_flight", cause: "tls_alert", response: []byte{21, 3, 3, 0, 2, 2, 40}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := adaptiveForTest(t)
			a.options.Adaptive.MaxAttempts = 1
			destination := M.ParseSocksaddr("example.org:443")
			conn, err := a.DialContext(context.Background(), destination, 0, func(context.Context, context.Context, M.Socksaddr, option.DesyncOptions) (net.Conn, error) {
				if tc.dialError != nil {
					return nil, tc.dialError
				}
				return &scriptedConn{reader: bytes.NewReader(tc.response)}, nil
			})
			if tc.dialError == nil {
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if _, err = conn.Write(helloForTest()); err != nil {
					t.Fatal(err)
				}
				_, _ = conn.Read(make([]byte, 1024))
			} else if err == nil {
				t.Fatal("failed dial succeeded")
			}
			score := a.Stats().Entries[destinationKeys(destination, 0)[0]].Strategies[a.catalogIDs[0]]
			if score.Failure != 1 || score.Diagnostics == nil || score.Diagnostics.Phase != tc.phase || score.Diagnostics.Cause != tc.cause || score.Diagnostics.Outcome != "failure" {
				t.Fatalf("incorrect connection diagnostics: %+v %+v", score, score.Diagnostics)
			}
		})
	}
}

func TestDiagnosticsSnapshotAndProtocolIsolation(t *testing.T) {
	a := adaptiveForTest(t)
	a.store = new(memoryStore)
	keys := destinationKeys(M.ParseSocksaddr("example.org:443"), 0)
	id := a.catalogIDs[0]
	a.recordUDP(keys, id, "UDP response timeout", outcomeFailure, 0, "stun")
	a.recordUDP(keys, id, "QUIC response observed; transfer unverified", outcomeHandshake, time.Millisecond, "quic")
	snapshot := a.Stats()
	score := snapshot.Entries[keys[0]].Strategies[id]
	if score.Diagnostics.Counts.Timeout != 1 || score.forProtocol("stun").Diagnostics.Counts.Timeout != 1 || score.forProtocol("quic").Diagnostics.Counts.Timeout != 0 {
		t.Fatal("UDP causes crossed protocol boundaries")
	}
	score.Diagnostics.Counts.Timeout = 999
	score.Protocols.STUN.Diagnostics.Counts.Timeout = 999
	current := a.Stats().Entries[keys[0]].Strategies[id]
	if current.Diagnostics.Counts.Timeout != 1 || current.forProtocol("stun").Diagnostics.Counts.Timeout != 1 {
		t.Fatal("API snapshot aliases live diagnostics")
	}
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	b := adaptiveForTest(t)
	b.store = a.store
	if err := b.Load(); err != nil {
		t.Fatal(err)
	}
	loaded := b.Stats().Entries[keys[0]].Strategies[id]
	if loaded.Diagnostics.Counts.Timeout != 1 || loaded.forProtocol("stun").Diagnostics.Counts.Timeout != 1 {
		t.Fatal("diagnostics lost after cache reload")
	}
	encoded, err := json.Marshal(loaded)
	if err != nil || !bytes.Contains(encoded, []byte(`"diagnostics"`)) {
		t.Fatalf("diagnostics missing in API JSON: %s %v", encoded, err)
	}
}

func TestDiagnosticsKeepSuspectedTransfersUnverified(t *testing.T) {
	a, conn, _ := partialTLSResponse(t, true)
	conn.mu.Lock()
	conn.suspectTransferLocked("suspected transfer degradation after partial response", 15*time.Second)
	conn.suspectTransferLocked("suspected transfer degradation after partial response", 15*time.Second)
	conn.mu.Unlock()
	score := a.Stats().Entries[conn.keys[0]].Strategies[a.catalogIDs[0]]
	if score.Success != 0 || score.Failure != 0 || score.Suspected != 1 || !score.BannedUntil.IsZero() {
		t.Fatalf("suspected degradation changed confirmation or bans: %+v", score)
	}
	if score.Diagnostics.Phase != "transfer" || score.Diagnostics.Cause != "stall" || score.Diagnostics.Outcome != "suspected" || score.Diagnostics.Counts.Stall != 1 {
		t.Fatalf("incorrect stall diagnostics: %+v", score.Diagnostics)
	}
	// An unrelated caller abort must not create another diagnostic observation.
	conn.mu.Lock()
	conn.reportTransportErrorLocked(io.EOF, time.Time{})
	conn.mu.Unlock()
	if a.Stats().Entries[conn.keys[0]].Strategies[a.catalogIDs[0]].Diagnostics.Counts.Stall != 1 {
		t.Fatal("duplicate degradation observation")
	}
}
