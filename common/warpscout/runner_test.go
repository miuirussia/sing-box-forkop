package warpscout

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testEngine(t *testing.T, script string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "engine")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunParsesEngineEventsAndBoundsErrors(t *testing.T) {
	for _, test := range []struct {
		name, output string
		wantError    bool
		wantEvents   int
	}{
		{"complete", `printf '%s\n' '{"type":"start","total":30}' '{"type":"done","scanned":30}'`, false, 2},
		{"engine error", `printf '%s\n' '{"type":"error","message":"private-account-secret"}'`, true, 0},
		{"bad JSON", `echo private-account-secret`, true, 0},
		{"not an event", `echo null`, true, 0},
		{"fragmented event", `printf '{"type":'; printf '"done","scanned":30}'`, false, 1},
		{"failed process", `echo private-account-secret >&2; exit 1`, true, 0},
		{"oversized line", `head -c 1100000 /dev/zero | tr '\000' x; echo`, true, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			path := testEngine(t, "cat >/dev/null\n"+test.output)
			var events []Event
			err := Run(ctx, path, Parameters{PrivateKey: "private-account-secret"}, func(e Event) { events = append(events, e) })
			if (err != nil) != test.wantError || len(events) != test.wantEvents {
				t.Fatalf("events=%v error=%v", events, err)
			}
			if err != nil && strings.Contains(err.Error(), "private-account-secret") {
				t.Fatal("engine error exposed credentials")
			}
		})
	}
}

func TestRunHonorsCancellationBeforeStarting(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := Run(ctx, "/missing-engine", Parameters{}, func(Event) { t.Fatal("reported a cancelled engine") })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled launch: %v", err)
	}
}

func TestRunCancellationJoinsEngine(t *testing.T) {
	path := testEngine(t, "cat >/dev/null\ntrap 'exit 0' TERM\necho '{\"type\":\"start\"}'\nwhile :; do :; done\n")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err := Run(ctx, path, Parameters{}, func(e Event) {
		if e.Type == "start" {
			cancel()
		}
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled engine: %v", err)
	}
}
