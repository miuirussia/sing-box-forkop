package adapter

import "testing"

func TestWARPJunkRanksCompletedAttemptsByHitsThenPercentageThenPing(t *testing.T) {
	best := WARPJunkAttempt{Working: 15, Scanned: 30, Total: 30, Pct: 50, Latency: 20}
	for _, test := range []struct {
		name    string
		attempt WARPJunkAttempt
		better  bool
	}{
		{"more hits", WARPJunkAttempt{Working: 16, Scanned: 75, Total: 75, Pct: 21, Latency: 100}, true},
		{"fewer hits", WARPJunkAttempt{Working: 14, Scanned: 15, Total: 15, Pct: 93, Latency: 1}, false},
		{"higher percentage", WARPJunkAttempt{Working: 15, Scanned: 15, Total: 15, Pct: 100, Latency: 100}, true},
		{"lower ping", WARPJunkAttempt{Working: 15, Scanned: 30, Total: 30, Pct: 50, Latency: 10}, true},
		{"unknown ping", WARPJunkAttempt{Working: 15, Scanned: 30, Total: 30, Pct: 50}, false},
		{"partial scan", WARPJunkAttempt{Working: 30, Scanned: 30, Total: 75, Pct: 40, Incomplete: true}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := test.attempt.BetterThan(&best); got != test.better {
				t.Fatalf("selected=%v, want %v", got, test.better)
			}
		})
	}
	best.Latency = 0
	known := best
	known.Latency = 30
	if !known.BetterThan(&best) {
		t.Fatal("measured ping did not replace an unknown ping")
	}
}
