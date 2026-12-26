package warp

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/cloudflare"
	"github.com/sagernet/sing-box/common/warpscout"
	"github.com/sagernet/sing-box/common/warpsignature"
	"github.com/sagernet/sing-box/option"
)

func TestJunkSampleCoversEverySubnetWithoutDuplicates(t *testing.T) {
	for perSubnet := 1; perSubnet <= 5; perSubnet++ {
		sample := junkSample(perSubnet)
		counts := map[netip.Prefix]int{}
		seen := map[adapter.WARPEndpointState]bool{}
		for _, candidate := range sample {
			address := netip.MustParseAddr(candidate.Address)
			if seen[candidate] || address.As4()[3] == 0 || address.As4()[3] == 255 || candidate.Port == 0 {
				t.Fatalf("bad sample endpoint: %+v", candidate)
			}
			seen[candidate] = true
			counts[netip.PrefixFrom(address, 24).Masked()]++
		}
		if len(counts) != len(junkPrefixes) || len(sample) > len(junkPrefixes)*perSubnet {
			t.Fatalf("incomplete sample: %v", counts)
		}
		for _, count := range counts {
			if count < 1 || count > perSubnet {
				t.Fatalf("unbalanced sample: %v", counts)
			}
		}
	}
}

func TestJunkGenerationPreservesLocalSettingsAndClearsOldSignatures(t *testing.T) {
	base := option.OneSidedAmnezia{
		I1: "old", I2: "old", I3: "old", I4: "old", I5: "old",
		ContentPaddingAddition: &option.Range[uint32]{From: 8, To: 32},
		RekeyAfterTime:         &option.Range[uint32]{From: 110, To: 130}, DisableCookies: true,
	}
	for _, profile := range append([]string{"none", "random"}, warpsignature.Profiles...) {
		for range 20 {
			attempt, err := junkParameters(adapter.WARPJunkOptions{Profile: profile}, 10, "example.org", &base)
			if err != nil {
				t.Fatal(err)
			}
			p := attempt.Parameters
			if p.JC != 10 || p.JMin < 10 || p.JMin > 50 || p.JMax-p.JMin < 20 || p.JMax-p.JMin > 100 {
				t.Fatalf("junk outside the search range: %+v", p)
			}
			if p.ContentPaddingAddition != base.ContentPaddingAddition || p.RekeyAfterTime != base.RekeyAfterTime || !p.DisableCookies {
				t.Fatal("local settings changed")
			}
			packets := warpsignature.GeneratedPackets{I1: p.I1, I2: p.I2, I3: p.I3, I4: p.I4, I5: p.I5}
			for _, signature := range []string{p.I1, p.I2, p.I3, p.I4, p.I5} {
				if strings.Contains(signature, "old") {
					t.Fatal("retained a previous signature")
				}
			}
			if profile == "none" {
				if warpsignature.TotalChars(packets) != 0 {
					t.Fatal("junk-only profile generated a signature")
				}
				continue
			}
			if p.I1 == "" || attempt.Domain != "example.org" {
				t.Fatalf("missing signature/domain: %+v", attempt)
			}
			if _, err := warpsignature.ValidateProfileAndSize(attempt.Profile, packets); err != nil {
				t.Fatal(err)
			}
		}
	}
	if base.I1 != "old" {
		t.Fatal("mutated the active configuration")
	}
}

func TestJunkCountsCoverUsefulRangeBeforeRepeating(t *testing.T) {
	for range 20 {
		counts := junkCounts()
		seen := map[int]bool{}
		for i := range 15 {
			if i%5 == 0 {
				clear(seen)
			}
			attempt, err := junkParameters(adapter.WARPJunkOptions{Profile: "none"}, counts[i%len(counts)], "", nil)
			if err != nil {
				t.Fatal(err)
			}
			jc := attempt.Parameters.JC
			if jc < 8 || jc > 12 || seen[jc] {
				t.Fatalf("attempt %d: Jc=%d repeats or is outside 8..12", i, jc)
			}
			seen[jc] = true
		}
	}
}

func TestJunkDomainsAndInvalidSearchNeverUseTheNetwork(t *testing.T) {
	for _, preset := range []string{"", "default"} {
		if domains, err := junkDomains(adapter.WARPJunkOptions{HostPreset: preset}); err != nil || len(domains) != 0 {
			t.Fatalf("default selection must use the protocol's domain pool: %v, %v", domains, err)
		}
	}
	for _, raw := range []string{"", " ", ", ; ,", ";\t,\n;"} {
		if _, err := junkDomains(adapter.WARPJunkOptions{HostPreset: "custom", Profile: "dns", Domains: raw}); err == nil {
			t.Errorf("accepted an empty custom domain pool %q", raw)
		}
	}
	if _, err := junkDomains(adapter.WARPJunkOptions{Domains: "bad_domain"}); err == nil {
		t.Fatal("accepted an invalid domain")
	}
	domains, err := junkDomains(adapter.WARPJunkOptions{Domains: "Example.org, example.org example.net"})
	if err != nil || len(domains) != 2 || domains[0] != "example.org" {
		t.Fatalf("domain normalization: %v, %v", domains, err)
	}
	w := &Endpoint{}
	if err := w.FindWARPJunk(context.Background(), adapter.WARPJunkOptions{}, nil); !errors.Is(err, adapter.ErrWARPInvalidRequest) {
		t.Fatalf("invalid search: %v", err)
	}
	options := adapter.WARPJunkOptions{
		Profile: "none", HostPreset: "default", MaxAttempts: 1, ThresholdPct: 95, PerSubnet: 1,
	}
	w.scanAccess.Lock()
	defer w.scanAccess.Unlock()
	if err := w.FindWARPJunk(context.Background(), options, nil); !errors.Is(err, ErrScanBusy) {
		t.Fatalf("overlapping search: %v", err)
	}
}

func TestJunkScanUsesAWGManagerPolicy(t *testing.T) {
	for _, test := range []struct {
		name                                   string
		outer                                  bool
		concurrency, pps, durability, deadline int
	}{
		{"direct", false, 24, 120, 3, 25000},
		{"outer WARP", true, 1, 20, 2, 140000},
	} {
		t.Run(test.name, func(t *testing.T) {
			profile := &Config{PrivateKey: "separate scanner account", Peers: []cloudflare.Peer{{PublicKey: "server"}}}
			profile.Interface.Addresses.V4 = "172.16.0.2"
			attempt := adapter.WARPJunkAttempt{Parameters: option.OneSidedAmnezia{JC: 10, JMin: 20, JMax: 60, I1: "<b 0x0102><r 2>"}}
			p, err := junkScanParameters(profile, &attempt, 30, test.outer)
			if err != nil {
				t.Fatal(err)
			}
			if p.Concurrency != test.concurrency || p.PPS != test.pps || p.TimeoutMS != 1500 || p.DeadlineMS != test.deadline || p.DurabilityPings != test.durability || p.DurabilityIntervalMS != 120 {
				t.Fatalf("different scan policy: %+v", p)
			}
			if p.PrivateKey != profile.PrivateKey || p.PeerPublicKey != "server" || p.Reserved != [3]int{} || p.MaxHits != 30 || p.MaxCandidates != 30 || p.PingIP != "1.1.1.1" || !p.ProbeTrace || !p.RequireTrace || p.TraceIP != "104.16.132.229" || p.TraceHost != "cp.cloudflare.com" {
				t.Fatalf("different probes: %+v", p)
			}
			if p.AWG.JC != 10 || p.AWG.JMin != 20 || p.AWG.JMax != 60 || len(p.AWG.I[0]) != 8 || !strings.HasPrefix(p.AWG.I[0], "0102") {
				t.Fatalf("different signature: %+v", p.AWG)
			}
		})
	}
}

func TestJunkScanFitsNestedSignatureAndKeepsAppliedBytes(t *testing.T) {
	profile := &Config{Peers: []cloudflare.Peer{{}}}
	attempt := adapter.WARPJunkAttempt{Parameters: option.OneSidedAmnezia{I1: "<r 1300>"}}
	p, err := junkScanParameters(profile, &attempt, 15, true)
	if err != nil || len(p.AWG.I[0]) != 2400 || attempt.Parameters.I1 != "<b 0x"+p.AWG.I[0]+">" {
		t.Fatalf("nested scanner and applied signature differ: %v", err)
	}
}

func TestJunkAttemptCountsOnlyCompleteEngineRuns(t *testing.T) {
	for _, test := range []struct {
		name       string
		done       bool
		scanned    int
		aborted    bool
		wantUsable bool
	}{
		{"complete", true, 3, false, true},
		{"missing done", false, 0, false, false},
		{"partial done", true, 2, false, false},
		{"aborted", true, 3, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			attempt := adapter.WARPJunkAttempt{Total: 3, Incomplete: true}
			reports := 0
			err := runJunkAttempt(t.Context(), warpscout.Parameters{}, &attempt, func(adapter.WARPJunkAttempt) { reports++ }, func(_ context.Context, _ warpscout.Parameters, report func(warpscout.Event)) error {
				report(warpscout.Event{Type: "start", Total: 3})
				report(warpscout.Event{Type: "hit", PingMS: 20})
				report(warpscout.Event{Type: "reject", Reason: "no_trace"})
				report(warpscout.Event{Type: "hit", PingMS: 40})
				report(warpscout.Event{Type: "progress", Done: 2})
				if test.done {
					report(warpscout.Event{Type: "done", Scanned: test.scanned, Aborted: test.aborted})
				}
				return nil
			})
			if err != nil || reports != 2 || attempt.Working != 2 || attempt.Latency != 30 || attempt.Pct != 66 || attempt.Usable() != test.wantUsable || !attempt.Finished || attempt.LastError != "Cloudflare trace did not confirm WARP" {
				t.Fatalf("invalid result: %+v, %v (%d reports)", attempt, err, reports)
			}
		})
	}
}

func TestJunkAttemptCancellationKeepsIncompleteResult(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	attempt := adapter.WARPJunkAttempt{Total: 1, Incomplete: true}
	err := runJunkAttempt(ctx, warpscout.Parameters{}, &attempt, func(adapter.WARPJunkAttempt) { t.Fatal("cancelled attempt reported") }, func(context.Context, warpscout.Parameters, func(warpscout.Event)) error { cancel(); return nil })
	if !errors.Is(err, context.Canceled) || attempt.Finished || !attempt.Incomplete {
		t.Fatalf("cancelled attempt completed: %+v, %v", attempt, err)
	}
}

func TestJunkDeadlineScalesWithScanWaves(t *testing.T) {
	profile := &Config{Peers: []cloudflare.Peer{{}}}
	p, err := junkScanParameters(profile, &adapter.WARPJunkAttempt{}, 75, false)
	if err != nil || p.DeadlineMS != 34000 {
		t.Fatalf("large sample has a different budget: %d, %v", p.DeadlineMS, err)
	}
}
