package warp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/warpsignature"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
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
		if len(counts) != len(junkPrefixes) || len(sample) != len(junkPrefixes)*perSubnet {
			t.Fatalf("incomplete sample: %v", counts)
		}
		for _, count := range counts {
			if count != perSubnet {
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

func TestJunkProfilesAreReusedAndRegistrationFailureKeepsExistingAccounts(t *testing.T) {
	primary := &Config{PrivateKey: "primary"}
	profiles := []*Config{primary}
	registrations := 0
	register := func(context.Context) (*Config, error) {
		registrations++
		return &Config{PrivateKey: string(rune('a' + registrations))}, nil
	}
	for range 2 {
		var err error
		profiles, err = prepareJunkProfiles(t.Context(), profiles, register)
		if err != nil {
			t.Fatal(err)
		}
	}
	if registrations != 3 || len(profiles) != 4 || profiles[0] != primary {
		t.Fatalf("profiles were re-registered or the primary was replaced: %d registrations, %d profiles", registrations, len(profiles))
	}
	seen := map[string]bool{}
	for _, profile := range profiles {
		if seen[profile.PrivateKey] {
			t.Fatal("workers share an account")
		}
		seen[profile.PrivateKey] = true
	}
	profiles, err := prepareJunkProfiles(t.Context(), profiles[:2], func(context.Context) (*Config, error) {
		return nil, errors.New("registration unavailable")
	})
	if err != nil || len(profiles) != 2 || profiles[0] != primary {
		t.Fatalf("optional registration failure discarded usable profiles: %d, %v", len(profiles), err)
	}
}

func TestJunkProfileRegistrationIsBoundedAndCancellable(t *testing.T) {
	for _, test := range []struct {
		name      string
		timeout   time.Duration
		wantError error
	}{
		{name: "registration timeout", timeout: time.Minute},
		{name: "job cancellation", timeout: time.Second, wantError: context.DeadlineExceeded},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), test.timeout)
				defer cancel()
				primary := &Config{PrivateKey: "primary"}
				started := time.Now()
				profiles, err := prepareJunkProfiles(ctx, []*Config{primary}, func(ctx context.Context) (*Config, error) {
					<-ctx.Done()
					return nil, ctx.Err()
				})
				if !errors.Is(err, test.wantError) || len(profiles) != 1 || profiles[0] != primary || time.Since(started) != min(8*time.Second, test.timeout) {
					t.Fatalf("registration exceeded its budget or dropped a profile: %v, elapsed=%s", err, time.Since(started))
				}
			})
		})
	}
}

type junkFailedEndpoint struct {
	adapter.Endpoint
	peers  []M.Socksaddr
	onDial func()
}

func (e *junkFailedEndpoint) SetPeerEndpoint(_ context.Context, address M.Socksaddr) error {
	e.peers = append(e.peers, address)
	return nil
}

func (e *junkFailedEndpoint) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	if e.onDial != nil {
		e.onDial()
	}
	return nil, net.ErrClosed
}

func TestJunkProbesReportFailuresAndNeverCompleteCancelledAttempts(t *testing.T) {
	sample := junkSample(1)
	endpoint := &junkFailedEndpoint{}
	progress := []adapter.WARPJunkAttempt{}
	attempt := adapter.WARPJunkAttempt{Total: len(sample), Incomplete: true}
	probe := junkProbe{scanners: []adapter.Endpoint{endpoint}, sample: sample}
	if err := probe.run(context.Background(), &attempt, func(a adapter.WARPJunkAttempt) {
		progress = append(progress, a)
	}); err != nil {
		t.Fatal(err)
	}
	if len(progress) != len(sample) || attempt.Incomplete || attempt.Working != 0 || attempt.Usable() {
		t.Fatalf("failed probes: %+v", attempt)
	}
	if len(endpoint.peers) != len(sample)-1 || endpoint.peers[0].AddrString() != sample[1].Address {
		t.Fatal("probes did not visit the specified sample")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	endpoint.onDial = cancel
	attempt = adapter.WARPJunkAttempt{Total: len(sample), Incomplete: true}
	err := probe.run(ctx, &attempt, func(adapter.WARPJunkAttempt) { t.Fatal("reported a cancelled probe") })
	if !errors.Is(err, context.Canceled) || attempt.Scanned != 0 || !attempt.Incomplete {
		t.Fatalf("cancellation: %+v, %v", attempt, err)
	}
}

type junkBlockingEndpoint struct {
	adapter.Endpoint
	peers []M.Socksaddr
	dial  func(context.Context) error
}

func (e *junkBlockingEndpoint) SetPeerEndpoint(_ context.Context, address M.Socksaddr) error {
	e.peers = append(e.peers, address)
	return nil
}

func (e *junkBlockingEndpoint) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	return nil, e.dial(ctx)
}

func TestJunkProbesUseIndependentWorkersAndSerializeProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sample := junkSample(2)
		var active, peak atomic.Int32
		var scanners []adapter.Endpoint
		for range 4 {
			scanners = append(scanners, &junkBlockingEndpoint{dial: func(context.Context) error {
				n := active.Add(1)
				for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
				}
				time.Sleep(100 * time.Millisecond)
				active.Add(-1)
				return net.ErrClosed
			}})
		}
		attempt := adapter.WARPJunkAttempt{Total: len(sample), Incomplete: true}
		var progress []adapter.WARPJunkAttempt
		started := time.Now()
		if err := (junkProbe{scanners: scanners, sample: sample}).run(t.Context(), &attempt, func(a adapter.WARPJunkAttempt) {
			progress = append(progress, a)
		}); err != nil {
			t.Fatal(err)
		}
		if peak.Load() != 4 || active.Load() != 0 || time.Since(started) != 800*time.Millisecond {
			t.Fatalf("workers did not overlap and join: peak=%d active=%d elapsed=%s", peak.Load(), active.Load(), time.Since(started))
		}
		if len(progress) != len(sample) || attempt.Scanned != len(sample) || attempt.Incomplete {
			t.Fatalf("lost progress: %+v (%d reports)", attempt, len(progress))
		}
		for i, a := range progress {
			if a.Scanned != i+1 {
				t.Fatal("progress was not serialized")
			}
		}
		for worker, scanner := range scanners {
			peers := scanner.(*junkBlockingEndpoint).peers
			for i, peer := range peers {
				want := sample[worker+(i+1)*len(scanners)]
				if peer != M.ParseSocksaddrHostPort(want.Address, want.Port) {
					t.Fatal("workers changed each other's peers")
				}
			}
		}
	})
}

func TestJunkProbeCancellationJoinsEveryWorker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var active atomic.Int32
		var scanners []adapter.Endpoint
		for range 4 {
			scanners = append(scanners, &junkBlockingEndpoint{dial: func(ctx context.Context) error {
				active.Add(1)
				defer active.Add(-1)
				<-ctx.Done()
				return ctx.Err()
			}})
		}
		sample := junkSample(1)
		attempt := adapter.WARPJunkAttempt{Total: len(sample), Incomplete: true}
		done := make(chan error, 1)
		go func() {
			done <- (junkProbe{scanners: scanners, sample: sample}).run(ctx, &attempt, func(adapter.WARPJunkAttempt) {
				t.Error("reported an incomplete cancelled check")
			})
		}()
		synctest.Wait()
		if active.Load() != 4 {
			t.Fatalf("expected four active checks, got %d", active.Load())
		}
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		// net/http cancels its dial goroutines asynchronously after returning.
		synctest.Wait()
		if active.Load() != 0 || !attempt.Incomplete || attempt.Scanned != 0 {
			t.Fatalf("cancellation leaked workers or completed an attempt: %+v, active=%d", attempt, active.Load())
		}
	})
}

func TestJunkProbesBoundUnreachableDialTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		scanner := &junkBlockingEndpoint{dial: func(ctx context.Context) error {
			<-ctx.Done()
			return net.ErrClosed
		}}
		attempt := adapter.WARPJunkAttempt{Total: 1, Incomplete: true}
		started := time.Now()
		err := (junkProbe{scanners: []adapter.Endpoint{scanner}, sample: junkSample(1)[:1]}).run(t.Context(), &attempt, func(adapter.WARPJunkAttempt) {})
		if err != nil || time.Since(started) != 3*time.Second || attempt.LastError != "WARP connectivity check timed out" || attempt.Incomplete {
			t.Fatalf("unbounded failed dial: %+v, %v, elapsed=%s", attempt, err, time.Since(started))
		}
	})
}
