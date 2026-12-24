package warp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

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
			attempt, err := junkParameters(adapter.WARPJunkOptions{Profile: profile}, "example.org", &base)
			if err != nil {
				t.Fatal(err)
			}
			p := attempt.Parameters
			if p.JC < 4 || p.JC > 6 || p.JMin < 10 || p.JMin > 50 || p.JMax-p.JMin < 20 || p.JMax-p.JMin > 100 {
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

func TestJunkDomainsAndInvalidSearchNeverUseTheNetwork(t *testing.T) {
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
	probe := junkProbe{scanner: endpoint, sample: sample}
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
