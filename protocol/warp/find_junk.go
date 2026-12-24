package warp

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/warpsignature"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

var junkPrefixes = [...]string{
	"162.159.192.", "162.159.193.", "162.159.195.",
	"188.114.96.", "188.114.97.", "188.114.98.", "188.114.99.",
	"8.6.112.", "8.34.70.", "8.34.146.", "8.35.211.",
	"8.39.125.", "8.39.204.", "8.39.214.", "8.47.69.",
}

func junkSample(perSubnet int) []adapter.WARPEndpointState {
	ports := [...]uint16{2408, 500, 1701, 4500}
	sample := make([]adapter.WARPEndpointState, 0, len(junkPrefixes)*perSubnet)
	for _, prefix := range junkPrefixes {
		// A permutation guarantees distinct addresses within each subnet.
		for i, host := range rand.Perm(254)[:perSubnet] {
			sample = append(sample, adapter.WARPEndpointState{
				Address: prefix + strconv.Itoa(host+1), Port: ports[(rand.IntN(len(ports))+i)%len(ports)],
			})
		}
	}
	return sample
}

func junkDomains(options adapter.WARPJunkOptions) ([]string, error) {
	if strings.TrimSpace(options.Domains) != "" {
		domains, err := warpsignature.ParseDomainList(options.Domains)
		if err != nil {
			return nil, err
		}
		if len(domains) > 0 {
			return domains, nil
		}
	}
	if options.HostPreset == "custom" && options.Profile != "none" {
		return nil, fmt.Errorf("specify at least one signature domain")
	}
	pool, _ := warpsignature.PresetDomains(options.HostPreset)
	rand.Shuffle(len(pool), func(i, j int) { pool[i], pool[j] = pool[j], pool[i] })
	return pool, nil
}

func junkParameters(
	options adapter.WARPJunkOptions,
	domain string,
	base *option.OneSidedAmnezia,
) (adapter.WARPJunkAttempt, error) {
	var parameters option.OneSidedAmnezia
	if base != nil {
		parameters = *base
	}
	parameters.JC = 4 + rand.IntN(3)
	parameters.JMin = 10 + rand.IntN(41)
	parameters.JMax = parameters.JMin + 20 + rand.IntN(81)
	parameters.I1, parameters.I2, parameters.I3, parameters.I4, parameters.I5 = "", "", "", "", ""
	profile := options.Profile
	if profile == "random" {
		profile = warpsignature.Profiles[rand.IntN(len(warpsignature.Profiles))]
	}
	result := adapter.WARPJunkAttempt{Parameters: parameters, Profile: profile}
	if profile == "none" {
		return result, nil
	}
	generated, err := warpsignature.GenerateWithOptions(profile, warpsignature.GenerateOptions{Domain: domain})
	if err != nil {
		return result, err
	}
	result.Domain = generated.Domain
	result.Parameters.I1 = generated.Packets.I1
	result.Parameters.I2 = generated.Packets.I2
	result.Parameters.I3 = generated.Packets.I3
	result.Parameters.I4 = generated.Packets.I4
	result.Parameters.I5 = generated.Packets.I5
	return result, nil
}

// Every candidate is tested against the same sample through a separate account.
// Serial probes prevent endpoints from moving that account's session away from
// each other, and bound the memory used on routers.
func (w *Endpoint) FindWARPJunk(
	ctx context.Context,
	options adapter.WARPJunkOptions,
	report func(adapter.WARPJunkAttempt),
) error {
	if err := options.Validate(); err != nil {
		return err
	}
	domains, err := junkDomains(options)
	if err != nil {
		return fmt.Errorf("signature domains: %w", err)
	}
	if !w.scanAccess.TryLock() {
		return ErrScanBusy
	}
	defer w.scanAccess.Unlock()
	op, done, err := w.operation(ctx)
	if err != nil {
		return err
	}
	defer done()
	if err := w.prepareScannerProfile(op); err != nil {
		return err
	}
	sample := junkSample(options.PerSubnet)
	for n := 1; n <= options.MaxAttempts; n++ {
		if err := op.Err(); err != nil {
			return err
		}
		domain := ""
		if len(domains) > 0 {
			domain = domains[(n-1)%len(domains)]
		}
		attempt, err := junkParameters(options, domain, w.options.Amnezia)
		if err != nil {
			return err
		}
		attempt.Attempt, attempt.Total, attempt.Incomplete = n, len(sample), true
		report(attempt)
		scanner, scope, err := w.newScanner(op, sample[0], &attempt.Parameters)
		if err != nil {
			return err
		}
		err = (junkProbe{scanner: scanner, sample: sample}).run(op, &attempt, report)
		closeErr := scope.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return fmt.Errorf("close WARP scanner: %w", closeErr)
		}
		if attempt.Pct >= options.ThresholdPct {
			return nil
		}
	}
	return nil
}

type junkProbe struct {
	scanner adapter.Endpoint
	sample  []adapter.WARPEndpointState
}

func (p junkProbe) run(
	ctx context.Context,
	attempt *adapter.WARPJunkAttempt,
	report func(adapter.WARPJunkAttempt),
) error {
	updater := p.scanner.(interface {
		SetPeerEndpoint(context.Context, M.Socksaddr) error
	})
	var latency int64
	for i, candidate := range p.sample {
		if err := ctx.Err(); err != nil {
			return err
		}
		if i > 0 {
			err := updater.SetPeerEndpoint(ctx, M.ParseSocksaddrHostPort(candidate.Address, candidate.Port))
			if err != nil {
				return fmt.Errorf("change WARP scanner peer: %w", err)
			}
		}
		probe, cancel := context.WithTimeout(ctx, 3*time.Second)
		result := checkWARP(probe, p.scanner)
		cancel()
		if err := ctx.Err(); err != nil {
			return err
		}
		attempt.Scanned++
		if result.OK {
			attempt.Working++
			latency += result.Latency
			attempt.Latency = latency / int64(attempt.Working)
		} else {
			// checkWARP returns fixed messages, never remote bodies or secrets.
			// Keep only the last failure so progress and results stay bounded.
			attempt.LastError = result.Error
		}
		attempt.Pct = attempt.Working * 100 / attempt.Total
		attempt.Incomplete = attempt.Scanned != attempt.Total
		report(*attempt)
	}
	return nil
}
