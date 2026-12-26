package warp

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/warpsignature"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/sync/errgroup"
)

const (
	junkCountMin     = 8
	junkCountMax     = 12
	junkConcurrency  = 4
	junkDialTimeout  = 3 * time.Second
	junkCheckTimeout = 8 * time.Second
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
	if options.HostPreset == "" || options.HostPreset == "default" {
		// Keep each protocol's own default domain selection and weighting.
		return nil, nil
	}
	pool, _ := warpsignature.PresetDomains(options.HostPreset)
	rand.Shuffle(len(pool), func(i, j int) { pool[i], pool[j] = pool[j], pool[i] })
	return pool, nil
}

func junkParameters(
	options adapter.WARPJunkOptions,
	jc int,
	domain string,
	base *option.OneSidedAmnezia,
) (adapter.WARPJunkAttempt, error) {
	var parameters option.OneSidedAmnezia
	if base != nil {
		parameters = *base
	}
	parameters.JC = jc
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

func junkCounts() []int {
	counts := rand.Perm(junkCountMax - junkCountMin + 1)
	for i := range counts {
		counts[i] += junkCountMin
	}
	return counts
}

func prepareJunkProfiles(ctx context.Context, profiles []*Config, register func(context.Context) (*Config, error)) ([]*Config, error) {
	for len(profiles) < junkConcurrency {
		registration, cancel := context.WithTimeout(ctx, 8*time.Second)
		profile, err := register(registration)
		cancel()
		if ctx.Err() != nil {
			return profiles, ctx.Err()
		}
		if err != nil {
			// An unavailable extra account reduces concurrency, not correctness.
			break
		}
		profiles = append(profiles, profile)
	}
	return profiles, nil
}

// Every worker owns a separate account and peer. Reusing these profiles across
// attempts avoids registration overhead and remote session collisions.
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
	if len(w.junkConfigs) == 0 {
		w.junkConfigs = append(w.junkConfigs, w.scanConfig)
	}
	w.junkConfigs, err = prepareJunkProfiles(op, w.junkConfigs, w.registerScannerProfile)
	if err != nil {
		return err
	}
	if len(w.junkConfigs) < junkConcurrency {
		w.logger.WarnContext(op, "WARP parameter search: using ", len(w.junkConfigs), " scanner profiles")
	}
	sample := junkSample(options.PerSubnet)
	counts := junkCounts()
	for n := 1; n <= options.MaxAttempts; n++ {
		if err := op.Err(); err != nil {
			return err
		}
		domain := ""
		if len(domains) > 0 {
			domain = domains[(n-1)%len(domains)]
		}
		attempt, err := junkParameters(options, counts[(n-1)%len(counts)], domain, w.options.Amnezia)
		if err != nil {
			return err
		}
		attempt.Attempt, attempt.Total, attempt.Incomplete = n, len(sample), true
		report(attempt)
		if err := w.probeJunk(op, sample, &attempt, report); err != nil {
			return err
		}
		if attempt.Pct >= options.ThresholdPct {
			return nil
		}
	}
	return nil
}

func (w *Endpoint) probeJunk(ctx context.Context, sample []adapter.WARPEndpointState, attempt *adapter.WARPJunkAttempt, report func(adapter.WARPJunkAttempt)) error {
	scope := adapter.NewScope(ctx, w.logger)
	parameters := attempt.Parameters
	// Scanner-only retry policy: allow multiple handshake sends within the dial
	// budget without changing the timings returned for the user's tunnel.
	parameters.RekeyTimeout = &option.Range[uint32]{From: 1, To: 1}
	scanners := make([]adapter.Endpoint, 0, len(w.junkConfigs))
	for i, profile := range w.junkConfigs {
		scanner, scannerScope, err := w.newScannerWithProfile(ctx, sample[i], &parameters, profile, fmt.Sprintf("%s/scanner/%d", w.Tag(), i))
		if err != nil {
			return errors.Join(err, scope.Close())
		}
		scope.Add(scannerScope.Close)
		scanners = append(scanners, scanner)
	}
	err := (junkProbe{scanners: scanners, sample: sample}).run(ctx, attempt, report)
	return errors.Join(err, scope.Close())
}

type junkProbe struct {
	scanners []adapter.Endpoint
	sample   []adapter.WARPEndpointState
}

type junkDialer struct {
	adapter.Endpoint
}

func (d junkDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	dial, cancel := context.WithTimeout(ctx, junkDialTimeout)
	defer cancel()
	conn, err := d.Endpoint.DialContext(dial, network, destination)
	if err != nil && dial.Err() != nil {
		// Some userspace stacks wrap cancellation as a generic socket error.
		return nil, dial.Err()
	}
	return conn, err
}

func (p junkProbe) run(
	ctx context.Context,
	attempt *adapter.WARPJunkAttempt,
	report func(adapter.WARPJunkAttempt),
) error {
	group, work := errgroup.WithContext(ctx)
	results := make(chan adapter.WARPCheckResult)
	for worker, scanner := range p.scanners {
		group.Go(func() error {
			updater := scanner.(interface {
				SetPeerEndpoint(context.Context, M.Socksaddr) error
			})
			for i := worker; i < len(p.sample); i += len(p.scanners) {
				if err := work.Err(); err != nil {
					return err
				}
				candidate := p.sample[i]
				if i != worker {
					if err := updater.SetPeerEndpoint(work, M.ParseSocksaddrHostPort(candidate.Address, candidate.Port)); err != nil {
						return fmt.Errorf("change WARP scanner peer: %w", err)
					}
				}
				probe, cancel := context.WithTimeout(work, junkCheckTimeout)
				result := checkWARP(probe, junkDialer{scanner})
				cancel()
				select {
				case results <- result:
				case <-work.Done():
					return work.Err()
				}
			}
			return nil
		})
	}
	var probeErr error
	go func() {
		probeErr = group.Wait()
		close(results)
	}()
	var latency int64
	for result := range results {
		if ctx.Err() != nil {
			continue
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
	if err := ctx.Err(); err != nil {
		return err
	}
	return probeErr
}
