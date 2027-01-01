package warp

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/warpscout"
	"github.com/sagernet/sing-box/common/warpsignature"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
)

const (
	junkCountMin = 8
	junkCountMax = 12
)

var junkPorts = [...]uint16{
	2408, 500, 1701, 4500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928,
	934, 939, 942, 943, 945, 946, 955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070,
	1074, 1180, 1387, 1843, 2371, 2506, 3138, 3476, 3581, 3854, 4177, 4198, 4233,
	5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319, 8742, 8854, 8886,
}

var junkPrefixes = [...]string{
	"162.159.192.", "162.159.193.", "162.159.195.",
	"188.114.96.", "188.114.97.", "188.114.98.", "188.114.99.",
	"8.6.112.", "8.34.70.", "8.34.146.", "8.35.211.",
	"8.39.125.", "8.39.204.", "8.39.214.", "8.47.69.",
}

func junkSample(perSubnet int) []adapter.WARPEndpointState {
	primaryPorts := [...]uint16{2408, 500, 1701, 4500}
	sample := make([]adapter.WARPEndpointState, 0, len(junkPrefixes)*perSubnet)
	seen := make(map[adapter.WARPEndpointState]bool)
	for _, prefix := range junkPrefixes {
		for i := 0; i < perSubnet; i++ {
			port := primaryPorts[rand.IntN(len(primaryPorts))]
			if i > 0 {
				port = junkPorts[rand.IntN(len(junkPorts))]
			}
			candidate := adapter.WARPEndpointState{Address: prefix + strconv.Itoa(1+rand.IntN(254)), Port: port}
			if !seen[candidate] {
				seen[candidate] = true
				sample = append(sample, candidate)
			}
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

// The engine and policy are the awg-manager develop algorithm. The core only
// supplies a separate account, the tunnel's network path and progress for LuCI.
func (w *Endpoint) FindWARPJunk(ctx context.Context, options adapter.WARPJunkOptions, report func(adapter.WARPJunkAttempt)) error {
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
	if info, err := os.Stat(warpscout.EnginePath); err != nil || info.Mode()&0111 == 0 {
		return errors.New("WARP scanner is unavailable; reinstall sing-box-forkop")
	}
	if err := w.prepareScannerProfile(op); err != nil {
		return err
	}
	network, err := dialer.New(op, w.options.DialerOptions, false)
	if err != nil {
		return errors.New("cannot construct WARP scanner route")
	}
	outer := junkOuterWARP(op, w.options.Detour.Tag)
	perSubnet := options.PerSubnet
	if outer && perSubnet > 1 {
		perSubnet = 1
	}
	sample := junkSample(perSubnet)
	endpoints := make([]string, len(sample))
	for i, peer := range sample {
		endpoints[i] = net.JoinHostPort(peer.Address, strconv.Itoa(int(peer.Port)))
	}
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
		parameters, err := junkScanParameters(w.scanConfig, &attempt, len(sample), outer)
		if err != nil {
			return err
		}
		attempt.Attempt, attempt.Total, attempt.Incomplete = n, len(sample), true
		report(attempt)
		relay, err := warpscout.NewRelay(op, network, endpoints)
		if err != nil {
			return errors.New("cannot open WARP scanner route")
		}
		parameters.Endpoints = relay.Addresses()
		err = runJunkAttempt(op, parameters, &attempt, report, func(ctx context.Context, p warpscout.Parameters, report func(warpscout.Event)) error {
			return warpscout.Run(ctx, warpscout.EnginePath, p, report)
		})
		relay.Close()
		if err != nil {
			return err
		}
		if attempt.Usable() && attempt.Pct >= options.ThresholdPct {
			return nil
		}
	}
	return nil
}

func junkOuterWARP(ctx context.Context, tag string) bool {
	manager := service.FromContext[adapter.OutboundManager](ctx)
	if manager == nil {
		return false
	}
	seen := make(map[string]bool)
	var visit func(adapter.Outbound) bool
	visit = func(outbound adapter.Outbound) bool {
		if outbound == nil || seen[outbound.Tag()] {
			return false
		}
		seen[outbound.Tag()] = true
		if outbound.Type() == "warp" {
			return true
		}
		if group, ok := outbound.(interface{ Selected(string) adapter.Outbound }); ok {
			return visit(group.Selected("udp"))
		}
		for _, dependency := range outbound.Dependencies() {
			next, _ := manager.Outbound(dependency)
			if visit(next) {
				return true
			}
		}
		return false
	}
	outbound, _ := manager.Outbound(tag)
	return visit(outbound)
}

func junkScanParameters(profile *Config, attempt *adapter.WARPJunkAttempt, total int, outer bool) (warpscout.Parameters, error) {
	parameters := warpscout.Parameters{
		PrivateKey: profile.PrivateKey, PeerPublicKey: strings.TrimSpace(profile.Peers[0].PublicKey),
		TunnelIP:      strings.TrimSpace(profile.Interface.Addresses.V4),
		MaxCandidates: total, MaxHits: total, Concurrency: 24, PPS: 120, TimeoutMS: 1500,
		DeadlineMS: max(25000, ((total+23)/24)*6000+10000),
		PingIP:     "1.1.1.1", ProbeTrace: true, TraceIP: "104.16.132.229", TraceHost: "cp.cloudflare.com", RequireTrace: true,
		DurabilityPings: 3, DurabilityIntervalMS: 120, EmitRejects: true,
	}
	if outer {
		parameters.Concurrency = 1
		parameters.PPS = 20
		parameters.DurabilityPings = 2
		parameters.DeadlineMS = total*4500 + 5000
	}
	parameters.AWG.JC, parameters.AWG.JMin, parameters.AWG.JMax = attempt.Parameters.JC, attempt.Parameters.JMin, attempt.Parameters.JMax
	for i, spec := range []*string{&attempt.Parameters.I1, &attempt.Parameters.I2, &attempt.Parameters.I3, &attempt.Parameters.I4, &attempt.Parameters.I5} {
		raw, err := warpscout.CPSToRaw(*spec)
		if err != nil {
			return parameters, fmt.Errorf("invalid WARP scanner signature I%d", i+1)
		}
		if outer && len(raw) > 1200 {
			raw = raw[:1200]
			*spec = "<b 0x" + hex.EncodeToString(raw) + ">"
		}
		parameters.AWG.I[i] = hex.EncodeToString(raw)
	}
	return parameters, nil
}

type junkRunner func(context.Context, warpscout.Parameters, func(warpscout.Event)) error

func runJunkAttempt(ctx context.Context, parameters warpscout.Parameters, attempt *adapter.WARPJunkAttempt, report func(adapter.WARPJunkAttempt), run junkRunner) error {
	started := time.Now()
	var pingSum int64
	var pingCount int64
	var sawDone bool
	err := run(ctx, parameters, func(event warpscout.Event) {
		switch event.Type {
		case "start":
			attempt.Total = max(attempt.Total, event.Total)
		case "hit":
			attempt.Working++
			if event.PingMS > 0 {
				pingSum += event.PingMS
				pingCount++
				attempt.Latency = pingSum / pingCount
			}
		case "reject":
			attempt.LastError = junkRejectError(event.Reason)
		case "progress":
			attempt.Scanned = event.Done
			attempt.Pct = attempt.Working * 100 / max(1, attempt.Total)
			report(*attempt)
		case "done":
			sawDone = true
			attempt.Scanned = event.Scanned
			attempt.Incomplete = event.Aborted || attempt.Total <= 0 || event.Scanned < attempt.Total
		}
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	attempt.Working = min(attempt.Working, attempt.Total)
	attempt.Pct = attempt.Working * 100 / max(1, attempt.Total)
	attempt.Incomplete = attempt.Incomplete || !sawDone
	attempt.DurationMS = max(0, time.Since(started).Milliseconds())
	attempt.Finished = true
	if attempt.Scanned > attempt.Working && attempt.LastError == "" {
		attempt.LastError = "WARP connectivity check timed out"
	}
	report(*attempt)
	return nil
}

func junkRejectError(reason string) string {
	switch reason {
	case "no_ping", "durability":
		return "WARP connectivity check failed"
	case "no_trace":
		return "Cloudflare trace did not confirm WARP"
	default:
		return "WARP connectivity check failed"
	}
}
