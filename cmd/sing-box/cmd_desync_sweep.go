package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	engine "github.com/sagernet/sing-box/common/desync"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
)

type desyncSweepCandidate struct {
	Name             string               `json:"name"`
	Options          option.DesyncOptions `json:"options"`
	Trials           []desyncProbeResult  `json:"trials"`
	Successes        int                  `json:"successes"`
	SuccessRate      float64              `json:"success_rate"`
	MedianDurationMS float64              `json:"median_duration_ms,omitempty"`
}

type desyncSweepResult struct {
	Success            bool                   `json:"success"`
	Protocol           string                 `json:"protocol"`
	Target             string                 `json:"target"`
	ResolvedAddress    string                 `json:"resolved_address,omitempty"`
	Attempts           int                    `json:"attempts"`
	Baseline           desyncSweepCandidate   `json:"baseline"`
	Candidates         []desyncSweepCandidate `json:"candidates"`
	Selected           string                 `json:"selected,omitempty"`
	ImprovedOverDirect bool                   `json:"improved_over_direct"`
	Outbound           json.RawMessage        `json:"outbound,omitempty"`
	Error              string                 `json:"error,omitempty"`
	ErrorKind          string                 `json:"error_kind,omitempty"`
}

func desyncSweepOptions(inputs []string, protocol, target string, dialer option.DialerOptions) ([]option.DesyncOptions, error) {
	if len(inputs) == 0 {
		kind := protocol
		if protocol == "http" && strings.HasPrefix(target, "http://") {
			kind = "http_plain"
		}
		for _, preset := range option.DesyncProbePresets()[kind] {
			inputs = append(inputs, "preset="+preset)
		}
	}
	if len(inputs) > 32 {
		return nil, fmt.Errorf("sweep supports at most 32 candidates")
	}
	options := make([]option.DesyncOptions, 0, len(inputs))
	for i, input := range inputs {
		o, err := decodeDesyncInput(input)
		if err == nil {
			o.DialerOptions = dialer
			o, err = option.NormalizeDesyncOptions(o)
		}
		if err == nil {
			err = engine.Validate(o)
		}
		if err == nil && o.AutoTune != nil && *o.AutoTune {
			err = fmt.Errorf("sweep candidates must be fixed strategies; probe preset=auto separately")
		}
		if err != nil {
			return nil, fmt.Errorf("candidate %d: %w", i+1, err)
		}
		options = append(options, o)
	}
	return options, nil
}

func resolveDesyncSweepTarget(ctx context.Context, o option.DesyncOptions, target, protocol string, dnsServers []string) (string, error) {
	address, host, err := desyncProbeAddress(target, protocol)
	if err != nil {
		return "", err
	}
	if net.ParseIP(host) != nil {
		return address, nil
	}
	instance, boxCtx, err := newDesyncProbeBox(ctx, o, dnsServers)
	if err != nil {
		return "", err
	}
	defer instance.Close()
	addresses, err := service.FromContext[adapter.DNSRouter](boxCtx).Lookup(ctx, host, adapter.DNSQueryOptions{})
	if err != nil {
		return "", err
	}
	if len(addresses) == 0 {
		return "", fmt.Errorf("no addresses for %s", host)
	}
	_, port, _ := net.SplitHostPort(address)
	return net.JoinHostPort(addresses[0].String(), port), nil
}

func runDesyncSweep(ctx context.Context, options []option.DesyncOptions, target, protocol, sni, httpHost string, maxBytes int64, dnsServers []string, timeout time.Duration, attempts int, progress io.Writer) desyncSweepResult {
	off := false
	baseline, _ := option.NormalizeDesyncOptions(option.DesyncOptions{Preset: "none", AutoTune: &off, DialerOptions: options[0].DialerOptions})
	result := desyncSweepResult{Protocol: protocol, Target: target, Attempts: attempts, Baseline: desyncSweepCandidate{Name: "direct", Options: baseline}}
	for i, o := range options {
		name := fmt.Sprintf("candidate-%d", i+1)
		if o.Preset != "" {
			name += ":" + o.Preset
		}
		result.Candidates = append(result.Candidates, desyncSweepCandidate{Name: name, Options: o})
	}
	resolveCtx, cancel := context.WithTimeout(ctx, timeout)
	address, err := resolveDesyncSweepTarget(resolveCtx, baseline, target, protocol, dnsServers)
	cancel()
	if err != nil {
		result.Error = err.Error()
		result.ErrorKind = desyncProbeErrorKind(err, "dns")
		return result
	}
	result.ResolvedAddress = address
	fmt.Fprintf(progress, "Testing %s at %s; %d trials per strategy\n", target, address, attempts)
	groups := []*desyncSweepCandidate{&result.Baseline}
	for i := range result.Candidates {
		groups = append(groups, &result.Candidates[i])
	}
	for _, group := range groups {
		for trial := 0; trial < attempts; trial++ {
			if ctx.Err() != nil {
				result.Error, result.ErrorKind = ctx.Err().Error(), "canceled"
				return result
			}
			fmt.Fprintf(progress, "%s: trial %d/%d\n", group.Name, trial+1, attempts)
			trialCtx, trialCancel := context.WithTimeout(ctx, timeout)
			probe := runDesyncProbeAt(trialCtx, group.Options, target, protocol, sni, httpHost, maxBytes, dnsServers, address)
			trialCancel()
			group.Trials = append(group.Trials, probe)
			summarizeDesyncCandidate(group)
		}
	}
	if ctx.Err() != nil {
		result.Error, result.ErrorKind = ctx.Err().Error(), "canceled"
		return result
	}
	// Prefer direct when it is equally reliable. Among desync candidates with
	// the same success count, prefer the lower median successful duration.
	best := &result.Baseline
	for i := range result.Candidates {
		candidate := &result.Candidates[i]
		if candidate.Successes > best.Successes || (best != &result.Baseline && candidate.Successes == best.Successes && candidate.MedianDurationMS < best.MedianDurationMS) {
			best = candidate
		}
	}
	if best.Successes == 0 {
		result.Error, result.ErrorKind = "no strategy completed the probe successfully", "no_working_strategy"
		return result
	}
	result.Success = true
	result.Selected = best.Name
	result.ImprovedOverDirect = best.Successes > result.Baseline.Successes
	if best == &result.Baseline {
		fields, _ := json.Marshal(baseline.DialerOptions)
		var outbound map[string]json.RawMessage
		_ = json.Unmarshal(fields, &outbound)
		outbound["type"], outbound["tag"] = json.RawMessage(`"direct"`), json.RawMessage(`"direct"`)
		result.Outbound, _ = json.Marshal(outbound)
	} else {
		result.Outbound = best.Trials[0].Outbound
		for _, trial := range best.Trials {
			if trial.Success {
				result.Outbound = trial.Outbound
				break
			}
		}
	}
	return result
}

func summarizeDesyncCandidate(candidate *desyncSweepCandidate) {
	var durations []float64
	for _, trial := range candidate.Trials {
		if trial.Success {
			durations = append(durations, trial.DurationMS)
		}
	}
	candidate.Successes = len(durations)
	candidate.SuccessRate = float64(len(durations)) / float64(len(candidate.Trials))
	if len(durations) == 0 {
		return
	}
	sort.Float64s(durations)
	middle := len(durations) / 2
	candidate.MedianDurationMS = durations[middle]
	if len(durations)%2 == 0 {
		candidate.MedianDurationMS = (durations[middle-1] + durations[middle]) / 2
	}
}
