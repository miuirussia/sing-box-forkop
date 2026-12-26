package adapter

import (
	"context"

	"github.com/sagernet/sing-box/option"
)

type WARPJunkOptions struct {
	Profile      string `json:"profile"`
	HostPreset   string `json:"host_preset"`
	Domains      string `json:"domains,omitempty"`
	MaxAttempts  int    `json:"max_attempts"`
	ThresholdPct int    `json:"threshold_pct"`
	PerSubnet    int    `json:"per_subnet"`
}

func (o WARPJunkOptions) Validate() error {
	switch o.Profile {
	case "random", "none", "quic_initial", "dns", "stun", "dtls", "sip":
	default:
		return ErrWARPInvalidRequest
	}
	switch o.HostPreset {
	case "default", "ru_whitelist", "cdn", "custom":
	default:
		return ErrWARPInvalidRequest
	}
	validAttempts := o.MaxAttempts >= 1 && o.MaxAttempts <= 30
	validThreshold := o.ThresholdPct >= 50 && o.ThresholdPct <= 100
	validSample := o.PerSubnet >= 1 && o.PerSubnet <= 5
	if !validAttempts || !validThreshold || !validSample || len(o.Domains) > 2048 {
		return ErrWARPInvalidRequest
	}
	return nil
}

type WARPJunkAttempt struct {
	Attempt    int                    `json:"attempt"`
	Parameters option.OneSidedAmnezia `json:"parameters"`
	Profile    string                 `json:"profile"`
	Domain     string                 `json:"domain,omitempty"`
	Working    int                    `json:"working"`
	Scanned    int                    `json:"scanned"`
	Total      int                    `json:"total"`
	Pct        int                    `json:"pct"`
	Latency    int64                  `json:"latency,omitempty"`
	LastError  string                 `json:"last_error,omitempty"`
	Incomplete bool                   `json:"incomplete,omitempty"`
	DurationMS int64                  `json:"duration_ms,omitempty"`
	Finished   bool                   `json:"-"`
}

func (a WARPJunkAttempt) Usable() bool {
	return !a.Incomplete && a.Total > 0 && a.Working > 0 && a.Scanned == a.Total
}

func (a WARPJunkAttempt) BetterThan(b *WARPJunkAttempt) bool {
	if !a.Usable() {
		return false
	}
	if b == nil {
		return true
	}
	if a.Working != b.Working {
		return a.Working > b.Working
	}
	if a.Pct != b.Pct {
		return a.Pct > b.Pct
	}
	return a.Latency > 0 && (b.Latency == 0 || a.Latency < b.Latency)
}

type WARPJunkStatus struct {
	RunID        string            `json:"run_id"`
	Running      bool              `json:"running"`
	Busy         bool              `json:"busy,omitempty"`
	MaxAttempts  int               `json:"max_attempts"`
	ThresholdPct int               `json:"threshold_pct"`
	Attempts     []WARPJunkAttempt `json:"attempts"`
	Current      *WARPJunkAttempt  `json:"current,omitempty"`
	Best         *WARPJunkAttempt  `json:"best,omitempty"`
	Cancelled    bool              `json:"cancelled,omitempty"`
	Error        string            `json:"error,omitempty"`
}

// The callback receives progress as well as completed attempts. The caller owns
// the job's lifetime and must cancel and join it when the controller closes.
type WARPJunkController interface {
	FindWARPJunk(context.Context, WARPJunkOptions, func(WARPJunkAttempt)) error
}
