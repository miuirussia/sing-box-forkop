package desync

import "strings"

// Diagnostics describes observed transport behavior, not a diagnosis of DPI.
// Fixed counters keep cache and API size independent of peer error text.
type Diagnostics struct {
	Phase   string           `json:"phase"`
	Cause   string           `json:"cause"`
	Outcome string           `json:"outcome"`
	Counts  DiagnosticCounts `json:"counts"`
}

type DiagnosticCounts struct {
	Timeout     uint64 `json:"timeout,omitempty"`
	EOF         uint64 `json:"eof,omitempty"`
	Reset       uint64 `json:"reset,omitempty"`
	TLSAlert    uint64 `json:"tls_alert,omitempty"`
	Stall       uint64 `json:"stall,omitempty"`
	SlowRead    uint64 `json:"slow_read,omitempty"`
	Refused     uint64 `json:"refused,omitempty"`
	Unreachable uint64 `json:"unreachable,omitempty"`
	Permission  uint64 `json:"permission,omitempty"`
	Transport   uint64 `json:"transport,omitempty"`
}

func cloneDiagnostics(d *Diagnostics) *Diagnostics {
	if d == nil {
		return nil
	}
	copy := *d
	return &copy
}

func updateDiagnostics(s *Score, reason string, outcome observationOutcome) {
	d := Diagnostics{}
	if s.Diagnostics != nil {
		d = *s.Diagnostics
	}
	d.Phase, d.Cause = observationClass(reason)
	switch outcome {
	case outcomeVerified:
		d.Outcome, d.Cause = "verified", "verified_transfer"
	case outcomeHandshake:
		d.Outcome, d.Cause = "observed", "unverified_response"
	case outcomeSuspected:
		d.Outcome = "suspected"
	case outcomeFailure:
		d.Outcome = "failure"
	}
	if outcome == outcomeFailure || outcome == outcomeSuspected {
		switch d.Cause {
		case "timeout":
			d.Counts.Timeout++
		case "eof":
			d.Counts.EOF++
		case "reset":
			d.Counts.Reset++
		case "tls_alert":
			d.Counts.TLSAlert++
		case "stall":
			d.Counts.Stall++
		case "slow_read":
			d.Counts.SlowRead++
		case "refused":
			d.Counts.Refused++
		case "unreachable":
			d.Counts.Unreachable++
		case "permission":
			d.Counts.Permission++
		default:
			d.Counts.Transport++
		}
	}
	s.Diagnostics = &d
}

func observationClass(reason string) (phase, cause string) {
	text := strings.ToLower(reason)
	phase = "first_flight"
	switch {
	case strings.HasPrefix(text, "connect:"):
		phase = "connect"
	case strings.HasPrefix(text, "background"):
		phase = "verification"
	case strings.Contains(text, "udp") || strings.HasPrefix(text, "quic response") || strings.HasPrefix(text, "stun error response"):
		phase = "udp"
	case strings.HasPrefix(text, "server response"):
		phase = "first_flight"
	case strings.HasPrefix(text, "unverified transport degradation"):
		phase = "transfer"
	case strings.Contains(text, "transfer") || strings.Contains(text, "active slow") || strings.Contains(text, "active stalled"):
		phase = "transfer"
	}
	cause = "transport"
	switch {
	case text == "tls alert":
		cause = "tls_alert"
	case strings.Contains(text, "partial response") || strings.Contains(text, "stalled-read"):
		cause = "stall"
	case strings.Contains(text, "slow-read"):
		cause = "slow_read"
	case strings.Contains(text, "timeout") || strings.Contains(text, "timed out") || strings.Contains(text, "deadline exceeded") || text == "initial probe budget exhausted":
		cause = "timeout"
	case strings.Contains(text, "connection reset") || strings.Contains(text, "broken pipe"):
		cause = "reset"
	case strings.Contains(text, "eof"):
		cause = "eof"
	case strings.Contains(text, "connection refused"):
		cause = "refused"
	case strings.Contains(text, "unreachable") || strings.Contains(text, "no route to host"):
		cause = "unreachable"
	case strings.Contains(text, "permission denied") || strings.Contains(text, "operation not permitted"):
		cause = "permission"
	}
	return phase, cause
}
