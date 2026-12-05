package desync

import "time"

// Aggregate Score fields remain compatible with existing diagnostics/cache
// readers. UDP selection uses only evidence attributed to the same protocol.
// Fixed slots bound both persisted state and snapshot-copy work per strategy.
type UDPProtocolScores struct {
	QUIC    *ProtocolScore `json:"quic,omitempty"`
	STUN    *ProtocolScore `json:"stun,omitempty"`
	Discord *ProtocolScore `json:"discord,omitempty"`
}

type ProtocolScore struct {
	Diagnostics         *Diagnostics `json:"diagnostics,omitempty"`
	Success             uint64       `json:"success"`
	Failure             uint64       `json:"failure"`
	LatencyMS           float64      `json:"latency_ms"`
	ConsecutiveFailures int          `json:"consecutive_failures,omitempty"`
	BannedUntil         time.Time    `json:"banned_until,omitempty"`
	LastFailure         time.Time    `json:"last_failure,omitempty"`
	LastSuccess         time.Time    `json:"last_success,omitempty"`
}

func (s Score) forProtocol(protocol string) Score {
	if protocol == "" {
		return s
	}
	var p *ProtocolScore
	if s.Protocols != nil {
		switch protocol {
		case "quic":
			p = s.Protocols.QUIC
		case "stun":
			p = s.Protocols.STUN
		case "discord":
			p = s.Protocols.Discord
		}
	}
	if p != nil {
		return Score{Diagnostics: p.Diagnostics, Success: p.Success, Failure: p.Failure, LatencyMS: p.LatencyMS,
			ConsecutiveFailures: p.ConsecutiveFailures, BannedUntil: p.BannedUntil,
			LastFailure: p.LastFailure, LastSuccess: p.LastSuccess}
	}
	// Older UDP snapshots have only protocol-attributed QUIC timestamps.
	// Preserve that evidence without attributing mixed aggregate counts to QUIC.
	var result Score
	if protocol == "quic" {
		result.LastFailure, result.LastSuccess = s.QUICLastFailure, s.QUICLastSuccess
		if !result.LastFailure.IsZero() {
			result.Failure = 1
		}
		if !result.LastSuccess.IsZero() {
			result.Success = 1
		}
	}
	return result
}

func (s *Score) setProtocol(protocol string, value Score) {
	owned := UDPProtocolScores{}
	if s.Protocols != nil {
		owned = *s.Protocols
	}
	p := &ProtocolScore{Diagnostics: value.Diagnostics, Success: value.Success, Failure: value.Failure, LatencyMS: value.LatencyMS,
		ConsecutiveFailures: value.ConsecutiveFailures, BannedUntil: value.BannedUntil,
		LastFailure: value.LastFailure, LastSuccess: value.LastSuccess}
	switch protocol {
	case "quic":
		owned.QUIC = p
	case "stun":
		owned.STUN = p
	case "discord":
		owned.Discord = p
	default:
		return
	}
	s.Protocols = &owned
}

func cloneScore(s Score) Score {
	s.Diagnostics = cloneDiagnostics(s.Diagnostics)
	if s.Protocols != nil {
		owned := *s.Protocols
		for _, slot := range []**ProtocolScore{&owned.QUIC, &owned.STUN, &owned.Discord} {
			if *slot != nil {
				copyScore := **slot
				copyScore.Diagnostics = cloneDiagnostics(copyScore.Diagnostics)
				*slot = &copyScore
			}
		}
		s.Protocols = &owned
	}
	return s
}
