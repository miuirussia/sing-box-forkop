package adapter

import (
	"context"
	"errors"
	"sync"
)

var (
	ErrWARPConflict       = errors.New("WARP endpoint changed; read its current state before retrying")
	ErrWARPBusy           = errors.New("WARP scanner is busy")
	ErrWARPInvalidRequest = errors.New("invalid WARP control request")
)

type WARPEndpointState struct {
	Address  string `json:"address"`
	Port     uint16 `json:"port"`
	Instance string `json:"instance"`
	Revision uint64 `json:"revision,omitempty"`
}

type WARPUpdateResult struct {
	Previous WARPEndpointState `json:"previous"`
	Current  WARPEndpointState `json:"current"`
}

type WARPCheckResult struct {
	Current *WARPEndpointState `json:"current,omitempty"`
	OK      bool               `json:"ok"`
	IP      string             `json:"ip,omitempty"`
	Country string             `json:"country,omitempty"`
	Colo    string             `json:"colo,omitempty"`
	Latency int64              `json:"latency,omitempty"`
	Error   string             `json:"error,omitempty"`
}

type WARPScanOptions struct {
	Candidates   int      `json:"candidates"`
	ExcludeColos []string `json:"exclude_colos"`
	Countries    []string `json:"countries"`
	MaxRTT       int      `json:"max_rtt"`
}

type WARPScanResult struct {
	WARPCheckResult
	Candidate *WARPEndpointState `json:"candidate,omitempty"`
}

type WARPController interface {
	WARPEndpoint() (WARPEndpointState, error)
	SetWARPEndpoint(context.Context, WARPEndpointState, WARPEndpointState) (WARPUpdateResult, error)
	CheckWARP(context.Context) (WARPCheckResult, error)
	ScanWARP(context.Context, WARPScanOptions) (WARPScanResult, error)
}

// WARPEndpointControl belongs to the underlying device, including all its aliases.
type WARPEndpointControl struct {
	Access      sync.Mutex
	StateAccess sync.RWMutex
	Current     WARPEndpointState
}
