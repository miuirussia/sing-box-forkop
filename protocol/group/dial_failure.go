package group

import (
	"errors"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

type memberDialError struct {
	member adapter.Outbound
	err    error
}

func (e *memberDialError) Error() string { return e.err.Error() }

func (e *memberDialError) Unwrap() error { return e.err }

// Deferred failures are broadcast to the members visited by an attempt. A
// fallback's combined result must only blame each member for its own failures.
func dialFailureForMember(member adapter.Outbound, err error) error {
	var matched []error
	var visit func(error)
	visit = func(err error) {
		if err == nil {
			return
		}
		if failure, ok := err.(*memberDialError); ok {
			if failure.member == member {
				matched = append(matched, failure.err)
			} else {
				visit(failure.err)
			}
			return
		}
		if joined, ok := err.(interface{ Unwrap() []error }); ok {
			for _, cause := range joined.Unwrap() {
				visit(cause)
			}
		} else {
			visit(errors.Unwrap(err))
		}
	}
	visit(err)
	if len(matched) > 0 {
		return E.Errors(matched...)
	}
	return err
}

// Mihomo's groups check their members once a member refused a connection or after the fifth
// failure less than five seconds apart (adapter/outboundgroup/groupbase.go, onDialFailed).
const (
	dialFailureWindow = 5 * time.Second
	maxDialFailures   = 5
)

// dialFailures counts the failed dials of a member until they call for a check.
type dialFailures struct {
	count   int
	started time.Time
}

// add counts a failure and tells whether the failures so far call for a check, which starts
// the count again.
func (f *dialFailures) add(now time.Time, err error) bool {
	if f.count == 0 || now.Sub(f.started) > dialFailureWindow {
		f.count = 1
		f.started = now
	} else {
		f.count++
	}
	if errors.Is(err, syscall.ECONNREFUSED) || f.count >= maxDialFailures {
		*f = dialFailures{}
		return true
	}
	return false
}

// countableDialFailure mirrors Mihomo onDialFailed: failures of members that
// cannot be down, and failures caused by an unsupported request rather than by
// the member itself, must not push the group towards an early health check.
func countableDialFailure(detour adapter.Outbound, err error) bool {
	if err == nil {
		return false
	}
	switch detour.Type() {
	case C.TypeDirect, C.TypeBlock, C.TypeDNS:
		return false
	}
	// Serial dials can combine an unsupported IPv6 attempt with a real IPv4
	// failure. Only ignore the result when every attempt is unsupported.
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		for _, cause := range joined.Unwrap() {
			if countableDialFailure(detour, cause) {
				return true
			}
		}
		return false
	}
	if cause := errors.Unwrap(err); cause != nil {
		return countableDialFailure(detour, cause)
	}
	return !errors.Is(err, N.ErrUnknownNetwork) && !errors.Is(err, C.ErrUnsupportedAddressFamily)
}
