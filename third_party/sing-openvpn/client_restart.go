package openvpn

import (
	"strings"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

type serverRestartError struct {
	nextAddress bool
}

func (e *serverRestartError) Error() string {
	return ErrServerRestart.Error()
}

func (e *serverRestartError) Unwrap() error {
	return ErrServerRestart
}

// Upstream server_pushed_signal keeps the current connection entry after a
// completed initialization. RESTART,[N] clears that no-advance state so the
// next resolved address is selected.
func newServerRestartError(payload []byte) error {
	restartError := &serverRestartError{}
	normalizedPayload := normalizeControlPayload(payload)
	_, flagsPayload, hasFlags := strings.Cut(normalizedPayload, ",")
	if !hasFlags {
		return restartError
	}
	flagsPayload = strings.TrimSpace(flagsPayload)
	if !strings.HasPrefix(flagsPayload, "[") {
		return restartError
	}
	endIndex := strings.IndexByte(flagsPayload, ']')
	if endIndex < 0 {
		return restartError
	}
	if strings.Contains(strings.ToUpper(flagsPayload[1:endIndex]), "N") {
		restartError.nextAddress = true
	}
	return restartError
}

type clientConnectionCursor struct {
	remoteIndex  int
	addressIndex int
	attempts     int
	connected    bool
}

func (cursor *clientConnectionCursor) nextRemote(count int) {
	cursor.remoteIndex = (cursor.remoteIndex + 1) % count
	cursor.addressIndex = 0
	cursor.attempts++
}

// OpenVPN 2.x socket_restart_pause counts connection profiles selected by
// next_connection_entry, including the first, before applying the server hint.
func (c *Client) retrySession(cursor *clientConnectionCursor, sessionErr error, established bool) time.Duration {
	delay := time.Second
	if resolveAuthRetryMode(c.options.Authentication.AuthRetry) == AuthRetryModeNoInteract {
		delay = 10 * time.Second
	}
	remote := c.remotes[cursor.remoteIndex]
	if c.mode == ModeTLS || strings.HasPrefix(remote.remote.Protocol, "tcp") {
		if exponent := cursor.attempts/len(c.remotes) - 4; exponent > 0 {
			delay <<= min(exponent, 15)
		}
	}
	advance := AuthFailedAdvanceNextAddress
	if established || E.IsMulti(sessionErr, errClientSessionConfiguration, ErrAuthenticationFailed) {
		advance = AuthFailedAdvanceStay
	}
	if restart, loaded := E.Cast[*serverRestartError](sessionErr); loaded && restart.nextAddress {
		advance = AuthFailedAdvanceNextAddress
	}
	if temporary, loaded := E.Cast[*AuthFailedTemporaryError](sessionErr); loaded {
		delay = max(delay, time.Duration(temporary.BackoffSeconds)*time.Second)
		advance = temporary.Advance
	}
	if E.IsMulti(sessionErr, ErrRemoteAddressExhausted) || advance == AuthFailedAdvanceNextAddress && c.options.Transport.DialContextWithAddressIndex == nil {
		advance = AuthFailedAdvanceNextRemote
	}
	switch advance {
	case AuthFailedAdvanceNextAddress:
		cursor.addressIndex++
	case AuthFailedAdvanceNextRemote:
		cursor.nextRemote(len(c.remotes))
	}
	return min(delay, 300*time.Second)
}
