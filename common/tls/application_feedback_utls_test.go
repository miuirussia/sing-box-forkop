//go:build go1.25 && badlinkname && with_utls

package tls

import "testing"

func TestUTLSApplicationFeedbackVisionBufferedSwitch(t *testing.T) {
	for _, fingerprint := range []string{"chrome", "firefox"} {
		t.Run(fingerprint, func(t *testing.T) {
			testTLSApplicationFeedbackVisionBufferedSwitch(t, fingerprint)
		})
	}
}
