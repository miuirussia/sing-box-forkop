// Adapted from awg-manager (MIT); see LICENSE.
package warpsignature

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"strings"
)

// NormalizeDomain strips protocol prefix, path, and port from a domain string.
func NormalizeDomain(d string) string {
	return normalizeDomain(d)
}

func normalizeDomain(d string) string {
	d = strings.TrimSpace(d)
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "http://")
	// Remove path
	if idx := strings.IndexByte(d, '/'); idx >= 0 {
		d = d[:idx]
	}
	// Remove port
	if host, _, err := net.SplitHostPort(d); err == nil {
		d = host
	}
	return d
}

// --- QUIC Initial Key Derivation (RFC 9001 §5.2) ---

// QUIC v1 initial salt (RFC 9001 §5.2)
var quicV1InitialSalt, _ = hex.DecodeString("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")

// deriveInitialKeys derives the client Initial key, IV, and HP key from a DCID.
func deriveInitialKeys(dcid []byte) (key, iv, hp []byte, err error) {
	// initial_secret = HKDF-Extract(initial_salt, DCID)
	initialSecret := hkdfExtract(quicV1InitialSalt, dcid)

	// client_initial_secret = HKDF-Expand-Label(initial_secret, "client in", "", 32)
	clientSecret := hkdfExpandLabel(initialSecret, "client in", nil, 32)

	// key = HKDF-Expand-Label(client_secret, "quic key", "", 16)
	key = hkdfExpandLabel(clientSecret, "quic key", nil, 16)
	// iv = HKDF-Expand-Label(client_secret, "quic iv", "", 12)
	iv = hkdfExpandLabel(clientSecret, "quic iv", nil, 12)
	// hp = HKDF-Expand-Label(client_secret, "quic hp", "", 16)
	hp = hkdfExpandLabel(clientSecret, "quic hp", nil, 16)

	return key, iv, hp, nil
}

// hkdfExtract performs HKDF-Extract (RFC 5869) using HMAC-SHA256.
func hkdfExtract(salt, ikm []byte) []byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

// hkdfExpandLabel performs HKDF-Expand-Label as defined in TLS 1.3 (RFC 8446 §7.1).
// Label is prefixed with "tls13 " automatically.
func hkdfExpandLabel(secret []byte, label string, context []byte, length int) []byte {
	// HkdfLabel = length(2) + "tls13 " + label + context_length(1) + context
	fullLabel := "tls13 " + label
	var hkdfLabel []byte
	hkdfLabel = append(hkdfLabel, byte(length>>8), byte(length))
	hkdfLabel = append(hkdfLabel, byte(len(fullLabel)))
	hkdfLabel = append(hkdfLabel, []byte(fullLabel)...)
	hkdfLabel = append(hkdfLabel, byte(len(context)))
	hkdfLabel = append(hkdfLabel, context...)

	return hkdfExpand(secret, hkdfLabel, length)
}

// hkdfExpand performs HKDF-Expand (RFC 5869) using HMAC-SHA256.
func hkdfExpand(prk, info []byte, length int) []byte {
	hashLen := sha256.Size
	n := (length + hashLen - 1) / hashLen
	var out []byte
	var prev []byte

	for i := 1; i <= n; i++ {
		mac := hmac.New(sha256.New, prk)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{byte(i)})
		prev = mac.Sum(nil)
		out = append(out, prev...)
	}

	return out[:length]
}
