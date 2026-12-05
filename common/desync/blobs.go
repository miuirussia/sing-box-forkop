package desync

import (
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

//go:embed blobs/*.bin
var blobFiles embed.FS

func resolveBlob(real []byte, name, mods string) ([]byte, error) {
	switch {
	case name == "quic_initial" || name == "quic_initial_v2":
		return buildQUICInitial("www.google.com", name == "quic_initial_v2")
	case name == "udp_opaque":
		data := make([]byte, 24)
		_, err := rand.Read(data)
		return data, err
	case name == "reasm_data" && !initialTLSRecord(real):
		return append([]byte(nil), real...), nil
	case name == "zero4":
		return make([]byte, 4), nil
	case strings.HasPrefix(name, "hex:"):
		return hex.DecodeString(strings.TrimPrefix(name, "hex:"))
	case strings.HasPrefix(name, "base64:"):
		return base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(name, "base64:"))
	case name == "fake_default_tls" || name == "reasm_data" || name == "0x00000000":
		return chainTLSBlob(real, name, mods)
	}
	data, err := blobFiles.ReadFile("blobs/" + name + ".bin")
	if err != nil {
		return nil, fmt.Errorf("desync: unknown blob %q", name)
	}
	if mods != "" {
		return modifyTLSBlob(real, data, mods)
	}
	return data, nil
}

func repeatPattern(pattern []byte, length int) []byte {
	result := make([]byte, length)
	if len(pattern) == 0 {
		return result
	}
	for at := 0; at < length; {
		at += copy(result[at:], pattern)
	}
	return result
}
