package hysteria2

import (
	"bytes"
	"testing"

	"github.com/sagernet/quic-go/quicvarint"
)

func TestAcceptedTCPResponse(t *testing.T) {
	for _, test := range []struct {
		name     string
		response []byte
		accepted bool
	}{
		{name: "empty", response: []byte{0, 0, 0}, accepted: true},
		{name: "message_and_padding", response: []byte{0, 2, 'o', 'k', 2, 0, 0}, accepted: true},
		{name: "refused", response: []byte{1, 0, 0}},
		{name: "missing_status"},
		{name: "missing_message_length", response: []byte{0}},
		{name: "truncated_message", response: []byte{0, 2, 'o'}},
		{name: "missing_padding_length", response: []byte{0, 0}},
		{name: "truncated_padding", response: []byte{0, 0, 2, 0}},
		{name: "oversized_message", response: append([]byte{0}, quicvarint.Append(nil, 2049)...)},
		{name: "oversized_padding", response: append([]byte{0, 0}, quicvarint.Append(nil, 4097)...)},
		{name: "maximum_lengths", response: func() []byte {
			wire := quicvarint.Append([]byte{0}, 2048)
			wire = append(wire, make([]byte, 2048)...)
			wire = quicvarint.Append(wire, 4096)
			return append(wire, make([]byte, 4096)...)
		}(), accepted: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if acceptedTCPResponse(bytes.NewReader(test.response)) != test.accepted {
				t.Fatalf("unexpected classification of %x", test.response)
			}
		})
	}
}
