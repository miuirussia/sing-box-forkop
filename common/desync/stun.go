package desync

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"

	"github.com/sagernet/sing-box/option"
)

// padSTUN adds a PADDING attribute (RFC 5780 section 7.6). Authentication
// attributes require the caller's secret, so authenticated messages pass through.
func padSTUN(b []byte, stage option.DesyncStage) ([]byte, error) {
	if udpPayloadType(b) != "stun" || len(b)%4 != 0 {
		return b, nil
	}
	messageType := binary.BigEndian.Uint16(b)
	if messageType&0x3eef != 1 || messageType&0x0110 == 0x0010 {
		return b, nil // Only Binding requests and responses support PADDING.
	}
	fingerprint := len(b)
	for p := 20; p < len(b); {
		if len(b)-p < 4 {
			return b, nil
		}
		kind := binary.BigEndian.Uint16(b[p:])
		size := int(binary.BigEndian.Uint16(b[p+2:]))
		end := p + 4 + ((size + 3) &^ 3)
		if end > len(b) {
			return b, nil
		}
		switch kind {
		case 0x0008, 0x001c, 0x0027: // Integrity or RESPONSE-PORT (incompatible with PADDING).
			return b, nil
		case 0x8028: // FINGERPRINT must remain last and cover the new message.
			if size != 4 || end != len(b) || binary.BigEndian.Uint32(b[p+4:]) != crc32.ChecksumIEEE(b[:p])^0x5354554e {
				return b, nil
			}
			fingerprint = p
		}
		p = end
	}
	if stage.Increment < 1 || stage.Increment > 64000 {
		return nil, fmt.Errorf("desync: invalid STUN padding size")
	}
	extra := 4 + ((stage.Increment + 3) &^ 3)
	if len(b)+extra > 65507 {
		return nil, fmt.Errorf("desync: STUN padding exceeds UDP payload size")
	}
	pattern, err := stagePattern(b, stage.Pattern)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(b)+extra)
	copy(out, b[:fingerprint])
	binary.BigEndian.PutUint16(out[fingerprint:], 0x0026)
	binary.BigEndian.PutUint16(out[fingerprint+2:], uint16(stage.Increment))
	copy(out[fingerprint+4:], repeatPattern(pattern, stage.Increment))
	copy(out[fingerprint+extra:], b[fingerprint:])
	binary.BigEndian.PutUint16(out[2:], uint16(len(out)-20))
	if fingerprint < len(b) {
		at := fingerprint + extra
		binary.BigEndian.PutUint32(out[at+4:], crc32.ChecksumIEEE(out[:at])^0x5354554e)
	}
	return out, nil
}
