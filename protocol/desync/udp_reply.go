package desync

import (
	"encoding/binary"

	engine "github.com/sagernet/sing-box/common/desync"
)

// Only public connection/transaction identifiers are retained, never payloads.
type udpReplyKey struct {
	kind   string
	id     string
	method uint16
}

func quicReplyIDs(b []byte) (destination, source []byte, ok bool) {
	if len(b) < 7 || b[0]&0x80 == 0 {
		return nil, nil, false
	}
	n := int(b[5])
	if n > 20 || 6+n >= len(b) {
		return nil, nil, false
	}
	destination = b[6 : 6+n]
	p := 6 + n
	n = int(b[p])
	if n > 20 || p+1+n > len(b) {
		return nil, nil, false
	}
	return destination, b[p+1 : p+1+n], true
}

// A fixed-bit packet may continue QUIC, but can also be unrelated opaque data.
// Reuse the recipe without registering a request or claiming reply identity.
// Long headers retain invariant version/CIDs.
func establishedQUICPacket(b []byte) bool {
	if len(b) == 0 || b[0]&0x40 == 0 {
		return false
	}
	if b[0]&0x80 == 0 {
		return true
	}
	if _, _, ok := quicReplyIDs(b); !ok {
		return false
	}
	switch binary.BigEndian.Uint32(b[1:]) {
	case 1, 0x6b3343cf, 0xff00001d:
		return true
	default:
		return false
	}
}

func udpRequestKey(b []byte) (udpReplyKey, bool) {
	if engine.IsQUICInitial(b) {
		_, source, ok := quicReplyIDs(b)
		return udpReplyKey{kind: "quic", id: string(source)}, ok
	}
	if len(b) >= 20 && b[0]&0xc0 == 0 && binary.BigEndian.Uint32(b[4:]) == 0x2112a442 && int(binary.BigEndian.Uint16(b[2:]))+20 == len(b) && binary.BigEndian.Uint16(b)&0x0110 == 0 {
		return udpReplyKey{kind: "stun", id: string(b[8:20]), method: binary.BigEndian.Uint16(b) & 0x3eef}, true
	}
	if len(b) == 74 && binary.BigEndian.Uint16(b) == 1 && binary.BigEndian.Uint16(b[2:]) == 70 {
		return udpReplyKey{kind: "discord", id: string(b[4:8])}, true
	}
	return udpReplyKey{}, false
}

func (k udpReplyKey) matches(b []byte) bool {
	switch k.kind {
	case "stun":
		if len(b) < 20 || b[0]&0xc0 != 0 || binary.BigEndian.Uint32(b[4:]) != 0x2112a442 || int(binary.BigEndian.Uint16(b[2:]))+20 != len(b) {
			return false
		}
		typ := binary.BigEndian.Uint16(b)
		return typ&0x0100 != 0 && typ&0x3eef == k.method && string(b[8:20]) == k.id
	case "discord":
		return len(b) == 74 && binary.BigEndian.Uint16(b) == 2 && binary.BigEndian.Uint16(b[2:]) == 70 && string(b[4:8]) == k.id
	case "quic":
		if len(b) < 1 {
			return false
		}
		if b[0]&0x80 != 0 {
			destination, _, ok := quicReplyIDs(b)
			return ok && string(destination) == k.id
		}
		return b[0]&0x40 != 0 && len(b) >= 1+len(k.id)+17 && string(b[1:1+len(k.id)]) == k.id
	default:
		return false
	}
}

func (k udpReplyKey) errorResponse(b []byte) bool {
	// Called only for a correlated response. STUN class 0b11 is an error,
	// including 420 Unknown Attribute and authentication challenges.
	return k.kind == "stun" && len(b) >= 2 && b[1]&0x10 != 0
}
