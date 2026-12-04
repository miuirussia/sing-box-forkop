package desync

import (
	"encoding/binary"
	"fmt"
)

type fakeTLSExtension struct {
	typeID uint16
	data   []byte
}

type fakeTLSHello struct {
	handshake  []byte
	sessionEnd int
	extStart   int
	extensions []fakeTLSExtension
}

func parseFakeTLSHello(handshake []byte) (fakeTLSHello, error) {
	h := fakeTLSHello{handshake: append([]byte(nil), handshake...)}
	b := h.handshake
	fail := func(detail string) (fakeTLSHello, error) {
		return fakeTLSHello{}, fmt.Errorf("desync: malformed fake TLS ClientHello: %s", detail)
	}
	if len(b) < 39 || b[4] != 3 || b[38] > 32 {
		return fail("invalid version, Random or SessionID")
	}
	h.sessionEnd = 39 + int(b[38])
	p := h.sessionEnd
	if len(b)-p < 2 {
		return fail("truncated cipher suites")
	}
	n := int(binary.BigEndian.Uint16(b[p:]))
	p += 2
	if n == 0 || n%2 != 0 || n > len(b)-p {
		return fail("invalid cipher suites vector")
	}
	p += n
	if p >= len(b) || b[p] == 0 || int(b[p]) > len(b)-p-1 {
		return fail("invalid compression methods vector")
	}
	p += 1 + int(b[p])
	h.extStart = p
	if p == len(b) { // TLS 1.2 and earlier can omit extensions entirely.
		return h, nil
	}
	if len(b)-p < 2 || int(binary.BigEndian.Uint16(b[p:])) != len(b)-p-2 {
		return fail("invalid extensions length")
	}
	p += 2
	seen := make(map[uint16]bool)
	for p < len(b) {
		if len(b)-p < 4 {
			return fail("truncated extension header")
		}
		typeID := binary.BigEndian.Uint16(b[p:])
		n = int(binary.BigEndian.Uint16(b[p+2:]))
		p += 4
		if n > len(b)-p || seen[typeID] {
			return fail("truncated or duplicate extension")
		}
		seen[typeID] = true
		data := b[p : p+n]
		if err := validateFakeTLSExtension(typeID, data); err != nil {
			return fail(err.Error())
		}
		p += n
		if typeID == 41 && p != len(b) {
			return fail("pre_shared_key must be the last extension")
		}
		h.extensions = append(h.extensions, fakeTLSExtension{typeID, data})
	}
	if seen[41] && !seen[45] {
		return fail("pre_shared_key requires PSK key exchange modes")
	}
	return h, nil
}

func validateFakeTLSExtension(typeID uint16, b []byte) error {
	invalid := func() error { return fmt.Errorf("invalid extension %d", typeID) }
	switch typeID {
	case 0, 10, 13, 50, 51:
		if len(b) < 2 || int(binary.BigEndian.Uint16(b)) != len(b)-2 {
			return invalid()
		}
		switch typeID {
		case 0:
			if len(b) == 2 {
				return invalid()
			}
			seen := make(map[byte]bool)
			for p := 2; p < len(b); {
				if len(b)-p < 3 || seen[b[p]] {
					return invalid()
				}
				seen[b[p]] = true
				n := int(binary.BigEndian.Uint16(b[p+1:]))
				p += 3
				if n == 0 || n > len(b)-p {
					return invalid()
				}
				p += n
			}
		case 51:
			seen := make(map[uint16]bool)
			for p := 2; p < len(b); {
				if len(b)-p < 4 {
					return invalid()
				}
				group := binary.BigEndian.Uint16(b[p:])
				n := int(binary.BigEndian.Uint16(b[p+2:]))
				p += 4
				if n == 0 || n > len(b)-p || seen[group] {
					return invalid()
				}
				seen[group] = true
				p += n
			}
		default:
			if len(b) < 4 || len(b)%2 != 0 {
				return invalid()
			}
		}
	case 43, 45:
		if len(b) < 2 || int(b[0]) != len(b)-1 || (typeID == 43 && (b[0] < 2 || b[0]%2 != 0)) {
			return invalid()
		}
	case 21:
		for _, v := range b {
			if v != 0 {
				return invalid()
			}
		}
	case 42:
		if len(b) != 0 {
			return invalid()
		}
	case 41:
		if len(b) < 2 {
			return invalid()
		}
		end := 2 + int(binary.BigEndian.Uint16(b))
		if end > len(b)-2 || end == 2 {
			return invalid()
		}
		identities := 0
		for p := 2; p < end; identities++ {
			if end-p < 2 {
				return invalid()
			}
			n := int(binary.BigEndian.Uint16(b[p:]))
			p += 2
			if n == 0 || n > end-p-4 {
				return invalid()
			}
			p += n + 4
		}
		if int(binary.BigEndian.Uint16(b[end:])) != len(b)-end-2 {
			return invalid()
		}
		binders := 0
		for p := end + 2; p < len(b); binders++ {
			n := int(b[p])
			p++
			if n < 32 || n > len(b)-p {
				return invalid()
			}
			p += n
		}
		if identities != binders {
			return invalid()
		}
	}
	return nil
}
