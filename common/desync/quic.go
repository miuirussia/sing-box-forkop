package desync

import (
	"encoding/binary"
	"fmt"
	"io"
)

// QUIC long-header recognition for Initial payload filtering.
type initialHeader struct {
	version                          uint32
	dcid, scid                       []byte
	lengthAt, lengthBytes, pnAt, end int
	length                           uint64
}

func readQUICVarint(b []byte, p int) (uint64, int, error) {
	if p >= len(b) {
		return 0, 0, io.ErrUnexpectedEOF
	}
	n := 1 << uint(b[p]>>6)
	if n > len(b)-p {
		return 0, 0, io.ErrUnexpectedEOF
	}
	v := uint64(b[p] & 63)
	for _, x := range b[p+1 : p+n] {
		v = v<<8 | uint64(x)
	}
	return v, n, nil
}
func initialPacket(b []byte) (h initialHeader, err error) {
	bad := func() (initialHeader, error) { return initialHeader{}, fmt.Errorf("desync: invalid QUIC Initial") }
	if len(b) < 7 || b[0]&0xc0 != 0xc0 {
		return bad()
	}
	h.version = binary.BigEndian.Uint32(b[1:])
	typ := (b[0] >> 4) & 3
	if !((h.version == 1 || h.version == 0xff00001d) && typ == 0 || h.version == 0x6b3343cf && typ == 1) {
		return bad()
	}
	p := 5
	n := int(b[p])
	p++
	if n == 0 || n > 20 || p+n >= len(b) {
		return bad()
	}
	h.dcid = b[p : p+n]
	p += n
	n = int(b[p])
	p++
	if n > 20 || p+n >= len(b) {
		return bad()
	}
	h.scid = b[p : p+n]
	p += n
	token, k, e := readQUICVarint(b, p)
	if e != nil {
		return bad()
	}
	p += k
	if token > uint64(len(b)-p) {
		return bad()
	}
	p += int(token)
	h.lengthAt = p
	h.length, h.lengthBytes, err = readQUICVarint(b, p)
	if err != nil {
		return bad()
	}
	p += h.lengthBytes
	h.pnAt = p
	if h.length > uint64(len(b)-p) || h.length < 20 {
		return bad()
	}
	h.end = p + int(h.length)
	return h, nil
}
func quicInitial(b []byte) bool { _, err := initialPacket(b); return err == nil }

// IsQUICInitial recognizes v1, v2 and draft-29 Initial headers.
func IsQUICInitial(b []byte) bool { return quicInitial(b) }
