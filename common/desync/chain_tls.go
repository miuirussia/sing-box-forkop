package desync

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
)

// fake_tls_clienthello_default from bol-van/zapret2, nfq2/params.c at
// 4d635a68095c1828ce715d5a595ffcb4a1671ad7.
// 680 bytes, SNI www.microsoft.com, SHA-256:
// 11d33b3d926b1702a56a0757672e39ba6ec1ba113a7f8063b743d4c900bbc666.
// Keep the source immutable; every invocation decodes its own copy.
const chainDefaultTLSBase64 = "FgMBAqMBAAKfAwNBiIItT/2BSJ7nkGUfugV7/6da+VuKj0WLQfA9G93j+CCbI6XSIR6f54Vs/GGA" +
	"Oj+6uWC6sw6YJ2z3OChlgF1AOAAiEwETAxMCwCvAL8ypzKjALMAwwArACcATwBQAnACdAC8ANQEA" +
	"AjQAAAAWABQAABF3d3cubWljcm9zb2Z0LmNvbQAXAAD/AQABAAAKAA4ADAAdABcAGAAZAQABAQAL" +
	"AAIBAAAjAAAAEAAOAAwCaDIIaHR0cC8xLjEABQAFAQAAAAAAIgAKAAgEAwUDBgMCAwASAAAAMwBr" +
	"AGkAHQAgaRUWKW2t1WiIJy/er6w8TKTk2Mj7QYf0dk4O+mTE6SkAFwBBBP5iuQjIwyq5hzeEQmtc" +
	"zcnKYjjT2ZmKxC3G0KNgshJUQY5SXuOr+cIHgdz48mqRQC/LpP9vJMdNd3ctb+B3qpIAKwAFBAME" +
	"AwMADQAYABYEAwUDBgMIBAgFCAYEAQUBBgECAwIBAC0AAgEBABwAAkABABsABwYAAQACAAP+DQEZ" +
	"AAABAAMhACBi6IPYlwWKvqHyY07Ok4SOz+fdsuSHBqwRGb4OcYfxpgDv2GsnXsCnXUJOjNzznxxR" +
	"Yu//W+3I/e5vu4ibsTCcZkKrD2aJGIsRwW3nKuuWO39SeNv4bQT3lRqo8GRSBznwqB0NFja3GA7I" +
	"RCf+8zHw3ox09aHYj29Fl2l5Xi7UsCwMGm/MzpDH3cZglfPCGd5QgL/e8iVjFSZjCR/F3zL16pzS" +
	"/5lOZ6LlGpSF4982pYNLChyv10jJS4on3Vh/lfJr3isS0+xNaTecE5sWsEVSOHdp76plGbzCk02w" +
	"G39bQf+vulBRw/EnCSX1YJAJseXAx0J4VDsjGX2OchO0081jtsRKKD1FPovbhE94ZDBp4hs="

type chainTLSMods struct {
	random, duplicateSID, encapsulate, deleteSNI bool
	sni                                          string
}

// Blob names and TLS modifiers follow the Zapret2 strategy library.
func chainTLSBlob(real []byte, blob string, mods string) ([]byte, error) {
	var fake []byte
	var err error
	switch blob {
	case "fake_default_tls":
		fake, err = base64.StdEncoding.DecodeString(chainDefaultTLSBase64)
	case "reasm_data":
		fake, err = chainTLSFirstHello(real)
	case "0x00000000":
		fake = make([]byte, 4)
	default:
		return nil, fmt.Errorf("desync: unknown chain TLS blob %q", blob)
	}
	if err != nil {
		return nil, err
	}
	return modifyTLSBlob(real, fake, mods)
}

func modifyTLSBlob(real, fake []byte, mods string) ([]byte, error) {
	var m chainTLSMods
	if mods != "" {
		for _, mod := range strings.Split(mods, ",") {
			switch {
			case mod == "rnd":
				m.random = true
			case mod == "dupsid":
				m.duplicateSID = true
			case mod == "padencap":
				m.encapsulate = true
			case mod == "sni_del":
				m.deleteSNI = true
			case strings.HasPrefix(mod, "sni="):
				m.sni = strings.TrimPrefix(mod, "sni=")
				if m.sni == "" || len(m.sni) > 253 || strings.ContainsAny(m.sni, "\x00\r\n \t") {
					return nil, fmt.Errorf("desync: invalid chain TLS SNI")
				}
			default:
				return nil, fmt.Errorf("desync: unknown chain TLS mod %q", mod)
			}
		}
	}
	if mods == "" {
		return fake, nil
	}
	if m.sni != "" {
		v, complete, parseErr := clientHello(fake)
		if parseErr == nil && complete {
			if _, hostErr := tlsPositions(v); hostErr != nil {
				// Zapret2 fake keeps the original blob when TLSMod cannot
				// find an SNI to replace. A valid SNI-less CH is not an error.
				return fake, nil
			}
		}
	}
	return chainTLSModify(real, fake, m, rand.Reader)
}

// Retain the original records, trimming other messages even if they share the
// final record with ClientHello. clientHello.end includes that entire record.
func chainTLSFirstHello(real []byte) ([]byte, error) {
	v, complete, err := clientHello(real)
	if err != nil {
		return nil, err
	}
	if !complete {
		return nil, fmt.Errorf("desync: chain TLS blob requires a complete ClientHello")
	}
	if _, err = parseFakeTLSHello(v.handshake); err != nil {
		return nil, err
	}
	end := v.wire[len(v.wire)-1] + 1
	out := append([]byte(nil), real[:end]...)
	for p := 0; p < len(out); {
		n := int(binary.BigEndian.Uint16(out[p+3:]))
		if p+5+n >= len(out) {
			binary.BigEndian.PutUint16(out[p+3:], uint16(len(out)-p-5))
			break
		}
		p += 5 + n
	}
	return out, nil
}

// Port of TLSMod in nfq2/protocol.c at the revision above. Mods are flags:
// SNI precedes rnd, which precedes dupsid, regardless of their textual order.
// rnd deliberately leaves key shares untouched.
func chainTLSModify(real, fake []byte, m chainTLSMods, random io.Reader) ([]byte, error) {
	v, complete, err := clientHello(fake)
	if err != nil {
		return nil, err
	}
	if !complete {
		return nil, fmt.Errorf("desync: chain TLS mods require a complete ClientHello")
	}
	h, err := parseFakeTLSHello(v.handshake)
	if err != nil {
		return nil, err
	}
	hasExtensions := h.extStart < len(h.handshake)
	if m.deleteSNI {
		for i, ext := range h.extensions {
			if ext.typeID == 0 {
				h.extensions = append(h.extensions[:i], h.extensions[i+1:]...)
				break
			}
		}
	}
	if (m.sni != "" || m.encapsulate) && !hasExtensions {
		return nil, fmt.Errorf("desync: chain TLS mods require an extensions vector")
	}
	if m.sni != "" {
		found := false
		for i, ext := range h.extensions {
			if ext.typeID != 0 {
				continue
			}
			// TLSAdvanceToHostInSNI supports the first host_name entry.
			if len(ext.data) < 5 || ext.data[2] != 0 {
				return nil, fmt.Errorf("desync: chain TLS SNI extension has no host_name")
			}
			n := int(binary.BigEndian.Uint16(ext.data[3:]))
			data := append([]byte(nil), ext.data[:5]...)
			data = append(data, m.sni...)
			data = append(data, ext.data[5+n:]...)
			binary.BigEndian.PutUint16(data, uint16(len(data)-2))
			binary.BigEndian.PutUint16(data[3:], uint16(len(m.sni)))
			h.extensions[i].data = data
			found = true
			break
		}
		if !found {
			return nil, fmt.Errorf("desync: chain TLS SNI mod requires SNI")
		}
	}
	if m.random {
		for _, field := range [][]byte{h.handshake[6:38], h.handshake[39:h.sessionEnd]} {
			if _, err = io.ReadFull(random, field); err != nil {
				return nil, fmt.Errorf("desync: randomize chain TLS: %w", err)
			}
		}
	}
	if m.duplicateSID {
		// A partial real ClientHello suffices, as in upstream. Incompatible
		// or missing payloads are nonfatal and leave the fake SID unchanged.
		if sid, ok := chainTLSRealSession(real); ok && len(sid) == h.sessionEnd-39 {
			copy(h.handshake[39:h.sessionEnd], sid)
		}
	}
	encapsulate := m.encapsulate && real != nil
	if encapsulate {
		found := false
		for i, ext := range h.extensions {
			if ext.typeID == 21 {
				if i != len(h.extensions)-1 {
					return nil, fmt.Errorf("desync: chain TLS padencap requires padding at the end")
				}
				found = true
			}
		}
		if !found {
			h.extensions = append(h.extensions, fakeTLSExtension{typeID: 21})
		}
	}

	// Rebuild all nested lengths before framing. Keep the original record
	// boundaries where possible; an SNI size change grows/shrinks the last one.
	handshake := append([]byte(nil), h.handshake[:h.extStart]...)
	if hasExtensions {
		handshake = append(handshake, 0, 0)
		for _, ext := range h.extensions {
			handshake = binary.BigEndian.AppendUint16(handshake, ext.typeID)
			handshake = binary.BigEndian.AppendUint16(handshake, uint16(len(ext.data)))
			handshake = append(handshake, ext.data...)
		}
		if len(handshake)-h.extStart-2 > 65535 {
			return nil, fmt.Errorf("desync: chain TLS extensions exceed 65535 bytes")
		}
		binary.BigEndian.PutUint16(handshake[h.extStart:], uint16(len(handshake)-h.extStart-2))
	}
	n := len(handshake) - 4
	handshake[1], handshake[2], handshake[3] = byte(n>>16), byte(n>>8), byte(n)
	out, last := chainTLSRecords(fake, handshake)
	if encapsulate {
		// Upstream handles one record. For fragmented ClientHello, the last
		// record must cover real; growing the first would swallow fake headers.
		pad := len(handshake) - len(h.extensions[len(h.extensions)-1].data) - 2
		recordLen := int(binary.BigEndian.Uint16(out[last+3:]))
		extLen := int(binary.BigEndian.Uint16(handshake[h.extStart:]))
		padLen := int(binary.BigEndian.Uint16(handshake[pad:]))
		// Upstream skips the inflation (but retains a newly added empty
		// padding extension) on overflow. Subtract first to avoid int overflow.
		if len(real) <= 65535-recordLen && len(real) <= 0xffffff-n && len(real) <= 65535-extLen && len(real) <= 65535-padLen {
			n += len(real)
			handshake[1], handshake[2], handshake[3] = byte(n>>16), byte(n>>8), byte(n)
			binary.BigEndian.PutUint16(handshake[h.extStart:], uint16(extLen+len(real)))
			binary.BigEndian.PutUint16(handshake[pad:], uint16(padLen+len(real)))
			out, last = chainTLSRecords(fake, handshake)
			binary.BigEndian.PutUint16(out[last+3:], uint16(recordLen+len(real)))
		}
	}
	// padencap only inflates lengths. It never copies/appends real: the real
	// flight sent after this fake is swallowed by its padding extension.
	return out, nil
}

func chainTLSRecords(source, handshake []byte) (out []byte, last int) {
	var header []byte
	for p := 0; len(handshake) > 0; {
		n := min(len(handshake), 16384)
		if p < len(source) {
			header = source[p : p+5]
			size := int(binary.BigEndian.Uint16(header[3:]))
			p += 5 + size
			if p < len(source) {
				n = min(len(handshake), size)
			}
		}
		last = len(out)
		out = append(out, header[:3]...)
		out = binary.BigEndian.AppendUint16(out, uint16(n))
		out = append(out, handshake[:n]...)
		handshake = handshake[n:]
	}
	return
}

// Read only the fixed ClientHello prefix and SID, across records if necessary.
// Upstream accepts partial payloads here; requiring the full extensions would
// incorrectly prevent dupsid when only the real prefix has been captured.
func chainTLSRealSession(real []byte) ([]byte, bool) {
	var prefix [71]byte // handshake header, version, Random, SID length, max SID
	used := 0
	for p := 0; p < len(real); {
		if len(real)-p < 5 || real[p] != 22 || real[p+1] != 3 || real[p+2] > 3 {
			return nil, false
		}
		n := int(binary.BigEndian.Uint16(real[p+3:]))
		if n == 0 || n > 18432 {
			return nil, false
		}
		available := min(n, len(real)-p-5)
		used += copy(prefix[used:], real[p+5:p+5+available])
		if used >= 39 {
			size := int(prefix[38])
			if prefix[0] != 1 || prefix[4] != 3 || prefix[5] > 3 || size > 32 {
				return nil, false
			}
			if used >= 39+size {
				return prefix[39 : 39+size], true
			}
		}
		p += 5 + n
	}
	return nil, false
}
