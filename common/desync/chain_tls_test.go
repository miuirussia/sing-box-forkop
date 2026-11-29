package desync

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

func TestChainTLSBlobSources(t *testing.T) {
	t.Parallel()
	got, err := chainTLSBlob(nil, "fake_default_tls", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 680 || fmt.Sprintf("%x", sha256.Sum256(got)) != "11d33b3d926b1702a56a0757672e39ba6ec1ba113a7f8063b743d4c900bbc666" {
		t.Fatal("default blob differs from upstream nfq2/params.c")
	}
	if info := fakeTLSInspect(t, got); info.ServerName != "www.microsoft.com" {
		t.Fatalf("upstream SNI = %q", info.ServerName)
	}
	got[0] = 0
	next, err := chainTLSBlob(nil, "fake_default_tls", "")
	if err != nil || next[0] != 22 {
		t.Fatalf("returned blob aliases the template: %v", err)
	}
	zero, err := chainTLSBlob(nil, "0x00000000", "")
	if err != nil || !bytes.Equal(zero, []byte{0, 0, 0, 0}) {
		t.Fatalf("zero blob = %x, %v", zero, err)
	}
	zero[0] = 1
	next, err = chainTLSBlob(nil, "0x00000000", "")
	if err != nil || next[0] != 0 {
		t.Fatalf("zero blobs share storage: %v", err)
	}
}

func TestChainTLSBlobReassembledFirstHello(t *testing.T) {
	t.Parallel()
	base := fakeTLSFixture()
	fragmented := chainTLSFragment(t, base, 6, 7, 43, 67, 120)
	for _, tc := range []struct {
		name  string
		hello []byte
	}{
		{"single record", base},
		{"fragmented fields", fragmented},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, coalesced := range []bool{false, true} {
				t.Run(fmt.Sprintf("coalesced=%v", coalesced), func(t *testing.T) {
					tail := []byte{2, 0, 0, 4, 't', 'a', 'i', 'l'}
					real := bytes.Clone(tc.hello)
					if coalesced {
						last := chainTLSLastRecord(t, real)
						binary.BigEndian.PutUint16(real[last+3:], uint16(len(real)-last-5+len(tail)))
						real = append(real, tail...)
					}
					real = append(real, 20, 3, 3, 0, 1, 1) // ChangeCipherSpec
					real = append(real, 23, 3, 3, 0, 4, 'd', 'a', 't', 'a')
					before := bytes.Clone(real)
					got, err := chainTLSBlob(real, "reasm_data", "")
					if err != nil || !bytes.Equal(got, tc.hello) {
						t.Fatalf("first ClientHello copy differs: %v", err)
					}
					if !bytes.Equal(real, before) {
						t.Fatal("real flight was modified")
					}
					got[11] ^= 0xff
					if !bytes.Equal(real, before) {
						t.Fatal("copy aliases the real flight")
					}
				})
			}
		})
	}
}

func TestChainTLSBlobSNI(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, blob string
		real       []byte
	}{
		{"default", "fake_default_tls", nil},
		{"reassembled", "reasm_data", fakeTLSFixture()},
		{"fragmented SNI header", "reasm_data", chainTLSFragment(t, fakeTLSFixture(), 6, 43, 91, 94, 100)},
		{"grows across record limit", "reasm_data", fakeTLSFixture(fakeTLSTestExtension(21, make([]byte, 16100)))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original, err := chainTLSBlob(tc.real, tc.blob, "")
			if err != nil {
				t.Fatal(err)
			}
			before := bytes.Clone(tc.real)
			old := chainTLSHelloForTest(t, original)
			for _, name := range []string{"a.io", "www.microsoft.com", strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)} {
				t.Run(name, func(t *testing.T) {
					got, err := chainTLSBlob(tc.real, tc.blob, "sni="+name)
					if err != nil {
						t.Fatal(err)
					}
					h := chainTLSHelloForTest(t, got)
					if info := fakeTLSInspect(t, got); info.ServerName != name {
						t.Fatalf("SNI = %q, want %q", info.ServerName, name)
					}
					// The handshake length is the only fixed-prefix change.
					if !bytes.Equal(old.handshake[4:old.extStart], h.handshake[4:h.extStart]) {
						t.Fatal("SNI changed fixed ClientHello fields")
					}
					for i, ext := range h.extensions {
						if ext.typeID != 0 && !bytes.Equal(ext.data, old.extensions[i].data) {
							t.Fatalf("SNI changed extension %d", ext.typeID)
						}
					}
					if !bytes.Equal(tc.real, before) {
						t.Fatal("SNI mutated real flight")
					}
				})
			}
		})
	}
	got, err := chainTLSBlob(nil, "fake_default_tls", "sni=first.test,sni=last.test")
	if err != nil {
		t.Fatal(err)
	}
	if fakeTLSInspect(t, got).ServerName != "last.test" {
		t.Fatal("repeated SNI must use the last value, as in upstream")
	}
}

func TestChainTLSModifyRandom(t *testing.T) {
	t.Parallel()
	fake, err := chainTLSBlob(nil, "fake_default_tls", "")
	if err != nil {
		t.Fatal(err)
	}
	real := fakeTLSFixture()
	fakeBefore, realBefore := bytes.Clone(fake), bytes.Clone(real)
	entropy := make([]byte, 64)
	for i := range entropy {
		entropy[i] = byte(i)
	}
	for _, duplicate := range []bool{false, true} {
		t.Run(fmt.Sprintf("dupsid=%v", duplicate), func(t *testing.T) {
			reader := bytes.NewReader(entropy)
			got, err := chainTLSModify(real, fake, chainTLSMods{random: true, duplicateSID: duplicate}, reader)
			if err != nil {
				t.Fatal(err)
			}
			want := bytes.Clone(fake)
			copy(want[11:43], entropy[:32])
			copy(want[44:76], entropy[32:])
			if duplicate {
				copy(want[44:76], real[44:76])
			}
			if !bytes.Equal(got, want) || reader.Len() != 0 {
				t.Fatal("rnd must touch exactly Random and SID, then dupsid overrides SID")
			}
			fakeTLSInspect(t, got)
		})
	}
	for _, count := range []int{0, 31, 32, 63} {
		t.Run(fmt.Sprintf("entropy failure at %d", count), func(t *testing.T) {
			got, err := chainTLSModify(real, fake, chainTLSMods{random: true}, bytes.NewReader(entropy[:count]))
			if err == nil || got != nil || (!errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF)) {
				t.Fatalf("random source error = %v, blob length %d", err, len(got))
			}
		})
	}
	if !bytes.Equal(fake, fakeBefore) || !bytes.Equal(real, realBefore) {
		t.Fatal("randomization modified an input")
	}
	for _, mods := range []string{"rnd,dupsid", "dupsid,rnd", "dupsid,rnd,rnd,dupsid"} {
		got, err := chainTLSBlob(real, "fake_default_tls", mods)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got[44:76], real[44:76]) || !bytes.Equal(got[76:], fake[76:]) {
			t.Fatal("mods were applied in textual order or randomized keys")
		}
	}
}

func TestChainTLSBlobDuplicateSession(t *testing.T) {
	t.Parallel()
	real := fakeTLSFixture()
	mismatch := bytes.Clone(real)
	mismatch[43] = 31
	invalid := bytes.Clone(real)
	invalid[5] = 2 // ServerHello is not an acceptable source.
	for _, tc := range []struct {
		name string
		real []byte
		copy bool
	}{
		{"complete", real, true},
		{"partial through SID", real[:76], true},
		{"partial SID", real[:75], false},
		{"fragmented prefix", chainTLSFragment(t, real, 6, 43, 50, 76), true},
		{"mismatched SID length", mismatch, false},
		{"not ClientHello", invalid, false},
		{"no real", nil, false},
		{"empty real", []byte{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := bytes.Clone(tc.real)
			got, err := chainTLSBlob(tc.real, "fake_default_tls", "dupsid")
			if err != nil {
				t.Fatal(err)
			}
			want, _ := chainTLSBlob(nil, "fake_default_tls", "")
			if tc.copy {
				copy(want[44:76], real[44:76])
			}
			if !bytes.Equal(got, want) || !bytes.Equal(tc.real, before) {
				t.Fatal("dupsid changed bytes beyond the compatible SID or mutated real")
			}
		})
	}
}

func TestChainTLSBlobPaddingEncapsulation(t *testing.T) {
	t.Parallel()
	real := fakeTLSFixture()
	before := bytes.Clone(real)
	base, _ := chainTLSBlob(nil, "fake_default_tls", "")
	got, err := chainTLSBlob(real, "fake_default_tls", "padencap")
	if err != nil {
		t.Fatal(err)
	}
	// Literal offsets and the four-byte padding header follow upstream's
	// default template and TLSMod; do not derive expected sizes via our parser.
	want := append(bytes.Clone(base), 0, 21, 0, 0)
	for _, offset := range []int{3, 114} {
		binary.BigEndian.PutUint16(want[offset:], binary.BigEndian.Uint16(base[offset:])+4+uint16(len(real)))
	}
	n := len(base) - 9 + 4 + len(real)
	want[6], want[7], want[8] = byte(n>>16), byte(n>>8), byte(n)
	binary.BigEndian.PutUint16(want[len(want)-2:], uint16(len(real)))
	if !bytes.Equal(got, want) || !bytes.Equal(real, before) {
		t.Fatal("padencap differs from upstream's length-only encapsulation")
	}
	if len(got) != len(base)+4 {
		t.Fatal("padencap appended real bytes")
	}
	chainTLSCheckEnvelope(t, got, real)

	for _, tc := range []struct {
		name  string
		hello []byte
		added int
	}{
		{"absent", fakeTLSFixture(), 4},
		{"existing empty", fakeTLSFixture(fakeTLSTestExtension(21, nil)), 0},
		{"existing padding", fakeTLSFixture(fakeTLSTestExtension(21, make([]byte, 12))), 0},
		{"fragmented fields", chainTLSFragment(t, fakeTLSFixture(), 6, 43, 91, 94, 100), 4},
		{"large fragmented hello", chainTLSFragment(t, fakeTLSFixture(fakeTLSTestExtension(21, make([]byte, 20000))), 10000), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// reasm_data selects only CH, while padencap covers the entire
			// supplied payload, including later records, as payload_len in C.
			real := append(bytes.Clone(tc.hello), 20, 3, 3, 0, 1, 1)
			before := bytes.Clone(real)
			got, err := chainTLSBlob(real, "reasm_data", "sni=short.test,dupsid,padencap")
			if err != nil {
				t.Fatal(err)
			}
			plain, err := chainTLSBlob(real, "reasm_data", "sni=short.test,dupsid")
			if err != nil || len(got) != len(plain)+tc.added {
				t.Fatalf("padencap size = %d, want %d: %v", len(got), len(plain)+tc.added, err)
			}
			chainTLSCheckEnvelope(t, got, real)
			if !bytes.Equal(real, before) {
				t.Fatal("padencap changed real")
			}
		})
	}
}

func TestChainTLSBlobPaddingMissingPayloadAndOverflow(t *testing.T) {
	t.Parallel()
	base, _ := chainTLSBlob(nil, "fake_default_tls", "")
	for _, tc := range []struct {
		name string
		real []byte
		add  bool
		grow bool
	}{
		{"nil omits padding", nil, false, false},
		{"empty payload adds header", []byte{}, true, false},
		{"last representable record", make([]byte, 65535-(680-5+4)), true, true},
		{"record overflows", make([]byte, 65536-(680-5+4)), true, false},
		{"large payload", make([]byte, 2*65536), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := chainTLSBlob(tc.real, "fake_default_tls", "padencap")
			if err != nil {
				t.Fatal(err)
			}
			want := bytes.Clone(base)
			if tc.add {
				want = append(want, 0, 21, 0, 0)
				delta := 4
				if tc.grow {
					delta += len(tc.real)
					binary.BigEndian.PutUint16(want[len(want)-2:], uint16(len(tc.real)))
				}
				for _, offset := range []int{3, 7, 114} {
					binary.BigEndian.PutUint16(want[offset:], binary.BigEndian.Uint16(base[offset:])+uint16(delta))
				}
			}
			if !bytes.Equal(got, want) {
				t.Fatal("missing payload or overflow behavior differs from upstream")
			}
		})
	}
}

func TestChainTLSUpstreamVectors(t *testing.T) {
	t.Parallel()
	// SHA-256 results generated by compiling the original TLSMod and its TLS
	// helpers from protocol.c at 347516afb77fbf9b459812de060805c641768c13.
	// The C random-byte helper was replaced with bytes 0..63; real is the
	// upstream template with SID bytes 0xb2 (or zero-filled for overflow cases).
	base, _ := chainTLSBlob(nil, "fake_default_tls", "")
	entropy := make([]byte, 64)
	for i := range entropy {
		entropy[i] = byte(i)
	}
	for _, tc := range []struct {
		name string
		mods chainTLSMods
		size int
		sha  string
	}{
		{"rnd", chainTLSMods{random: true}, 680, "5bf2eb11db7ea8be07f323b147e1a4e343fb07f5f88b657f29003f950aa79d6a"},
		{"dupsid", chainTLSMods{duplicateSID: true}, 680, "f0acda145278d2034c584f65f14a132bb461999dc17814b02952309635dee000"},
		{"rnd then dupsid", chainTLSMods{random: true, duplicateSID: true}, 680, "649f990d46753dc14ba200b430a2ceb700154566c57ea6a328653e12adf1b4c6"},
		{"padencap", chainTLSMods{encapsulate: true}, 680, "4e8ec480a05322c43fea2b3e3641fdb726f1bb5bb1f685308aead759d730a642"},
		{"shorter SNI", chainTLSMods{sni: "a.io"}, 680, "6421cff4035537ba8e0ce81cbec90db3e6123ba3f88f2234ab2d10873f24c71a"},
		{"same SNI", chainTLSMods{sni: "www.microsoft.com"}, 680, "11d33b3d926b1702a56a0757672e39ba6ec1ba113a7f8063b743d4c900bbc666"},
		{"longer SNI", chainTLSMods{sni: "longer-than-the-original.cover.test"}, 680, "27603e3194b92e9717f50e007a83bfd2b59c183c00b5aa19a615fcfbff7ffd9a"},
		{"all mods", chainTLSMods{random: true, duplicateSID: true, encapsulate: true, sni: "cover.test"}, 680, "0bea429d9c28d37d4ee9bea9a165125bb65d3f43d9f5b3792302db3bb8b9b780"},
		{"partial SID present", chainTLSMods{duplicateSID: true}, 76, "f0acda145278d2034c584f65f14a132bb461999dc17814b02952309635dee000"},
		{"partial SID truncated", chainTLSMods{duplicateSID: true}, 75, "11d33b3d926b1702a56a0757672e39ba6ec1ba113a7f8063b743d4c900bbc666"},
		{"maximum record", chainTLSMods{encapsulate: true}, 64856, "0d070354635f6da271d74d7e23e683b3fd466c3f08c0c7cf5b69d87986189a17"},
		{"overflow", chainTLSMods{encapsulate: true}, 64857, "a845b4d64a3d62f7508ed99a0271131cfade80d32ea600bcfd813d13b878e66b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			real := make([]byte, tc.size)
			if tc.size <= len(base) {
				full := bytes.Clone(base)
				copy(full[44:76], bytes.Repeat([]byte{0xb2}, 32))
				copy(real, full)
			}
			got, err := chainTLSModify(real, base, tc.mods, bytes.NewReader(entropy))
			if err != nil {
				t.Fatal(err)
			}
			if sum := fmt.Sprintf("%x", sha256.Sum256(got)); sum != tc.sha {
				t.Fatalf("Go result %s differs from upstream C %s", sum, tc.sha)
			}
		})
	}
}

func TestChainTLSBlobLegacyHello(t *testing.T) {
	t.Parallel()
	for _, sidSize := range []int{0, 32} {
		for _, extensions := range []bool{false, true} {
			t.Run(fmt.Sprintf("SID=%d/extensions=%v", sidSize, extensions), func(t *testing.T) {
				body := append([]byte{3, 3}, bytes.Repeat([]byte{0xa1}, 32)...)
				body = append(body, byte(sidSize))
				body = append(body, bytes.Repeat([]byte{0xb2}, sidSize)...)
				body = append(body, 0, 2, 0xc0, 0x2f, 1, 0)
				if extensions {
					body = append(body, 0, 0)
				}
				hello := []byte{22, 3, 1, 0, byte(len(body) + 4), 1, 0, 0, byte(len(body))}
				hello = append(hello, body...)
				got, err := chainTLSBlob(hello, "reasm_data", "rnd,dupsid")
				if err != nil || len(got) != len(hello) {
					t.Fatalf("legacy rnd/dupsid: %v", err)
				}
				h := chainTLSHelloForTest(t, got)
				if h.handshake[38] != byte(sidSize) || !bytes.Equal(h.handshake[39:h.sessionEnd], body[35:35+sidSize]) {
					t.Fatal("legacy SID changed size or was not duplicated")
				}
				fakeTLSInspect(t, got)
				if unchanged, err := chainTLSBlob(hello, "reasm_data", "sni=cover.test"); err != nil || !bytes.Equal(unchanged, hello) {
					t.Fatal("SNI-less modification must retain the original blob, as Zapret2 fake does")
				}
				got, err = chainTLSBlob(hello, "reasm_data", "padencap")
				if !extensions {
					if err == nil {
						t.Fatal("padencap requires an extensions vector")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				chainTLSCheckEnvelope(t, got, hello)
			})
		}
	}
}

func TestChainTLSBlobRejectsMalformed(t *testing.T) {
	t.Parallel()
	hello := fakeTLSFixture()
	badRecord := bytes.Clone(hello)
	badRecord[0] = 23
	badCipher := bytes.Clone(hello)
	badCipher[77] = 5
	badSNI := bytes.Clone(hello)
	badSNI[96] = 255
	for _, tc := range []struct {
		name, blob, mods string
		real             []byte
	}{
		{"empty source", "reasm_data", "", nil},
		{"not a handshake record", "reasm_data", "", badRecord},
		{"truncated record", "reasm_data", "", hello[:len(hello)-1]},
		{"bad ciphers", "reasm_data", "rnd", badCipher},
		{"bad SNI length", "reasm_data", "sni=example.org", badSNI},
		{"nonterminal padding", "reasm_data", "padencap", fakeTLSFixture(fakeTLSTestExtension(21, nil), fakeTLSTestExtension(1234, nil))},
		{"duplicate extension", "reasm_data", "", fakeTLSFixture(fakeTLSTestExtension(0, []byte{0, 0}))},
		{"bad key share", "reasm_data", "rnd", fakeTLSFixtureWithKeyShare([]byte{0, 4, 0, 29, 0, 32})},
		{"zero with TLS mod", "0x00000000", "rnd", hello},
		{"unknown blob", "missing", "", hello},
		{"empty blob", "", "", hello},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := bytes.Clone(tc.real)
			got, err := chainTLSBlob(tc.real, tc.blob, tc.mods)
			if err == nil || got != nil || !bytes.Equal(tc.real, before) {
				t.Fatalf("invalid input returned blob length %d, error %v or mutated input", len(got), err)
			}
		})
	}
	for _, mods := range []string{"none", "rndsni", "unknown", "Rnd", "rnd,", ",rnd", "rnd,,dupsid", "rnd=1", "padencap=1", "rnd, dupsid", "sni", "sni=", "sni=a\x00b", "sni=a b", "sni=a\nb", "sni=" + strings.Repeat("a", 254)} {
		t.Run(mods, func(t *testing.T) {
			if got, err := chainTLSBlob(hello, "fake_default_tls", mods); err == nil || got != nil {
				t.Fatalf("accepted invalid mods %q: %v", mods, err)
			}
		})
	}
	// Exhaustive truncation checks also exercise cutoffs inside record headers,
	// vector lengths, Random, SessionID and extension bodies.
	for n := range len(hello) {
		if _, err := chainTLSBlob(hello[:n], "reasm_data", "rnd,dupsid,padencap,sni=other.test"); err == nil {
			t.Fatalf("accepted truncated ClientHello at byte %d", n)
		}
	}
}

func FuzzChainTLSBlob(f *testing.F) {
	f.Add(fakeTLSFixture(), "reasm_data", "rnd,dupsid,padencap,sni=other.test")
	f.Add(fakeTLSFixture(), "fake_default_tls", "dupsid,padencap")
	f.Add([]byte{}, "0x00000000", "")
	f.Fuzz(func(t *testing.T, real []byte, blob, mods string) {
		if len(real) > maxFlight || len(mods) > 1024 {
			return
		}
		before := bytes.Clone(real)
		_, _ = chainTLSBlob(real, blob, mods)
		if !bytes.Equal(real, before) {
			t.Fatal("input changed")
		}
	})
}

func chainTLSFragment(t *testing.T, hello []byte, cuts ...int) []byte {
	t.Helper()
	b, err := recordSplit(hello, cuts)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func chainTLSLastRecord(t *testing.T, wire []byte) int {
	t.Helper()
	last := 0
	for p := 0; p < len(wire); {
		if len(wire)-p < 5 {
			t.Fatal("truncated output record header")
		}
		last = p
		p += 5 + int(binary.BigEndian.Uint16(wire[p+3:]))
		if p > len(wire) {
			t.Fatal("output record length exceeds payload")
		}
	}
	return last
}

func chainTLSHelloForTest(t *testing.T, wire []byte) fakeTLSHello {
	t.Helper()
	chainTLSLastRecord(t, wire)
	v, complete, err := clientHello(wire)
	if err != nil || !complete || v.end != len(wire) {
		t.Fatalf("output framing: complete %v, end %d/%d, err %v", complete, v.end, len(wire), err)
	}
	h, err := parseFakeTLSHello(v.handshake)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func chainTLSCheckEnvelope(t *testing.T, fake, real []byte) {
	t.Helper()
	combined := append(bytes.Clone(fake), real...)
	// TLSMod permits lengths up to 65535 even though these intentionally
	// misleading records can exceed the TLS plaintext limit. Check their wire
	// lengths independently of clientHello's normal record-size validation.
	var h []byte
	for p := 0; p < len(combined); {
		if len(combined)-p < 5 || combined[p] != 22 {
			t.Fatal("padding does not cover real flight: unexpected record")
		}
		n := int(binary.BigEndian.Uint16(combined[p+3:]))
		if n > len(combined)-p-5 {
			t.Fatal("padding does not cover real flight: incomplete record")
		}
		h = append(h, combined[p+5:p+5+n]...)
		p += 5 + n
	}
	if len(h) < 39 || 4+int(h[1])<<16+int(h[2])<<8+int(h[3]) != len(h) {
		t.Fatal("encapsulated handshake length does not cover real flight")
	}
	if !bytes.HasSuffix(h, real) {
		t.Fatal("padding did not consume the real bytes verbatim")
	}
	// Independently walk nested vector lengths, allowing the deliberately
	// nonzero padding that swallows the real TLS records.
	p := 39 + int(h[38])
	p += 2 + int(binary.BigEndian.Uint16(h[p:]))
	p += 1 + int(h[p])
	end := p + 2 + int(binary.BigEndian.Uint16(h[p:]))
	if end != len(h) {
		t.Fatalf("extensions end %d != handshake end %d", end, len(h))
	}
	p += 2
	for p+4 <= end {
		typ := binary.BigEndian.Uint16(h[p:])
		size := int(binary.BigEndian.Uint16(h[p+2:]))
		p += 4
		if size > end-p {
			t.Fatal("extension length exceeds handshake")
		}
		if typ == 21 {
			if p+size != end || size < len(real) {
				t.Fatal("terminal padding length does not include all of real")
			}
			return
		}
		p += size
	}
	t.Fatal("missing terminal padding extension")
}
