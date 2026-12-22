/* SPDX-License-Identifier: MIT
 *
 * Guards around AWG obfuscation config values: these tests pin the
 * crash-on-config-value fixes (swapped jmin/jmax, out-of-range obfuscator
 * lengths, full-range magic headers).
 */

package device

import (
	"context"
	"fmt"
	"testing"
)

func TestParseObfLen(t *testing.T) {
	cases := []struct {
		val     string
		want    int
		wantErr bool
	}{
		{"0", 0, false},
		{"100", 100, false},
		{fmt.Sprintf("%d", MaxMessageSize), MaxMessageSize, false},
		{"-1", 0, true}, // would panic slice bounds in Obfuscate
		{fmt.Sprintf("%d", MaxMessageSize+1), 0, true}, // would OOM the handshake make
		{"2000000000", 0, true},
		{"abc", 0, true},
	}
	for _, c := range cases {
		got, err := parseObfLen(c.val)
		if c.wantErr != (err != nil) {
			t.Errorf("parseObfLen(%q): err = %v, wantErr = %v", c.val, err, c.wantErr)
		}
		if err == nil && got != c.want {
			t.Errorf("parseObfLen(%q) = %d, want %d", c.val, got, c.want)
		}
	}
}

func TestMagicHeaderGenerateFullRange(t *testing.T) {
	// hi-lo+1 computed in uint32 wraps to 0 for the full range: the AWG 2.0
	// magicHeader.Generate panicked rand.Int, the AWG 3.x UintRange.PickOne
	// would degrade to a constant lo (fastrandn(0) == 0). The fix widens
	// before the arithmetic; pin both "in range" and "not constant".
	var h UintRange
	h.FromUint32(0, ^uint32(0))
	var nonZero int
	for i := 0; i < 64; i++ {
		v := h.PickOne()
		if !h.Contains(v) {
			t.Fatalf("generated value %d outside range", v)
		}
		if v != 0 {
			nonZero++
		}
	}
	if nonZero == 0 {
		t.Fatal("full-range PickOne is constant 0: the uint32 wrap guard is gone")
	}
}

// Invalid junk bounds must leave all staged parameters unchanged.
func TestJunkSwappedBounds(t *testing.T) {
	bind, _ := newChanBindPair()
	dev := NewDevice(context.Background(), newChanTun(), bind, NewLogger(LogLevelError, "dev: "), 1)
	t.Cleanup(dev.Close)
	if err := dev.IpcSet("jc=2\njmin=50\njmax=100\ns1=15\n"); err != nil {
		t.Fatal(err)
	}
	for _, config := range []string{
		"jc=3\njmin=101\ns1=20\n",
		"jc=3\njmax=49\ns1=20\n",
		"jc=3\njmin=500\njmax=100\ns1=20\n\n",
	} {
		before, err := dev.IpcGet()
		if err != nil {
			t.Fatal(err)
		}
		if err := dev.IpcSet(config); err == nil {
			t.Fatalf("invalid bounds accepted: %q", config)
		}
		after, err := dev.IpcGet()
		if err != nil || after != before {
			t.Fatalf("rejected junk update changed the device: %v", err)
		}
	}
	// Raise both bounds in one update, then use an equal-bound range.
	for _, config := range []string{"jmin=500\njmax=1000\n", "jmax=500\n"} {
		if err := dev.IpcSet(config); err != nil {
			t.Fatal(err)
		}
		for _, packet := range dev.JunkPackets() {
			size := len(packet) - MessageEncapsulatingTransportSize
			if size < 500 || size > int(dev.junk.max.Load()) {
				t.Fatalf("junk packet size = %d", size)
			}
		}
	}
}
