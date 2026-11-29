package desync

import (
	"runtime"
	"testing"

	"github.com/sagernet/sing-box/option"
)

func TestAdaptiveZapretProfiles(t *testing.T) {
	o := strategyForTest(t, `{"preset":"auto"}`)
	catalog := adaptiveCatalog(o)
	seen := make(map[string]bool)
	for _, candidate := range catalog {
		seen[strategyID(candidate)] = true
	}
	for _, profile := range option.DesyncZapretProfiles() {
		candidate, err := option.NormalizeDesyncOptions(option.DesyncOptions{Preset: profile.Preset})
		if err != nil {
			t.Fatal(err)
		}
		if got := seen[strategyID(candidate)]; got != (runtime.GOOS == "linux") {
			t.Errorf("%s availability = %v on %s", profile.Preset, got, runtime.GOOS)
		}
	}
	if len(catalog) > maxAdaptiveStrategies {
		t.Fatal("catalogue exceeded its persistence bound")
	}
}

func TestZapretStrategyCloneAndIdentity(t *testing.T) {
	o := strategyForTest(t, `{"preset":"zapret-1"}`)
	clone := cloneDesyncOptions(o)
	clone.Chain[0].TCPSeq = -42
	if o.Chain[0].TCPSeq == -42 || strategyID(o) == strategyID(clone) {
		t.Fatal("cloned chain aliases its source or stage parameters share an identity")
	}
}
