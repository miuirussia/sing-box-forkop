//go:build linux && !android

package wireguard

import (
	"context"
	"errors"
	"testing"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/phobos"
)

func TestKernelModuleRelayOptions(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*EndpointOptions)
		want   bool
	}{
		{"STUN", func(*EndpointOptions) {}, true},
		{"NONE", func(o *EndpointOptions) { o.Phobos.Masking = "NONE" }, true},
		{"MEDIA", func(o *EndpointOptions) { o.Phobos.Masking = "MEDIA"; o.Phobos.ObfuscateBytes = 16 }, true},
		{"MEDIA explicit zero", func(o *EndpointOptions) { o.Phobos.Masking = "MEDIA"; o.Phobos.ObfuscateBytes = 0 }, true},
		{"AUTO", func(o *EndpointOptions) { o.Phobos.Masking = "AUTO" }, false},
		{"custom media PT", func(o *EndpointOptions) { o.Phobos.MediaPT = 96 }, false},
		{"custom media SSRC", func(o *EndpointOptions) { o.Phobos.MediaSSRC = 1 }, false},
		{"custom media clock", func(o *EndpointOptions) { o.Phobos.MediaClock = 20 }, false},
		{"large obfuscation limit", func(o *EndpointOptions) { o.Phobos.ObfuscateBytes = 65536 }, false},
		{"detour", func(o *EndpointOptions) { o.DialerOptions.Detour = option.OutboundReference{Tag: "proxy"} }, false},
		{"interface binding", func(o *EndpointOptions) { o.DialerOptions.BindInterface = "wan" }, false},
		{"routing mark", func(o *EndpointOptions) { o.DialerOptions.RoutingMark = 1234 }, true},
		{"large routing mark", func(o *EndpointOptions) { o.DialerOptions.RoutingMark = 1 << 31 }, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			options := EndpointOptions{Context: context.Background(), MTU: 1408,
				Phobos: &phobos.Options{Key: "test", Masking: "STUN", MaxDummy: 4}}
			test.change(&options)
			mark, err := kernelModuleRelayMark(options)
			if test.want {
				if err != nil || mark != uint32(options.DialerOptions.RoutingMark) {
					t.Fatalf("mark=%d err=%v", mark, err)
				}
			} else if !errors.Is(err, errKernelUnavailable) {
				t.Fatalf("expected Go relay fallback, got %v", err)
			}
		})
	}
}

// Keep the normalized defaults used by the module aligned with the Go codec.
func TestKernelModuleRelayDefaults(t *testing.T) {
	for _, mode := range []string{"NONE", "STUN", "MEDIA"} {
		t.Run(mode, func(t *testing.T) {
			obfuscation, err := phobos.Normalize(&option.PhobosObfuscationOptions{Key: "key with spaces", Masking: mode})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = kernelModuleRelayMark(EndpointOptions{Context: context.Background(), Phobos: obfuscation}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
