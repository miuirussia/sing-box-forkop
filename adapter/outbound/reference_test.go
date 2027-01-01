package outbound

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
)

type parameterizedTestOutbound struct {
	testOutbound
	derived *testOutbound
	calls   int
}

func (o *parameterizedTestOutbound) DeriveOutbound(json.RawMessage) (adapter.Outbound, error) {
	o.calls++
	return o.derived, nil
}

func TestParameterizedDefaultAndDeferredBindings(t *testing.T) {
	reference := option.OutboundReference{Tag: "vpn", Parameters: json.RawMessage(`{"peer":"exit"}`)}
	derived := &testOutbound{NewAdapter("test", "vpn[exit]", nil, []string{"vpn"})}
	base := &parameterizedTestOutbound{
		testOutbound: testOutbound{NewAdapter("test", "vpn", nil, nil)},
		derived:      derived,
	}
	manager := NewManagerWithDefaultReference(nil, nil, nil, reference)
	manager.outbounds = []adapter.Outbound{base}
	manager.outboundByTag[base.Tag()] = base
	var routeTag, detourTag string
	for _, target := range []*string{&routeTag, &detourTag} {
		if err := manager.BindReference(reference, target); err != nil {
			t.Fatal(err)
		}
	}
	if err := manager.Initialize(func() (adapter.Outbound, error) {
		t.Fatal("parameterized default must not use direct fallback")
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	if routeTag != derived.Tag() || detourTag != derived.Tag() || manager.Default() != derived || base.calls != 1 {
		t.Fatalf("incorrect reference resolution: route=%q detour=%q default=%v derivations=%d", routeTag, detourTag, manager.Default(), base.calls)
	}
	if err := manager.Remove(base.Tag()); err == nil {
		t.Fatal("derived outbound must protect its dependency from removal")
	}
	var lateTag string
	if err := manager.BindReference(reference, &lateTag); err != nil || lateTag != derived.Tag() {
		t.Fatalf("existing reference cannot be rebound: tag=%q err=%v", lateTag, err)
	}
	if err := manager.BindReference(option.OutboundReference{Tag: "vpn", Parameters: json.RawMessage(`{"peer":"other"}`)}, &lateTag); err == nil {
		t.Fatal("unregistered reference accepted after initialization")
	}
}

func TestParameterizedReferenceRejectsUnsupportedOutbound(t *testing.T) {
	base := &testOutbound{NewAdapter("test", "plain", nil, nil)}
	manager := NewManager(nil, nil, nil, "plain")
	manager.outbounds = []adapter.Outbound{base}
	manager.outboundByTag[base.Tag()] = base
	if err := manager.BindReference(option.OutboundReference{Tag: "plain", Parameters: json.RawMessage(`{"peer":"exit"}`)}, nil); err != nil {
		t.Fatal(err)
	}
	if err := manager.Initialize(nil); err == nil {
		t.Fatal("outbound without parameter support accepted a parameterized reference")
	}
}
