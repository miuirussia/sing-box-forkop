//go:build linux && !android && with_wireguard && with_gvisor

package warp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/warp"
	M "github.com/sagernet/sing/common/metadata"
)

func TestWARPSharedAliasControl(t *testing.T) {
	for _, test := range []struct {
		name     string
		ports    []int
		explicit uint16
		aliases  int
	}{
		{"single-port", []int{2408}, 0, 2},
		{"automatic-multi-port", []int{2408, 500, 1701, 4500}, 0, 12},
		{"explicit-port", []int{2408, 500, 1701, 4500}, 854, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			sharedAliasControl(t, test.ports, test.explicit, test.aliases)
		})
	}
}

func sharedAliasControl(t *testing.T, ports []int, explicit uint16, aliases int) {
	t.Helper()
	ctx := include.Context(context.Background())
	cache := option.CacheFileOptions{Enabled: true, Path: filepath.Join(t.TempDir(), "warp.db"), StoreWARPConfig: true}
	tags := []string{"a", "b"}
	for i := 2; i < aliases; i++ {
		tags = append(tags, fmt.Sprintf("alias-%d", i))
	}
	clientKey, serverKey := warpTestKey(t), warpTestKey(t).PublicKey()
	seedWARPTestProfilePorts(t, ctx, cache, clientKey, serverKey, ports, tags...)
	reversed := slices.Clone(ports)
	slices.Reverse(reversed)
	seedWARPTestProfilePorts(t, ctx, cache, clientKey, serverKey, reversed, "b")
	var endpoints []option.Endpoint
	for _, tag := range tags {
		endpoints = append(endpoints, option.Endpoint{Type: "warp", Tag: tag, Options: &option.WARPEndpointOptions{Port: explicit}})
	}
	options := option.Options{
		Log: &option.LogOptions{Level: "error"}, Experimental: &option.ExperimentalOptions{CacheFile: &cache},
		Endpoints: endpoints,
		Outbounds: []option.Outbound{{Type: "direct", Tag: "direct", Options: &option.DirectOutboundOptions{}}}, Route: &option.RouteOptions{Final: option.OutboundReference{Tag: "direct"}},
	}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	if err = instance.Start(); err != nil {
		t.Fatal(err)
	}
	a, _ := instance.Endpoint().Get("a")
	b, _ := instance.Endpoint().Get("b")
	ca, cb := a.(adapter.WARPController), b.(adapter.WARPController)
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	// Dialing waits for real cached WARP endpoints to finish their asynchronous start.
	for _, tag := range tags {
		endpoint, _ := instance.Endpoint().Get(tag)
		packet, e := endpoint.ListenPacket(ctx, M.ParseSocksaddr("1.1.1.1:53"))
		if e != nil {
			t.Fatal(e)
		}
		packet.Close()
	}
	original, err := ca.WARPEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	if explicit != 0 && original.Port != explicit {
		t.Fatalf("explicit port lost: %+v", original)
	}
	for _, tag := range tags {
		alias, _ := instance.Endpoint().Get(tag)
		other, err := alias.(adapter.WARPController).WARPEndpoint()
		if err != nil {
			t.Fatal(err)
		}
		if original != other {
			t.Fatalf("shared device has different state: %+v / %+v", original, other)
		}
	}
	next := adapter.WARPEndpointState{Address: "127.0.0.2", Port: 2408}
	var group sync.WaitGroup
	var wins atomic.Int32
	for i := 0; i < 20; i++ {
		controller := []adapter.WARPController{ca, cb}[i%2]
		group.Go(func() {
			_, e := controller.SetWARPEndpoint(ctx, next, original)
			if e == nil {
				wins.Add(1)
			} else if !errors.Is(e, warp.ErrEndpointChanged) {
				t.Errorf("update: %v", e)
			}
		})
	}
	group.Wait()
	if wins.Load() != 1 {
		t.Fatalf("concurrent winners: %d", wins.Load())
	}
	current, _ := cb.WARPEndpoint()
	for _, tag := range tags {
		alias, _ := instance.Endpoint().Get(tag)
		state, err := alias.(adapter.WARPController).WARPEndpoint()
		if err != nil || state != current || state.Instance != original.Instance {
			t.Fatalf("alias %s did not follow hot update: %+v %v", tag, state, err)
		}
	}
	if current.Address != next.Address {
		t.Fatalf("alias did not follow replacement: %+v", current)
	}
	if _, err = cb.SetWARPEndpoint(ctx, original, original); !errors.Is(err, warp.ErrEndpointChanged) {
		t.Fatalf("stale rollback: %v", err)
	}
	if _, err = cb.SetWARPEndpoint(ctx, original, current); err != nil {
		t.Fatal(err)
	}
	restored := original
	restored.Revision = 2
	if state, _ := ca.WARPEndpoint(); state != restored {
		t.Fatalf("rollback: %+v", state)
	}
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	for _, controller := range []adapter.WARPController{ca, cb} {
		if _, err := controller.WARPEndpoint(); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("closed alias state: %v", err)
		}
		if _, err := controller.SetWARPEndpoint(ctx, next, original); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("closed alias update: %v", err)
		}
	}
	cancel()
	replacement, err := box.New(box.Options{Context: include.Context(context.Background()), Options: options})
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Close()
	if err = replacement.Start(); err != nil {
		t.Fatal(err)
	}
	// The replacement has its own startup budget, just like the first core.
	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	fresh, _ := replacement.Endpoint().Get("a")
	packet, err := fresh.ListenPacket(ctx, M.ParseSocksaddr("1.1.1.1:53"))
	if err != nil {
		t.Fatal(err)
	}
	packet.Close()
	controller := fresh.(adapter.WARPController)
	if _, err = controller.SetWARPEndpoint(ctx, next, original); !errors.Is(err, warp.ErrEndpointChanged) {
		t.Fatalf("old device token accepted: %v", err)
	}
	state, err := controller.WARPEndpoint()
	if err != nil || state.Instance == original.Instance {
		t.Fatalf("recreated device state: %+v %v", state, err)
	}

}

func TestWARPSharedAliasIsolation(t *testing.T) {
	for _, test := range []struct {
		name             string
		native           bool
		other            option.WARPEndpointOptions
		separateIdentity bool
	}{
		{name: "explicit-port", other: option.WARPEndpointOptions{Port: 854}},
		{name: "explicit-address", other: option.WARPEndpointOptions{Address: "127.0.0.2"}},
		{name: "routing-mark", other: option.WARPEndpointOptions{DialerOptions: option.DialerOptions{AbstractDialerOptions: option.AbstractDialerOptions{RoutingMark: 42}}}},
		{name: "detour", other: option.WARPEndpointOptions{DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "direct"}}}},
		{name: "interface-name", other: option.WARPEndpointOptions{Name: "warp-other"}},
		{name: "bind-interface", other: option.WARPEndpointOptions{DialerOptions: option.DialerOptions{AbstractDialerOptions: option.AbstractDialerOptions{BindInterface: "lo"}}}},
		{name: "separate-profile", separateIdentity: true},
		{name: "system", native: true, other: option.WARPEndpointOptions{System: true, Name: "warp-isolation"}},
		{name: "kernel", native: true, other: option.WARPEndpointOptions{Kernel: true, Name: "warp-isolation"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.native && os.Getenv("SING_BOX_TEST_KERNEL_WIREGUARD") == "" {
				t.Skip("requires an isolated Linux network namespace")
			}
			ctx := include.Context(context.Background())
			cache := option.CacheFileOptions{Enabled: true, Path: filepath.Join(t.TempDir(), "warp.db"), StoreWARPConfig: true}
			clientKey, serverKey := warpTestKey(t), warpTestKey(t).PublicKey()
			seedWARPTestProfilePorts(t, ctx, cache, clientKey, serverKey, []int{2408, 500, 1701, 4500}, "a", "b")
			if test.separateIdentity {
				seedWARPTestProfilePorts(t, ctx, cache, warpTestKey(t), serverKey, []int{2408, 500, 1701, 4500}, "b")
			}
			options := option.Options{
				Log: &option.LogOptions{Level: "error"}, Experimental: &option.ExperimentalOptions{CacheFile: &cache},
				Endpoints: []option.Endpoint{{Type: "warp", Tag: "a", Options: &option.WARPEndpointOptions{}}, {Type: "warp", Tag: "b", Options: &test.other}},
				Outbounds: []option.Outbound{{Type: "direct", Tag: "direct", Options: &option.DirectOutboundOptions{}}}, Route: &option.RouteOptions{Final: option.OutboundReference{Tag: "direct"}},
			}
			instance, err := box.New(box.Options{Context: ctx, Options: options})
			if err != nil {
				t.Fatal(err)
			}
			defer instance.Close()
			if err = instance.Start(); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			var controllers []adapter.WARPController
			for _, tag := range []string{"a", "b"} {
				endpoint, _ := instance.Endpoint().Get(tag)
				packet, err := endpoint.ListenPacket(ctx, M.ParseSocksaddr("1.1.1.1:53"))
				if err != nil {
					t.Fatal(err)
				}
				packet.Close()
				controllers = append(controllers, endpoint.(adapter.WARPController))
			}
			original, err := controllers[0].WARPEndpoint()
			if err != nil {
				t.Fatal(err)
			}
			other, err := controllers[1].WARPEndpoint()
			if err != nil {
				t.Fatal(err)
			}
			if original.Instance == other.Instance {
				t.Fatal("incompatible aliases share a device")
			}
			if test.other.Port != 0 && other.Port != test.other.Port {
				t.Fatalf("explicit port lost: %+v", other)
			}
			if test.other.Address != "" && other.Address != test.other.Address {
				t.Fatalf("explicit address lost: %+v", other)
			}
			if _, err := controllers[0].SetWARPEndpoint(ctx, adapter.WARPEndpointState{Address: "127.0.0.3", Port: 4500}, original); err != nil {
				t.Fatal(err)
			}
			if state, err := controllers[1].WARPEndpoint(); err != nil || state != other {
				t.Fatalf("unrelated alias changed: %+v %v", state, err)
			}
		})
	}
}

func TestWARPAuthenticatedAliasUpdateBeforeProbe(t *testing.T) {
	ctx := include.Context(context.Background())
	cache := option.CacheFileOptions{Enabled: true, Path: filepath.Join(t.TempDir(), "warp.db"), StoreWARPConfig: true}
	seedWARPTestProfile(t, ctx, cache, warpTestKey(t), warpTestKey(t).PublicKey(), 2408, "a", "b")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	instance, err := box.New(box.Options{Context: ctx, Options: option.Options{
		Log:          &option.LogOptions{Level: "error"},
		Experimental: &option.ExperimentalOptions{CacheFile: &cache, ClashAPI: &option.ClashAPIOptions{ExternalController: address, Secret: "test-secret"}},
		Endpoints:    []option.Endpoint{{Type: "warp", Tag: "a", Options: &option.WARPEndpointOptions{}}, {Type: "warp", Tag: "b", Options: &option.WARPEndpointOptions{}}},
		Outbounds:    []option.Outbound{{Type: "direct", Tag: "direct", Options: &option.DirectOutboundOptions{}}}, Route: &option.RouteOptions{Final: option.OutboundReference{Tag: "direct"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	if err = instance.Start(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	a, _ := instance.Endpoint().Get("a")
	packet, err := a.ListenPacket(ctx, M.ParseSocksaddr("1.1.1.1:53"))
	if err != nil {
		t.Fatal(err)
	}
	packet.Close()
	client := &http.Client{Timeout: time.Second}
	call := func(method, path, body, secret string, target any) int {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, "http://"+address+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+secret)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if target != nil && res.StatusCode == 200 {
			if err = json.NewDecoder(res.Body).Decode(target); err != nil {
				t.Fatal(err)
			}
		}
		return res.StatusCode
	}
	var before adapter.WARPEndpointState
	if code := call("GET", "/warp/a", "", "wrong", nil); code != 401 {
		t.Fatalf("authentication: %d", code)
	}
	if code := call("GET", "/warp/a", "", "test-secret", &before); code != 200 {
		t.Fatalf("read: %d", code)
	}
	payload, _ := json.Marshal(map[string]any{"address": "127.0.0.2", "port": 4500, "expected": before})
	var update adapter.WARPUpdateResult
	if code := call("PUT", "/warp/b", string(payload), "test-secret", &update); code != 200 {
		t.Fatalf("alias PUT: %d", code)
	}
	var checked adapter.WARPCheckResult
	if code := call("GET", "/warp/a/check?timeout=10", "", "test-secret", &checked); code != 200 {
		t.Fatalf("check: %d", code)
	}
	if checked.Current == nil || *checked.Current != update.Current || *checked.Current == before {
		t.Fatalf("wrong verified alias token: %+v", checked)
	}
	if code := call("PUT", "/warp/a", string(payload), "test-secret", nil); code != 409 {
		t.Fatalf("stale PUT: %d", code)
	}
	payload, _ = json.Marshal(map[string]any{"address": before.Address, "port": before.Port, "expected": update.Current})
	var restored adapter.WARPUpdateResult
	if code := call("PUT", "/warp/a", string(payload), "test-secret", &restored); code != 200 {
		t.Fatalf("restore: %d", code)
	}
	if code := call("GET", "/warp/b/check?timeout=10", "", "test-secret", &checked); code != 200 {
		t.Fatalf("follow-up: %d", code)
	}
	if checked.Current == nil || *checked.Current != restored.Current || restored.Current.Revision != 2 {
		t.Fatalf("follow-up alias token: %+v", checked)
	}
}
