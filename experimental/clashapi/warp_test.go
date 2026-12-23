package clashapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

type controlTestWARP struct {
	adapter.Endpoint
	state   adapter.WARPEndpointState
	changed int
	scan    func(context.Context, adapter.WARPScanOptions) (adapter.WARPScanResult, error)
}

func (e *controlTestWARP) WARPEndpoint() (adapter.WARPEndpointState, error) { return e.state, nil }
func (e *controlTestWARP) SetWARPEndpoint(ctx context.Context, next, expected adapter.WARPEndpointState) (adapter.WARPUpdateResult, error) {
	if e.state != expected {
		return adapter.WARPUpdateResult{}, adapter.ErrWARPConflict
	}
	if next.Port == 0 {
		return adapter.WARPUpdateResult{}, adapter.ErrWARPInvalidRequest
	}
	previous := e.state
	next.Instance = previous.Instance
	e.state = next
	e.changed++
	return adapter.WARPUpdateResult{Previous: previous, Current: next}, nil
}
func (e *controlTestWARP) CheckWARP(ctx context.Context) (adapter.WARPCheckResult, error) {
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) > 10*time.Second {
		return adapter.WARPCheckResult{}, errors.New("unbounded check")
	}
	return adapter.WARPCheckResult{OK: true, Colo: "HEL", Country: "FI"}, nil
}
func (e *controlTestWARP) ScanWARP(ctx context.Context, options adapter.WARPScanOptions) (adapter.WARPScanResult, error) {
	if e.scan != nil {
		return e.scan(ctx, options)
	}
	return adapter.WARPScanResult{WARPCheckResult: adapter.WARPCheckResult{OK: true}}, nil
}

func TestWARPControlAuthenticationAndStaleUpdates(t *testing.T) {
	endpoint := &controlTestWARP{state: adapter.WARPEndpointState{Address: "162.159.192.1", Port: 2408, Instance: "instance"}}
	server := &Server{endpoint: &tailscaleTestEndpointManager{tagged: map[string]adapter.Endpoint{"vpn/WARP": endpoint}}}
	handler := authentication("secret")(warpRouter(server))
	call := func(method, path, body, token string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	if response := call("GET", "/vpn%2FWARP", "", "wrong"); response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated: %d", response.Code)
	}
	response := call("GET", "/vpn%2FWARP", "", "secret")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "162.159.192.1") {
		t.Fatalf("state: %d %s", response.Code, response.Body)
	}
	body := `{"address":"188.114.97.5","port":4500,"expected":{"address":"162.159.192.1","port":2408,"instance":"instance"}}`
	if response = call("PUT", "/vpn%2FWARP", body, "secret"); response.Code != http.StatusOK {
		t.Fatalf("update: %d %s", response.Code, response.Body)
	}
	if response = call("PUT", "/vpn%2FWARP", body, "secret"); response.Code != http.StatusConflict || endpoint.changed != 1 {
		t.Fatalf("stale update: %d, changes=%d", response.Code, endpoint.changed)
	}
	for _, bad := range []string{body + "{}", `{"address":"host","port":70000}`, `{"address":"host","private_key":"secret"}`, strings.Repeat(" ", 4097) + body} {
		if response := call("PUT", "/vpn%2FWARP", bad, "secret"); response.Code != http.StatusBadRequest {
			t.Fatalf("accepted malformed/oversized request: %d", response.Code)
		}
	}
	for _, timeout := range []string{"0", "10001", "bad"} {
		if response := call("GET", "/vpn%2FWARP/check?timeout="+timeout, "", "secret"); response.Code != http.StatusBadRequest {
			t.Fatalf("accepted timeout %s: %d", timeout, response.Code)
		}
	}
	response = call("GET", "/vpn%2FWARP/check?timeout=8000", "", "secret")
	var checked adapter.WARPCheckResult
	if json.Unmarshal(response.Body.Bytes(), &checked) != nil || !checked.OK || response.Code != http.StatusOK {
		t.Fatalf("check: %d %s", response.Code, response.Body)
	}
}

func TestWARPScanCancellationAndSingleJob(t *testing.T) {
	server := &Server{}
	endpoint := &controlTestWARP{}
	server.endpoint = &tailscaleTestEndpointManager{tagged: map[string]adapter.Endpoint{"warp": endpoint}}
	handler := warpRouter(server)
	entered := make(chan struct{})
	endpoint.scan = func(ctx context.Context, options adapter.WARPScanOptions) (adapter.WARPScanResult, error) {
		close(entered)
		<-ctx.Done()
		return adapter.WARPScanResult{}, ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	first := httptest.NewRequest("POST", "/warp/scan", strings.NewReader(`{"candidates":24}`)).WithContext(ctx)
	done := make(chan struct{})
	go func() { defer close(done); handler.ServeHTTP(httptest.NewRecorder(), first) }()
	<-entered
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, httptest.NewRequest("POST", "/warp/scan", strings.NewReader(`{"candidates":24}`)))
	if second.Code != http.StatusConflict {
		t.Fatalf("parallel scan accepted: %d", second.Code)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("scan outlived its request")
	}
	if !server.warpScanAccess.TryLock() {
		t.Fatal("cancelled scan retained its slot")
	}
	server.warpScanAccess.Unlock()
}
