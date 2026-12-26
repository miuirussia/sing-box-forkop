package clashapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

type junkTestWARP struct {
	*controlTestWARP
	run func(context.Context, adapter.WARPJunkOptions, func(adapter.WARPJunkAttempt)) error
}

func (e *junkTestWARP) FindWARPJunk(
	ctx context.Context,
	options adapter.WARPJunkOptions,
	report func(adapter.WARPJunkAttempt),
) error {
	return e.run(ctx, options, report)
}

func TestWARPJunkAPIJobLifetimeCancellationAndGlobalBudget(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server := &Server{ctx: ctx}
	defer server.warpJunk.close()
	entered := make(chan struct{})
	endpoint := &junkTestWARP{controlTestWARP: &controlTestWARP{}}
	endpoint.run = func(ctx context.Context, _ adapter.WARPJunkOptions, report func(adapter.WARPJunkAttempt)) error {
		report(adapter.WARPJunkAttempt{Attempt: 1, Total: 2, Scanned: 2, Working: 1, Pct: 50})
		report(adapter.WARPJunkAttempt{Attempt: 2, Total: 2, Scanned: 1, Working: 1, Incomplete: true})
		close(entered)
		<-ctx.Done()
		return ctx.Err()
	}
	server.endpoint = &tailscaleTestEndpointManager{tagged: map[string]adapter.Endpoint{
		"vpn/WARP": endpoint, "another": endpoint,
	}}
	handler := authentication("secret")(warpRouter(server))
	call := func(method, path, body, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, r)
		return response
	}
	const options = `{"profile":"random","host_preset":"default","max_attempts":10,"threshold_pct":95,"per_subnet":2}`
	if r := call("POST", "/vpn%2FWARP/find-junk", options, "bad"); r.Code != http.StatusUnauthorized {
		t.Fatal("unauthenticated search accepted")
	}
	for _, body := range []string{options + "{}", `{"profile":"none"}`, `{"max_attempts":999}`, `{"private_key":"secret"}`} {
		if r := call("POST", "/vpn%2FWARP/find-junk", body, "secret"); r.Code != http.StatusBadRequest {
			t.Fatalf("invalid options accepted: %s (%d)", body, r.Code)
		}
	}
	r := call("POST", "/vpn%2FWARP/find-junk", options, "secret")
	if r.Code != http.StatusOK {
		t.Fatalf("start: %d %s", r.Code, r.Body)
	}
	<-entered
	// The completed HTTP request must not cancel the search.
	r = call("GET", "/vpn%2FWARP/find-junk", "", "secret")
	var status adapter.WARPJunkStatus
	if err := json.Unmarshal(r.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if !status.Running || status.Best == nil || status.Best.Attempt != 1 || len(status.Attempts) != 1 {
		t.Fatalf("progress: %+v", status)
	}
	copyOfStatus := server.warpJunk.snapshot("vpn/WARP")
	copyOfStatus.Attempts[0].Working = 100
	if server.warpJunk.snapshot("vpn/WARP").Attempts[0].Working != 1 {
		t.Fatal("snapshot aliases the mutable attempt slice")
	}
	for _, path := range []string{"/vpn%2FWARP/find-junk", "/another/find-junk", "/another/scan"} {
		body := options
		if strings.HasSuffix(path, "/scan") {
			body = `{"candidates":1}`
		}
		if r := call("POST", path, body, "secret"); r.Code != http.StatusConflict {
			t.Fatalf("overlapping scan accepted: %s (%d)", path, r.Code)
		}
	}
	if r := call("GET", "/another/find-junk", "", "secret"); !strings.Contains(r.Body.String(), `"busy":true`) {
		t.Fatalf("other tunnel did not see the busy scanner: %s", r.Body)
	}
	if r := call("DELETE", "/vpn%2FWARP/find-junk", `{"run_id":"stale"}`, "secret"); r.Code != http.StatusConflict {
		t.Fatal("stale stop accepted")
	}
	stop, _ := json.Marshal(map[string]string{"run_id": status.RunID})
	if r := call("DELETE", "/vpn%2FWARP/find-junk", string(stop), "secret"); r.Code != http.StatusOK {
		t.Fatalf("stop: %d %s", r.Code, r.Body)
	}
	server.warpJunk.group.Wait()
	status = server.warpJunk.snapshot("vpn/WARP")
	if status.Running || !status.Cancelled || status.Error != "" || status.Best == nil || len(status.Attempts) != 1 {
		t.Fatalf("stopped job lost completed results: %+v", status)
	}
	if !server.warpScanAccess.TryLock() {
		t.Fatal("stop leaked the scan budget")
	}
	server.warpScanAccess.Unlock()
}

func TestWARPJunkCloseJoinsAndRejectsFutureJobs(t *testing.T) {
	var released atomic.Bool
	endpoint := &junkTestWARP{controlTestWARP: &controlTestWARP{}}
	endpoint.run = func(ctx context.Context, _ adapter.WARPJunkOptions, _ func(adapter.WARPJunkAttempt)) error {
		<-ctx.Done()
		return ctx.Err()
	}
	var jobs warpJunkJobs
	request := warpJunkRequest{
		ctx: context.Background(), tag: "warp", controller: endpoint,
		release: func() { released.Store(true) },
	}
	if _, err := jobs.start(request); err != nil {
		t.Fatal(err)
	}
	jobs.close()
	if !released.Load() || jobs.snapshot("warp").Running {
		t.Fatal("close did not join the search")
	}
	if _, err := jobs.start(request); !errors.Is(err, adapter.ErrWARPBusy) {
		t.Fatalf("closed manager accepted a job: %v", err)
	}
}

func TestWARPJunkKeepsFinishedPartialAttemptsOutOfBest(t *testing.T) {
	endpoint := &junkTestWARP{controlTestWARP: &controlTestWARP{}}
	endpoint.run = func(_ context.Context, _ adapter.WARPJunkOptions, report func(adapter.WARPJunkAttempt)) error {
		report(adapter.WARPJunkAttempt{Attempt: 1, Total: 30, Scanned: 15, Working: 15, Incomplete: true, Finished: true})
		return nil
	}
	var jobs warpJunkJobs
	_, err := jobs.start(warpJunkRequest{ctx: t.Context(), tag: "warp", controller: endpoint, release: func() {}})
	if err != nil {
		t.Fatal(err)
	}
	jobs.group.Wait()
	defer jobs.close()
	status := jobs.snapshot("warp")
	if status.Running || len(status.Attempts) != 1 || !status.Attempts[0].Incomplete || status.Best != nil || status.Error != "No working WARP parameter sets found" {
		t.Fatalf("partial engine scan was lost or selected as best: %+v", status)
	}
}
