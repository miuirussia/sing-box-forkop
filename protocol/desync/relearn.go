package desync

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

type relearnState struct {
	at      time.Time
	running bool
}

func (h *Outbound) scheduleRelearn(keys []string, force bool) error {
	a := h.adaptive
	if a == nil {
		return fmt.Errorf("adaptive learning is disabled")
	}
	if !force && a.options.Adaptive.Relearn != nil && !*a.options.Adaptive.Relearn {
		return nil
	}
	if len(keys) == 0 || !strings.HasPrefix(keys[0], "host:") {
		return fmt.Errorf("missing learning destination")
	}
	hostport := strings.SplitN(strings.TrimPrefix(keys[0], "host:"), "|", 2)[0]
	destination := M.ParseSocksaddr(hostport)
	// A background HTTP request must have the original hostname for certificate verification.
	if !destination.IsDomain() {
		return fmt.Errorf("background verification requires a hostname")
	}
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return net.ErrClosed
	}
	if a.relearning[keys[0]].running {
		a.mu.Unlock()
		return nil
	}
	if !force && time.Since(a.relearning[keys[0]].at) < 45*time.Second {
		a.mu.Unlock()
		return nil
	}
	if len(a.relearning) >= a.options.Adaptive.MaxEntries {
		for key, state := range a.relearning {
			if !state.running && time.Since(state.at) > time.Minute {
				delete(a.relearning, key)
			}
		}
	}
	if len(a.relearning) >= a.options.Adaptive.MaxEntries || a.relearnActive >= a.options.Adaptive.MaxConcurrent {
		a.mu.Unlock()
		return fmt.Errorf("background verification limit reached")
	}
	now := time.Now()
	a.pruneLocked(now)
	entry := a.entries[keys[0]]
	offset := 0
	if entry != nil {
		offset = entry.RelearnNext
	}
	pinned := ""
	if entry != nil {
		pinned = entry.Pinned
	}
	a.relearning[keys[0]] = relearnState{at: now, running: true}
	a.relearnActive++
	a.relearnWG.Add(1)
	a.mu.Unlock()
	go func() {
		defer a.relearnWG.Done()
		defer func() {
			a.mu.Lock()
			a.relearnActive--
			state := a.relearning[keys[0]]
			state.running = false
			a.relearning[keys[0]] = state
			a.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(h.ctx, time.Duration(a.options.Adaptive.Timeout))
		defer cancel()
		if a.relearnDone != nil {
			stop := context.AfterFunc(a.relearnContext, cancel)
			defer stop()
		}
		// Catalogue order and identities are immutable for this partition. Live
		// rankings must not move the candidates underneath a persisted cursor.
		candidates := append(append([]option.DesyncOptions(nil), a.catalog[offset:]...), a.catalog[:offset]...)
		if pinned != "" {
			for i, id := range a.catalogIDs {
				if id == pinned {
					candidates = []option.DesyncOptions{a.catalog[i]}
					break
				}
			}
		}
		candidates = candidates[:min(len(candidates), a.options.Adaptive.MaxAttempts)]
		for i, candidate := range candidates {
			if ctx.Err() != nil || destinationKeys(destination, h.networkPartition())[0] != keys[0] {
				return
			}
			id := strategyID(candidate)
			a.mu.Lock()
			entry := a.entries[keys[0]]
			pinChanged := entry != nil && entry.Pinned != "" && entry.Pinned != id
			a.mu.Unlock()
			if pinChanged {
				return
			}
			// Reserve a fair share of the total budget for each remaining
			// candidate, including when the preceding body stalls indefinitely.
			deadline, _ := ctx.Deadline()
			trialCtx, trialCancel := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(candidates)-i))
			var attempted sync.Once
			pinChangedBeforeDial := false
			transport := &http.Transport{
				DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
					if err := trialCtx.Err(); err != nil {
						return nil, err
					}
					attempted.Do(func() {
						a.mu.Lock()
						defer a.mu.Unlock()
						entry := a.entries[keys[0]]
						pinChangedBeforeDial = a.closed || (entry != nil && entry.Pinned != "" && entry.Pinned != id)
						if pinChangedBeforeDial || (entry != nil && entry.Pinned != "") {
							return
						}
						next := 0
						for index, known := range a.catalogIDs {
							if known == id {
								next = (index + 1) % len(a.catalog)
								break
							}
						}
						if entry == nil && next == 0 {
							return
						}
						if entry == nil {
							entry = &Entry{Strategies: map[string]Score{}}
							a.entries[keys[0]] = entry
						}
						entry.RelearnNext, entry.Updated = next, time.Now()
						a.pruneLocked(time.Now())
						a.scheduleFlushLocked()
					})
					if pinChangedBeforeDial {
						return nil, fmt.Errorf("background verification pin changed or learning closed")
					}
					return h.dialTCP(trialCtx, trialCtx, destination, candidate)
				},
				TLSClientConfig:   &tls.Config{ServerName: destination.Fqdn, RootCAs: adapter.RootPoolFromContext(h.ctx), MinVersion: tls.VersionTLS12},
				DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32768,
			}
			client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			scheme := "https://"
			if destination.Port == 80 {
				scheme = "http://"
			}
			request, err := http.NewRequestWithContext(trialCtx, http.MethodGet, scheme+destination.String()+"/", nil)
			if err != nil {
				trialCancel()
				transport.CloseIdleConnections()
				return
			}
			request.Header.Set("Accept-Encoding", "identity")
			response, err := client.Do(request)
			verified := false
			if err == nil {
				if response.StatusCode >= 200 && response.StatusCode < 300 {
					n, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, int64(a.options.Adaptive.VerifyBytes)))
					verified = readErr == nil && n >= int64(a.options.Adaptive.VerifyBytes)
				}
				response.Body.Close()
			}
			transport.CloseIdleConnections()
			trialCancel()
			if verified && ctx.Err() == nil && destinationKeys(destination, h.networkPartition())[0] == keys[0] {
				a.observe(keys, id, "background verified transfer", true, 0)
				return
			}
			// A small page or HTTP redirect is inconclusive, not a failed bypass.
		}
	}()
	return nil
}
