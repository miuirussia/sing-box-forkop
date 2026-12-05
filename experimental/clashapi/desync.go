package clashapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sort"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/desync"
	"github.com/sagernet/sing/service"
)

type desyncDiagnosticSnapshot struct {
	desync.Snapshot
}

// rpcd transports the diagnostics to LuCI with a response-size limit. Keep
// persistence snapshots complete and bound only the diagnostic representation.
func boundedDesyncSnapshot(snapshot desync.Snapshot, budget int) (desyncDiagnosticSnapshot, int) {
	entries := snapshot.Entries
	snapshot.Entries = make(map[string]*desync.Entry)
	if snapshot.UDP != nil {
		udp, _ := boundedDesyncSnapshot(*snapshot.UDP, budget/3)
		snapshot.UDP = &udp.Snapshot
	}
	// Candidate programs are reconstructable; cap their representation separately.
	if encoded, _ := json.Marshal(snapshot.Candidates); len(encoded) > budget/3 {
		summary := make(map[string]option.DesyncCandidate, len(snapshot.Candidates))
		for id, candidate := range snapshot.Candidates {
			summary[id] = option.DesyncCandidate{Name: candidate.Name, Profiles: []option.DesyncProfile{}}
		}
		snapshot.Candidates = summary
		snapshot.CandidatesTruncated = true
	}
	if len(snapshot.Reason) > 1024 {
		snapshot.Reason = snapshot.Reason[:1024]
	}
	snapshot.EntryCount = len(entries)
	snapshot.EntriesTruncated = len(entries) > 0
	result := desyncDiagnosticSnapshot{Snapshot: snapshot}
	base, _ := json.Marshal(result)
	used := len(base)
	if used >= budget {
		return result, used
	}
	keys := make([]string, 0, len(entries))
	for key := range entries {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := entries[keys[i]], entries[keys[j]]
		if a == nil || b == nil {
			if a == nil && b == nil {
				return keys[i] < keys[j]
			}
			return b == nil
		}
		if a.Updated.Equal(b.Updated) {
			return keys[i] < keys[j]
		}
		return a.Updated.After(b.Updated)
	})
	for _, key := range keys {
		if len(result.Entries) >= 64 {
			break
		}
		encodedKey, _ := json.Marshal(key)
		encodedEntry, err := json.Marshal(entries[key])
		cost := len(encodedKey) + len(encodedEntry) + 2
		if err != nil || used+cost > budget {
			continue
		}
		result.Entries[key] = entries[key]
		used += cost
	}
	result.EntriesTruncated = len(result.Entries) < result.EntryCount
	return result, used
}

func desyncRouter(ctx context.Context) http.Handler {
	r := chi.NewRouter()
	handler := func(w http.ResponseWriter, r *http.Request) {
		manager := service.FromContext[adapter.OutboundManager](ctx)
		result := map[string]desyncDiagnosticSnapshot{}
		tag := r.URL.Query().Get("outbound")
		found := false
		outboundCount := 0
		remaining := 60 * 1024
		for _, out := range manager.Outbounds() {
			if tag != "" && out.Tag() != tag {
				continue
			}
			d, ok := out.(interface {
				DesyncStats() desync.Snapshot
				ClearDesync() error
			})
			if !ok {
				continue
			}
			found = true
			outboundCount++
			if r.Method == http.MethodDelete {
				if err := d.ClearDesync(); err != nil {
					render.Status(r, http.StatusInternalServerError)
					render.JSON(w, r, newError(err.Error()))
					return
				}
			}
			if outboundCount > 32 {
				continue
			}
			encodedTag, _ := json.Marshal(out.Tag())
			bounded, size := boundedDesyncSnapshot(d.DesyncStats(), remaining-len(encodedTag)-2)
			if size+len(encodedTag)+2 <= remaining {
				result[out.Tag()] = bounded
				remaining -= size + len(encodedTag) + 2
			}
		}
		if tag != "" && !found {
			render.Status(r, http.StatusNotFound)
			render.JSON(w, r, newError("desync outbound not found"))
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		render.JSON(w, r, render.M{"capability": desync.Capability, "outbounds": result, "outbound_count": outboundCount, "outbounds_truncated": len(result) < outboundCount})
	}
	for _, action := range []string{"pin", "unpin", "forget", "unban", "relearn"} {
		r.Post("/"+action, func(w http.ResponseWriter, r *http.Request) {
			var request struct {
				Outbound string `json:"outbound"`
				Host     string `json:"host"`
				Strategy string `json:"strategy,omitempty"`
				Network  string `json:"network,omitempty"`
			}
			decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&request); err != nil {
				render.Status(r, http.StatusBadRequest)
				render.JSON(w, r, newError(err.Error()))
				return
			}
			if err := decoder.Decode(new(any)); err != io.EOF {
				render.Status(r, http.StatusBadRequest)
				render.JSON(w, r, newError("unexpected trailing JSON"))
				return
			}
			manager := service.FromContext[adapter.OutboundManager](ctx)
			out, ok := manager.Outbound(request.Outbound)
			if !ok {
				render.Status(r, http.StatusNotFound)
				render.JSON(w, r, newError("desync outbound not found"))
				return
			}
			controller, ok := out.(interface {
				ControlDesync(string, desync.ControlRequest) error
			})
			if !ok {
				render.Status(r, http.StatusBadRequest)
				render.JSON(w, r, newError("outbound does not support desync control"))
				return
			}
			err := controller.ControlDesync(action, desync.ControlRequest{Host: request.Host, Strategy: request.Strategy, Network: request.Network})
			if err != nil {
				render.Status(r, http.StatusBadRequest)
				render.JSON(w, r, newError(err.Error()))
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			render.JSON(w, r, render.M{"success": true})
		})
	}
	r.Get("/", handler)
	r.Delete("/", handler)
	return r
}
