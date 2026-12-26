package clashapi

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"

	"github.com/go-chi/chi/v5"
)

type warpJunkRequest struct {
	ctx        context.Context
	tag        string
	controller adapter.WARPJunkController
	options    adapter.WARPJunkOptions
	release    func()
}

// One job shares the manual scan budget. Its context outlives the initiating
// HTTP request, and close cancels and joins it before the API is retired.
type warpJunkJobs struct {
	access sync.Mutex
	group  sync.WaitGroup
	closed bool
	tag    string
	status adapter.WARPJunkStatus
	cancel context.CancelFunc
}

func (j *warpJunkJobs) snapshotLocked(tag string) adapter.WARPJunkStatus {
	if tag != j.tag {
		return adapter.WARPJunkStatus{Busy: j.status.Running, Attempts: []adapter.WARPJunkAttempt{}}
	}
	result := j.status
	result.Attempts = slices.Clone(j.status.Attempts)
	return result
}

func (j *warpJunkJobs) snapshot(tag string) adapter.WARPJunkStatus {
	j.access.Lock()
	defer j.access.Unlock()
	return j.snapshotLocked(tag)
}

func (j *warpJunkJobs) start(request warpJunkRequest) (adapter.WARPJunkStatus, error) {
	j.access.Lock()
	defer j.access.Unlock()
	if j.closed || j.status.Running {
		return adapter.WARPJunkStatus{}, adapter.ErrWARPBusy
	}
	ctx, cancel := context.WithTimeout(request.ctx, 20*time.Minute)
	if err := ctx.Err(); err != nil {
		cancel()
		return adapter.WARPJunkStatus{}, err
	}
	j.tag, j.cancel = request.tag, cancel
	j.status = adapter.WARPJunkStatus{
		RunID: rand.Text(), Running: true, MaxAttempts: request.options.MaxAttempts,
		ThresholdPct: request.options.ThresholdPct, Attempts: []adapter.WARPJunkAttempt{},
	}
	j.group.Add(1)
	go func() {
		defer j.group.Done()
		defer cancel()
		err := request.controller.FindWARPJunk(ctx, request.options, func(attempt adapter.WARPJunkAttempt) {
			j.access.Lock()
			defer j.access.Unlock()
			j.status.Current = &attempt
			if attempt.Incomplete && !attempt.Finished {
				return
			}
			j.status.Attempts = append(j.status.Attempts, attempt)
			if attempt.BetterThan(j.status.Best) {
				j.status.Best = &attempt
			}
		})
		// Release the shared scanner before advertising an idle job.
		request.release()
		j.access.Lock()
		defer j.access.Unlock()
		j.status.Running = false
		j.status.Cancelled = errors.Is(ctx.Err(), context.Canceled)
		j.cancel = nil
		if err != nil && !j.status.Cancelled {
			j.status.Error = err.Error()
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			j.status.Error = "WARP parameter search exceeded 20 minutes"
		}
		if err == nil && j.status.Best == nil {
			j.status.Error = "No working WARP parameter sets found"
		}
	}()
	return j.snapshotLocked(request.tag), nil
}

func (j *warpJunkJobs) stop(tag, runID string) (adapter.WARPJunkStatus, error) {
	j.access.Lock()
	defer j.access.Unlock()
	if runID == "" || tag != j.tag || runID != j.status.RunID {
		return adapter.WARPJunkStatus{}, adapter.ErrWARPConflict
	}
	if j.cancel != nil {
		j.cancel()
	}
	return j.snapshotLocked(tag), nil
}

func (j *warpJunkJobs) close() {
	j.access.Lock()
	j.closed = true
	if j.cancel != nil {
		j.cancel()
	}
	j.access.Unlock()
	j.group.Wait()
}

func warpJunkRoutes(r chi.Router, server *Server) {
	r.Get("/find-junk", func(w http.ResponseWriter, r *http.Request) {
		warpReply(w, r, server.warpJunk.snapshot(getEscapeParam(r, "tag")), nil)
	})
	r.Post("/find-junk", func(w http.ResponseWriter, r *http.Request) {
		var options adapter.WARPJunkOptions
		if !decodeWARPRequest(w, r, &options) {
			return
		}
		if err := options.Validate(); err != nil {
			warpReply(w, r, nil, err)
			return
		}
		controller, ok := r.Context().Value(warpControllerKey{}).(adapter.WARPJunkController)
		if !ok {
			warpReply(w, r, nil, adapter.ErrWARPInvalidRequest)
			return
		}
		if !server.warpScanAccess.TryLock() {
			warpReply(w, r, nil, adapter.ErrWARPBusy)
			return
		}
		status, err := server.warpJunk.start(warpJunkRequest{
			ctx: server.ctx, tag: getEscapeParam(r, "tag"), controller: controller,
			options: options, release: server.warpScanAccess.Unlock,
		})
		if err != nil {
			server.warpScanAccess.Unlock()
		}
		warpReply(w, r, status, err)
	})
	r.Delete("/find-junk", func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			RunID string `json:"run_id"`
		}
		if !decodeWARPRequest(w, r, &request) {
			return
		}
		status, err := server.warpJunk.stop(getEscapeParam(r, "tag"), request.RunID)
		warpReply(w, r, status, err)
	})
}
