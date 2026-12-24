package clashapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
	"github.com/sagernet/sing-box/adapter"
)

func warpRouter(server *Server) http.Handler {
	r := chi.NewRouter()
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		render.JSON(w, r, render.M{"capability": "warp-autopilot-v1"})
	})
	r.Route("/{tag}", func(r chi.Router) {
		r.Use(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Cache-Control", "no-store")
				controller := findWARPController(server, getEscapeParam(r, "tag"))
				if controller == nil {
					render.Status(r, http.StatusNotFound)
					render.JSON(w, r, ErrNotFound)
					return
				}
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), warpControllerKey{}, controller)))
			})
		})
		warpJunkRoutes(r, server)
		r.Get("/", func(w http.ResponseWriter, r *http.Request) {
			state, err := r.Context().Value(warpControllerKey{}).(adapter.WARPController).WARPEndpoint()
			warpReply(w, r, state, err)
		})
		r.Put("/", func(w http.ResponseWriter, r *http.Request) {
			var request struct {
				Address  string                    `json:"address"`
				Port     uint16                    `json:"port"`
				Expected adapter.WARPEndpointState `json:"expected"`
			}
			if !decodeWARPRequest(w, r, &request) {
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			defer cancel()
			result, err := r.Context().Value(warpControllerKey{}).(adapter.WARPController).SetWARPEndpoint(ctx,
				adapter.WARPEndpointState{Address: request.Address, Port: request.Port}, request.Expected)
			warpReply(w, r, result, err)
		})
		r.Get("/check", func(w http.ResponseWriter, r *http.Request) {
			timeout, err := strconv.Atoi(r.URL.Query().Get("timeout"))
			if err != nil || timeout < 1 || timeout > 10000 {
				warpReply(w, r, nil, adapter.ErrWARPInvalidRequest)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), time.Duration(timeout)*time.Millisecond)
			defer cancel()
			result, err := r.Context().Value(warpControllerKey{}).(adapter.WARPController).CheckWARP(ctx)
			warpReply(w, r, result, err)
		})
		r.Post("/scan", func(w http.ResponseWriter, r *http.Request) {
			var options adapter.WARPScanOptions
			if !decodeWARPRequest(w, r, &options) {
				return
			}
			if !server.warpScanAccess.TryLock() {
				warpReply(w, r, nil, adapter.ErrWARPBusy)
				return
			}
			defer server.warpScanAccess.Unlock()
			ctx, cancel := context.WithTimeout(r.Context(), 100*time.Second)
			defer cancel()
			result, err := r.Context().Value(warpControllerKey{}).(adapter.WARPController).ScanWARP(ctx, options)
			warpReply(w, r, result, err)
		})
	})
	return r
}

type warpControllerKey struct{}

func findWARPController(server *Server, tag string) adapter.WARPController {
	for range 4 {
		if server.endpoint != nil {
			endpoint, _ := server.endpoint.Get(tag)
			if controller, ok := endpoint.(adapter.WARPController); ok {
				return controller
			}
		}
		if server.outbound == nil {
			return nil
		}
		outbound, _ := server.outbound.Outbound(tag)
		group, ok := outbound.(adapter.OutboundGroup)
		if !ok || outbound.Type() != "selector" || len(group.All()) != 1 {
			return nil
		}
		tag = group.All()[0]
	}
	return nil
}

func decodeWARPRequest(w http.ResponseWriter, r *http.Request, request any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(request); err != nil {
		warpReply(w, r, nil, adapter.ErrWARPInvalidRequest)
		return false
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		warpReply(w, r, nil, adapter.ErrWARPInvalidRequest)
		return false
	}
	return true
}

func warpReply(w http.ResponseWriter, r *http.Request, result any, err error) {
	if err == nil {
		render.JSON(w, r, result)
		return
	}
	status := http.StatusServiceUnavailable
	switch {
	case errors.Is(err, adapter.ErrWARPInvalidRequest):
		status = http.StatusBadRequest
	case errors.Is(err, adapter.ErrWARPConflict), errors.Is(err, adapter.ErrWARPBusy):
		status = http.StatusConflict
	case errors.Is(err, context.DeadlineExceeded):
		status = http.StatusGatewayTimeout
	}
	render.Status(r, status)
	render.JSON(w, r, newError(err.Error()))
}
