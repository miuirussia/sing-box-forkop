//go:build with_quic

package httpclient

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"

	"github.com/stretchr/testify/require"
)

func newHTTP3FallbackTestTransport(t *testing.T, handler http.Handler) (*http3FallbackTransport, string) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	packetConn, err := net.ListenPacket("udp", server.Listener.Addr().String())
	require.NoError(t, err)
	h3Server := &http3.Server{TLSConfig: server.TLS.Clone(), Handler: handler}
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		h3Server.Serve(packetConn)
	}()
	t.Cleanup(func() {
		h3Server.Close()
		packetConn.Close()
		<-serveDone
	})
	transport := &http3FallbackTransport{
		h3Transport: &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		h2Fallback: &http1Transport{Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		}},
		fallbackDelay:   50 * time.Millisecond,
		versionFallback: &versionFallback{},
	}
	t.Cleanup(func() { require.NoError(t, transport.Close()) })
	return transport, server.URL
}

func warmHTTP3TestTransport(t *testing.T, transport *http3FallbackTransport, address string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address+"/warm", nil)
	require.NoError(t, err)
	response, err := transport.h3Transport.RoundTrip(request)
	require.NoError(t, err)
	require.Equal(t, 3, response.ProtoMajor)
	_, err = io.Copy(io.Discard, response.Body)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
}

type http3TestBody struct {
	io.Reader
	closed atomic.Bool
}

func (b *http3TestBody) Read(p []byte) (int, error) {
	if b.closed.Load() {
		return 0, net.ErrClosed
	}
	return b.Reader.Read(p)
}

func (b *http3TestBody) Close() error {
	b.closed.Store(true)
	return nil
}

func TestHTTP3FallbackUnsafeRequestSentOnce(t *testing.T) {
	for _, cached := range []bool{false, true} {
		name := "cold"
		if cached {
			name = "cached"
		}
		t.Run(name, func(t *testing.T) {
			for _, test := range []struct {
				name      string
				method    string
				streaming bool
			}{
				{name: "post", method: http.MethodPost},
				{name: "streaming_post", method: http.MethodPost, streaming: true},
				{name: "delete", method: http.MethodDelete},
				{name: "streaming_get", method: http.MethodGet, streaming: true},
			} {
				t.Run(test.name, func(t *testing.T) {
					var h3Calls, tcpCalls atomic.Int32
					transport, address := newHTTP3FallbackTestTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.URL.Path == "/warm" {
							w.WriteHeader(http.StatusNoContent)
							return
						}
						body, err := io.ReadAll(r.Body)
						if err != nil {
							http.Error(w, err.Error(), http.StatusBadRequest)
							return
						}
						if r.ProtoMajor == 3 {
							h3Calls.Add(1)
							timer := time.NewTimer(150 * time.Millisecond)
							defer timer.Stop()
							select {
							case <-timer.C:
							case <-r.Context().Done():
								return
							}
						} else {
							tcpCalls.Add(1)
						}
						w.Write(body)
					}))
					if cached {
						warmHTTP3TestTransport(t, transport, address)
					}
					var body io.Reader
					if test.method != http.MethodDelete {
						body = strings.NewReader("one operation")
						if test.streaming {
							body = &http3TestBody{Reader: body}
						}
					}
					ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					defer cancel()
					request, err := http.NewRequestWithContext(ctx, test.method, address, body)
					require.NoError(t, err)
					response, err := transport.RoundTrip(request)
					require.NoError(t, err)
					defer response.Body.Close()
					responseBody, err := io.ReadAll(response.Body)
					require.NoError(t, err)
					require.Equal(t, http.StatusOK, response.StatusCode)
					if body != nil {
						require.Equal(t, "one operation", string(responseBody))
					}
					require.Equal(t, int32(1), h3Calls.Load()+tcpCalls.Load(), "unsafe request was executed more than once")
					if cached {
						require.Equal(t, int32(1), h3Calls.Load())
					} else {
						require.Equal(t, int32(1), tcpCalls.Load(), "cold unsafe request should fall back before transmission")
					}
				})
			}
		})
	}
}

func TestHTTP3FallbackCachedUnsafeErrorIsNotReplayed(t *testing.T) {
	for _, streaming := range []bool{false, true} {
		name := "rewindable"
		if streaming {
			name = "streaming"
		}
		t.Run(name, func(t *testing.T) {
			var h3Calls, tcpCalls atomic.Int32
			transport, address := newHTTP3FallbackTestTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/warm" {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				io.Copy(io.Discard, r.Body)
				if r.ProtoMajor == 3 {
					h3Calls.Add(1)
					w.(http3.HTTPStreamer).HTTPStream().CancelWrite(quic.StreamErrorCode(http3.ErrCodeInternalError))
					return
				}
				tcpCalls.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			warmHTTP3TestTransport(t, transport, address)
			var body io.Reader = strings.NewReader("operation already committed")
			if streaming {
				body = &http3TestBody{Reader: body}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			request, err := http.NewRequestWithContext(ctx, http.MethodPost, address, body)
			require.NoError(t, err)
			response, err := transport.RoundTrip(request)
			if response != nil {
				response.Body.Close()
			}
			require.Error(t, err, "ambiguous HTTP/3 failure must reach the caller")
			require.Equal(t, int32(1), h3Calls.Load())
			require.Zero(t, tcpCalls.Load(), "unsafe operation was replayed after its HTTP/3 failure")
		})
	}
}

func TestHTTP3FallbackReplayableRequestStillRaces(t *testing.T) {
	for _, test := range []struct {
		name   string
		method string
		header string
	}{
		{name: "get", method: http.MethodGet},
		{name: "idempotency_key", method: http.MethodPost, header: "Idempotency-Key"},
		{name: "x_idempotency_key", method: http.MethodPost, header: "X-Idempotency-Key"},
	} {
		t.Run(test.name, func(t *testing.T) {
			transport, address := newHTTP3FallbackTestTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor == 3 {
					<-r.Context().Done()
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			request, err := http.NewRequestWithContext(ctx, test.method, address, strings.NewReader("repeatable"))
			require.NoError(t, err)
			if test.header != "" {
				request.Header.Set(test.header, "operation-id")
			}
			response, err := transport.RoundTrip(request)
			require.NoError(t, err)
			defer response.Body.Close()
			require.Equal(t, 1, response.ProtoMajor)
			require.Equal(t, http.StatusNoContent, response.StatusCode)
		})
	}
}

func TestHTTP3OnlyUnsafeRequestUsesHTTP3(t *testing.T) {
	fallback, address := newHTTP3FallbackTestTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	transport := &http3Transport{h3Transport: fallback.h3Transport}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, address, strings.NewReader("one operation"))
	require.NoError(t, err)
	response, err := transport.RoundTrip(request)
	require.NoError(t, err)
	defer response.Body.Close()
	require.Equal(t, 3, response.ProtoMajor)
}
