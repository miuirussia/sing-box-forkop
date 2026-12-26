//go:build linux && !android && with_wireguard && with_gvisor && with_quic

package warp_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/quic-go/http3"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/cloudflare"
	"github.com/sagernet/sing-box/experimental/cachefile"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/warp"
	M "github.com/sagernet/sing/common/metadata"
)

// Every CONNECT is held until the test releases it. Seed only the profile cache:
// the WARP wrapper, MASQUE transport, TLS authentication and device start are real.
func delayedWARPMASQUE(t *testing.T, version int) (adapter.Endpoint, <-chan chan int, func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	t.Cleanup(cancel)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	serverTLS := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, ClientAuth: tls.RequireAnyClientCert}
	requests := make(chan chan int, 8)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gate := make(chan int, 1)
		select {
		case requests <- gate:
		case <-ctx.Done():
			return
		}
		select {
		case status := <-gate:
			w.WriteHeader(status)
			w.(http.Flusher).Flush()
			if status == http.StatusOK {
				_, _ = io.Copy(io.Discard, r.Body)
			}
		case <-r.Context().Done():
		case <-ctx.Done():
		}
	})
	var address string
	if version == 2 {
		server := httptest.NewUnstartedServer(handler)
		server.EnableHTTP2, server.TLS = true, serverTLS
		server.StartTLS()
		t.Cleanup(server.Close)
		address = server.Listener.Addr().String()
	} else {
		listener, listenErr := net.ListenPacket("udp", "127.0.0.1:0")
		if listenErr != nil {
			t.Fatal(listenErr)
		}
		server := &http3.Server{TLSConfig: serverTLS, Handler: handler, EnableDatagrams: true}
		go func() { _ = server.Serve(listener) }()
		t.Cleanup(func() { _ = server.Close(); _ = listener.Close() })
		address = listener.LocalAddr().String()
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	pn, _ := strconv.Atoi(port)
	profile := warp.Config{PrivateKey: base64.StdEncoding.EncodeToString(privateKey)}
	profile.Interface.Addresses.V4, profile.Interface.Addresses.V6 = "10.77.0.2", "fd77::2"
	profile.Peers = []cloudflare.Peer{{PublicKey: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicKey}))}}
	profile.Peers[0].Endpoint.V4 = address
	content, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	coreCtx := include.Context(ctx)
	cacheOptions := option.CacheFileOptions{Enabled: true, Path: filepath.Join(t.TempDir(), "warp.db"), StoreWARPConfig: true}
	logger := log.NewNOPFactory().NewLogger("test")
	cache := cachefile.New(coreCtx, logger, cacheOptions)
	scope := adapter.NewScope(coreCtx, logger)
	if err = scope.Start("cache", cache, adapter.StartStateInitialize); err != nil {
		t.Fatal(err)
	}
	if err = cache.SaveWARPConfig("warp:masque", &adapter.SavedBinary{Content: content, LastUpdated: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err = scope.Close(); err != nil {
		t.Fatal(err)
	}
	instance, err := box.New(box.Options{Context: coreCtx, Options: option.Options{
		Log:          &option.LogOptions{Disabled: true},
		Experimental: &option.ExperimentalOptions{CacheFile: &cacheOptions},
		Endpoints: []option.Endpoint{{Type: "warp", Tag: "warp", Options: &option.WARPEndpointOptions{
			MASQUE: &option.WARPMASQUEOptions{Version: version}, Address: host, Port: uint16(pn),
		}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	closeCore := func() {
		once.Do(func() {
			if closeErr := instance.Close(); closeErr != nil {
				t.Error(closeErr)
			}
		})
	}
	t.Cleanup(closeCore)
	if err = instance.Start(); err != nil {
		t.Fatal(err)
	}
	endpoint, ok := instance.Endpoint().Get("warp")
	if !ok {
		t.Fatal("WARP endpoint missing")
	}
	return endpoint, requests, closeCore
}

func masqueRequest(t *testing.T, requests <-chan chan int) chan int {
	t.Helper()
	select {
	case gate := <-requests:
		return gate
	case <-time.After(5 * time.Second):
		t.Fatal("local MASQUE peer received no CONNECT")
		return nil
	}
}

func pendingMASQUEDial(t *testing.T, endpoint adapter.Endpoint, ctx context.Context, network string) <-chan error {
	t.Helper()
	result := make(chan error, 1)
	go func() {
		if network == "packet" {
			conn, err := endpoint.ListenPacket(ctx, M.ParseSocksaddr("10.77.0.1:53"))
			if conn != nil {
				_ = conn.Close()
			}
			result <- err
			return
		}
		conn, err := endpoint.DialContext(ctx, network, M.ParseSocksaddr("10.77.0.1:53"))
		if conn != nil {
			_ = conn.Close()
		}
		result <- err
	}()
	select {
	case err := <-result:
		t.Fatalf("dial returned before local peer became ready: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	return result
}

func masqueDialResult(t *testing.T, result <-chan error, want error) {
	t.Helper()
	select {
	case err := <-result:
		if !errors.Is(err, want) {
			t.Fatalf("dial returned %v, want %v", err, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("dial did not finish")
	}
}

func TestWARPMASQUEColdStartReadiness(t *testing.T) {
	for _, version := range []int{2, 3} {
		t.Run(strconv.Itoa(version), func(t *testing.T) {
			endpoint, requests, _ := delayedWARPMASQUE(t, version)
			gate := masqueRequest(t, requests)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			first := pendingMASQUEDial(t, endpoint, ctx, "udp")
			second := pendingMASQUEDial(t, endpoint, ctx, "packet")
			gate <- http.StatusOK
			masqueDialResult(t, first, nil)
			masqueDialResult(t, second, nil)

			endpoint.(adapter.InterfaceUpdateListener).InterfaceUpdated(ctx)
			gate = masqueRequest(t, requests)
			reconnected := pendingMASQUEDial(t, endpoint, ctx, "udp")
			gate <- http.StatusOK
			masqueDialResult(t, reconnected, nil)
		})
	}
}

func TestWARPMASQUEReadinessCancellation(t *testing.T) {
	for _, version := range []int{2, 3} {
		for _, action := range []string{"cancel", "deadline", "close", "retry"} {
			t.Run(strconv.Itoa(version)+"/"+action, func(t *testing.T) {
				endpoint, requests, closeCore := delayedWARPMASQUE(t, version)
				gate := masqueRequest(t, requests)
				ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
				defer cancel()
				network := "udp"
				if action == "deadline" {
					network = "tcp"
				}
				result := pendingMASQUEDial(t, endpoint, ctx, network)
				switch action {
				case "cancel":
					cancel()
					masqueDialResult(t, result, context.Canceled)
				case "deadline":
					masqueDialResult(t, result, context.DeadlineExceeded)
				case "close":
					done := make(chan struct{})
					go func() { closeCore(); close(done) }()
					masqueDialResult(t, result, context.Canceled)
					select {
					case <-done:
					case <-time.After(3 * time.Second):
						t.Fatal("close hung with a pending dial")
					}
				case "retry":
					gate <- http.StatusServiceUnavailable
					select {
					case err := <-result:
						if err == nil {
							t.Fatal("failed CONNECT succeeded")
						}
					case <-time.After(3 * time.Second):
						t.Fatal("failed CONNECT did not finish")
					}
					gate = masqueRequest(t, requests)
				}
				if action != "close" {
					recoveryCtx, recoveryCancel := context.WithTimeout(t.Context(), 5*time.Second)
					defer recoveryCancel()
					recovered := pendingMASQUEDial(t, endpoint, recoveryCtx, "udp")
					gate <- http.StatusOK
					masqueDialResult(t, recovered, nil)
				}
			})
		}
	}
}
