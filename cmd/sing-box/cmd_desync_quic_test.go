//go:build with_quic

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing/service"
)

func TestDesyncQUICProbeReportsEffectiveStrategy(t *testing.T) {
	globalCtx = include.Context(context.Background())
	certServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	certificate := certServer.TLS.Certificates[0]
	pool := x509.NewCertPool()
	pool.AddCert(certServer.Certificate())
	certServer.Close()
	globalCtx = service.ContextWith[adapter.CertificateStore](globalCtx, desyncProbeTestRoots{pool})
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h3"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	check := func(t *testing.T, result desyncProbeResult) {
		t.Helper()
		if !result.Success || len(result.Attempts) != 1 || result.SelectedStrategy != result.Attempts[0].Strategy {
			t.Fatalf("QUIC did not report its actual attempt: %+v", result)
		}
		if !reflect.DeepEqual(result.Attempts[0].Options.Profiles, result.Options.Profiles) || len(result.Outbound) == 0 {
			t.Fatalf("QUIC reported the wrong effective strategy: %+v", result)
		}
	}
	t.Run("single", func(t *testing.T) {
		data := executeDesyncProbe(t, context.Background(), "--protocol", "quic", "--target", listener.Addr().String(), "--sni", "example.com", "--strategy", "preset=flowseal-general")
		var result desyncProbeResult
		if err := json.Unmarshal(data, &result); err != nil {
			t.Fatal(err)
		}
		check(t, result)
	})
	t.Run("sweep", func(t *testing.T) {
		data := executeDesyncProbe(t, context.Background(), "--protocol", "quic", "--target", listener.Addr().String(), "--sni", "example.com", "--candidate", "preset=flowseal-general", "--attempts", "1")
		var result desyncSweepResult
		if err := json.Unmarshal(data, &result); err != nil {
			t.Fatal(err)
		}
		if !result.Success || len(result.Candidates) != 1 || len(result.Baseline.Trials) != 1 || len(result.Candidates[0].Trials) != 1 {
			t.Fatalf("QUIC sweep failed: %s", data)
		}
		check(t, result.Baseline.Trials[0])
		check(t, result.Candidates[0].Trials[0])
	})
}

func TestDesyncQUICProbeAcceptsAdaptiveSelection(t *testing.T) {
	globalCtx = include.Context(context.Background())
	certServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	certificate := certServer.TLS.Certificates[0]
	pool := x509.NewCertPool()
	pool.AddCert(certServer.Certificate())
	certServer.Close()
	globalCtx = service.ContextWith[adapter.CertificateStore](globalCtx, desyncProbeTestRoots{pool})
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h3"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	data := executeDesyncProbe(t, context.Background(), "--protocol", "quic", "--target", listener.Addr().String(), "--sni", "example.com", "--strategy", "preset=auto")
	var result desyncProbeResult
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if !result.Success || len(result.Attempts) != 1 || result.Verified || len(result.Attempts[0].Options.Profiles) != 0 {
		t.Fatalf("adaptive UDP selection was not reported: %s", data)
	}
}
