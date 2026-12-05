//go:build linux && integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/include"
	"github.com/spf13/cobra"
)

func TestTTLRejectsExplicitConfigurationBeforeNetwork(t *testing.T) {
	globalCtx = include.Context(context.Background())
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write(bytes.Repeat([]byte("x"), 2048))
	}))
	defer server.Close()
	for _, flag := range []string{"--config", "-c", "--config-directory", "-C"} {
		t.Run(flag, func(t *testing.T) {
			root := &cobra.Command{Use: "sing-box", SilenceErrors: true, SilenceUsage: true}
			root.PersistentFlags().StringArrayP("config", "c", nil, "config path")
			root.PersistentFlags().StringArrayP("config-directory", "C", nil, "config directory")
			root.AddCommand(newDesyncCommand())
			root.SetOut(io.Discard)
			root.SetErr(io.Discard)
			root.SetArgs([]string{"desync", "ttl", flag, "/nonexistent/route-settings", "--target", server.URL,
				"--min-ttl", "2", "--max-ttl", "2", "--attempts", "1", "--verify-bytes", "1024",
				"--strategy", `profiles=[{"network":"tcp","stages":[{"kind":"fake","blob":"zero4","badsum":true}]}]`})
			err := root.Execute()
			if err == nil || !strings.Contains(err.Error(), "does not load") {
				t.Errorf("explicit configuration was ignored: %v", err)
			}
			if got := requests.Swap(0); got != 0 {
				t.Errorf("rejected configuration made %d network requests", got)
			}
		})
	}
}

func TestTTLCalibrationVerifiesRealBody(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("raw fake calibration requires CAP_NET_ADMIN/CAP_NET_RAW")
	}
	globalCtx = include.Context(context.Background())
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(bytes.Repeat([]byte("x"), 2048)) }))
	defer server.Close()
	command := newDesyncCommand()
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetArgs([]string{"ttl", "--target", server.URL, "--verify-bytes", "1024", "--min-ttl", "2", "--max-ttl", "2", "--attempts", "1", "--strategy", `profiles=[{"network":"tcp","stages":[{"kind":"fake","blob":"zero4","badsum":true}]}]`})
	if err := command.Execute(); err != nil {
		t.Fatalf("calibration: %v: %s", err, output.String())
	}
	var report desyncTTLReport
	if err := json.Unmarshal(output.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if !report.Success || report.MinimumWorkingTTL != 2 || len(report.Trials) != 1 || !report.Trials[0].Probe.Verified || report.Trials[0].Probe.FakeSends != 1 {
		t.Fatalf("invalid calibration: %s", output.String())
	}
}

func TestTTLCalibrationRequiresEmittedTCPFake(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("TTL observation requires CAP_NET_RAW")
	}
	globalCtx = include.Context(context.Background())
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("x"), 2048))
	}))
	defer server.Close()
	for _, test := range []struct{ name, strategy string }{
		{name: "default TLS-only preset", strategy: "preset=fake-autottl"},
		{name: "UDP-only profile", strategy: `profiles=[{"network":"udp","stages":[{"kind":"fake","blob":"zero4"}]}]`},
		{name: "wrong TCP port", strategy: `profiles=[{"network":"tcp","ports":["1"],"stages":[{"kind":"fake","blob":"zero4","badsum":true}]}]`},
		{name: "unresolved marker", strategy: `profiles=[{"network":"tcp","stages":[{"kind":"fakedsplit","pos":"sniext","badsum":true}]}]`},
	} {
		t.Run(test.name, func(t *testing.T) {
			command := newDesyncCommand()
			var output bytes.Buffer
			command.SetOut(&output)
			command.SetErr(io.Discard)
			command.SetArgs([]string{"ttl", "--target", server.URL, "--verify-bytes", "1024", "--min-ttl", "2", "--max-ttl", "2", "--attempts", "1", "--strategy", test.strategy})
			if err := command.Execute(); !errors.Is(err, errDesyncProbeFailed) {
				t.Fatalf("calibration without a fake returned %v: %s", err, output.String())
			}
			var report desyncTTLReport
			if err := json.Unmarshal(output.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			if report.Success || len(report.Trials) != 1 || report.Trials[0].Probe.Success || report.Trials[0].Probe.Error == "" {
				t.Fatalf("missing unsuccessful calibration diagnostic: %s", output.String())
			}
			if !report.Trials[0].Probe.Verified {
				t.Fatal("fixture did not complete its real HTTP body transfer")
			}
		})
	}
}
