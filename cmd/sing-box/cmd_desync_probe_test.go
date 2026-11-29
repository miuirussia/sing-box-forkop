package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
)

type desyncProbeTestRoots struct{ pool *x509.CertPool }

func (s desyncProbeTestRoots) Pool() *x509.CertPool                           { return s.pool }
func (s desyncProbeTestRoots) ExclusiveAnchors() bool                         { return false }
func (s desyncProbeTestRoots) Name() string                                   { return "probe-test-roots" }
func (s desyncProbeTestRoots) Start(adapter.StartStage, *adapter.Scope) error { return nil }

func executeDesyncProbe(t *testing.T, ctx context.Context, args ...string) []byte {
	t.Helper()
	cmd := newDesyncCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	cmd.SetContext(ctx)
	cmd.SetArgs(append([]string{"probe"}, args...))
	err := cmd.Execute()
	if err != nil && !errors.Is(err, errDesyncProbeFailed) {
		t.Fatal(err)
	}
	var status struct{ Success bool }
	if decodeErr := json.Unmarshal(out.Bytes(), &status); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	if status.Success != (err == nil) {
		t.Fatalf("probe exit status disagrees with JSON: err=%v report=%s", err, out.Bytes())
	}
	return out.Bytes()
}

func TestDesyncProbeAdaptiveRetriesAndExportsEffectiveStrategy(t *testing.T) {
	globalCtx = include.Context(context.Background())
	certServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	certificate := certServer.TLS.Certificates[0]
	pool := x509.NewCertPool()
	pool.AddCert(certServer.Certificate())
	certServer.Close()
	globalCtx = service.ContextWith[adapter.CertificateStore](globalCtx, desyncProbeTestRoots{pool})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	serverDone := make(chan error, 1)
	go func() {
		first, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		_ = first.SetDeadline(time.Now().Add(2 * time.Second))
		header := make([]byte, 5)
		if _, err = io.ReadFull(first, header); err == nil {
			_, err = io.CopyN(io.Discard, first, int64(binary.BigEndian.Uint16(header[3:])))
		}
		first.Close()
		if err != nil {
			serverDone <- err
			return
		}
		second, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer second.Close()
		conn := tls.Server(second, &tls.Config{Certificates: []tls.Certificate{certificate}})
		serverDone <- conn.HandshakeContext(ctx)
	}()
	data := executeDesyncProbe(t, ctx, "--strategy", "preset=auto", "--target", listener.Addr().String(), "--sni", "example.com", "--timeout", "4s")
	var result desyncProbeResult
	if err = json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if !result.Success || len(result.Attempts) != 2 || result.SelectedStrategy != result.Attempts[1].Strategy {
		t.Fatalf("Adaptive did not retry with an observable effective strategy: %s", data)
	}
	if result.Attempts[0].Strategy == result.Attempts[1].Strategy {
		t.Fatalf("retry did not change strategy: %s", data)
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(result.Outbound, &fields); err != nil {
		t.Fatal(err)
	}
	if string(fields["type"]) != `"desync"` || string(fields["auto_tune"]) != "false" || fields["domain_resolver"] != nil || fields["adaptive"] != nil || fields["preset"] != nil {
		t.Fatalf("export is not a reusable fixed outbound: %s", result.Outbound)
	}
	delete(fields, "type")
	delete(fields, "tag")
	optionsJSON, _ := json.Marshal(fields)
	var selected option.DesyncOptions
	if err = json.Unmarshal(optionsJSON, &selected); err != nil {
		t.Fatal(err)
	}
	if _, err = option.NormalizeDesyncOptions(selected); err != nil {
		t.Fatalf("exported strategy is invalid: %v", err)
	}
	if err = <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func TestDesyncProbeReportsHTTPAndCertificateFailures(t *testing.T) {
	globalCtx = include.Context(context.Background())
	for _, tc := range []struct {
		name, kind string
		tls        bool
		status     int
	}{
		{name: "HTTP forbidden", kind: "http_status", status: http.StatusForbidden},
		{name: "untrusted certificate", kind: "certificate", tls: true, status: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, "response")
			}))
			if tc.tls {
				server.StartTLS()
			} else {
				server.Start()
			}
			defer server.Close()
			data := executeDesyncProbe(t, context.Background(), "--strategy", "mode=none", "--protocol", "http", "--target", server.URL)
			var result desyncProbeResult
			if err := json.Unmarshal(data, &result); err != nil {
				t.Fatal(err)
			}
			if result.Success || result.ErrorKind != tc.kind || len(result.Outbound) != 0 {
				t.Fatalf("wrong failure classification: %s", data)
			}
			if !tc.tls && result.Status != tc.status {
				t.Fatalf("lost HTTP response: %s", data)
			}
		})
	}
}

func TestDesyncProbeRejectsInvalidSweepBeforeNetwork(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "attempts without sweep", args: []string{"--attempts", "2"}},
		{name: "too many attempts", args: []string{"--sweep", "--attempts", "6"}},
		{name: "ambiguous strategy", args: []string{"--sweep", "--strategy", "preset=auto"}},
		{name: "adaptive candidate", args: []string{"--candidate", "preset=auto"}},
		{name: "unknown candidate", args: []string{"--candidate", "mode=unknown"}},
		{name: "adaptive QUIC", args: []string{"--protocol", "quic", "--strategy", "preset=auto"}},
		{name: "invalid port", args: []string{"--target", "localhost:65536"}},
		{name: "overflowing port", args: []string{"--target", "localhost:65537"}},
		{name: "host without HTTP", args: []string{"--http-host", "example.com"}},
		{name: "host with path", args: []string{"--protocol", "http", "--target", "http://127.0.0.1/", "--http-host", "example.com/path"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newDesyncCommand()
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			cmd.SetArgs(append([]string{"probe", "--target", "127.0.0.1:443"}, tc.args...))
			if err := cmd.Execute(); err == nil {
				t.Fatal("invalid probe was accepted")
			}
		})
	}
}

func startDesyncSweepDNS(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	var queries atomic.Int64
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &mdns.Server{PacketConn: socket, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		queries.Add(1)
		response := new(mdns.Msg)
		response.SetReply(r)
		if len(r.Question) > 0 && r.Question[0].Qtype == mdns.TypeA {
			response.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: net.IPv4(127, 0, 0, 1)}}
		}
		_ = w.WriteMsg(response)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return "udp://" + socket.LocalAddr().String(), &queries
}

func TestDesyncSweepPinsDNSAndSelectsWorkingStrategy(t *testing.T) {
	globalCtx = include.Context(context.Background())
	dns, queries := startDesyncSweepDNS(t)
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Host == strings.ToLower(r.Host) {
			w.WriteHeader(http.StatusForbidden)
		}
		_, _ = io.WriteString(w, "HTTP response")
	}))
	defer server.Close()
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	data := executeDesyncProbe(t, context.Background(), "--protocol", "http", "--target", "http://probe.example:"+port, "--dns-server", dns, "--attempts", "2", "--candidate", "mode=none", "--candidate", "mode=none http_mod=dcsmix")
	var result desyncSweepResult
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if !result.Success || !result.ImprovedOverDirect || result.Selected != "candidate-2" || result.Baseline.Successes != 0 || len(result.Candidates) != 2 || result.Candidates[1].Successes != 2 {
		t.Fatalf("incorrect comparison: %s", data)
	}
	if result.ResolvedAddress != net.JoinHostPort("127.0.0.1", port) || queries.Load() == 0 || queries.Load() > 2 || requests.Load() != 6 {
		t.Fatalf("comparison did not use one resolved address: dns=%d requests=%d result=%s", queries.Load(), requests.Load(), data)
	}
	var outbound map[string]any
	if err := json.Unmarshal(result.Outbound, &outbound); err != nil || outbound["http_mod"] != "dcsmix" || outbound["auto_tune"] != false {
		t.Fatalf("wrong selected outbound: %s", result.Outbound)
	}
	if result.Baseline.Trials[0].ErrorKind != "http_status" {
		t.Fatal("comparison lost failure details")
	}
}

func TestDesyncSweepPrefersDirectWhenItWorks(t *testing.T) {
	globalCtx = include.Context(context.Background())
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = io.WriteString(w, "response")
	}))
	defer server.Close()
	data := executeDesyncProbe(t, context.Background(), "--protocol", "http", "--target", server.URL, "--candidate", "mode=split split_pos=1")
	var result desyncSweepResult
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if !result.Success || result.ImprovedOverDirect || result.Selected != "direct" || result.Baseline.Successes != 3 || requests.Load() != 6 {
		t.Fatalf("unnecessary desync recommendation: %s", data)
	}
	var outbound map[string]any
	_ = json.Unmarshal(result.Outbound, &outbound)
	if outbound["type"] != "direct" {
		t.Fatalf("wrong direct outbound: %s", result.Outbound)
	}
}

func TestDesyncSweepCancellationStopsRemainingTrials(t *testing.T) {
	globalCtx = include.Context(context.Background())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		cancel()
		<-r.Context().Done()
	}))
	defer server.Close()
	data := executeDesyncProbe(t, ctx, "--protocol", "http", "--target", server.URL, "--candidate", "mode=none")
	var result desyncSweepResult
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if result.Success || result.ErrorKind != "canceled" || requests.Load() != 1 || len(result.Outbound) != 0 {
		t.Fatalf("canceled sweep continued: %s requests=%s", data, strconv.FormatInt(requests.Load(), 10))
	}
}

func TestDesyncProbeInfersHTTPAndUsesVirtualHost(t *testing.T) {
	globalCtx = include.Context(context.Background())
	type requestNames struct{ host, sni string }
	names := make(chan requestNames, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		names <- requestNames{r.Host, r.TLS.ServerName}
		_, _ = io.WriteString(w, "response")
	}))
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	globalCtx = service.ContextWith[adapter.CertificateStore](globalCtx, desyncProbeTestRoots{pool})
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	for _, tc := range []struct {
		name, want string
		args       []string
	}{
		{name: "SNI also sets Host", want: net.JoinHostPort("example.com", port), args: []string{"--sni", "example.com"}},
		{name: "explicit Host overrides SNI", want: "origin.example", args: []string{"--sni", "example.com", "--http-host", "origin.example"}},
		{name: "Host supplies SNI", want: "example.com", args: []string{"--http-host", "example.com"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"--strategy", "mode=none", "--target", server.URL}, tc.args...)
			data := executeDesyncProbe(t, context.Background(), args...)
			var result desyncProbeResult
			_ = json.Unmarshal(data, &result)
			if !result.Success {
				t.Fatalf("HTTPS request failed: %s", data)
			}
			observed := <-names
			if result.Protocol != "http" || result.HTTPHost != tc.want || observed.host != tc.want || observed.sni != "example.com" {
				t.Fatalf("virtual host was not applied: observed=%+v report=%s", observed, data)
			}
		})
	}
}

func TestDesyncProbeRejectsRedirectAsPageSuccess(t *testing.T) {
	globalCtx = include.Context(context.Background())
	var finalRequests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		finalRequests.Add(1)
		_, _ = io.WriteString(w, "page")
	}))
	defer server.Close()
	data := executeDesyncProbe(t, context.Background(), "--strategy", "mode=none", "--target", server.URL)
	var result desyncProbeResult
	_ = json.Unmarshal(data, &result)
	if result.Success || result.ErrorKind != "redirect" || result.RedirectURL != server.URL+"/final" || finalRequests.Load() != 0 {
		t.Fatalf("redirect reported page success: %s", data)
	}
}

func TestDesyncProbeDoesNotIgnoreExplicitConfig(t *testing.T) {
	root := newDesyncCommand()
	root.PersistentFlags().String("config", "", "test config")
	root.PersistentFlags().StringArray("config-directory", nil, "test config directory")
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"probe", "--config", "ignored.json", "--target", "127.0.0.1:443"})
	if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "does not load") {
		t.Fatalf("explicit config was silently ignored: %v", err)
	}
}

func TestDesyncProbeOptionsRejectsDialerFields(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "strategy.json")
	if err := os.WriteFile(filename, []byte(`{"preset":"split","domain_resolver":"ignored-resolver"}`), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := newDesyncCommand()
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"probe", "--options", filename, "--target", "127.0.0.1:443"})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "not a strategy parameter") {
		t.Fatalf("strategy file silently accepted an overridden resolver: %v", err)
	}
}

func TestDesyncProbeReportsDNSFailure(t *testing.T) {
	globalCtx = include.Context(context.Background())
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &mdns.Server{PacketConn: socket, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		response := new(mdns.Msg)
		response.SetRcode(r, mdns.RcodeNameError)
		_ = w.WriteMsg(response)
	})}
	go func() { _ = server.ActivateAndServe() }()
	defer server.Shutdown()
	data := executeDesyncProbe(t, context.Background(), "--strategy", "mode=none", "--target", "missing.example:443", "--dns-server", "udp://"+socket.LocalAddr().String())
	var result desyncProbeResult
	_ = json.Unmarshal(data, &result)
	if result.Success || result.ErrorKind != "dns" || result.Stage != "dns" || len(result.Attempts) != 0 {
		t.Fatalf("DNS failure was not distinguished from a connection failure: %s", data)
	}
}

func TestDesyncProbeReportsTimeout(t *testing.T) {
	globalCtx = include.Context(context.Background())
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer server.Close()
	data := executeDesyncProbe(t, context.Background(), "--strategy", "mode=none", "--target", server.URL, "--timeout", "1s")
	var result desyncProbeResult
	_ = json.Unmarshal(data, &result)
	if result.Success || result.ErrorKind != "timeout" {
		t.Fatalf("timeout was not distinguished: %s", data)
	}
}
