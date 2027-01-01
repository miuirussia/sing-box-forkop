package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
)

func TestDesyncProbeUsesExplicitDNS(t *testing.T) {
	globalCtx = include.Context(context.Background())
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
	defer server.Shutdown()
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("resolved directly")) }))
	defer httpServer.Close()
	_, port, _ := net.SplitHostPort(httpServer.Listener.Addr().String())
	cmd := newDesyncCommand()
	var output bytes.Buffer
	cmd.SetOut(&output)
	cmd.SetArgs([]string{"probe", "--strategy", "preset=split", "--target", "http://probe.example:" + port, "--protocol", "http", "--dns-server", "udp://" + socket.LocalAddr().String(), "--timeout", "3s"})
	if err = cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var result desyncProbeResult
	if err = json.Unmarshal(output.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.Success || queries.Load() == 0 {
		t.Fatalf("independent DNS failed: %+v queries=%d", result, queries.Load())
	}
}

func TestDesyncProbeNamedDNSBootstrapFailover(t *testing.T) {
	globalCtx = include.Context(context.Background())
	serveDNS := func(handler mdns.HandlerFunc) string {
		t.Helper()
		socket, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		started := make(chan struct{})
		server := &mdns.Server{PacketConn: socket, Handler: handler, NotifyStartedFunc: func() { close(started) }}
		go func() { _ = server.ActivateAndServe() }()
		<-started
		t.Cleanup(func() { _ = server.Shutdown() })
		return "udp://" + socket.LocalAddr().String()
	}
	failed := serveDNS(func(w mdns.ResponseWriter, r *mdns.Msg) {
		response := new(mdns.Msg)
		response.SetRcode(r, mdns.RcodeServerFailure)
		_ = w.WriteMsg(response)
	})
	var endpointQueries, leakedTargets, mainQueries atomic.Int64
	answer := func(w mdns.ResponseWriter, r *mdns.Msg) {
		response := new(mdns.Msg)
		response.SetReply(r)
		if r.Question[0].Qtype == mdns.TypeA {
			response.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: net.IPv4(127, 0, 0, 1)}}
		}
		_ = w.WriteMsg(response)
	}
	bootstrap := serveDNS(func(w mdns.ResponseWriter, r *mdns.Msg) {
		if r.Question[0].Name == "main.test." {
			endpointQueries.Add(1)
		} else {
			leakedTargets.Add(1)
		}
		answer(w, r)
	})
	main := serveDNS(func(w mdns.ResponseWriter, r *mdns.Msg) {
		if r.Question[0].Name == "probe.example." {
			mainQueries.Add(1)
		}
		answer(w, r)
	})
	_, dnsPort, _ := net.SplitHostPort(main[len("udp://"):])
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("resolved by MAIN")) }))
	defer httpServer.Close()
	_, httpPort, _ := net.SplitHostPort(httpServer.Listener.Addr().String())
	for _, scenario := range []string{"named MAIN", "failed numeric MAIN before named MAIN"} {
		t.Run(scenario, func(t *testing.T) {
			servers := []string{"udp://main.test:" + dnsPort}
			if scenario != "named MAIN" {
				servers = append([]string{failed}, servers...)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ctx = context.WithValue(ctx, desyncProbeDNSBootstrapKey{}, []string{failed, bootstrap})
			before := mainQueries.Load()
			result := runDesyncProbe(ctx, option.DesyncOptions{Preset: "none"}, "http://probe.example:"+httpPort, "http", "", "", 4096, servers)
			if !result.Success || mainQueries.Load() == before || endpointQueries.Load() == 0 || leakedTargets.Load() != 0 {
				t.Fatalf("probe=%+v MAIN=%d endpoint=%d leaked targets=%d", result, mainQueries.Load(), endpointQueries.Load(), leakedTargets.Load())
			}
		})
	}
}
func TestDesyncProbeDNSOptions(t *testing.T) {
	o := option.DesyncOptions{}
	o.BindInterface = "test-wan"
	o.RoutingMark = 128
	dns, err := desyncProbeDNS([]string{"https://dns.example/dns-query", "udp://9.9.9.9"}, o)
	if err != nil {
		t.Fatal(err)
	}
	first := dns.Servers[0]
	if first.Tag != "probe-dns-1" {
		t.Fatal("numeric bootstrap not created before dependent DNS")
	}
	remote := first.Options.(*option.RemoteDNSServerOptions)
	if remote.RoutingMark != 128 || remote.BindInterface != "test-wan" || remote.Detour.Tag != "" {
		t.Fatal("DNS lost direct marked interface options")
	}
	for _, uri := range []string{"local://", "fakeip://", "https://dns.example/dns-query", "udp://127.0.0.1:0", "udp://127.0.0.1/path"} {
		if _, err = desyncProbeDNS([]string{uri}, o); err == nil {
			t.Fatalf("accepted unsafe/invalid DNS URI %s", uri)
		}
	}
}

func TestDesyncProbeBootstrapDoesNotResolveTargets(t *testing.T) {
	config, err := desyncProbeDNSWithBootstrap([]string{"https://dns.example/dns-query"}, []string{"9.9.9.9"}, option.DesyncOptions{})
	if err != nil {
		t.Fatal(err)
	}
	primary := config.Servers[1].Options.(*option.RemoteHTTPSDNSServerOptions)
	if primary.DomainResolver == nil || primary.DomainResolver.Server != "probe-dns-0" {
		t.Fatal("named main DNS has no bootstrap")
	}
	group := config.Servers[2].Options.(*option.FallbackDNSServerOptions)
	if len(group.Servers) != 1 || group.Servers[0] != "probe-dns-1" {
		t.Fatalf("bootstrap leaked into target DNS selection: %v", group.Servers)
	}
	if _, err = desyncProbeDNSWithBootstrap([]string{"https://dns.example/dns-query"}, []string{"https://bootstrap.example/dns-query"}, option.DesyncOptions{}); err == nil {
		t.Fatal("accepted a bootstrap endpoint that needs another resolver")
	}
}
