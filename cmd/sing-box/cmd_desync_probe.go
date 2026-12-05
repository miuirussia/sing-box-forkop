package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	engine "github.com/sagernet/sing-box/common/desync"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	desync "github.com/sagernet/sing-box/protocol/desync"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/spf13/cobra"
)

type desyncProbeVerificationKey struct{}
type desyncProbeDNSBootstrapKey struct{}

type desyncProbeAttempt struct {
	Strategy string               `json:"strategy"`
	Options  option.DesyncOptions `json:"options"`
}

var errDesyncProbeFailed = errors.New("desync probe failed")

type desyncProbeResult struct {
	Verified           bool                 `json:"verified"`
	Verification       string               `json:"verification,omitempty"`
	EstimatedRouteHops int                  `json:"estimated_route_hops,omitempty"`
	Success            bool                 `json:"success"`
	Protocol           string               `json:"protocol"`
	Target             string               `json:"target"`
	Options            option.DesyncOptions `json:"options"`
	LatencyMS          float64              `json:"latency_ms"`
	DurationMS         float64              `json:"duration_ms"`
	Bytes              int64                `json:"bytes"`
	FakeSends          uint64               `json:"fake_sends,omitempty"`
	ThroughputBPS      float64              `json:"throughput_bps,omitempty"`
	Status             int                  `json:"status,omitempty"`
	TLSVersion         uint16               `json:"tls_version,omitempty"`
	Error              string               `json:"error,omitempty"`
	ErrorKind          string               `json:"error_kind,omitempty"`
	Stage              string               `json:"stage,omitempty"`
	Attempts           []desyncProbeAttempt `json:"attempts,omitempty"`
	SelectedStrategy   string               `json:"selected_strategy,omitempty"`
	Outbound           json.RawMessage      `json:"outbound,omitempty"`
	ServerName         string               `json:"server_name,omitempty"`
	HTTPHost           string               `json:"http_host,omitempty"`
	RedirectURL        string               `json:"redirect_url,omitempty"`
}

func newDesyncProbeCommand() *cobra.Command {
	var filename, target, protocol, output, sni, httpHost, strategy, iface string
	var dnsServers, dnsBootstrap, candidates []string
	var sweep bool
	var attempts int
	var mark uint32
	var timeout time.Duration
	var maxBytes, verifyBytes int64
	var stream192k bool
	cmd := &cobra.Command{Use: "probe", Aliases: []string{"test"}, Short: "Probe one strategy or compare candidates through isolated outbounds", SilenceErrors: true, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if cmd.Flags().Changed("config") || cmd.Flags().Changed("config-directory") {
			return fmt.Errorf("probe does not load -c/--config or --config-directory; set --dns-server, --interface and --routing-mark explicitly")
		}
		if !cmd.Flags().Changed("protocol") && (strings.HasPrefix(strings.ToLower(target), "https://") || strings.HasPrefix(strings.ToLower(target), "http://")) {
			protocol = "http"
		}
		if stream192k {
			verifyBytes = 192 * 1024
			if maxBytes < verifyBytes {
				maxBytes = verifyBytes
			}
		}
		if verifyBytes < 0 || verifyBytes > 1048576 || verifyBytes > maxBytes {
			return fmt.Errorf("verify-bytes must be 0..max-bytes")
		}
		if verifyBytes > 0 && protocol == "quic" {
			return fmt.Errorf("transfer verification requires TLS or HTTP")
		}
		if timeout < time.Second || timeout > 15*time.Second || maxBytes < 1024 || maxBytes > 1048576 {
			return fmt.Errorf("timeout must be 1s..15s and max-bytes 1024..1048576")
		}
		if !desyncProtocolAvailable(protocol) {
			return fmt.Errorf("desync: protocol %q unavailable; QUIC requires with_quic build", protocol)
		}
		if _, _, err := desyncProbeAddress(target, protocol); err != nil {
			return err
		}
		if httpHost != "" && protocol != "http" {
			return fmt.Errorf("--http-host requires an HTTP(S) URL")
		}
		if protocol == "http" {
			u, _ := url.Parse(target)
			if httpHost == "" && sni != "" {
				httpHost = sni
				if u.Port() != "" {
					httpHost = net.JoinHostPort(sni, u.Port())
				}
			}
			if httpHost != "" {
				hostURL, err := url.Parse("http://" + httpHost)
				if err != nil || hostURL.Hostname() == "" || hostURL.Host != httpHost || hostURL.User != nil || hostURL.Path != "" || hostURL.RawQuery != "" || hostURL.Fragment != "" || strings.ContainsAny(httpHost, " \t\r\n") {
					return fmt.Errorf("--http-host must be a hostname with an optional port")
				}
				if sni == "" {
					sni = hostURL.Hostname()
				}
			}
		}
		sweep = sweep || len(candidates) > 0
		if sweep && (filename != "" || strategy != "") {
			return fmt.Errorf("use --candidate for sweep strategies, not --options or --strategy")
		}
		if !sweep && cmd.Flags().Changed("attempts") {
			return fmt.Errorf("--attempts requires --sweep or --candidate")
		}
		if filename != "" && strategy != "" {
			return fmt.Errorf("use either --options or --strategy")
		}
		var o option.DesyncOptions
		var err error
		if filename != "" {
			f, e := os.Open(filename)
			if e != nil {
				return e
			}
			data, e := io.ReadAll(io.LimitReader(f, 131073))
			f.Close()
			if e != nil {
				return e
			}
			if len(data) > 131072 {
				return fmt.Errorf("options exceeds 128 KiB")
			}
			o, err = decodeDesyncInput(string(data))
		} else {
			o, err = decodeDesyncInput(strategy)
		}
		if err != nil {
			return err
		}
		if cmd.Flags().Changed("interface") {
			o.BindInterface = iface
		}
		if cmd.Flags().Changed("routing-mark") {
			o.RoutingMark = option.FwMark(mark)
		}
		if _, err = desyncProbeDNSWithBootstrap(dnsServers, dnsBootstrap, o); err != nil {
			return err
		}
		var sweepOptions []option.DesyncOptions
		if sweep {
			if attempts < 1 || attempts > 5 {
				return fmt.Errorf("sweep attempts must be 1..5 per candidate")
			}
			sweepOptions, err = desyncSweepOptions(candidates, protocol, target, o.DialerOptions)
		} else {
			o, err = option.NormalizeDesyncOptions(o)
			if err == nil {
				err = engine.Validate(o)
			}
		}
		if err != nil {
			return err
		}
		signalCtx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		signalCtx = context.WithValue(signalCtx, desyncProbeVerificationKey{}, verifyBytes)
		signalCtx = context.WithValue(signalCtx, desyncProbeDNSBootstrapKey{}, dnsBootstrap)
		var result any
		var success bool
		if sweep {
			report := runDesyncSweep(signalCtx, sweepOptions, target, protocol, sni, httpHost, maxBytes, dnsServers, timeout, attempts, cmd.ErrOrStderr())
			result, success = report, report.Success
		} else {
			ctx, cancel := context.WithTimeout(signalCtx, timeout)
			defer cancel()
			report := runDesyncProbe(ctx, o, target, protocol, sni, httpHost, maxBytes, dnsServers)
			result, success = report, report.Success
		}
		if output != "" {
			data, e := json.Marshal(result)
			if e != nil {
				return e
			}
			if e = os.WriteFile(output, append(data, '\n'), 0600); e != nil {
				return e
			}
		}
		if err = writeDesyncJSON(cmd, result); err != nil {
			return err
		}
		if !success {
			return errDesyncProbeFailed
		}
		return nil
	}}
	f := cmd.Flags()
	f.StringVar(&filename, "options", "", "strategy JSON file")
	f.StringVar(&strategy, "strategy", "", "key=value strategy (auto preserves Adaptive)")
	f.BoolVar(&sweep, "sweep", false, "compare candidates with a direct baseline on one resolved IP")
	f.StringArrayVar(&candidates, "candidate", nil, "sweep key=value strategy (repeatable, up to 32; implies --sweep)")
	f.IntVar(&attempts, "attempts", 3, "sweep trials per candidate and baseline (1..5)")
	f.StringVar(&target, "target", "", "host:port, or HTTP(S) URL")
	f.StringVar(&protocol, "protocol", "tls", "tls, http, or quic (HTTP inferred for URLs)")
	f.Uint32Var(&mark, "routing-mark", 0, "bypass routing mark")
	f.DurationVar(&timeout, "timeout", 10*time.Second, "deadline per trial, including Adaptive retries (1s..15s)")
	f.Int64Var(&maxBytes, "max-bytes", 65536, "maximum response body bytes per trial")
	f.Int64Var(&verifyBytes, "verify-bytes", 0, "require this many HTTP response body bytes (0: connectivity only)")
	f.BoolVar(&stream192k, "stream-192k", false, "verify at least 192 KiB of HTTP response body")
	f.StringVar(&output, "output", "", "write result JSON to file")
	f.StringVar(&sni, "sni", "", "override TLS server name and HTTP Host (unless --http-host is set)")
	f.StringVar(&httpHost, "http-host", "", "override HTTP Host; also supplies TLS server name unless --sni is set")
	f.StringVar(&iface, "interface", "", "bind probe and DNS sockets to interface")
	f.StringArrayVar(&dnsServers, "dns-server", nil, "direct DNS URI (repeatable; default udp://1.1.1.1)")
	f.StringArrayVar(&dnsBootstrap, "dns-bootstrap", nil, "numeric DNS URI used only to resolve named DNS endpoints")
	_ = cmd.MarkFlagRequired("target")
	return cmd
}

func desyncProbeAddress(target, protocol string) (address, host string, err error) {
	address = target
	if protocol == "http" {
		u, e := url.Parse(target)
		if e != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return "", "", fmt.Errorf("http target must be an http(s) URL without credentials")
		}
		address = u.Host
		if u.Port() == "" {
			port := "80"
			if u.Scheme == "https" {
				port = "443"
			}
			address = net.JoinHostPort(u.Hostname(), port)
		}
	}
	host, port, err := net.SplitHostPort(address)
	portNumber, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || host == "" || portErr != nil || portNumber == 0 {
		return "", "", fmt.Errorf("target must contain a host and a numeric port (1..65535)")
	}
	return address, host, nil
}

func newDesyncProbeBox(ctx context.Context, o option.DesyncOptions, dnsServers []string) (*box.Box, context.Context, error) {
	bootstrap, _ := ctx.Value(desyncProbeDNSBootstrapKey{}).([]string)
	dnsOptions, err := desyncProbeDNSWithBootstrap(dnsServers, bootstrap, o)
	if err != nil {
		return nil, nil, err
	}
	config := option.Options{Log: &option.LogOptions{Disabled: true}, DNS: dnsOptions, Route: &option.RouteOptions{DefaultDomainResolver: &option.DomainResolveOptions{Server: "probe-dns"}}}
	o.DomainResolver = &option.DomainResolveOptions{Server: "probe-dns"}
	config.Outbounds = []option.Outbound{{Type: C.TypeDesync, Tag: "desync-probe", Options: &o}}
	// Each trial has its own services and learning, including when several
	// instances run sequentially under the same CLI context.
	boxCtx := service.ExtendContext(globalCtx)
	instance, err := box.New(box.Options{Options: config, Context: boxCtx})
	if err != nil {
		return nil, nil, err
	}
	if err = instance.Start(); err != nil {
		instance.Close()
		return nil, nil, err
	}
	return instance, boxCtx, nil
}

func runDesyncProbe(ctx context.Context, o option.DesyncOptions, target, protocol, sni, httpHost string, maxBytes int64, dnsServers []string) desyncProbeResult {
	return runDesyncProbeAt(ctx, o, target, protocol, sni, httpHost, maxBytes, dnsServers, "")
}

func runDesyncProbeAt(ctx context.Context, o option.DesyncOptions, target, protocol, sni, httpHost string, maxBytes int64, dnsServers []string, address string) desyncProbeResult {
	minimum, _ := ctx.Value(desyncProbeVerificationKey{}).(int64)
	if minimum > 0 && protocol == "tls" {
		targetAddress, _, err := desyncProbeAddress(target, protocol)
		if err != nil {
			return desyncProbeResult{Target: target, Protocol: protocol, Error: err.Error()}
		}
		if httpHost == "" && sni != "" {
			_, port, _ := net.SplitHostPort(targetAddress)
			httpHost = net.JoinHostPort(sni, port)
		}
		result := runDesyncProbeAt(ctx, o, "https://"+targetAddress+"/", "http", sni, httpHost, maxBytes, dnsServers, address)
		result.Target, result.Protocol = target, protocol
		return result
	}
	result := desyncProbeResult{Options: o, Target: target, Protocol: protocol}
	start := time.Now()
	result.Verification = "connectivity"
	if minimum > 0 {
		result.Verification = "transfer"
	}
	stage := "setup"
	var routeHops atomic.Int64
	var fakeSends atomic.Uint64
	ctx = engine.WithFakeSendObserver(ctx, func() { fakeSends.Add(1) })
	var attemptsMu sync.Mutex
	var attempts []desyncProbeAttempt
	ctx = desync.WithAttemptObserver(ctx, func(id string, effective option.DesyncOptions) {
		// Restore user dialer fields instead of exporting the isolated Box's
		// private probe-dns resolver in a reusable outbound.
		effective.DialerOptions = o.DialerOptions
		attemptsMu.Lock()
		attempts = append(attempts, desyncProbeAttempt{Strategy: id, Options: effective})
		attemptsMu.Unlock()
	})
	finish := func(err error) desyncProbeResult {
		result.FakeSends = fakeSends.Load()
		result.EstimatedRouteHops = int(routeHops.Load())
		result.DurationMS = float64(time.Since(start).Microseconds()) / 1000
		result.Success = err == nil
		attemptsMu.Lock()
		result.Attempts = append([]desyncProbeAttempt(nil), attempts...)
		attemptsMu.Unlock()
		if err != nil {
			result.Error = err.Error()
			result.ErrorKind = desyncProbeErrorKind(err, stage)
			result.Stage = stage
		} else {
			selected := o
			if len(result.Attempts) > 0 {
				last := result.Attempts[len(result.Attempts)-1]
				selected = last.Options
				result.SelectedStrategy = last.Strategy
			}
			result.Outbound = desyncProbeOutbound(selected)
		}
		return result
	}
	hostport, host, err := desyncProbeAddress(target, protocol)
	if err != nil {
		return finish(err)
	}
	if address != "" {
		hostport = address
	}
	if sni == "" {
		sni = host
	}
	result.ServerName = sni
	instance, boxCtx, err := newDesyncProbeBox(ctx, o, dnsServers)
	if err != nil {
		return finish(err)
	}
	defer instance.Close()
	if address == "" && net.ParseIP(host) == nil {
		stage = "dns"
		addresses, lookupErr := service.FromContext[adapter.DNSRouter](boxCtx).Lookup(ctx, host, adapter.DNSQueryOptions{})
		if lookupErr != nil {
			return finish(lookupErr)
		}
		if len(addresses) == 0 {
			return finish(fmt.Errorf("no addresses for %s", host))
		}
	}
	out, _ := instance.Outbound().Outbound("desync-probe")
	stage = "connect"
	switch protocol {
	case "tls":
		conn, e := out.DialContext(ctx, "tcp", M.ParseSocksaddr(hostport))
		if e != nil {
			return finish(e)
		}
		defer conn.Close()
		if deadline, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(deadline)
		}
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer stop()
		stage = "tls"
		tc := tls.Client(conn, &tls.Config{ServerName: sni, RootCAs: adapter.RootPoolFromContext(globalCtx), MinVersion: tls.VersionTLS12})
		if e = tc.HandshakeContext(ctx); e != nil {
			return finish(e)
		}
		result.LatencyMS = float64(time.Since(start).Microseconds()) / 1000
		result.TLSVersion = tc.ConnectionState().Version
		if route, ok := conn.(interface{ ObservedRouteHops() (int, bool) }); ok {
			hops, _ := route.ObservedRouteHops()
			routeHops.Store(int64(hops))
		}
	case "http":
		transport := &http.Transport{DialContext: func(ctx context.Context, network, destination string) (net.Conn, error) {
			if address != "" {
				destination = address
			}
			conn, err := out.DialContext(ctx, network, M.ParseSocksaddr(destination))
			if err == nil {
				if route, ok := conn.(interface{ ObservedRouteHops() (int, bool) }); ok {
					hops, _ := route.ObservedRouteHops()
					routeHops.Store(int64(hops))
				}
			}
			return conn, err
		}, TLSClientConfig: &tls.Config{ServerName: sni, RootCAs: adapter.RootPoolFromContext(globalCtx), MinVersion: tls.VersionTLS12}, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32768}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		request, e := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if e != nil {
			return finish(e)
		}
		request.Header.Set("Accept-Encoding", "identity")
		if httpHost != "" {
			request.Host = httpHost
		}
		result.HTTPHost = request.Host
		stage = "http"
		response, e := client.Do(request)
		if e != nil {
			return finish(e)
		}
		defer response.Body.Close()
		result.Status = response.StatusCode
		result.LatencyMS = float64(time.Since(start).Microseconds()) / 1000
		if response.StatusCode >= 300 && response.StatusCode < 400 {
			stage = "redirect"
			if location, locationErr := response.Location(); locationErr == nil {
				result.RedirectURL = location.String()
			}
			return finish(fmt.Errorf("HTTP redirect %d; probe the final URL explicitly: %s", response.StatusCode, result.RedirectURL))
		}
		if response.StatusCode < 200 || response.StatusCode >= 400 {
			stage = "http_status"
			return finish(fmt.Errorf("HTTP status %d", response.StatusCode))
		}
		bodyStart := time.Now()
		stage = "body"
		result.Bytes, e = io.Copy(io.Discard, io.LimitReader(response.Body, maxBytes))
		if e == nil && minimum > 0 && result.Bytes < minimum {
			e = fmt.Errorf("response ended at %d bytes; verification requires %d", result.Bytes, minimum)
		}
		result.Verified = e == nil && minimum > 0 && result.Bytes >= minimum
		if e != nil {
			return finish(e)
		}
		elapsed := time.Since(bodyStart).Seconds()
		if result.Bytes > 0 && elapsed > 0 {
			result.ThroughputBPS = float64(result.Bytes) / elapsed
		}
	case "quic":
		stage = "quic"
		if err = probeDesyncQUIC(ctx, out, hostport, sni, &result); err != nil {
			return finish(err)
		}
	default:
		return finish(fmt.Errorf("unknown probe protocol"))
	}
	return finish(nil)
}

func desyncProbeOutbound(o option.DesyncOptions) json.RawMessage {
	data, _ := json.Marshal(o)
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(data, &fields)
	for _, key := range []string{"preset", "strategy", "adaptive", "auto_tune"} {
		delete(fields, key)
	}
	fields["type"] = json.RawMessage(`"desync"`)
	fields["tag"] = json.RawMessage(`"dpi"`)
	fields["auto_tune"] = json.RawMessage(`false`)
	data, _ = json.Marshal(fields)
	return data
}

func desyncProbeErrorKind(err error, stage string) string {
	var certificate *tls.CertificateVerificationError
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var dns *net.DNSError
	var network net.Error
	switch {
	case errors.As(err, &certificate), errors.As(err, &authority), errors.As(err, &hostname), errors.As(err, &invalid):
		return "certificate"
	case errors.As(err, &dns):
		return "dns"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &network) && network.Timeout():
		return "timeout"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection_reset"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection_refused"
	case stage == "http_status":
		return "http_status"
	case stage == "redirect":
		return "redirect"
	case stage == "dns":
		return "dns"
	case stage == "setup":
		return "setup"
	case stage == "body":
		return "response_body"
	default:
		return "transport"
	}
}
