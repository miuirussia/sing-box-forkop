package warp

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/ctxmutex"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/wireguard"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
)

var (
	ErrEndpointChanged = adapter.ErrWARPConflict
	ErrScanBusy        = adapter.ErrWARPBusy
)

func (w *Endpoint) WARPEndpoint() (adapter.WARPEndpointState, error) {
	if w.options.MASQUE != nil {
		return adapter.WARPEndpointState{}, errors.New("WireGuard endpoint control is unavailable for WARP MASQUE")
	}
	w.access.RLock()
	defer w.access.RUnlock()
	if w.closed {
		return adapter.WARPEndpointState{}, os.ErrClosed
	}
	if w.endpoint == nil {
		return adapter.WARPEndpointState{}, errors.New("WARP endpoint is not ready")
	}
	control := w.endpoint.(interface {
		WARPControl() *adapter.WARPEndpointControl
	}).WARPControl()
	control.StateAccess.RLock()
	defer control.StateAccess.RUnlock()
	return control.Current, nil
}

func (w *Endpoint) SetWARPEndpoint(ctx context.Context, next, expected adapter.WARPEndpointState) (adapter.WARPUpdateResult, error) {
	destination := M.ParseSocksaddrHostPort(next.Address, next.Port)
	if !destination.IsValid() || next.Port == 0 || destination.Addr.Zone() != "" || destination.Addr.IsUnspecified() || destination.Addr.IsMulticast() ||
		(destination.IsDomain() && !M.IsDomainName(destination.Fqdn)) || strings.ContainsAny(next.Address, "\x00\r\n/[] \t") {
		return adapter.WARPUpdateResult{}, adapter.ErrWARPInvalidRequest
	}
	op, done, err := w.operation(ctx)
	if err != nil {
		return adapter.WARPUpdateResult{}, err
	}
	defer done()
	ctx = op
	inner, err := w.initializedEndpoint(ctx)
	if err != nil {
		return adapter.WARPUpdateResult{}, err
	}
	control := inner.(interface {
		WARPControl() *adapter.WARPEndpointControl
	}).WARPControl()
	if err := ctxmutex.Lock(ctx, &control.Access); err != nil {
		return adapter.WARPUpdateResult{}, err
	}
	defer control.Access.Unlock()
	previous, err := w.WARPEndpoint()
	if err != nil {
		return adapter.WARPUpdateResult{}, err
	}
	if previous != expected {
		return adapter.WARPUpdateResult{}, ErrEndpointChanged
	}
	if previous.Address == next.Address && previous.Port == next.Port {
		return adapter.WARPUpdateResult{Previous: previous, Current: previous}, nil
	}
	if err := ctx.Err(); err != nil {
		return adapter.WARPUpdateResult{}, err
	}
	updater, ok := inner.(interface {
		SetPeerEndpoint(context.Context, M.Socksaddr) error
	})
	if !ok {
		return adapter.WARPUpdateResult{}, errors.New("WARP endpoint cannot update its peer")
	}
	if err = updater.SetPeerEndpoint(ctx, destination.Unwrap()); err != nil {
		return adapter.WARPUpdateResult{}, err
	}
	next.Address = destination.AddrString()
	next.Instance = previous.Instance
	next.Revision = previous.Revision + 1
	control.StateAccess.Lock()
	control.Current = next
	control.StateAccess.Unlock()
	return adapter.WARPUpdateResult{Previous: previous, Current: next}, nil
}

func (w *Endpoint) operation(ctx context.Context) (context.Context, func(), error) {
	if w.options.MASQUE != nil {
		return nil, nil, errors.New("WireGuard endpoint control is unavailable for WARP MASQUE")
	}
	w.access.Lock()
	defer w.access.Unlock()
	if w.closed || w.ctx.Err() != nil {
		return nil, nil, os.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	w.operations.Add(1)
	op, cancel := context.WithCancel(w.ctx)
	if deadline, ok := ctx.Deadline(); ok {
		cancel()
		op, cancel = context.WithDeadline(w.ctx, deadline)
	}
	stop := context.AfterFunc(ctx, cancel)
	return op, func() { stop(); cancel(); w.operations.Done() }, nil
}

func (w *Endpoint) CheckWARP(ctx context.Context) (adapter.WARPCheckResult, error) {
	op, done, err := w.operation(ctx)
	if err != nil {
		return adapter.WARPCheckResult{}, err
	}
	defer done()
	inner, err := w.initializedEndpoint(op)
	if err != nil {
		return adapter.WARPCheckResult{}, err
	}
	control := inner.(interface {
		WARPControl() *adapter.WARPEndpointControl
	}).WARPControl()
	if err := ctxmutex.Lock(op, &control.Access); err != nil {
		return adapter.WARPCheckResult{}, err
	}
	defer control.Access.Unlock()
	current, err := w.WARPEndpoint()
	if err != nil {
		return adapter.WARPCheckResult{}, err
	}
	result := checkWARP(op, inner)
	result.Current = &current
	return result, nil
}

// Cloudflare's literal address fixes the address family and avoids a DNS request
// outside the tunnel. TLS verification stays enabled, including for scanned peers.
func checkWARP(ctx context.Context, dialer N.Dialer) adapter.WARPCheckResult {
	started := time.Now()
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, M.ParseSocksaddr(address))
		},
		TLSClientConfig:   &tls.Config{RootCAs: adapter.RootPoolFromContext(ctx), Time: ntp.TimeFuncFromContext(ctx)},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://1.1.1.1/cdn-cgi/trace", nil)
	if err != nil {
		return adapter.WARPCheckResult{Error: "Cannot construct WARP check"}
	}
	response, err := client.Do(request)
	if err != nil {
		return adapter.WARPCheckResult{Error: warpCheckError(err)}
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return adapter.WARPCheckResult{Error: "Cloudflare trace returned an error"}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 4097))
	if err != nil {
		return adapter.WARPCheckResult{Error: warpCheckError(err)}
	}
	if len(body) > 4096 {
		return adapter.WARPCheckResult{Error: "Invalid Cloudflare trace response"}
	}
	return parseTrace(string(body), time.Since(started).Milliseconds())
}

// Fixed diagnostics preserve the cause without exposing peer-controlled text.
func warpCheckError(err error) string {
	var networkError net.Error
	if errors.As(err, &networkError) && networkError.Timeout() {
		return "WARP connectivity check timed out"
	}
	var certificateError *tls.CertificateVerificationError
	if errors.As(err, &certificateError) {
		return "WARP TLS certificate verification failed"
	}
	return "WARP connectivity check failed"
}

func parseTrace(body string, latency int64) adapter.WARPCheckResult {
	values := make(map[string]string)
	for line := range strings.SplitSeq(body, "\n") {
		key, value, found := strings.Cut(line, "=")
		if found {
			values[key] = strings.TrimSpace(value)
		}
	}
	address, err := netip.ParseAddr(values["ip"])
	if err != nil || !address.IsGlobalUnicast() || !locationCode(values["colo"], 3) || !locationCode(values["loc"], 2) ||
		(values["warp"] != "on" && values["warp"] != "plus") {
		return adapter.WARPCheckResult{Error: "Cloudflare trace did not confirm WARP"}
	}
	return adapter.WARPCheckResult{OK: true, IP: address.String(), Country: values["loc"], Colo: values["colo"], Latency: latency}
}

func locationCode(value string, length int) bool {
	if len(value) != length {
		return false
	}
	for _, c := range value {
		if c < 'A' || c > 'Z' {
			return false
		}
	}
	return true
}

func ValidateScanOptions(options adapter.WARPScanOptions) error {
	if options.Candidates < 1 || options.Candidates > 128 || options.MaxRTT < 0 || options.MaxRTT > 10000 ||
		len(options.Countries) > 64 || len(options.ExcludeColos) > 64 {
		return adapter.ErrWARPInvalidRequest
	}
	for _, code := range options.ExcludeColos {
		if !locationCode(code, 3) {
			return adapter.ErrWARPInvalidRequest
		}
	}
	for _, code := range options.Countries {
		if !locationCode(code, 2) {
			return adapter.ErrWARPInvalidRequest
		}
	}
	return nil
}

func scanCandidates(count int, current adapter.WARPEndpointState) []adapter.WARPEndpointState {
	prefixes := [...]string{"162.159.192.", "162.159.193.", "162.159.195.", "188.114.96.", "188.114.97.", "188.114.98.", "188.114.99."}
	ports := [...]uint16{2408, 500, 1701, 4500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942}
	seen := map[adapter.WARPEndpointState]bool{{Address: current.Address, Port: current.Port}: true}
	result := make([]adapter.WARPEndpointState, 0, count)
	for len(result) < count {
		candidate := adapter.WARPEndpointState{Address: prefixes[rand.IntN(len(prefixes))] + strconv.Itoa(rand.IntN(254)+1), Port: ports[rand.IntN(len(ports))]}
		if !seen[candidate] {
			seen[candidate] = true
			result = append(result, candidate)
		}
	}
	return result
}

func (w *Endpoint) ScanWARP(ctx context.Context, options adapter.WARPScanOptions) (adapter.WARPScanResult, error) {
	if err := ValidateScanOptions(options); err != nil {
		return adapter.WARPScanResult{}, err
	}
	if !w.scanAccess.TryLock() {
		return adapter.WARPScanResult{}, ErrScanBusy
	}
	defer w.scanAccess.Unlock()
	op, done, err := w.operation(ctx)
	if err != nil {
		return adapter.WARPScanResult{}, err
	}
	defer done()
	op, cancel := context.WithTimeout(op, 100*time.Second)
	defer cancel()
	current, err := w.WARPEndpoint()
	if err != nil {
		return adapter.WARPScanResult{}, err
	}
	if err := w.prepareScannerProfile(op); err != nil {
		return adapter.WARPScanResult{}, err
	}
	candidates := scanCandidates(options.Candidates, current)
	scanner, scope, err := w.newScanner(op, candidates[0], w.options.Amnezia)
	if err != nil {
		return adapter.WARPScanResult{}, err
	}
	defer scope.Close()
	updater := scanner.(interface {
		SetPeerEndpoint(context.Context, M.Socksaddr) error
	})
	for i, candidate := range candidates {
		if err := op.Err(); err != nil {
			return adapter.WARPScanResult{}, err
		}
		if i > 0 {
			if err = updater.SetPeerEndpoint(op, M.ParseSocksaddrHostPort(candidate.Address, candidate.Port)); err != nil {
				return adapter.WARPScanResult{}, errors.New("cannot change WARP scanner endpoint")
			}
		}
		attempt, cancelAttempt := context.WithTimeout(op, 8*time.Second)
		checked := checkWARP(attempt, scanner)
		cancelAttempt()
		if checked.OK && accepts(checked, options) {
			return adapter.WARPScanResult{WARPCheckResult: checked, Candidate: &candidate}, nil
		}
	}
	return adapter.WARPScanResult{WARPCheckResult: adapter.WARPCheckResult{Error: "No WARP endpoint matched the filters"}}, nil
}

func accepts(result adapter.WARPCheckResult, options adapter.WARPScanOptions) bool {
	if options.MaxRTT > 0 && result.Latency > int64(options.MaxRTT) {
		return false
	}
	for _, colo := range options.ExcludeColos {
		if result.Colo == colo {
			return false
		}
	}
	if len(options.Countries) == 0 {
		return true
	}
	for _, country := range options.Countries {
		if result.Country == country {
			return true
		}
	}
	return false
}

// Called with scanAccess held, so the two scanners share a separate account.
func (w *Endpoint) prepareScannerProfile(ctx context.Context) error {
	if w.scanConfig == nil {
		config, err := w.registerScannerProfile(ctx)
		if err != nil {
			return err
		}
		w.scanConfig = config
	}
	return nil
}

func (w *Endpoint) registerScannerProfile(ctx context.Context) (*Config, error) {
	// A separate account prevents the scan from moving the active peer's session.
	scanner := &Endpoint{
		ctx: ctx,
		options: option.WARPEndpointOptions{
			Profile: option.CloudflareProfile{Detour: w.options.Profile.Detour},
		},
	}
	config, err := scanner.createConfig()
	if err != nil {
		return nil, errors.New("cannot register the separate WARP scanner profile")
	}
	if err = validateConfig(config); err != nil {
		return nil, errors.New("invalid WARP scanner profile")
	}
	return config, nil
}

func (w *Endpoint) newScanner(
	ctx context.Context,
	candidate adapter.WARPEndpointState,
	amnezia *option.OneSidedAmnezia,
) (adapter.Endpoint, *adapter.Scope, error) {
	return w.newScannerWithProfile(ctx, candidate, amnezia, w.scanConfig, w.Tag()+"/scanner")
}

func (w *Endpoint) newScannerWithProfile(
	ctx context.Context,
	candidate adapter.WARPEndpointState,
	amnezia *option.OneSidedAmnezia,
	profile *Config,
	tag string,
) (adapter.Endpoint, *adapter.Scope, error) {
	peer := profile.Peers[0]
	wgOptions := option.WireGuardCommonOptions{
		PrivateKey: profile.PrivateKey, MTU: 1280, Workers: 1, DialerOptions: w.options.DialerOptions,
		Address: badoption.Listable[netip.Prefix]{
			netip.MustParsePrefix(strings.TrimSpace(profile.Interface.Addresses.V4) + "/32"),
			netip.MustParsePrefix(strings.TrimSpace(profile.Interface.Addresses.V6) + "/128"),
		},
		Peers: []option.WireGuardPeer{{
			Address: candidate.Address, Port: candidate.Port, PublicKey: strings.TrimSpace(peer.PublicKey),
			AllowedIPs: option.LegacyListable[netip.Prefix]{
				netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"),
			},
			PersistentKeepaliveInterval: w.options.PersistentKeepaliveInterval,
		}},
	}
	scanner, err := wireguard.NewWARPEndpoint(
		ctx, w.router, w.logger, tag, wgOptions, amnezia,
	)
	if err != nil {
		return nil, nil, errors.New("cannot create WARP scanner")
	}
	scope := adapter.NewScope(ctx, w.logger)
	for _, stage := range []adapter.StartStage{adapter.StartStateInitialize, adapter.StartStateStart, adapter.StartStatePostStart} {
		if err = scope.Start("WARP scanner", scanner, stage); err != nil {
			scope.Close()
			return nil, nil, errors.New("cannot start WARP scanner")
		}
	}
	return scanner, scope, nil
}
