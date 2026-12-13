package desync

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	engine "github.com/sagernet/sing-box/common/desync"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

const Capability = "forkop-desync-v2"

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.DesyncOptions](registry, C.TypeDesync, NewOutbound)
}

type Outbound struct {
	networkManager adapter.NetworkManager
	outbound.Adapter
	ctx         context.Context
	options     option.DesyncOptions
	dialer      N.Dialer
	adaptive    *Adaptive
	udpAdaptive *Adaptive
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.DesyncOptions) (adapter.Outbound, error) {
	options, err := option.NormalizeDesyncOptions(options)
	if err != nil {
		return nil, err
	}
	if err = engine.Validate(options); err != nil {
		return nil, err
	}
	if options.Fallback != "" && options.Fallback == tag {
		return nil, fmt.Errorf("desync: fallback cannot reference itself")
	}
	socketControl, err := engine.SocketControl(options)
	if err != nil {
		return nil, err
	}
	options.SocketControl = socketControl
	options.SocketControlOwnsBind = options.Socket != nil && options.Socket.SYNData != ""
	options.UDPFragmentDefault = true
	d, err := dialer.NewWithOptions(dialer.Options{Context: ctx, Options: options.DialerOptions, RemoteIsDomain: true, DirectOutbound: true})
	if err != nil {
		return nil, err
	}
	h := &Outbound{networkManager: service.FromContext[adapter.NetworkManager](ctx), Adapter: outbound.NewAdapterWithDialerOptions(C.TypeDesync, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions), ctx: ctx, options: options, dialer: d}
	if options.AutoTune != nil && *options.AutoTune {
		h.adaptive = NewAdaptive(tag, options)
		h.adaptive.relearnContext, h.adaptive.relearnDone = context.WithCancel(ctx)
		h.adaptive.onFailure = func(keys []string) { _ = h.scheduleRelearn(keys, false) }
		if options.Adaptive.UDP == nil || *options.Adaptive.UDP {
			h.udpAdaptive = newUDPAdaptive(tag, options)
		}
	}
	return h, nil
}

func (h *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateStart && h.options.Fallback != "" {
		if _, err := h.fallbackOutbound(); err != nil {
			return err
		}
	}
	if h.udpAdaptive != nil && stage == adapter.StartStateStart {
		if store, ok := service.FromContext[adapter.CacheFile](h.ctx).(Store); ok {
			h.udpAdaptive.store = store
		}
		if err := h.udpAdaptive.Load(); err != nil {
			return err
		}
		scope.Add(h.udpAdaptive.Close)
	}
	if h.adaptive != nil && stage == adapter.StartStateStart {
		if store, ok := service.FromContext[adapter.CacheFile](h.ctx).(Store); ok {
			h.adaptive.store = store
		}
		if err := h.adaptive.Load(); err != nil {
			return err
		}
		scope.Add(h.adaptive.Close)
	}
	return nil
}
func (h *Outbound) InterfaceUpdated(ctx context.Context) {
	if h.adaptive != nil {
		h.adaptive.interfaceUpdated()
		if h.udpAdaptive != nil {
			h.udpAdaptive.interfaceUpdated()
		}
	}
}
func learningIdentity(destination M.Socksaddr, metadata *adapter.InboundContext) M.Socksaddr {
	identity := destination
	if destination.IsIP() && metadata.Destination.Port == destination.Port {
		if metadata.Destination.IsDomain() && slices.Contains(metadata.DestinationAddresses, destination.Addr) {
			identity = metadata.Destination
		} else if metadata.Destination.Addr == destination.Addr && M.IsDomainName(metadata.Domain) {
			identity = M.Socksaddr{Fqdn: metadata.Domain, Port: destination.Port}
		}
	}
	if identity.IsDomain() {
		identity.Fqdn = strings.TrimSuffix(strings.ToLower(identity.Fqdn), ".")
	}
	return identity
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	network = N.NetworkName(network)
	if network != N.NetworkTCP && network != N.NetworkUDP {
		return nil, fmt.Errorf("desync: unsupported network %q", network)
	}
	ctx, metadata := adapter.ExtendContext(ctx)
	identity := learningIdentity(destination, metadata)
	remainingAddresses := hasRemainingResolvedAddresses(destination, metadata)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	generation := h.networkPartition()
	adaptive := h.fallbackAdaptive(network)
	if adaptive != nil && adaptive.usesFallback(identity, generation) {
		fallback, err := h.fallbackOutbound()
		if err != nil {
			return nil, err
		}
		return fallback.DialContext(ctx, network, destination)
	}
	conn, err, probe := h.dialContext(ctx, network, destination, identity)
	if adaptive == nil || remainingAddresses || !fallbackDialError(ctx, err) {
		return conn, err
	}
	adaptive.markFallbackKeyForProbe(destinationKeys(identity, generation)[0], probe)
	fallback, fallbackErr := h.fallbackOutbound()
	if fallbackErr == nil {
		conn, fallbackErr = fallback.DialContext(ctx, network, destination)
	}
	if fallbackErr != nil {
		return nil, fmt.Errorf("desync: %w", errors.Join(err, fallbackErr))
	}
	return conn, nil
}

func (h *Outbound) dialContext(ctx context.Context, network string, destination, identity M.Socksaddr) (net.Conn, error, bool) {
	if network == N.NetworkUDP {
		if h.udpAdaptive == nil {
			reportAttempt(ctx, h.options)
		}
		c, err := h.dialer.DialContext(ctx, network, destination)
		if err != nil {
			return nil, err, true
		}
		wrapped, err := engine.NewUDPConnWithCallbacks(ctx, c, h.options, h.udpCallbacks(ctx, udpAddress(c.RemoteAddr()), identity))
		if err != nil {
			c.Close()
		}
		return wrapped, err, true
	}
	if h.adaptive != nil {
		return h.adaptive.dialContext(ctx, destination, identity, h.networkPartition(), h.dialTCP)
	}
	conn, err := h.dialTCP(ctx, ctx, destination, h.options)
	return conn, err, true
}
func (h *Outbound) dialTCP(ctx context.Context, lifetime context.Context, destination M.Socksaddr, opts option.DesyncOptions) (net.Conn, error) {
	reportAttempt(lifetime, opts)
	tcpDialer := h.dialer
	if h.adaptive != nil {
		// Candidate stages may need a pre-SYN observer even when the base
		// strategy did not. Build controls from the selected effective options.
		socketControl, err := engine.SocketControl(opts)
		if err != nil {
			return nil, err
		}
		dialOptions := opts.DialerOptions
		dialOptions.SocketControl = socketControl
		dialOptions.SocketControlOwnsBind = opts.Socket != nil && opts.Socket.SYNData != ""
		tcpDialer, err = dialer.NewWithOptions(dialer.Options{Context: h.ctx, Options: dialOptions, RemoteIsDomain: true, DirectOutbound: true})
		if err != nil {
			return nil, err
		}
	}
	c, err := tcpDialer.DialContext(ctx, N.NetworkTCP, destination)
	if err != nil {
		return nil, err
	}
	wrapped, err := engine.NewConn(lifetime, c, opts)
	if err != nil {
		c.Close()
	}
	return wrapped, err
}
func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, metadata := adapter.ExtendContext(ctx)
	identity := learningIdentity(destination, metadata)
	remainingAddresses := hasRemainingResolvedAddresses(destination, metadata)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	generation := h.networkPartition()
	adaptive := h.fallbackAdaptive(N.NetworkUDP)
	if adaptive != nil && adaptive.usesFallback(identity, generation) {
		fallback, err := h.fallbackOutbound()
		if err != nil {
			return nil, err
		}
		return fallback.ListenPacket(ctx, destination)
	}
	conn, err := h.listenPacket(ctx, destination, identity)
	if adaptive == nil || remainingAddresses || !fallbackDialError(ctx, err) {
		return conn, err
	}
	adaptive.markFallback(identity, generation)
	fallback, fallbackErr := h.fallbackOutbound()
	if fallbackErr == nil {
		conn, fallbackErr = fallback.ListenPacket(ctx, destination)
	}
	if fallbackErr != nil {
		return nil, fmt.Errorf("desync: %w", errors.Join(err, fallbackErr))
	}
	return conn, nil
}

func (h *Outbound) listenPacket(ctx context.Context, destination, identity M.Socksaddr) (net.PacketConn, error) {
	if destination.IsDomain() {
		resolver, ok := h.dialer.(dialer.ResolveDialer)
		if !ok {
			return nil, fmt.Errorf("desync: domain UDP requires the configured resolver")
		}
		router := service.FromContext[adapter.DNSRouter](h.ctx)
		addresses, err := router.Lookup(ctx, destination.Fqdn, resolver.QueryOptions())
		if err != nil {
			return nil, err
		}
		if len(addresses) == 0 {
			return nil, fmt.Errorf("desync: no addresses for %s", destination.Fqdn)
		}
		// Keep the resolver's logical NAT outside the engine: raw fake injection
		// and ordinary sends must see exactly the same numeric destination.
		conn, address, err := N.ListenSerial(ctx, h.dialer, destination, addresses)
		if err != nil {
			return nil, err
		}
		actual := M.SocksaddrFrom(address, destination.Port)
		wrapped, err := engine.NewPacketConnWithCallbacks(ctx, conn, h.options, h.udpCallbacks(ctx, actual, identity))
		if err != nil {
			conn.Close()
			return nil, err
		}
		return newDomainPacketConn(wrapped, actual, destination), nil
	}
	conn, err := h.dialer.ListenPacket(ctx, destination)
	if err != nil {
		return nil, err
	}
	wrapped, err := engine.NewPacketConnWithCallbacks(ctx, conn, h.options, h.udpCallbacks(ctx, destination, identity))
	if err != nil {
		conn.Close()
	}
	return wrapped, err
}
func (h *Outbound) DesyncStats() Snapshot {
	if h.adaptive == nil {
		return Snapshot{Version: 1, Current: strategyID(h.options), Reason: "manual strategy"}
	}
	snapshot := h.adaptive.Stats()
	if h.udpAdaptive != nil {
		udp := h.udpAdaptive.Stats()
		snapshot.UDP = &udp
	}
	return snapshot
}
func (h *Outbound) ClearDesync() error {
	if h.adaptive == nil {
		return nil
	}
	if h.udpAdaptive != nil {
		if err := h.udpAdaptive.Clear(); err != nil {
			return err
		}
	}
	return h.adaptive.Clear()
}

// The existing network environment hash includes gateway identity and Wi-Fi SSID.
// Interface prefixes provide a stable fallback on platforms without a monitor.
func (h *Outbound) networkPartition() uint64 {
	fingerprint := h.networkFingerprint()
	if h.adaptive == nil {
		return fingerprint
	}
	h.adaptive.mu.Lock()
	generation := h.adaptive.routeGeneration
	h.adaptive.mu.Unlock()
	if generation == 0 {
		return fingerprint
	}
	var key [16]byte
	binary.BigEndian.PutUint64(key[:8], fingerprint)
	binary.BigEndian.PutUint64(key[8:], generation)
	sum := sha256.Sum256(key[:])
	return binary.BigEndian.Uint64(sum[:8])
}

func (h *Outbound) networkFingerprint() uint64 {
	if h.networkManager == nil {
		return 0
	}
	if env := h.networkManager.NetworkEnvironment(); env != 0 {
		return env
	}
	var networks []string
	for _, iface := range h.networkManager.NetworkInterfaces() {
		networks = append(networks, iface.Name)
		for _, addr := range iface.Addresses {
			networks = append(networks, addr.Masked().String())
		}
		for _, gateway := range iface.Gateways {
			networks = append(networks, gateway.String())
		}
	}
	sort.Strings(networks)
	data, _ := json.Marshal(networks)
	sum := sha256.Sum256(data)
	return binary.BigEndian.Uint64(sum[:8])
}
