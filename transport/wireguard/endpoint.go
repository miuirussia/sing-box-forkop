package wireguard

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/service/powerreport"
	"github.com/sagernet/sing-box/transport/phobos"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/device"

	"go4.org/netipx"
)

type Endpoint struct {
	options       EndpointOptions
	peers         []peerConfig
	ipcConf       string
	allowedSet    *netipx.IPSet
	deviceOptions DeviceOptions
	tunDevice     Device
	returnDevice  *returnDeviceWrapper
	kernelDevice  kernelDevice
	kernelActive  atomic.Bool
	device        *device.Device
	allowedIPs    *device.AllowedIPs
	egressPool    *tun.UDPEgressPool
	pause         pause.Manager
	pauseCallback *list.Element[pause.Callback]
	stateAccess   sync.Mutex
	bind          conn.Bind
	peerOverride  atomic.Pointer[M.Socksaddr]
}

// defaultMTU leaves room for the S4 padding AmneziaWG adds to every data packet, so that a full one
// leaves no larger than plain WireGuard's; IPv6 inside the tunnel needs at least 1280.
func defaultMTU(amnezia *AmneziaOptions) uint32 {
	const plain = 1408
	if amnezia == nil || amnezia.S4 <= 0 {
		return plain
	}
	return uint32(max(plain-amnezia.S4, 1280))
}

func NewEndpoint(options EndpointOptions) (*Endpoint, error) {
	if options.PrivateKey == "" {
		return nil, E.New("missing private key")
	}
	privateKeyBytes, err := base64.StdEncoding.DecodeString(options.PrivateKey)
	if err != nil {
		return nil, E.Cause(err, "decode private key")
	}
	privateKey := hex.EncodeToString(privateKeyBytes)
	// The device takes the header protection key as a fixed 32-byte value and refuses anything else
	// only after the configuration was accepted, so a wrong key is refused here.
	if options.Amnezia != nil && options.Amnezia.HeaderProtectionKey != "" {
		headerProtectionKeyBytes, err := base64.StdEncoding.DecodeString(options.Amnezia.HeaderProtectionKey)
		if err != nil {
			return nil, E.Cause(err, "decode header protection key")
		}
		if len(headerProtectionKeyBytes) != device.HeaderCipherKeySize {
			return nil, E.New("bad header protection key length: ", len(headerProtectionKeyBytes))
		}
	}
	ipcConf := "private_key=" + privateKey
	if options.ListenPort != 0 {
		ipcConf += "\nlisten_port=" + F.ToString(options.ListenPort)
	}
	var peers []peerConfig
	for peerIndex, rawPeer := range options.Peers {
		peer := peerConfig{
			allowedIPs: rawPeer.AllowedIPs,
			keepalive:  rawPeer.PersistentKeepaliveInterval,
		}
		if rawPeer.Endpoint.Addr.IsValid() {
			peer.endpoint = rawPeer.Endpoint.AddrPort()
		} else if rawPeer.Endpoint.IsDomain() {
			peer.destination = rawPeer.Endpoint
		}
		publicKeyBytes, err := base64.StdEncoding.DecodeString(rawPeer.PublicKey)
		if err != nil {
			return nil, E.Cause(err, "decode public key for peer ", peerIndex)
		}
		peer.publicKeyHex = hex.EncodeToString(publicKeyBytes)
		if rawPeer.PreSharedKey != "" {
			preSharedKeyBytes, err := base64.StdEncoding.DecodeString(rawPeer.PreSharedKey)
			if err != nil {
				return nil, E.Cause(err, "decode pre shared key for peer ", peerIndex)
			}
			peer.preSharedKeyHex = hex.EncodeToString(preSharedKeyBytes)
		}
		if rawPeer.RelayKey != "" {
			relayKeyBytes, err := base64.StdEncoding.DecodeString(rawPeer.RelayKey)
			if err != nil {
				return nil, E.Cause(err, "decode relay key for peer ", peerIndex)
			}
			if len(relayKeyBytes) != device.HeaderCipherKeySize {
				return nil, E.New("bad relay key length for peer ", peerIndex, ": ", len(relayKeyBytes))
			}
			peer.relayKeyHex = hex.EncodeToString(relayKeyBytes)
		}
		if rawPeer.RelayPath != "" {
			relayPath, err := hex.DecodeString(rawPeer.RelayPath)
			if err != nil {
				return nil, E.Cause(err, "decode relay path for peer ", peerIndex)
			}
			if len(relayPath) > device.RelayPathMax {
				return nil, E.New("relay path is longer than ", device.RelayPathMax, " bytes for peer ", peerIndex)
			}
			peer.relayPath = hex.EncodeToString(relayPath)
		}
		if len(rawPeer.AllowedIPs) == 0 {
			return nil, E.New("missing allowed ips for peer ", peerIndex)
		}
		if len(rawPeer.Reserved) > 0 {
			if len(rawPeer.Reserved) != 3 {
				return nil, E.New("invalid reserved value for peer ", peerIndex, ", required 3 bytes, got ", len(rawPeer.Reserved))
			}
			copy(peer.reserved[:], rawPeer.Reserved[:])
		}
		peers = append(peers, peer)
	}
	var allowedPrefixBuilder netipx.IPSetBuilder
	for _, peer := range options.Peers {
		for _, prefix := range peer.AllowedIPs {
			allowedPrefixBuilder.AddPrefix(prefix)
		}
	}
	allowedIPSet, err := allowedPrefixBuilder.IPSet()
	if err != nil {
		return nil, err
	}
	allowedAddresses := allowedIPSet.Prefixes()
	if options.MTU == 0 {
		options.MTU = defaultMTU(options.Amnezia)
	}
	deviceOptions := DeviceOptions{
		Context:         options.Context,
		Logger:          options.Logger,
		System:          options.System,
		Handler:         options.Handler,
		UDPTimeout:      options.UDPTimeout,
		ICMPTimeout:     options.ICMPTimeout,
		UDPMapping:      options.UDPMapping,
		UDPFiltering:    options.UDPFiltering,
		UDPNATMax:       options.UDPNATMax,
		InterfaceFinder: options.InterfaceFinder,
		CreateDialer:    options.CreateDialer,
		Name:            options.Name,
		MTU:             options.MTU,
		Address:         options.Address,
		AllowedAddress:  allowedAddresses,
	}
	endpoint := &Endpoint{
		options:       options,
		peers:         peers,
		ipcConf:       ipcConf,
		allowedSet:    allowedIPSet,
		deviceOptions: deviceOptions,
	}
	if options.KernelKind == "" {
		err = endpoint.createUserspaceDevice()
		if err != nil {
			return nil, err
		}
	}
	return endpoint, nil
}

func (e *Endpoint) createUserspaceDevice() error {
	tunDevice, err := NewDevice(e.deviceOptions)
	if err != nil {
		return E.Cause(err, "create WireGuard device")
	}
	e.tunDevice = tunDevice
	e.returnDevice = &returnDeviceWrapper{Device: tunDevice}
	return nil
}

func (e *Endpoint) Start(postStart bool) error {
	hasDomainPeer := common.Any(e.peers, func(peer peerConfig) bool {
		return peer.destination.IsDomain()
	})
	if postStart != hasDomainPeer {
		return nil
	}
	var kernelFallbackErr error
	if e.options.KernelKind != "" {
		kernel, err := startKernelDevice(e)
		if err == nil {
			e.kernelDevice = kernel
			e.kernelActive.Store(true)
			e.registerPause()
			return nil
		}
		if !errors.Is(err, errKernelUnavailable) {
			return err
		}
		kernelFallbackErr = err
		if err := e.createUserspaceDevice(); err != nil {
			return err
		}
	}
	bind, connectDomain := e.createBind()
	err := e.tunDevice.Start()
	if err != nil {
		return err
	}
	logger := &device.Logger{
		Verbosef: func(format string, args ...any) {
			e.options.Logger.Debug(fmt.Sprintf(strings.ToLower(format), args...))
		},
		Errorf: func(format string, args ...any) {
			e.options.Logger.Error(fmt.Sprintf(strings.ToLower(format), args...))
		},
	}
	wgDevice := device.NewDevice(e.options.Context, e.returnDevice, bind, logger, e.options.Workers)
	domainPeers := make(map[device.NoisePublicKey]*peerConfig)
	for peerIndex, peer := range e.peers {
		if !peer.destination.IsDomain() || connectDomain {
			continue
		}
		var publicKey device.NoisePublicKey
		err = publicKey.FromHex(peer.publicKeyHex)
		if err != nil {
			wgDevice.Close()
			return E.Cause(err, "decode public key for peer ", peerIndex)
		}
		domainPeers[publicKey] = &e.peers[peerIndex]
	}
	if len(domainPeers) > 0 {
		wgDevice.SetEndpointResolverFunc(func(publicKey device.NoisePublicKey) ([]conn.Endpoint, error) {
			peer, found := domainPeers[publicKey]
			if !found {
				return nil, nil
			}
			target := peer.destination
			if override := e.peerOverride.Load(); override != nil && len(e.peers) == 1 {
				target = *override
			}
			if target.Addr.IsValid() {
				resolved, err := bind.ParseEndpoint(target.String())
				return []conn.Endpoint{resolved}, err
			}
			addresses, lookupErr := e.options.ResolvePeer(e.options.Context, target.Fqdn)
			if lookupErr != nil {
				return nil, lookupErr
			}
			endpoints := make([]conn.Endpoint, 0, len(addresses))
			for _, address := range addresses {
				destination := netip.AddrPortFrom(address, target.Port)
				if peer.reserved != ([3]uint8{}) {
					bind.SetReservedForEndpoint(destination, peer.reserved)
				}
				endpoint, parseErr := bind.ParseEndpoint(destination.String())
				if parseErr != nil {
					return nil, parseErr
				}
				endpoints = append(endpoints, endpoint)
			}
			return endpoints, nil
		})
	}
	var ipcConf strings.Builder
	ipcConf.WriteString(e.ipcConf)
	if e.options.Amnezia != nil {
		if e.options.Amnezia.JC > 0 {
			ipcConf.WriteString("\njc=" + strconv.Itoa(e.options.Amnezia.JC))
		}
		if e.options.Amnezia.JMin > 0 {
			ipcConf.WriteString("\njmin=" + strconv.Itoa(e.options.Amnezia.JMin))
		}
		if e.options.Amnezia.JMax > 0 {
			ipcConf.WriteString("\njmax=" + strconv.Itoa(e.options.Amnezia.JMax))
		}
		if e.options.Amnezia.S1 > 0 {
			ipcConf.WriteString("\ns1=" + strconv.Itoa(e.options.Amnezia.S1))
		}
		if e.options.Amnezia.S2 > 0 {
			ipcConf.WriteString("\ns2=" + strconv.Itoa(e.options.Amnezia.S2))
		}
		if e.options.Amnezia.S3 > 0 {
			ipcConf.WriteString("\ns3=" + strconv.Itoa(e.options.Amnezia.S3))
		}
		if e.options.Amnezia.S4 > 0 {
			ipcConf.WriteString("\ns4=" + strconv.Itoa(e.options.Amnezia.S4))
		}
		if e.options.Amnezia.H1 != nil {
			ipcConf.WriteString("\nh1=" + e.options.Amnezia.H1.String())
		}
		if e.options.Amnezia.H2 != nil {
			ipcConf.WriteString("\nh2=" + e.options.Amnezia.H2.String())
		}
		if e.options.Amnezia.H3 != nil {
			ipcConf.WriteString("\nh3=" + e.options.Amnezia.H3.String())
		}
		if e.options.Amnezia.H4 != nil {
			ipcConf.WriteString("\nh4=" + e.options.Amnezia.H4.String())
		}
		if e.options.Amnezia.I1 != "" {
			ipcConf.WriteString("\ni1=" + e.options.Amnezia.I1)
		}
		if e.options.Amnezia.I2 != "" {
			ipcConf.WriteString("\ni2=" + e.options.Amnezia.I2)
		}
		if e.options.Amnezia.I3 != "" {
			ipcConf.WriteString("\ni3=" + e.options.Amnezia.I3)
		}
		if e.options.Amnezia.I4 != "" {
			ipcConf.WriteString("\ni4=" + e.options.Amnezia.I4)
		}
		if e.options.Amnezia.I5 != "" {
			ipcConf.WriteString("\ni5=" + e.options.Amnezia.I5)
		}
		if e.options.Amnezia.HeaderProtectionKey != "" {
			headerProtectionKeyBytes, err := base64.StdEncoding.DecodeString(e.options.Amnezia.HeaderProtectionKey)
			if err != nil {
				wgDevice.Close()
				return E.Cause(err, "decode header protection key")
			}
			ipcConf.WriteString("\nheader_protection_key=" + hex.EncodeToString(headerProtectionKeyBytes))
		}
		if e.options.Amnezia.ContentPaddingAddition != nil {
			ipcConf.WriteString("\ncontent_padding_addition=" + e.options.Amnezia.ContentPaddingAddition.String())
		}
		if e.options.Amnezia.RekeyAfterTime != nil {
			ipcConf.WriteString("\nrekey_after_time=" + e.options.Amnezia.RekeyAfterTime.String())
		}
		if e.options.Amnezia.RekeyTimeout != nil {
			ipcConf.WriteString("\nrekey_timeout=" + e.options.Amnezia.RekeyTimeout.String())
		}
		if e.options.Amnezia.RejectAfterTime != nil {
			ipcConf.WriteString("\nreject_after_time=" + e.options.Amnezia.RejectAfterTime.String())
		}
		if e.options.Amnezia.KeepaliveTimeout != nil {
			ipcConf.WriteString("\nkeepalive_timeout=" + e.options.Amnezia.KeepaliveTimeout.String())
		}
		if e.options.Amnezia.MaxHandshakeAttempts != nil {
			ipcConf.WriteString("\nmax_handshake_attempts=" + e.options.Amnezia.MaxHandshakeAttempts.String())
		}
		if e.options.Amnezia.RandomTrailers {
			ipcConf.WriteString("\nrandom_trailers=true")
		}
		if e.options.Amnezia.DisableCookies {
			ipcConf.WriteString("\ndisable_cookies=true")
		}
	}
	for _, peer := range e.peers {
		ipcConf.WriteString(peer.GenerateIpcLines())
	}
	if connectDomain {
		ipcConf.WriteString("\nendpoint=" + e.peers[0].destination.String())
	}
	err = wgDevice.IpcSet(ipcConf.String())
	if err != nil {
		wgDevice.Close()
		return E.Cause(err, "setup wireguard")
	}
	e.refreshDevicePeers(wgDevice)
	e.device = wgDevice
	e.bind = bind
	e.allowedIPs = wgDevice.AllowedIPs()
	e.registerPause()
	if kernelFallbackErr != nil {
		mode := "userspace"
		if e.options.System {
			mode = "system TUN"
		}
		e.options.Logger.WarnContext(e.options.Context, "kernel mode requested, switched to ", mode, " (", kernelFallbackErr, ")")
	}
	return nil
}

func (e *Endpoint) createBind() (conn.Bind, bool) {
	var (
		bind          conn.Bind
		connectDomain bool
	)
	udpListener, isUDPListener := common.Cast[dialer.UDPListener](e.options.Dialer)
	if isUDPListener {
		listenerControl := udpListener.UDPListenerControl()
		egressEnabled := false
		if direct, ok := udpListener.(*dialer.DefaultDialer); ok {
			egressEnabled = direct.UDPEgressEnabled()
		}
		standardBind := conn.NewStdNetBind(listenerControl).(*conn.StdNetBind)
		if directDialer, ok := udpListener.(*dialer.DefaultDialer); ok {
			standardBind.SetListenUDP(func(config net.ListenConfig, network string, port int) (*net.UDPConn, error) {
				return directDialer.ListenUDPWithConfig(e.options.Context, config, network, port)
			})
		}
		if e.options.ListenPort == 0 && len(e.peers) == 1 && e.peers[0].endpoint.IsValid() {
			standardBind.SetSinglePeerMode()
		}
		if egressEnabled {
			egressPoolOptions := e.options.EgressPoolOptions
			egressPoolOptions.Control = listenerControl
			e.egressPool = tun.NewUDPEgressPool(egressPoolOptions)
			standardBind.SetEgressProvider(e.egressPool)
		}
		powerManager := service.FromContext[*powerreport.Manager](e.options.Context)
		if powerManager != nil {
			recorder := powerManager.Recorder()
			if recorder != nil {
				attribution := &powerreport.Attribution{Endpoint: e.options.Tag}
				counter := recorder.TrafficCounter(powerreport.TrafficEndpoint, e.options.Tag)
				standardBind.SetIOActivityFuncs(func(size int) {
					counter.CountIn(int64(size))
					recorder.Touch(powerreport.DirectionInbound, size, attribution)
				}, func(size int) {
					counter.CountOut(int64(size))
					recorder.Touch(powerreport.DirectionOutbound, size, attribution)
				})
			}
		}
		bind = standardBind
	} else {
		var (
			isConnect   bool
			connectAddr M.Socksaddr
			reserved    [3]uint8
		)
		// A lone peer is dialed through the detour by its address, or by its
		// name, which the detour resolves where it connects as it would for any
		// other connection. Racing the addresses of the name from here would send
		// them all through one proxied UDP session, which a proxy that cannot
		// reach one of them may end for all.
		if len(e.peers) == 1 {
			reserved = e.peers[0].reserved
			if e.peers[0].endpoint.IsValid() {
				isConnect = true
				connectAddr = M.SocksaddrFromNetIP(e.peers[0].endpoint)
			} else if e.peers[0].destination.IsDomain() {
				isConnect = true
				connectAddr = e.peers[0].destination
				connectDomain = true
			}
		}
		bind = NewClientBind(e.options.Context, e.options.Logger, e.options.Dialer, isConnect, connectAddr, reserved)
	}
	if isUDPListener || len(e.peers) > 1 {
		for _, peer := range e.peers {
			if peer.endpoint.IsValid() && peer.reserved != [3]uint8{} {
				bind.SetReservedForEndpoint(peer.endpoint, peer.reserved)
			}
		}
	}
	if e.options.Phobos != nil {
		bind = phobos.NewBind(bind, *e.options.Phobos)
	}
	return bind, connectDomain
}

func (e *Endpoint) registerPause() {
	e.pause = service.FromContext[pause.Manager](e.options.Context)
	if e.pause != nil {
		e.pauseCallback = e.pause.RegisterCallback(e.onPauseUpdated)
	}
}

func (e *Endpoint) checkDestination(destination M.Socksaddr) error {
	if !destination.Addr.IsValid() {
		return E.Cause(os.ErrInvalid, "invalid non-IP destination")
	}
	for _, prefix := range e.options.Address {
		if prefix.Addr().Is4() == destination.Addr.Is4() {
			return nil
		}
	}
	return E.Cause(C.ErrUnsupportedAddressFamily, "no local address for ", destination.Addr)
}

func (e *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if err := e.checkDestination(destination); err != nil {
		return nil, err
	}
	if e.UsesKernel() {
		return e.kernelDevice.DialContext(ctx, network, destination)
	}
	if e.tunDevice == nil {
		return nil, E.New("WireGuard device is not ready")
	}
	return e.tunDevice.DialContext(ctx, network, destination)
}

func (e *Endpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if err := e.checkDestination(destination); err != nil {
		return nil, err
	}
	if e.UsesKernel() {
		return e.kernelDevice.ListenPacket(ctx, destination)
	}
	if e.tunDevice == nil {
		return nil, E.New("WireGuard device is not ready")
	}
	return e.tunDevice.ListenPacket(ctx, destination)
}

func (e *Endpoint) Close() error {
	if e.pauseCallback != nil {
		e.pause.UnregisterCallback(e.pauseCallback)
		e.pauseCallback = nil
	}
	if !e.UsesKernel() {
		e.closeEgressPool()
	}
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	if e.UsesKernel() {
		return e.kernelDevice.Close()
	}
	if e.device != nil {
		e.device.Down()
		e.device.Close()
		e.device = nil
		return nil
	}
	if e.tunDevice != nil {
		return e.tunDevice.Close()
	}
	return nil
}

func (e *Endpoint) closeEgressPool() {
	if e.egressPool != nil {
		e.egressPool.Close()
		e.egressPool = nil
	}
}

func (e *Endpoint) UsesKernel() bool {
	return e.kernelActive.Load()
}

func (e *Endpoint) PreferredAddress(address netip.Addr) bool {
	if e.UsesKernel() {
		return e.allowedSet.Contains(address)
	}
	return e.Lookup(address) != nil
}

func (e *Endpoint) Lookup(address netip.Addr) *device.Peer {
	if e.allowedIPs == nil {
		return nil
	}
	return e.allowedIPs.LookupFromPacket(netip.Addr{}, address, nil)
}

func (e *Endpoint) BindUpdate() error {
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	if e.pause != nil && e.pause.IsNetworkPaused() {
		return nil
	}
	if e.UsesKernel() {
		return e.kernelDevice.BindUpdate()
	}
	if e.device == nil {
		return nil
	}
	return e.device.BindUpdate()
}

func (e *Endpoint) onPauseUpdated(event int) {
	switch event {
	case pause.EventNetworkPause, pause.EventNetworkWake:
		go e.updateNetworkPause(event == pause.EventNetworkPause)
	}
}

func (e *Endpoint) updateNetworkPause(paused bool) {
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	if paused != e.pause.IsNetworkPaused() {
		return
	}
	if e.UsesKernel() {
		err := e.kernelDevice.SetUp(!paused)
		if err != nil {
			e.options.Logger.Error(E.Cause(err, "update kernel WireGuard interface state"))
		}
		return
	}
	if e.device == nil {
		return
	}
	if paused {
		e.device.Down()
	} else {
		e.device.Up()
	}
}

type peerConfig struct {
	destination     M.Socksaddr
	endpoint        netip.AddrPort
	publicKeyHex    string
	preSharedKeyHex string
	relayKeyHex     string
	relayPath       string
	allowedIPs      []netip.Prefix
	keepalive       *option.Range[uint32]
	reserved        [3]uint8
}

func (c peerConfig) GenerateIpcLines() string {
	var ipcLines strings.Builder
	ipcLines.WriteString("\npublic_key=" + c.publicKeyHex)
	if c.endpoint.IsValid() {
		ipcLines.WriteString("\nendpoint=" + c.endpoint.String())
	}
	if c.preSharedKeyHex != "" {
		ipcLines.WriteString("\npreshared_key=" + c.preSharedKeyHex)
	}
	if c.relayKeyHex != "" {
		ipcLines.WriteString("\nrelay_key=" + c.relayKeyHex)
	}
	if c.relayPath != "" {
		ipcLines.WriteString("\nrelay_path=" + c.relayPath)
	}
	for _, allowedIP := range c.allowedIPs {
		ipcLines.WriteString("\nallowed_ip=" + allowedIP.String())
	}
	if c.keepalive != nil {
		ipcLines.WriteString("\npersistent_keepalive_interval=" + c.keepalive.String())
	}
	return ipcLines.String()
}

func (e *Endpoint) refreshDevicePeers(wgDevice *device.Device) {
	peers := make([]*device.Peer, 0, len(e.peers))
	for _, peer := range e.peers {
		var key device.NoisePublicKey
		if key.FromHex(peer.publicKeyHex) != nil {
			continue
		}
		if current := wgDevice.LookupPeer(key); current != nil {
			peers = append(peers, current)
		}
	}
	e.tunDevice.SetDevice(wgDevice, peers)
}
