package wireguard

import (
	"context"
	"errors"
	"net"

	"github.com/sagernet/sing-box/common/ctxmutex"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

// SetPeerEndpoint changes a single peer's network path without replacing its
// device, allowed IPs, or TUN interface. A fresh handshake establishes the path
// even when the new address belongs to a different Cloudflare node.
func (e *Endpoint) SetPeerEndpoint(ctx context.Context, destination M.Socksaddr) error {
	if !destination.IsValid() || destination.Port == 0 || destination.Addr.IsUnspecified() || destination.Addr.IsMulticast() {
		return E.New("invalid WireGuard peer endpoint")
	}
	if err := ctxmutex.Lock(ctx, &e.stateAccess); err != nil {
		return err
	}
	defer e.stateAccess.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(e.peers) != 1 {
		return E.New("endpoint update requires a single peer")
	}
	if e.UsesKernel() {
		updater, ok := e.kernelDevice.(interface {
			SetPeerEndpoint(context.Context, string, M.Socksaddr) error
		})
		if !ok {
			return E.New("kernel endpoint update is unavailable")
		}
		return updater.SetPeerEndpoint(ctx, e.peers[0].publicKeyHex, destination)
	}
	if e.device == nil {
		return net.ErrClosed
	}
	original := destination
	clientBind, isClientBind := common.Cast[*ClientBind](e.bind)
	if !isClientBind && destination.IsDomain() {
		addresses, err := e.options.ResolvePeer(ctx, destination.Fqdn)
		if err != nil {
			return err
		}
		if len(addresses) == 0 {
			return E.New("WARP peer hostname has no addresses")
		}
		destination = M.Socksaddr{Addr: addresses[0], Port: destination.Port}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	previous := e.peerOverride.Load()
	if isClientBind {
		if err := clientBind.SetConnectAddress(ctx, destination); err != nil {
			return err
		}
	}
	if e.peers[0].reserved != [3]uint8{} {
		e.bind.SetReservedForEndpoint(destination.AddrPort(), e.peers[0].reserved)
	}
	e.peerOverride.Store(&original)
	// Retire the old peer's receive session before changing its path. Expiring
	// send keys alone still lets delayed authenticated packets roam it back.
	peer := e.peers[0]
	if previous != nil {
		peer.endpoint = previous.AddrPort()
	}
	next := peer
	next.endpoint = destination.AddrPort()
	lines := next.GenerateIpcLines()
	if destination.IsDomain() {
		lines += "\nendpoint=" + destination.String()
	}
	if err := e.device.IpcSet("public_key=" + peer.publicKeyHex + "\nremove=true" + lines); err != nil {
		e.peerOverride.Store(previous)
		if isClientBind {
			old := peer.destination
			if peer.endpoint.IsValid() {
				old = M.SocksaddrFromNetIP(peer.endpoint)
			}
			if previous != nil {
				old = *previous
			}
			_ = clientBind.SetConnectAddress(context.WithoutCancel(ctx), old)
		}
		restore := peer.GenerateIpcLines()
		if previous != nil && previous.IsDomain() {
			restore += "\nendpoint=" + previous.String()
		}
		restoreErr := e.device.IpcSet(restore)
		e.refreshDevicePeers(e.device)
		return errors.Join(E.Cause(err, "update WireGuard peer endpoint"), restoreErr)
	}
	e.refreshDevicePeers(e.device)
	return nil
}
