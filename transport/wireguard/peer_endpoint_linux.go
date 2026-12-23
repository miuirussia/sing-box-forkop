//go:build linux && !android

package wireguard

import (
	"context"
	"encoding/hex"
	"errors"
	"net"

	"github.com/sagernet/netlink/nl"
	M "github.com/sagernet/sing/common/metadata"

	"golang.org/x/sys/unix"
)

func (d *linuxKernelDevice) SetPeerEndpoint(ctx context.Context, publicKey string, destination M.Socksaddr) error {
	if d.closed {
		return net.ErrClosed
	}
	if publicKey != d.peerConfig.publicKeyHex {
		return errors.New("WireGuard peer changed")
	}
	if d.moduleRelay != nil {
		return errors.New("endpoint update is unsupported by the Phobos module relay")
	}
	if d.relay != nil {
		var previous M.Socksaddr
		for remote := range d.relay.peers {
			previous = M.ParseSocksaddr(remote)
			break
		}
		if err := d.relay.setPeerEndpoint(ctx, destination); err != nil {
			return err
		}
		if err := d.config.refreshPeer(d.peerConfig); err != nil {
			return errors.Join(err, d.relay.setPeerEndpoint(context.WithoutCancel(ctx), previous), d.config.refreshPeer(d.peerConfig))
		}
		return nil
	}
	if destination.IsDomain() {
		addresses, err := d.resolvePeer(ctx, destination.Fqdn)
		if err != nil {
			return err
		}
		if len(addresses) == 0 {
			return errors.New("WARP peer hostname has no addresses")
		}
		destination = M.Socksaddr{Addr: addresses[0], Port: destination.Port}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	previous := d.peerConfig
	next := previous
	next.endpoint = destination.AddrPort()
	if err := d.config.refreshPeer(next); err != nil {
		return errors.Join(err, d.config.refreshPeer(previous))
	}
	d.peerConfig = next
	return nil
}

// The kernel has no userspace "expire keypairs" operation. Recreate just this
// peer so the next inner packet starts a new handshake; the interface and its
// routes, sockets and other peers stay in place.
func (c kernelConfig) refreshPeer(peer peerConfig) error {
	key, err := hex.DecodeString(peer.publicKeyHex)
	if err != nil {
		return err
	}
	req := c.request(kernelSetDevice, unix.NLM_F_ACK)
	peers := nl.NewRtAttr(kernelPeers|unix.NLA_F_NESTED, nil)
	entry := peers.AddRtAttr(unix.NLA_F_NESTED, nil)
	entry.AddRtAttr(kernelPeerKey, key)
	entry.AddRtAttr(3, nl.Uint32Attr(1)) // WGPEER_A_FLAGS: WGPEER_F_REMOVE_ME.
	req.AddData(peers)
	if _, err = req.Execute(unix.NETLINK_GENERIC, 0); err != nil {
		return err
	}
	return c.setPeer(peer)
}
