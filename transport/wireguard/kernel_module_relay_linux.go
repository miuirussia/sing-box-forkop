//go:build linux && !android

package wireguard

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"

	"github.com/sagernet/netlink"
	"github.com/sagernet/sing-box/transport/phobos"
	"github.com/vishvananda/netns"

	"golang.org/x/sys/unix"
)

const kernelModuleRelayProc = "/proc/forkop_relay"

// Only the control plane lives in Go. The module owns both UDP sockets and
// Phobos framing; WireGuard's sockets stay in a private network namespace.
type kernelModuleRelay struct {
	access    sync.Mutex
	namespace netns.NsHandle
	paths     []*kernelModuleRelayPath
	bridge    *kernelModuleBridge
	closed    bool
}

type kernelModuleRelayPath struct {
	local      netip.AddrPort
	remote     string
	target     netip.AddrPort
	sourcePort uint16
	config     string
	active     bool
}

func kernelModuleRelayParameters(options EndpointOptions) error {
	o := options.Phobos
	if o == nil || (o.Masking != "NONE" && o.Masking != "STUN" && o.Masking != "MEDIA") ||
		o.ObfuscateBytes > 65535 || o.MediaPT != 0 || o.MediaSSRC != 0 || o.MediaClock != 0 || options.MTU > 65400 {
		return fmt.Errorf("%w: Phobos parameters require the Go relay", errKernelUnavailable)
	}
	return nil
}

func kernelModuleRelayMark(options EndpointOptions) (uint32, error) {
	if err := kernelModuleRelayParameters(options); err != nil {
		return 0, err
	}
	mark, err := kernelRoutingMark(options)
	if err != nil {
		return 0, err
	}
	if mark > 2147483647 {
		return 0, fmt.Errorf("%w: forkop-relay requires a routing mark below 2^31", errKernelUnavailable)
	}
	return mark, nil
}

func newKernelModuleRelay(endpoint *Endpoint, kind string) (_ *kernelModuleRelay, _ []peerConfig, _ netlink.Link, err error) {
	if err := kernelModuleRelayParameters(endpoint.options); err != nil {
		return nil, nil, nil, err
	}
	if _, err = os.Stat(kernelModuleRelayProc + "/version"); err != nil {
		return nil, nil, nil, fmt.Errorf("%w: forkop-relay module is not loaded: %w", errKernelUnavailable, err)
	}
	mark, markErr := kernelModuleRelayMark(endpoint.options)
	useBridge := markErr != nil || endpoint.options.KernelDetour
	for _, peer := range endpoint.peers {
		if peer.endpoint.IsValid() && !peer.endpoint.Addr().Unmap().Is4() {
			useBridge = true
		}
	}
	r := &kernelModuleRelay{namespace: netns.None()}
	defer func() {
		if err != nil {
			if closeErr := r.Close(); closeErr != nil {
				// Cleanup failures must abort startup rather than leave an orphan
				// while falling back to a second relay.
				err = fmt.Errorf("clean up forkop-relay after %v: %w", err, closeErr)
			}
		}
	}()
	var peers []peerConfig
	if !useBridge {
		peers, err = resolveKernelPeers(endpoint)
		if err != nil {
			return nil, nil, nil, err
		}
		for _, peer := range peers {
			if !peer.endpoint.Addr().Unmap().Is4() {
				useBridge = true
				break
			}
		}
	}
	if useBridge {
		bind, connectDomain := endpoint.createBind()
		// The kernel applies Phobos; the outbound must carry the encoded bytes.
		bind = bind.(*phobos.Bind).Bind
		r.bridge = &kernelModuleBridge{endpoint: endpoint, bind: bind, paths: make(map[string]*kernelModuleBridgePath)}
		if connectDomain {
			peers = append([]peerConfig(nil), endpoint.peers...)
		} else if peers == nil {
			peers, err = resolveKernelPeers(endpoint)
			if err != nil {
				return nil, nil, nil, err
			}
		}
	}
	if len(peers) == 0 {
		return nil, nil, nil, fmt.Errorf("%w: forkop-relay requires a peer", errKernelUnavailable)
	}
	paths := make(map[string]*kernelModuleRelayPath)
	for _, peer := range peers {
		remote := peer.destination.String()
		var target netip.AddrPort
		if peer.endpoint.IsValid() {
			target = netip.AddrPortFrom(peer.endpoint.Addr().Unmap(), peer.endpoint.Port())
			remote = target.String()
		}
		if paths[remote] == nil {
			path := &kernelModuleRelayPath{remote: remote, target: target, sourcePort: endpoint.options.ListenPort}
			paths[remote] = path
			r.paths = append(r.paths, path)
		}
	}
	if len(paths) > 16 || (!useBridge && len(paths) > 1 && endpoint.options.ListenPort != 0) {
		return nil, nil, nil, fmt.Errorf("%w: forkop-relay peer count or shared listen port requires the Go relay", errKernelUnavailable)
	}
	if useBridge {
		mark = 0
		if err = r.bridge.open(r.paths); err != nil {
			return nil, nil, nil, kernelSetupError("open forkop-relay outbound bridge", err)
		}
	}
	link, err := createKernelLink(endpoint.options.Name, kind, endpoint.options.MTU, func(link netlink.Link) error {
		return addKernelRelayLink(link, func() error {
			var err error
			r.namespace, err = netns.Get()
			if err != nil {
				return fmt.Errorf("open forkop-relay namespace: %w", err)
			}
			for _, path := range r.paths {
				socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					return fmt.Errorf("allocate forkop-relay loopback port: %w", err)
				}
				path.local = socket.LocalAddr().(*net.UDPAddr).AddrPort()
				if err = socket.Close(); err != nil {
					return fmt.Errorf("release forkop-relay loopback port: %w", err)
				}
			}
			return nil
		})
	})
	if err != nil {
		return nil, nil, nil, err
	}
	for _, path := range r.paths {
		o := endpoint.options.Phobos
		path.config = fmt.Sprintf("%s %s transform=phobos key=%s masking=%s max-dummy=%d obfuscate-bytes=%d local-netns=%d source-port=%d fwmark=%d\n",
			path.local, path.target, hex.EncodeToString([]byte(o.Key)), strings.ToLower(o.Masking),
			o.MaxDummy, o.ObfuscateBytes, r.namespace, path.sourcePort, mark)
		if useBridge {
			path.config = strings.TrimSuffix(path.config, "\n") + " bridge=1\n"
		}
	}
	if err = r.add(); err != nil {
		if deleteErr := netlink.LinkDel(link); deleteErr != nil {
			return nil, nil, nil, fmt.Errorf("remove forkop-relay WireGuard link after %v: %w", err, deleteErr)
		}
		return nil, nil, nil, err
	}
	for i := range peers {
		remote := peers[i].destination.String()
		if peers[i].endpoint.IsValid() {
			remote = netip.AddrPortFrom(peers[i].endpoint.Addr().Unmap(), peers[i].endpoint.Port()).String()
		}
		peers[i].endpoint = paths[remote].local
	}
	if r.bridge != nil {
		r.bridge.run()
	}
	endpoint.options.Logger.Info("using forkop-relay kernel Phobos obfuscation")
	return r, peers, link, nil
}

func writeKernelModuleRelay(command, value string) error {
	file, err := os.OpenFile(kernelModuleRelayProc+"/"+command, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	n, writeErr := io.WriteString(file, value)
	if writeErr == nil && n != len(value) {
		writeErr = io.ErrShortWrite
	}
	return errors.Join(writeErr, file.Close())
}

func (r *kernelModuleRelay) add() error {
	for _, path := range r.paths {
		if err := writeKernelModuleRelay("add", path.config); err != nil {
			// Never include the command in an error: it contains the key.
			return fmt.Errorf("%w: add forkop-relay: %w", errKernelUnavailable, err)
		}
		path.active = true
	}
	return nil
}

func (r *kernelModuleRelay) remove() error {
	var errs []error
	for _, path := range r.paths {
		if !path.active {
			continue
		}
		err := writeKernelModuleRelay("del", path.local.String()+"\n")
		if err == nil || errors.Is(err, unix.ENOENT) {
			path.active = false
		} else {
			errs = append(errs, fmt.Errorf("remove forkop-relay %s: %w", path.local, err))
		}
	}
	return errors.Join(errs...)
}

func (r *kernelModuleRelay) rebind() error {
	r.access.Lock()
	defer r.access.Unlock()
	if r.closed {
		return nil
	}
	// Recreate outer sockets and destination caches after a network change,
	// preserving the private namespace and WireGuard's loopback endpoints.
	if err := r.remove(); err != nil {
		return err
	}
	if err := r.add(); err != nil {
		return errors.Join(err, r.remove())
	}
	if r.bridge != nil {
		return r.bridge.rebind()
	}
	return nil
}

func (r *kernelModuleRelay) Close() error {
	r.access.Lock()
	defer r.access.Unlock()
	if r.closed {
		return nil
	}
	if r.bridge != nil {
		if err := r.bridge.Close(); err != nil {
			return err
		}
	}
	if err := r.remove(); err != nil {
		return err
	}
	if r.namespace.IsOpen() {
		if err := r.namespace.Close(); err != nil {
			return fmt.Errorf("close forkop-relay namespace: %w", err)
		}
	}
	for _, path := range r.paths {
		path.config = ""
	}
	r.closed = true
	return nil
}
