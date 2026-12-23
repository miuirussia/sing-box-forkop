package desync

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/common/sourceaddr"
	"github.com/sagernet/sing-box/common/tlsspoof"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	"golang.org/x/sys/unix"
)

func validateSocketWindow(s *option.DesyncSocketOptions) error {
	if s == nil || s.WindowSize == 0 && s.WindowScale == nil {
		return nil
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		return fmt.Errorf("desync: validate TCP window clamp: %w", err)
	}
	defer unix.Close(fd)
	return setSocketWindow(fd, s)
}

func setSocketWindow(fd int, s *option.DesyncSocketOptions) error {
	// wscale bounds the scaling space; Linux chooses the negotiated exponent.
	clamp := s.WindowSize
	if s.WindowScale != nil {
		limit := int64(65535) << *s.WindowScale
		if clamp == 0 || int64(clamp) > limit {
			clamp = int(min(limit, int64(1<<31-1)))
		}
	}
	if clamp == 0 {
		return nil
	}
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_WINDOW_CLAMP, clamp); err != nil {
		return fmt.Errorf("desync: set TCP window clamp %d: %w", clamp, err)
	}
	effective, err := unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_WINDOW_CLAMP)
	if err != nil {
		return fmt.Errorf("desync: read effective TCP window clamp: %w", err)
	}
	if effective != clamp {
		return fmt.Errorf("desync: requested TCP window clamp %d, effective %d: %w", clamp, effective, errors.ErrUnsupported)
	}
	return nil
}

func preSYNControl(o option.DesyncOptions) (control.Func, error) {
	if !needsTTL(o) && o.Socket == nil {
		return nil, nil
	}
	return func(network, address string, conn syscall.RawConn) error {
		if network != "tcp" && network != "tcp4" && network != "tcp6" {
			return nil
		}
		dst, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		var operationErr error
		err = conn.Control(func(raw uintptr) {
			fd := int(raw)
			if s := o.Socket; s != nil {
				operationErr = setSocketWindow(fd, s)
				if operationErr != nil {
					return
				}
				if s.SYNData != "" {
					var source netip.Addr
					if dst.Addr().Is4() && o.Inet4BindAddress != nil {
						source, operationErr = synSourceAddress(o.Inet4BindAddress, o.BindInterface)
					} else if dst.Addr().Is6() && o.Inet6BindAddress != nil {
						source, operationErr = synSourceAddress(o.Inet6BindAddress, o.BindInterface)
					}
					if operationErr != nil {
						return
					}
					var payload []byte
					payload, operationErr = resolveBlob(nil, s.SYNData, "")
					if operationErr == nil {
						operationErr = tlsspoof.InjectSYNPayload(fd, dst, source, payload, s.SYNTTL)
					}
					if operationErr != nil {
						return
					}
				}
			}
			if needsTTL(o) {
				operationErr = observeSYNACK(fd, dst)
			}
		})
		return errors.Join(err, operationErr)
	}, nil
}

var synObservations = struct {
	sync.Mutex
	entries map[string]ttlObservation
	active  map[string]chan struct{}
}{entries: make(map[string]ttlObservation), active: make(map[string]chan struct{})}

func observationKey(cookie uint64, remote, local string) string {
	return fmt.Sprintf("%d|%s|%s", cookie, remote, local)
}

// A short-lived raw receiver observes only SYN-ACK metadata. There is at most one
// receiver per destination/netns, and at most 64 receivers in the entire process.
// Its descriptor and goroutine expire after three seconds even if connect fails.
func observeSYNACK(tcpSocket int, dst netip.AddrPort) error {
	cookie, err := unix.GetsockoptUint64(tcpSocket, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
	if err != nil {
		return fmt.Errorf("desync: autottl needs Linux SO_NETNS_COOKIE: %w", err)
	}
	key := observationKey(cookie, dst.String(), "")
	synObservations.Lock()
	if synObservations.active[key] != nil || len(synObservations.active) >= 64 {
		synObservations.Unlock()
		return nil // The documented fixed-TTL fallback covers a busy observer.
	}
	done := make(chan struct{})
	synObservations.active[key] = done
	synObservations.Unlock()
	finish := func() {
		synObservations.Lock()
		delete(synObservations.active, key)
		close(done)
		synObservations.Unlock()
	}
	family := unix.AF_INET
	if dst.Addr().Is6() {
		family = unix.AF_INET6
	}
	fd, err := unix.Socket(family, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		finish()
		return fmt.Errorf("desync: autottl observation requires CAP_NET_RAW: %w", err)
	}
	if family == unix.AF_INET6 {
		if err = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_RECVHOPLIMIT, 1); err == nil {
			err = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
		}
		if err != nil {
			unix.Close(fd)
			finish()
			return err
		}
	}
	go func() {
		defer finish()
		defer unix.Close(fd)
		buffer, ancillary := make([]byte, 65536), make([]byte, 128)
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
			if _, err := unix.Poll(poll, 100); err != nil && err != unix.EINTR {
				return
			}
			n, oobn, _, from, err := unix.Recvmsg(fd, buffer, ancillary, 0)
			if err == unix.EAGAIN || err == unix.EINTR {
				continue
			}
			if err != nil {
				return
			}
			var remote, local netip.Addr
			var ttl int
			tcp := buffer[:n]
			if family == unix.AF_INET {
				if n < 40 || buffer[0]>>4 != 4 {
					continue
				}
				ihl := int(buffer[0]&15) * 4
				if ihl < 20 || n < ihl+20 {
					continue
				}
				remote = netip.AddrFrom4([4]byte(buffer[12:16]))
				local = netip.AddrFrom4([4]byte(buffer[16:20]))
				ttl, tcp = int(buffer[8]), buffer[ihl:n]
			} else {
				address, ok := from.(*unix.SockaddrInet6)
				if !ok || n < 20 {
					continue
				}
				remote = netip.AddrFrom16(address.Addr)
				messages, _ := unix.ParseSocketControlMessage(ancillary[:oobn])
				for _, message := range messages {
					if message.Header.Level != unix.IPPROTO_IPV6 {
						continue
					}
					if message.Header.Type == unix.IPV6_HOPLIMIT && len(message.Data) >= 4 {
						ttl = int(binary.NativeEndian.Uint32(message.Data))
					}
					if message.Header.Type == unix.IPV6_PKTINFO && len(message.Data) >= 16 {
						local = netip.AddrFrom16([16]byte(message.Data[:16]))
					}
				}
			}
			if remote != dst.Addr().Unmap() || !local.IsValid() || ttl == 0 || tcp[13]&0x12 != 0x12 || binary.BigEndian.Uint16(tcp) != dst.Port() {
				continue
			}
			initial := 64
			if ttl > 64 {
				initial = 128
			}
			if ttl > 128 {
				initial = 255
			}
			estimate := max(1, min(32, initial-ttl-1))
			localEndpoint := netip.AddrPortFrom(local, binary.BigEndian.Uint16(tcp[2:]))
			synObservations.Lock()
			now := time.Now()
			if len(synObservations.entries) >= 4096 {
				for k, entry := range synObservations.entries {
					if now.After(entry.expires) {
						delete(synObservations.entries, k)
					}
				}
				if len(synObservations.entries) >= 4096 {
					for k := range synObservations.entries {
						delete(synObservations.entries, k)
						break
					}
				}
			}
			synObservations.entries[observationKey(cookie, dst.String(), localEndpoint.String())] = ttlObservation{ttl: estimate, expires: now.Add(10 * time.Minute), incoming: ttl}
			synObservations.Unlock()
			// Keep observing for the bounded period: simultaneous connections to
			// this same destination have separate local ports.
		}
	}()
	return nil
}

func observedIncomingTTL(conn net.Conn) (int, bool) {
	entry, ok := connectionTTLObservation(conn)
	return entry.incoming, ok
}

func connectionTTLObservation(conn net.Conn) (ttlObservation, bool) {
	sc, ok := common.Cast[syscall.Conn](conn)
	if !ok {
		return ttlObservation{}, false
	}
	var cookie uint64
	err := control.Conn(sc, func(fd uintptr) error {
		var err error
		cookie, err = unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
		return err
	})
	if err != nil {
		return ttlObservation{}, false
	}
	key := observationKey(cookie, conn.RemoteAddr().String(), conn.LocalAddr().String())
	// The recv goroutine can be scheduled immediately after connect completes.
	// Bound this optional metadata wait; application I/O never waits for a probe.
	for attempt := 0; attempt < 5; attempt++ {
		synObservations.Lock()
		entry, ok := synObservations.entries[key]
		synObservations.Unlock()
		if ok && time.Now().Before(entry.expires) {
			return entry, true
		}
		if attempt != 4 {
			time.Sleep(time.Millisecond)
		}
	}
	return ttlObservation{}, false
}

func synSourceAddress(bind *option.BindAddress, interfaceName string) (netip.Addr, error) {
	if bind.Prefix.IsValid() {
		return new(sourceaddr.Table).Lookup(bind.Prefix, interfaceName)
	}
	return bind.Addr, nil
}
