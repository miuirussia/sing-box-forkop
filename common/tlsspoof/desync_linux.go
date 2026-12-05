package tlsspoof

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/sys/unix"
)

var fragmentID atomic.Uint32

type DesyncSession struct {
	mu         sync.Mutex
	s          *linuxSpoofer
	conn       net.Conn
	closed     bool
	opened     bool
	timestamps bool
	mtu        int
	// Odd while a repair operation is in progress, even after it finishes.
	repairEpoch     atomic.Uint64
	applicationSent atomic.Bool
}

func (d *DesyncSession) ApplicationDataSent() bool { return d.applicationSent.Load() }

func newDesyncSession(conn net.Conn) (*DesyncSession, error) {
	raw, err := newRawSpoofer(conn, MethodWrongSequence)
	if err != nil {
		return nil, err
	}
	return &DesyncSession{s: raw.(*linuxSpoofer), conn: conn}, nil
}
func (d *DesyncSession) Send(p DesyncPacket) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.sendLocked(p)
}

// Read hides TCP_REPAIR's transient EPERM from a concurrent stream reader.
func (d *DesyncSession) Read(b []byte) (int, error) {
	for {
		epoch := d.repairEpoch.Load()
		n, err := d.conn.Read(b)
		if n != 0 || !errors.Is(err, unix.EPERM) {
			return n, err
		}
		d.mu.Lock() // Wait for repair mode to be restored, including on errors.
		repaired := epoch&1 != 0 || d.repairEpoch.Load() != epoch
		d.mu.Unlock()
		if !repaired {
			return n, err
		}
	}
}

// Prepare checks connection-dependent requirements before the first stage sends.
func (d *DesyncSession) Prepare(requireTimestamps bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.prepareLocked(requireTimestamps)
}

// Queue records the original stream as already sent, without transmitting it.
// Call before injecting replacement segments so their ACKs are valid for the
// kernel. TCP retains the bytes for loss recovery; fake bytes must never enter
// this queue. The caller must abort the connection on a partial queue/error.
func (d *DesyncSession) Queue(payload []byte) error {
	return d.queue(payload, -1)
}

// QueueUrgent preserves the extra urgent byte in kernel loss recovery.
func (d *DesyncSession) QueueUrgent(payload []byte, urgent int) error {
	if urgent < 0 || urgent >= len(payload) {
		return fmt.Errorf("desync: invalid urgent byte position")
	}
	return d.queue(payload, urgent)
}

func (d *DesyncSession) queue(payload []byte, urgent int) (err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err = d.prepareLocked(false); err != nil {
		return err
	}
	// Bound the exceptional reservation before accepting any bytes.
	required := 2*int64(len(payload)) + 64*1024
	if required > math.MaxInt32 {
		return fmt.Errorf("desync: original stream exceeds send queue limit")
	}
	writer, counters := N.UnwrapCountWriter(d.conn, nil)
	socket, _ := common.Cast[syscall.Conn](writer)
	rawConn, err := socket.SyscallConn()
	if err != nil {
		return err
	}
	d.repairEpoch.Add(1)
	defer d.repairEpoch.Add(1)
	err = control.Conn(d.s.tcpConn, func(raw uintptr) error {
		return unix.SetsockoptInt(int(raw), unix.IPPROTO_TCP, unix.TCP_REPAIR, unix.TCP_REPAIR_ON)
	})
	if err != nil {
		return fmt.Errorf("desync: enter TCP_REPAIR for send queue: %w", err)
	}
	queued := 0
	defer func() {
		// The direct syscall bypasses ordinary Write counter wrappers.
		if queued > 0 {
			for _, counter := range counters {
				counter(int64(queued))
			}
		}
	}()
	defer func() {
		if err != nil && queued > 0 {
			// Discard a partial queue while still in repair mode. It must
			// never be transmitted to make space for the remaining bytes.
			_ = d.s.tcpConn.Close()
			return
		}
		offErr := control.Conn(d.s.tcpConn, func(raw uintptr) error {
			e := unix.SetsockoptInt(int(raw), unix.IPPROTO_TCP, unix.TCP_REPAIR, unix.TCP_REPAIR_OFF_NO_WP)
			if errors.Is(e, unix.EINVAL) { // Linux before 4.19.
				e = unix.SetsockoptInt(int(raw), unix.IPPROTO_TCP, unix.TCP_REPAIR, unix.TCP_REPAIR_OFF)
			}
			return e
		})
		if offErr != nil {
			_ = d.s.tcpConn.Close()
			err = errors.Join(err, fmt.Errorf("desync: leave TCP_REPAIR after send queue: %w", offErr))
		}
	}()
	if err = control.Conn(d.s.tcpConn, func(raw uintptr) error {
		return unix.SetsockoptInt(int(raw), unix.IPPROTO_TCP, unix.TCP_REPAIR_QUEUE, tcpSendQueue)
	}); err != nil {
		return fmt.Errorf("desync: select TCP send queue: %w", err)
	}
	var writeErr error
	err = rawConn.Write(func(fd uintptr) bool {
		send := func() {
			for {
				end, flags := len(payload), unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL
				if urgent >= 0 {
					if queued < urgent {
						end = urgent
					} else if queued == urgent {
						end, flags = urgent+1, flags|unix.MSG_OOB
					}
				}
				n, e := unix.SendmsgN(int(fd), payload[queued:end], nil, nil, flags)
				queued += max(0, n)
				writeErr = e
				if e == nil && n > 0 && queued < len(payload) {
					continue
				}
				if !errors.Is(e, unix.EINTR) {
					return
				}
			}
		}
		send()
		if queued < len(payload) && (writeErr == nil || errors.Is(writeErr, unix.EAGAIN)) {
			// Only an actual short write changes the buffer policy. Sockets
			// that accept the flight retain send-buffer autotuning. FORCE
			// uses the CAP_NET_ADMIN already needed for TCP_REPAIR and avoids
			// wmem_max clamping; Linux doubles the requested size.
			var size int
			size, writeErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF)
			if writeErr == nil && int64(size) < required {
				writeErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, int((required+1)/2))
				if writeErr == nil {
					size, writeErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF)
				}
				if writeErr == nil && int64(size) < required {
					writeErr = fmt.Errorf("send buffer %d is smaller than reservation %d", size, required)
				}
			}
			if writeErr == nil {
				send()
			}
		}
		// Never poll for writability: that could require ACKs, with an
		// ordinary retransmission preceding all replacement raw segments.
		return true
	})
	if err = errors.Join(err, writeErr); err != nil {
		return fmt.Errorf("desync: queue original stream: %w", err)
	}
	if queued != len(payload) {
		return io.ErrShortWrite
	}
	return nil
}

func (d *DesyncSession) prepareLocked(requireTimestamps bool) error {
	if d.closed {
		return net.ErrClosed
	}
	s := d.s
	if !d.opened {
		d.repairEpoch.Add(1)
		err := s.open()
		d.repairEpoch.Add(1)
		if err != nil {
			s.closeRaw()
			return fmt.Errorf("desync: open raw TCP: %w", err)
		}
		if err := unix.SetNonblock(s.rawFD, true); err != nil {
			s.closeRaw()
			return err
		}
		d.opened = true
		if err := control.Conn(s.tcpConn, func(raw uintptr) error {
			info, err := unix.GetsockoptTCPInfo(int(raw), unix.IPPROTO_TCP, unix.TCP_INFO)
			if err != nil {
				return err
			}
			d.timestamps = info.Options&tcpInfoOptionTimestamps != 0
			d.mtu = int(info.Pmtu)
			if d.timestamps {
				ts, err := unix.GetsockoptInt(int(raw), unix.IPPROTO_TCP, unix.TCP_TIMESTAMP)
				if err != nil {
					return err
				}
				s.timestamp = uint32(ts)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	if requireTimestamps && !d.timestamps {
		return fmt.Errorf("desync: chain requires negotiated TCP timestamps")
	}
	return nil
}

func (d *DesyncSession) sendLocked(p DesyncPacket) error {
	if err := d.prepareLocked(false); err != nil {
		return err
	}
	s := d.s
	if len(p.Payload) == 0 {
		return fmt.Errorf("desync: empty raw payload")
	}
	// Raw IP_HDRINCL does not provide TCP segmentation. Respect path MTU,
	// including worst-case TCP options, on both address families.
	ipSize := 20
	if s.src.Addr().Is6() {
		ipSize = 40
	}
	maxPayload := 1120
	if d.mtu > 0 {
		extSize := 0
		if p.IPv6Ext != "" {
			extSize = 24
		}
		if ipSize == 40 && (strings.Contains(p.Fooling, "hopbyhop") || strings.Contains(p.Fooling, "destopt")) {
			extSize = 8
		}
		maxPayload = min(maxPayload, d.mtu-ipSize-60-extSize)
	}
	if maxPayload < 1 {
		return fmt.Errorf("desync: route MTU too small for TCP")
	}
	if p.Fake && p.FakeLength == 0 {
		p.FakeLength = len(p.Payload)
	}
	if p.Fragment == 0 && !strings.Contains(p.Fooling, "ipfrag") && len(p.Payload) > maxPayload {
		original := p.Payload
		offset := p.Offset
		urgent := p.UrgentPointer
		if p.Urgent && urgent == 0 {
			urgent = len(original)
		}
		for off := 0; off < len(original); off += maxPayload {
			p.Payload = original[off:min(off+maxPayload, len(original))]
			p.Offset = offset + off
			p.Urgent = urgent > off
			p.UrgentPointer = max(0, urgent-off)
			if err := d.sendLocked(p); err != nil {
				return err
			}
		}
		return nil
	}
	// Limit individual raw frames after TCP segmentation, not the input flight.
	if len(p.Payload) > 60000 {
		return fmt.Errorf("desync: raw payload exceeds 60000 bytes")
	}
	info, err := resolveDesyncPacketInfo(p, s.sendNext, s.receiveNext, s.timestamp, d.timestamps)
	if err != nil {
		return err
	}
	if p.TTL <= 0 && s.hopLimit > 0 && s.hopLimit <= 255 {
		p.TTL = s.hopLimit
	}
	frame, err := buildDesyncFrame(s.src, s.dst, info, p)
	if err != nil {
		return err
	}
	iplen := ipSize
	extension := p.IPv6Ext
	if extension == "" {
		if strings.Contains(p.Fooling, "hopbyhop") {
			extension = "hopbyhop"
		} else if strings.Contains(p.Fooling, "destopt") {
			extension = "destopt"
		}
	}
	if extension != "" {
		frame, err = addIPv6Extension(frame, extension)
		if err != nil {
			return err
		}
	}

	fragment := p.Fragment
	if fragment == 0 && strings.Contains(p.Fooling, "ipfrag") {
		fragment = 48
	}
	if fragment > 0 && d.mtu > 0 {
		overhead := iplen
		if iplen == 40 {
			overhead += 8
			if frame[6] == 0 {
				overhead += 8 * (int(frame[41]) + 1)
			}
		}
		fragment = min(fragment, (d.mtu-overhead)&^7)
	}
	frames, err := fragmentFrames(frame, fragment)
	if err != nil {
		return err
	}
	for _, f := range frames {
		if err = unix.Sendto(s.rawFD, f, 0, s.rawSockAddr); err != nil {
			return fmt.Errorf("desync: raw send: %w", err)
		}
		if p.ApplicationData {
			d.applicationSent.Store(true)
		}
	}
	return nil
}
func (d *DesyncSession) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	return d.s.closeRaw()
}

// Fragment is the fragmentable payload size, rounded down to an 8-byte unit.
func fragmentFrames(frame []byte, size int) ([][]byte, error) {
	if size == 0 {
		return [][]byte{frame}, nil
	}
	size &^= 7
	if size < 8 {
		return nil, fmt.Errorf("desync: ipfrag must be at least 8 bytes")
	}
	ipv6 := frame[0]>>4 == 6
	iplen := 20
	nextAt := 9
	if ipv6 {
		iplen = 40
		nextAt = 6
		// Hop-by-Hop must stay immediately after the IPv6 header (RFC8200).
		if frame[6] == 0 {
			if len(frame) < 48 {
				return nil, fmt.Errorf("desync: truncated Hop-by-Hop header")
			}
			iplen = 40 + 8*(int(frame[41])+1)
			if iplen > len(frame) {
				return nil, fmt.Errorf("desync: truncated Hop-by-Hop header")
			}
			nextAt = 40
		}
	}
	data := frame[iplen:]
	if len(data) <= size {
		return [][]byte{frame}, nil
	}
	firstSize := size
	if ipv6 {
		transport := 0
		proto := frame[nextAt]
		for proto == 60 && transport+8 <= len(data) {
			next := data[transport]
			transport += 8 * (int(data[transport+1]) + 1)
			proto = next
		}
		if proto == 6 && transport+20 <= len(data) {
			headerEnd := transport + int(data[transport+12]>>4)*4
			firstSize = max(firstSize, (headerEnd+7)&^7)
		}
		if firstSize >= len(data) {
			return [][]byte{frame}, nil
		}
	}
	id := fragmentID.Add(1)
	if !ipv6 && binary.BigEndian.Uint16(frame[4:]) != 0 {
		// Preserve a segment's randomized ID across all of its IP fragments.
		id = uint32(binary.BigEndian.Uint16(frame[4:]))
	}
	var result [][]byte
	for off := 0; off < len(data); {
		chunk := size
		if off == 0 {
			chunk = firstSize
		}
		n := min(chunk, len(data)-off)
		more := off+n < len(data)
		h := append([]byte(nil), frame[:iplen]...)
		if !ipv6 {
			binary.BigEndian.PutUint16(h[2:], uint16(iplen+n))
			binary.BigEndian.PutUint16(h[4:], uint16(id))
			flags := uint16(off / 8)
			if more {
				flags |= 0x2000
			}
			binary.BigEndian.PutUint16(h[6:], flags)
			h[10] = 0
			h[11] = 0
			ip := header.IPv4(h)
			ip.SetChecksum(^ip.CalculateChecksum())
		} else {
			ext := make([]byte, 8)
			ext[0] = h[nextAt]
			flags := uint16(off)
			if more {
				flags |= 1
			}
			binary.BigEndian.PutUint16(ext[2:], flags)
			binary.BigEndian.PutUint32(ext[4:], id)
			h[nextAt] = 44
			binary.BigEndian.PutUint16(h[4:], uint16(len(h)-40+8+n))
			h = append(h, ext...)
		}
		result = append(result, append(h, data[off:off+n]...))
		off += n
	}
	return result, nil
}
