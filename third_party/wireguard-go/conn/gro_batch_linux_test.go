//go:build linux

package conn

import (
	"encoding/binary"
	"net"
	"testing"
	"unsafe"

	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// groReader answers a read with one UDP_GRO message of datagrams filled with their index.
type groReader struct {
	segments, gsoSize int
}

func (r *groReader) ReadBatch(msgs []ipv6.Message, flags int) (int, error) {
	msg := &msgs[0]
	msg.N = r.segments * r.gsoSize
	for i := 0; i < msg.N; i++ {
		msg.Buffers[0][i] = byte(i / r.gsoSize)
	}
	oob := msg.OOB[:cap(msg.OOB)]
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
	hdr.Level = unix.SOL_UDP
	hdr.Type = unix.UDP_GRO
	hdr.SetLen(unix.CmsgLen(sizeOfGSOData))
	binary.NativeEndian.PutUint16(oob[unix.CmsgLen(0):], uint16(r.gsoSize))
	msg.NN = unix.CmsgSpace(sizeOfGSOData)
	msg.Addr = &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 51820}
	return 1, nil
}

func TestReceiveIPTakesWholeGROMessage(t *testing.T) {
	bind := NewStdNetBind(nil).(*StdNetBind)
	slab := make([]byte, maxDatagramSize)
	packets := make([]ReceivedPacket, bind.BatchSize())
	reader := &groReader{segments: udpSegmentMaxDatagrams, gsoSize: 1000}
	socket := &stdNetSocket{messagePool: &bind.messagePool, pc: reader, rxOffload: true}
	for range 2 {
		n, err := socket.receiveIP(slab, packets)
		if err != nil || n != udpSegmentMaxDatagrams {
			t.Fatalf("GRO receive: %d packets, %v", n, err)
		}
		for i, meta := range packets[:n] {
			packet := meta.Bytes(slab)
			if len(packet) != 1000 || packet[0] != byte(i) || packet[999] != byte(i) || meta.Endpoint == nil {
				t.Fatalf("invalid segment %d: %+v", i, meta)
			}
		}
	}
}

func (r *groReader) WriteBatch(msgs []ipv6.Message, flags int) (int, error) { return len(msgs), nil }
