//go:build with_tailscale && linux

package tailscale

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
	"unsafe"

	"github.com/sagernet/tailscale/net/batching"

	"golang.org/x/sys/unix"
)

// magicsock sizes its batch by conn.IdealBatchSize and reads two UDP GRO messages of up to 64
// datagrams into its end; loopback hands a GRO socket each UDP_SEGMENT send whole.
func TestReceiveBatchTakesTwoCoalescedReads(t *testing.T) {
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	conn, isBatching := batching.TryUpgradeToConn(receiver, "udp4", "", nil).(batching.Conn)
	if !isBatching {
		t.Skip("the kernel reads no message batches")
	}
	sender, err := net.DialUDP("udp4", nil, receiver.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()

	const datagram, datagrams = 500, 64
	segment := make([]byte, unix.CmsgSpace(2))
	header := (*unix.Cmsghdr)(unsafe.Pointer(&segment[0]))
	header.Level, header.Type = unix.SOL_UDP, unix.UDP_SEGMENT
	header.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16(segment[unix.CmsgLen(0):], datagram)
	for range 2 {
		_, _, err = sender.WriteMsgUDP(make([]byte, datagram*datagrams), segment, nil)
		if err != nil {
			t.Skip("the kernel sends no UDP segments: ", err)
		}
	}

	slab := make([]byte, 2*batching.ReadSlabMultiple)
	packets := make([]batching.ReceivedPacket, max(2*datagrams, batching.MinimumReadBatchSize))
	receiver.SetReadDeadline(time.Now().Add(5 * time.Second))
	for received := 0; received < 2*datagrams; {
		n, err := conn.ReadBatch(slab, packets)
		if err != nil {
			t.Fatalf("after %d datagrams: %v", received, err)
		}
		for _, packet := range packets[:n] {
			if packet.Size != 0 && packet.Size != datagram {
				t.Fatalf("a datagram of %d bytes, want %d", packet.Size, datagram)
			}
			if packet.Size != 0 {
				received++
			}
		}
	}
}
