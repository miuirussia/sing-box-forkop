package tun

import "github.com/sagernet/sing/common/buf"

// WritePackets copies caller-owned packets into the buffer queue used by the
// current stack. Native WireGuard keeps ownership of its read slabs.
func (t *MemoryTun) WritePackets(packets [][]byte) (int, error) {
	return t.writePacketCopies(packets, false)
}

func (t *MemoryTun) WaitWritePackets(packets [][]byte) error {
	_, err := t.writePacketCopies(packets, true)
	return err
}

func (t *MemoryTun) writePacketCopies(packets [][]byte, wait bool) (int, error) {
	buffers := make([]*buf.Buffer, 0, len(packets))
	for _, packet := range packets {
		if len(packet) == 0 || len(packet) > t.linkHeaderLength+memoryTunMaxPacketSize {
			continue
		}
		buffer := buf.NewSize(t.headroom + len(packet) + t.rearSpace)
		buffer.Resize(t.headroom, 0)
		_, _ = buffer.Write(packet)
		buffers = append(buffers, buffer)
	}
	consumed, err := t.enqueueInbound(buffers, wait)
	buf.ReleaseMulti(buffers[consumed:])
	return consumed, err
}
