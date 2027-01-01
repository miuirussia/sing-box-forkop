package tun

import (
	"bytes"
	"errors"
	"os"
	"testing"
)

func TestMemoryTunPacketCopiesPreserveCallerBuffers(t *testing.T) {
	t.Parallel()
	device := NewMemoryTun(MemoryTunOptions{MTU: 1280, Headroom: 64, RearSpace: 16})
	t.Cleanup(func() { _ = device.Close() })
	device.attached.Store(true)
	device.inbound = newGoPacketRing(1)
	packet := []byte("owned by WireGuard")
	count, err := device.WritePackets([][]byte{packet, []byte("queue is full")})
	if err != nil || count != 1 {
		t.Fatalf("write = %d, %v; want one accepted packet", count, err)
	}
	packet[0] = 'X'
	queued, _, _ := device.inbound.pop()
	defer queued.Release()
	if !bytes.Equal(queued.Bytes(), []byte("owned by WireGuard")) || queued.Start() != 64 {
		t.Fatalf("queued packet = %q, headroom = %d", queued.Bytes(), queued.Start())
	}
}

func TestMemoryTunPacketCopiesRespectLifecycle(t *testing.T) {
	t.Parallel()
	device := NewMemoryTun(MemoryTunOptions{MTU: 1280})
	if count, err := device.WritePackets([][]byte{[]byte("not attached")}); count != 0 || err != nil {
		t.Fatalf("unattached write = %d, %v", count, err)
	}
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	if err := device.WaitWritePackets([][]byte{[]byte("closed")}); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed write = %v", err)
	}
}
