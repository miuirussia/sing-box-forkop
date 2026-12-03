//go:build unix

package cronet

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

func packetRelayPair(t *testing.T) (net.PacketConn, *framedPacketConn) {
	t.Helper()
	fd, relay, err := createRelayPacketSocketPair(false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { relay.Close() })
	file := os.NewFile(uintptr(fd), "cronet-packet-relay-test")
	peer, err := net.FileConn(file)
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close() })
	deadline := time.Now().Add(3 * time.Second)
	if err := relay.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := peer.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	return relay, &framedPacketConn{Conn: peer}
}

func TestPacketRelayFraming(t *testing.T) {
	for _, test := range []struct {
		name string
		size int
	}{{"empty", 0}, {"single_byte", 1}, {"quic", 1350}, {"maximum", 65535}} {
		t.Run(test.name, func(t *testing.T) {
			relay, peer := packetRelayPair(t)
			packet := bytes.Repeat([]byte{0x42}, test.size)
			if n, err := relay.WriteTo(packet, nil); err != nil || n != len(packet) {
				t.Fatalf("relay write = %d, %v", n, err)
			}
			buffer := make([]byte, 65535)
			n, err := peer.Read(buffer)
			if err != nil || !bytes.Equal(buffer[:n], packet) {
				t.Fatalf("native read = %d, %v", n, err)
			}
			if n, err := peer.Write(packet); err != nil || n != len(packet) {
				t.Fatalf("native write = %d, %v", n, err)
			}
			n, _, err = relay.ReadFrom(buffer)
			if err != nil || !bytes.Equal(buffer[:n], packet) {
				t.Fatalf("relay read = %d, %v", n, err)
			}
			if _, err := peer.Write(make([]byte, 65536)); !errors.Is(err, io.ErrShortBuffer) {
				t.Fatalf("oversized packet write = %v", err)
			}
		})
	}
}

func TestPacketRelayFragmentedAndTruncatedFrames(t *testing.T) {
	relay, peer := packetRelayPair(t)
	// Split a length prefix and coalesce the next frame with its payload.
	for _, fragment := range [][]byte{{0}, {5, 'h'}, {'e', 'l', 'l', 'o', 0, 3, 'b', 'y', 'e'}} {
		if _, err := peer.Conn.Write(fragment); err != nil {
			t.Fatal(err)
		}
	}
	buffer := make([]byte, 3)
	for _, expected := range []string{"hel", "bye"} {
		n, _, err := relay.ReadFrom(buffer)
		if err != nil || string(buffer[:n]) != expected {
			t.Fatalf("packet = %q, %v; want %q", buffer[:n], err, expected)
		}
	}
	// Truncating a packet must consume the remainder before the next prefix.
	if _, err := peer.Conn.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	peer.Close()
	if _, _, err := relay.ReadFrom(buffer); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("partial prefix = %v", err)
	}
}

func TestPacketRelayConcurrentWrites(t *testing.T) {
	relay, peer := packetRelayPair(t)
	var writers sync.WaitGroup
	for i := range 8 {
		writers.Add(1)
		go func() {
			defer writers.Done()
			if _, err := relay.WriteTo(bytes.Repeat([]byte{byte(i)}, 1350), nil); err != nil {
				t.Error(err)
			}
		}()
	}
	defer writers.Wait()
	seen := make(map[byte]bool)
	for range 8 {
		var header [2]byte
		if _, err := io.ReadFull(peer.Conn, header[:]); err != nil {
			t.Fatal(err)
		}
		packet := make([]byte, binary.BigEndian.Uint16(header[:]))
		if _, err := io.ReadFull(peer.Conn, packet); err != nil {
			t.Fatal(err)
		}
		if len(packet) != 1350 || seen[packet[0]] || !bytes.Equal(packet, bytes.Repeat(packet[:1], 1350)) {
			t.Fatal("concurrent writes mixed packet boundaries")
		}
		seen[packet[0]] = true
	}
}

func TestPacketRelayRetirementIsScoped(t *testing.T) {
	old, oldPeer := packetRelayPair(t)
	fresh, freshPeer := packetRelayPair(t)
	// A replacement is already usable before the old relay finishes closing.
	if _, err := fresh.WriteTo([]byte("fresh"), nil); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 16)
	if n, err := freshPeer.Read(buffer); err != nil || string(buffer[:n]) != "fresh" {
		t.Fatalf("fresh session = %q, %v", buffer[:n], err)
	}
	old.Close()
	if _, err := oldPeer.Read(buffer); !errors.Is(err, io.EOF) {
		t.Fatalf("quiet retired session = %v; want EOF", err)
	}
	if _, err := freshPeer.Write([]byte("still fresh")); err != nil {
		t.Fatal(err)
	}
	if n, _, err := fresh.ReadFrom(buffer); err != nil || string(buffer[:n]) != "still fresh" {
		t.Fatalf("new session after old teardown = %q, %v", buffer[:n], err)
	}
}
