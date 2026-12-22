package device

import (
	"bytes"
	"context"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20"
)

func openRelayTail(t *testing.T, key, packet []byte, n int) []byte {
	t.Helper()
	cipher, err := chacha20.NewUnauthenticatedCipher(key, packet[:HeaderCipherNonceSize])
	if err != nil {
		t.Fatal(err)
	}
	tail := bytes.Clone(packet[len(packet)-n:])
	cipher.XORKeyStream(tail, tail)
	return tail
}

func TestRelaySeal(t *testing.T) {
	var relay *Relay
	if relay.TailSize() != 0 || relay.Seal(nil) != nil {
		t.Fatal("nil relay must be a no-op")
	}
	relay = new(Relay)
	if err := relay.set("relay_path", "0102030000000000"); err != nil {
		t.Fatal(err)
	}
	if relay.TailSize() != 0 || relay.Seal(nil) != nil {
		t.Fatal("relay without a key must be a no-op")
	}
	copy(relay.Key[:], newHeaderKey(t))
	clone := *relay
	if err := clone.set("relay_path", "ff"); err != nil {
		t.Fatal(err)
	}
	if relay.TailSize() != 8 || relay.Path()[0] != 1 {
		t.Fatal("relay copy modified the original path")
	}
	fresh := Relay{Key: relay.Key}
	if err := fresh.set("relay_path", "ff"); err != nil || clone != fresh {
		t.Fatal("replacing a path must clear its old bytes")
	}
	packet := bytes.Repeat([]byte{0xab}, 200)
	before := bytes.Clone(packet)
	if err := relay.Seal(packet); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(packet[:192], before[:192]) {
		t.Fatal("seal changed bytes before the relay tail")
	}
	if tail := openRelayTail(t, relay.Key[:], packet, 8); !bytes.Equal(tail, relay.Path()) {
		t.Fatalf("relay tail = %x, want %x", tail, relay.Path())
	}
}

func TestRelayUAPI(t *testing.T) {
	bind, _ := newChanBindPair()
	dev := NewDevice(context.Background(), newChanTun(), bind, NewLogger(LogLevelError, "dev: "), 1)
	t.Cleanup(dev.Close)
	key, err := newPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	publicKey := key.publicKey()
	peerLine := "public_key=" + hex.EncodeToString(publicKey[:]) + "\n"
	relayKey := hex.EncodeToString(newHeaderKey(t))
	base := "relay_key=" + relayKey + "\nrelay_path=0102030000\n"
	if err := dev.IpcSet(peerLine + base); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{
		"relay_key=01\n", "relay_path=z1\n", "relay_path=0\n",
		"relay_path=" + strings.Repeat("ab", RelayPathMax+1) + "\n",
		"relay_key=" + strings.Repeat("00", HeaderCipherKeySize) + "\nrelay_path=zz\n",
		"relay_path_size=8\n",
	} {
		if err := dev.IpcSet(peerLine + invalid); err == nil {
			t.Fatalf("invalid relay configuration accepted: %q", invalid)
		}
		state, err := dev.IpcGet()
		if err != nil || !strings.Contains(state, base) {
			t.Fatalf("rejected update changed relay configuration: %v", err)
		}
	}
	path := strings.Repeat("ab", RelayPathMax)
	if err := dev.IpcSet(peerLine + "relay_path=" + path + "\n"); err != nil {
		t.Fatal(err)
	}
	state, err := dev.IpcGet()
	if err != nil || !strings.Contains(state, "relay_key="+relayKey+"\nrelay_path="+path+"\n") {
		t.Fatal("path update lost the relay key or truncated the path")
	}
	if err := dev.IpcSet(peerLine + "relay_path=\nrelay_key=" + strings.Repeat("00", HeaderCipherKeySize) + "\n"); err != nil {
		t.Fatal(err)
	}
	state, err = dev.IpcGet()
	if err != nil || strings.Contains(state, "relay_") {
		t.Fatal("cleared relay parameters were still reported")
	}
}

func TestRelayDevicePing(t *testing.T) {
	for _, randomTrailers := range []string{"1", "0"} {
		t.Run("random_trailers="+randomTrailers, func(t *testing.T) {
			headerKey := newHeaderKey(t)
			relayKey := newHeaderKey(t)
			tap := new(wireTap)
			path := []byte{1, 2, 3, 4, 5, 6, 7, 8, 0, 0}
			peerLines := "persistent_keepalive_interval=0\nrelay_key=" + hex.EncodeToString(relayKey) +
				"\nrelay_path=" + hex.EncodeToString(path) + "\n"
			pair := newAWG3DevicePair(t, headerKey, headerKey, tap, peerLines)
			if randomTrailers == "1" {
				packet := buildIPv4Packet(testIPA, testIPB, 32)
				send := func() { pair.tunA.toDevice <- packet }
				send()
				awaitPacket(t, pair.tunB, packet, send)
				reply := buildIPv4Packet(testIPB, testIPA, 32)
				sendBack := func() { pair.tunB.toDevice <- reply }
				sendBack()
				awaitPacket(t, pair.tunA, reply, sendBack)
			} else {
				// A sender reserves the relay tail even with random trailers off.
				// Receiving the responder's random trailers still requires them on.
				if err := pair.devA.IpcSet("random_trailers=0\n"); err != nil {
					t.Fatal(err)
				}
				for _, peer := range pair.devA.peers.keyMap {
					peer.handshake.mutex.Lock()
					peer.handshake.lastSentHandshake = time.Time{}
					peer.handshake.mutex.Unlock()
					if err := peer.SendHandshakeInitiation(false); err != nil {
						t.Fatal(err)
					}
				}
			}
			for _, datagram := range tap.snapshot() {
				if len(datagram) < awg3S1+MessageInitiationSize ||
					unmaskType(t, headerKey, datagram, awg3S1) != MessageInitiationType {
					continue
				}
				if randomTrailers == "0" && len(datagram) != awg3S1+MessageInitiationSize+len(path) {
					t.Fatalf("initiation size = %d", len(datagram))
				}
				if tail := openRelayTail(t, relayKey, datagram, len(path)); !bytes.Equal(tail, path) {
					t.Fatalf("relay tail = %x, want %x", tail, path)
				}
				return
			}
			t.Fatal("no handshake initiation with relay data captured")
		})
	}
}
