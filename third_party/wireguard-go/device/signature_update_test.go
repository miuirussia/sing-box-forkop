package device

import (
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSignaturePacketsChangeDuringHandshake(t *testing.T) {
	pair, _, _ := newHeadroomDevicePair(t, "")
	var peer *Peer
	for _, candidate := range pair.devA.peers.keyMap {
		peer = candidate
	}
	done := make(chan struct{})
	var group sync.WaitGroup
	group.Add(1)
	go func() {
		defer group.Done()
		for {
			select {
			case <-done:
				return
			default:
			}
			peer.handshake.mutex.Lock()
			peer.handshake.lastSentHandshake = time.Time{}
			peer.handshake.mutex.Unlock()
			_ = peer.SendHandshakeInitiation(false)
		}
	}()
	t.Cleanup(func() {
		close(done)
		group.Wait()
	})
	for range 100 {
		for _, spec := range []string{"<r 16>", "<b 0xabcd>", "<r 32>", ""} {
			for slot := 1; slot <= 5; slot++ {
				if err := pair.devA.IpcSet(fmt.Sprintf("i%d=%s\n", slot, spec)); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	config, err := pair.devA.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for slot := 1; slot <= 5; slot++ {
		if strings.Contains(config, fmt.Sprintf("i%d=", slot)) {
			t.Fatalf("I%d was not cleared", slot)
		}
	}
	// Exercise relay replacement through the same handshake read path.
	peerLine := "public_key=" + hex.EncodeToString(peer.handshake.remoteStatic[:]) + "\n"
	for range 100 {
		for _, path := range []string{"010203", "ff", ""} {
			config := peerLine + "relay_key=" + strings.Repeat("ab", HeaderCipherKeySize) + "\nrelay_path=" + path + "\n"
			if err := pair.devA.IpcSet(config); err != nil {
				t.Fatal(err)
			}
		}
	}
}
