package device

import (
	"encoding/hex"
	"testing"
)

func TestHybridTunnelWithObfuscation(t *testing.T) {
	for name, config := range map[string]string{
		"plain":     "",
		"padding":   "s1=16\ns2=16\ns3=16\ns4=16\n",
		"protected": "s1=16\ns2=16\ns3=16\ns4=16\nheader_protection_key=" + hex.EncodeToString(newHeaderKey(t)) + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			pair, peer := newObfuscatedPair(t, config)
			peer.SetHybridHandshake(true)
			pair.devB.peers.RLock()
			for _, remote := range pair.devB.peers.keyMap {
				remote.SetHybridHandshake(true)
			}
			pair.devB.peers.RUnlock()
			want := buildIPv4Packet(testIPA, testIPB, 100)
			awaitPacket(t, pair.tunB, want, func() { pair.tunA.toDevice <- want })
			reply := buildIPv4Packet(testIPB, testIPA, 110)
			awaitPacket(t, pair.tunA, reply, func() { pair.tunB.toDevice <- reply })
		})
	}
}
