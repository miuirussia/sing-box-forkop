//go:build windows

package cronet

import "net"

func createRelayPacketSocketPair(forceUDPLoopback bool) (int, net.PacketConn, error) {
	// Windows Unix stream sockets use message mode; retain its UDP relay.
	return createPacketSocketPair(forceUDPLoopback)
}
