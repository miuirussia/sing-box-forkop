//go:build unix

package cronet

import "net"

func createRelayPacketSocketPair(forceUDPLoopback bool) (int, net.PacketConn, error) {
	if forceUDPLoopback {
		return createPacketSocketPair(true)
	}
	// Datagram peers do not receive EOF when a quiet relay is retired. Cronet
	// already supports two-byte length framing on Unix stream sockets and maps
	// their EOF to ERR_CONNECTION_CLOSED, scoped to this socket alone.
	fd, conn, err := createSocketPair()
	if err != nil {
		return -1, nil, err
	}
	return fd, &framedPacketConn{Conn: conn}, nil
}
