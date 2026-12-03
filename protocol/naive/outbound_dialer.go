//go:build with_naive

package naive

import (
	"context"
	"net"
	"os"

	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type cronetDialer struct {
	N.Dialer
}

func (d *cronetDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	if _, tracked := common.Cast[*interrupt.Conn](conn); tracked {
		// Cronet duplicates native TCP/UDP sockets and closes the original
		// connection, removing it from its interrupt groups. Keep tracked
		// connections in its relay path so a detour switch closes the session.
		return &cronetRelayConn{conn}, nil
	}
	return conn, nil
}

// Deliberately expose no Upstream or replaceable I/O: Cronet must retain this
// connection for the entire relay lifetime instead of taking ownership of its FD.
type cronetRelayConn struct {
	net.Conn
}

func (c *cronetRelayConn) CloseWrite() error {
	if writer, ok := N.UnwrapWriter(c.Conn).(N.WriteCloser); ok {
		return writer.CloseWrite()
	}
	return os.ErrInvalid
}
