//go:build with_quic

package v2rayquic

import (
	"context"
	"net"
	"sync"
	"sync/atomic"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/ctxmutex"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-quic"
	congestion_meta2 "github.com/sagernet/sing-quic/congestion_meta2"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var _ adapter.V2RayMultiplexClientTransport = (*Client)(nil)

type Client struct {
	ctx           context.Context
	dialer        N.Dialer
	serverAddr    M.Socksaddr
	tlsConfig     tls.Config
	quicConfig    *quic.Config
	connectAccess sync.Mutex
	connAccess    sync.Mutex
	pending       *pendingDial
	conn          common.TypedValue[*clientConnection]
	closeIdle     atomic.Bool
}

type pendingDial struct {
	cancel context.CancelCauseFunc
}

type clientConnection struct {
	*quic.Conn
	access    sync.Mutex
	streams   int
	closed    bool
	closeIdle *atomic.Bool
}

func (c *clientConnection) active() bool {
	c.access.Lock()
	closed := c.closed
	c.access.Unlock()
	return !closed && !common.Done(c.Context())
}

func (c *clientConnection) acquireStream() bool {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return false
	}
	c.streams++
	return true
}

func (c *clientConnection) releaseStream(keepSession bool) {
	c.access.Lock()
	c.streams--
	closed := c.closeIdle.Load() && !keepSession && c.streams == 0 && c.markClosedLocked()
	c.access.Unlock()
	if closed {
		c.CloseWithError(0, "")
	}
}

func (c *clientConnection) markClosedLocked() bool {
	if c.closed {
		return false
	}
	c.closed = true
	return true
}

func NewClient(ctx context.Context, dialer N.Dialer, serverAddr M.Socksaddr, options option.V2RayQUICOptions, tlsConfig tls.Config) (adapter.V2RayClientTransport, error) {
	quicConfig := &quic.Config{
		DisablePathMTUDiscovery: !C.IsLinux && !C.IsWindows,
	}
	if len(tlsConfig.NextProtos()) == 0 {
		tlsConfig.SetNextProtos([]string{http3.NextProtoH3})
	}
	return &Client{
		ctx:        ctx,
		dialer:     dialer,
		serverAddr: serverAddr,
		tlsConfig:  tlsConfig,
		quicConfig: quicConfig,
	}, nil
}

func (c *Client) offer(ctx context.Context) (*clientConnection, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := c.ctx.Err(); err != nil {
		return nil, err
	}
	conn := c.conn.Load()
	if conn != nil && conn.active() {
		return conn, nil
	}
	if err := ctxmutex.Lock(ctx, &c.connectAccess); err != nil {
		return nil, err
	}
	defer c.connectAccess.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := c.ctx.Err(); err != nil {
		return nil, err
	}
	conn = c.conn.Load()
	if conn != nil && conn.active() {
		return conn, nil
	}
	// The opening caller bounds establishment; the published carrier owns its
	// context until QUIC ends or the transport is reset.
	sessionCtx, cancel := context.WithCancelCause(context.WithoutCancel(ctx))
	stopInstance := context.AfterFunc(c.ctx, func() { cancel(c.ctx.Err()) })
	cancelSession := func() { stopInstance(); cancel(net.ErrClosed) }
	pending := &pendingDial{cancel: cancel}
	c.connAccess.Lock()
	c.pending = pending
	c.connAccess.Unlock()
	stopCaller := context.AfterFunc(ctx, func() { cancel(ctx.Err()) })
	conn, err := c.offerNew(sessionCtx, cancelSession)
	if !stopCaller() {
		cancel(ctx.Err())
	}
	c.connAccess.Lock()
	if c.pending != pending {
		err = net.ErrClosed
	} else {
		c.pending = nil
		if ctx.Err() != nil {
			err = ctx.Err()
		} else if sessionCtx.Err() != nil {
			err = context.Cause(sessionCtx)
		}
	}
	if err == nil {
		c.conn.Store(conn)
	}
	c.connAccess.Unlock()
	if err != nil {
		cancelSession()
		if conn != nil {
			conn.CloseWithError(0, "")
		}
		return nil, err
	}
	return conn, nil
}

func (c *Client) offerNew(ctx context.Context, cancel context.CancelFunc) (*clientConnection, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	udpConn, err := c.dialer.DialContext(adapter.ContextForMultiplexSession(ctx), N.NetworkUDP, c.serverAddr)
	if err != nil {
		return nil, err
	}
	var closeOnce sync.Once
	closeRaw := func() { closeOnce.Do(func() { udpConn.Close() }) }
	context.AfterFunc(ctx, closeRaw)
	quicConn, err := qtls.Dial(ctx, udpConn, c.tlsConfig, c.quicConfig, nil)
	if err != nil {
		closeRaw()
		return nil, err
	}
	quicConn.SetCongestionControl(congestion_meta2.NewBbrSenderWithProfile(quicConn.InitialPacketSize(), congestion_meta2.ProfileStandard))
	// quic-go does not take ownership of the conn passed to Dial:
	// when the connection ends it only stops reading.
	context.AfterFunc(quicConn.Context(), cancel)
	conn := &clientConnection{Conn: quicConn, closeIdle: &c.closeIdle}
	return conn, nil
}

func (c *Client) DialContext(ctx context.Context) (net.Conn, error) {
	for {
		conn, err := c.offer(ctx)
		if err != nil {
			return nil, err
		}
		if !conn.acquireStream() {
			continue
		}
		stream, err := conn.OpenStream()
		if err != nil {
			conn.releaseStream(false)
			return nil, err
		}
		keepSession := adapter.KeepSessionFromContext(ctx)
		return &StreamWrapper{Conn: conn.Conn, Stream: stream, onClose: func() { conn.releaseStream(keepSession) }}, nil
	}
}

func (c *Client) MultiplexEnabled() bool {
	return true
}

func (c *Client) SetKeepIdleConnections(keep bool) {
	c.closeIdle.Store(!keep)
	if !keep {
		c.CloseIdleConnections()
	}
}

func (c *Client) CloseIdleConnections() {
	conn := c.conn.Load()
	if conn == nil {
		return
	}
	conn.access.Lock()
	closed := conn.streams == 0 && conn.markClosedLocked()
	conn.access.Unlock()
	if closed {
		conn.CloseWithError(0, "")
	}
}

func (c *Client) Close() error {
	c.connAccess.Lock()
	pending := c.pending
	c.pending = nil
	conn := c.conn.Swap(nil)
	c.connAccess.Unlock()
	if pending != nil {
		pending.cancel(net.ErrClosed)
	}
	if conn != nil {
		conn.CloseWithError(0, "")
	}
	return nil
}
