package proxybridge

import (
	std_bufio "bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/service"
)

type Bridge struct {
	ctx           context.Context
	logger        logger.ContextLogger
	tag           string
	dialer        N.Dialer
	connection    adapter.ConnectionManager
	tcpListener   *net.TCPListener
	username      string
	password      string
	authenticator *auth.Authenticator
	access        sync.Mutex
	closed        bool
	pending       map[*net.TCPConn]struct{}
}

func New(ctx context.Context, logger logger.ContextLogger, tag string, dialer N.Dialer) (*Bridge, error) {
	username := randomHex(16)
	password := randomHex(16)
	return &Bridge{
		ctx:           ctx,
		logger:        logger,
		tag:           tag,
		dialer:        dialer,
		connection:    service.FromContext[adapter.ConnectionManager](ctx),
		username:      username,
		password:      password,
		authenticator: auth.NewAuthenticator([]auth.User{{Username: username, Password: password}}),
		pending:       make(map[*net.TCPConn]struct{}),
	}, nil
}

func (b *Bridge) Start() error {
	tcpListener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	b.tcpListener = tcpListener
	go b.acceptLoop()
	return nil
}

func randomHex(size int) string {
	raw := make([]byte, size)
	rand.Read(raw)
	return hex.EncodeToString(raw)
}

func (b *Bridge) Port() uint16 {
	return M.SocksaddrFromNet(b.tcpListener.Addr()).Port
}

func (b *Bridge) Username() string {
	return b.username
}

func (b *Bridge) Password() string {
	return b.password
}

func (b *Bridge) Close() error {
	b.access.Lock()
	if b.closed {
		b.access.Unlock()
		return nil
	}
	b.closed = true
	pending := b.pending
	b.pending = nil
	b.access.Unlock()
	err := common.Close(common.PtrOrNil(b.tcpListener))
	for conn := range pending {
		_ = conn.Close()
	}
	return err
}

func (b *Bridge) acceptLoop() {
	for {
		tcpConn, err := b.tcpListener.AcceptTCP()
		if err != nil {
			return
		}
		b.access.Lock()
		if b.closed {
			b.access.Unlock()
			tcpConn.Close()
			return
		}
		b.pending[tcpConn] = struct{}{}
		b.access.Unlock()
		go b.handshake(tcpConn)
	}
}

func (b *Bridge) handshake(conn *net.TCPConn) {
	ctx := log.ContextWithNewID(b.ctx)
	_ = conn.SetDeadline(time.Now().Add(C.TCPTimeout))
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	defer func() {
		b.access.Lock()
		delete(b.pending, conn)
		b.access.Unlock()
	}()
	handler := &handshakeHandler{Bridge: b, conn: conn, stop: stop}
	err := socks.HandleConnectionEx(ctx, conn, std_bufio.NewReader(conn), b.authenticator, handler, nil, 0, M.SocksaddrFromNet(conn.RemoteAddr()), nil)
	N.CloseOnHandshakeFailure(conn, nil, err)
	if err != nil {
		if E.IsClosedOrCanceled(err) {
			b.logger.DebugContext(ctx, E.Cause(err, b.tag, " connection closed"))
		} else {
			b.logger.ErrorContext(ctx, E.Cause(err, b.tag))
		}
	}
}

type handshakeHandler struct {
	*Bridge
	conn *net.TCPConn
	stop func() bool
}

func (h *handshakeHandler) transfer() bool {
	if !h.stop() || h.ctx.Err() != nil {
		h.conn.Close()
		return false
	}
	h.access.Lock()
	delete(h.pending, h.conn)
	closed := h.closed
	h.access.Unlock()
	if closed || h.conn.SetDeadline(time.Time{}) != nil {
		h.conn.Close()
		return false
	}
	return true
}

func (h *handshakeHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if h.transfer() {
		h.Bridge.NewConnectionEx(ctx, conn, source, destination, onClose)
	}
}

func (h *handshakeHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if h.transfer() {
		h.Bridge.NewPacketConnectionEx(ctx, conn, source, destination, onClose)
	} else {
		conn.Close()
	}
}

func (b *Bridge) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	var metadata adapter.InboundContext
	metadata.Source = source
	metadata.Destination = destination
	metadata.Network = N.NetworkTCP
	b.logger.InfoContext(ctx, b.tag, " connection to ", metadata.Destination)
	b.connection.NewConnection(ctx, b.dialer, conn, metadata, onClose)
}

func (b *Bridge) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	var metadata adapter.InboundContext
	metadata.Source = source
	metadata.Destination = destination
	metadata.Network = N.NetworkUDP
	b.logger.InfoContext(ctx, b.tag, " packet connection to ", metadata.Destination)
	b.connection.NewPacketConnection(ctx, b.dialer, conn, metadata, onClose)
}
