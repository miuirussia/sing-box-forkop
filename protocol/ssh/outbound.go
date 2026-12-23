package ssh

import (
	"bytes"
	"context"
	"encoding/base64"
	"math/rand"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/ctxmutex"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/interrupt"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service/filemanager"

	"golang.org/x/crypto/ssh"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.SSHOutboundOptions](registry, C.TypeSSH, NewOutbound)
}

var (
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
	_ adapter.IdleConnectionKeeper    = (*Outbound)(nil)
	_ adapter.OutboundWithMultiplex   = (*Outbound)(nil)
)

type Outbound struct {
	outbound.Adapter
	logger            logger.ContextLogger
	dialer            N.Dialer
	serverAddr        M.Socksaddr
	user              string
	hostKey           []ssh.PublicKey
	hostKeyAlgorithms []string
	cipher            []string
	mac               []string
	kexAlgorithm      []string
	clientVersion     string
	authMethod        []ssh.AuthMethod
	connectAccess     sync.Mutex
	clientAccess      sync.Mutex
	clientCancel      context.CancelFunc
	clientConn        net.Conn
	client            *ssh.Client
	streams           int
	closeIdle         bool
	closed            bool
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.SSHOutboundOptions) (adapter.Outbound, error) {
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())
	if err != nil {
		return nil, err
	}
	outbound := &Outbound{
		Adapter:           outbound.NewAdapterWithDialerOptions(C.TypeSSH, tag, []string{N.NetworkTCP}, options.DialerOptions, N.NetworkTCP),
		logger:            logger,
		dialer:            outboundDialer,
		serverAddr:        options.ServerOptions.Build(),
		user:              options.User,
		hostKeyAlgorithms: options.HostKeyAlgorithms,
		cipher:            options.Cipher,
		mac:               options.MAC,
		kexAlgorithm:      options.KexAlgorithm,
		clientVersion:     options.ClientVersion,
	}
	if outbound.serverAddr.Port == 0 {
		outbound.serverAddr.Port = 22
	}
	if outbound.user == "" {
		outbound.user = "root"
	}
	if outbound.clientVersion == "" {
		outbound.clientVersion = randomVersion()
	}
	if options.Password != "" {
		outbound.authMethod = append(outbound.authMethod, ssh.Password(options.Password))
	}
	if len(options.PrivateKey) > 0 || options.PrivateKeyPath != "" {
		var privateKey []byte
		if len(options.PrivateKey) > 0 {
			privateKey = []byte(strings.Join(options.PrivateKey, "\n"))
		} else {
			var err error
			privateKey, err = filemanager.ReadFile(ctx, os.ExpandEnv(options.PrivateKeyPath))
			if err != nil {
				return nil, E.Cause(err, "read private key")
			}
		}
		var signer ssh.Signer
		var err error
		if options.PrivateKeyPassphrase == "" {
			signer, err = ssh.ParsePrivateKey(privateKey)
		} else {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(privateKey, []byte(options.PrivateKeyPassphrase))
		}
		if err != nil {
			return nil, E.Cause(err, "parse private key")
		}
		outbound.authMethod = append(outbound.authMethod, ssh.PublicKeys(signer))
	}
	if len(options.HostKey) > 0 {
		for _, hostKey := range options.HostKey {
			key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(hostKey))
			if err != nil {
				return nil, E.Cause(err, "parse host key: ", hostKey)
			}
			outbound.hostKey = append(outbound.hostKey, key)
		}
	}
	return outbound, nil
}

func randomVersion() string {
	version := "SSH-2.0-OpenSSH_"
	if rand.Intn(2) == 0 {
		version += "7." + strconv.Itoa(rand.Intn(10))
	} else {
		version += "8." + strconv.Itoa(rand.Intn(9))
	}
	return version
}

func (s *Outbound) connect(ctx context.Context) (*ssh.Client, error) {
	if err := ctxmutex.Lock(ctx, &s.connectAccess); err != nil {
		return nil, err
	}
	defer s.connectAccess.Unlock()
	s.clientAccess.Lock()
	if err := ctx.Err(); err != nil {
		s.clientAccess.Unlock()
		return nil, err
	}
	if s.closed {
		s.clientAccess.Unlock()
		return nil, net.ErrClosed
	}
	if s.client != nil {
		if !interrupt.IsRetired(s.clientConn) {
			s.streams++
			client := s.client
			s.clientAccess.Unlock()
			return client, nil
		}
		// The detour already owns this session's Close, which may be blocked.
		// New streams must use the current path instead of crediting that session
		// to a newer probe generation. Its waiter releases the retired client.
		s.client, s.clientConn = nil, nil
	}
	// The carrier may retain this context after dialing. Only establishment is
	// tied to the opening caller; the published session owns cancellation.
	sessionCtx, cancelContext := context.WithCancelCause(context.WithoutCancel(ctx))
	cancel := func() { cancelContext(net.ErrClosed) }
	s.clientCancel = cancel
	s.clientAccess.Unlock()
	stopCaller := context.AfterFunc(ctx, func() { cancelContext(ctx.Err()) })
	published := false
	defer func() {
		stopCaller()
		if !published {
			cancel()
			s.clientAccess.Lock()
			s.clientCancel = nil
			s.clientAccess.Unlock()
		}
	}()

	conn, err := s.dialer.DialContext(adapter.ContextForMultiplexSession(sessionCtx), N.NetworkTCP, s.serverAddr)
	if err != nil {
		return nil, sshConnectError(ctx, sessionCtx, err)
	}
	handshakeTimer := time.AfterFunc(C.TCPTimeout, func() { cancelContext(context.DeadlineExceeded) })
	defer handshakeTimer.Stop()
	context.AfterFunc(sessionCtx, func() {
		_ = conn.Close()
	})
	config := &ssh.ClientConfig{
		User:              s.user,
		Auth:              s.authMethod,
		ClientVersion:     s.clientVersion,
		HostKeyAlgorithms: s.hostKeyAlgorithms,
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			if len(s.hostKey) == 0 {
				return nil
			}
			serverKey := key.Marshal()
			for _, hostKey := range s.hostKey {
				if bytes.Equal(serverKey, hostKey.Marshal()) {
					return nil
				}
			}
			return E.New("host key mismatch, server send ", key.Type(), " ", base64.StdEncoding.EncodeToString(serverKey))
		},
	}
	if len(s.cipher) > 0 {
		config.Ciphers = s.cipher
	}
	if len(s.mac) > 0 {
		config.MACs = s.mac
	}
	if len(s.kexAlgorithm) > 0 {
		config.KeyExchanges = s.kexAlgorithm
	}
	clientConn, chans, reqs, err := ssh.NewClientConn(conn, s.serverAddr.Addr.String(), config)
	if err != nil {
		conn.Close()
		return nil, E.Cause(sshConnectError(ctx, sessionCtx, err), "connect to ssh server")
	}

	client := ssh.NewClient(clientConn, chans, reqs)
	s.clientAccess.Lock()
	if !stopCaller() {
		cancelContext(ctx.Err())
	}
	if !handshakeTimer.Stop() {
		cancelContext(context.DeadlineExceeded)
	}
	if sessionCtx.Err() != nil || ctx.Err() != nil || s.closed {
		s.clientAccess.Unlock()
		client.Close()
		return nil, E.Cause(sshConnectError(ctx, sessionCtx, net.ErrClosed), "connect to ssh server")
	}
	s.clientConn = conn
	s.client = client
	s.streams = 1
	published = true
	s.clientAccess.Unlock()

	go func() {
		client.Wait()
		cancel()
		conn.Close()
		s.clientAccess.Lock()
		if s.client == client {
			s.client = nil
			s.clientConn = nil
			s.clientCancel = nil
			s.streams = 0
		}
		s.clientAccess.Unlock()
	}()

	return client, nil
}

func sshConnectError(callerCtx, sessionCtx context.Context, err error) error {
	if callerErr := callerCtx.Err(); callerErr != nil {
		return callerErr
	}
	if sessionErr := context.Cause(sessionCtx); sessionErr != nil {
		return sessionErr
	}
	return err
}

func (s *Outbound) InterfaceUpdated(ctx context.Context) {
	_ = s.closeClient(false)
}

func (s *Outbound) closeClient(closed bool) error {
	s.clientAccess.Lock()
	s.closed = s.closed || closed
	if s.clientCancel != nil {
		s.clientCancel()
		s.clientCancel = nil
	}
	clientConn := s.clientConn
	s.client, s.clientConn = nil, nil
	s.streams = 0
	s.clientAccess.Unlock()
	return common.Close(clientConn)
}

func (s *Outbound) MultiplexEnabled() bool {
	return true
}

func (s *Outbound) SetKeepIdleConnections(keep bool) {
	s.clientAccess.Lock()
	s.closeIdle = !keep
	s.clientAccess.Unlock()
	if !keep {
		s.CloseIdleConnections()
	}
}

func (s *Outbound) CloseIdleConnections() {
	s.clientAccess.Lock()
	if s.client == nil || s.streams > 0 {
		s.clientAccess.Unlock()
		return
	}
	clientConn := s.clientConn
	cancel := s.clientCancel
	s.client = nil
	s.clientConn = nil
	s.clientCancel = nil
	s.clientAccess.Unlock()
	if cancel != nil {
		cancel()
	}
	common.Close(clientConn)
}

func (s *Outbound) releaseStream(client *ssh.Client, keepSession bool) {
	s.clientAccess.Lock()
	if s.client != client {
		s.clientAccess.Unlock()
		return
	}
	s.streams--
	if !s.closeIdle || keepSession || s.streams > 0 {
		s.clientAccess.Unlock()
		return
	}
	clientConn := s.clientConn
	cancel := s.clientCancel
	s.client = nil
	s.clientConn = nil
	s.clientCancel = nil
	s.clientAccess.Unlock()
	if cancel != nil {
		cancel()
	}
	common.Close(clientConn)
}

func (s *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	scope.Add(func() error {
		return s.closeClient(true)
	})
	return nil
}

func (s *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	client, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := client.DialContext(ctx, network, destination.String())
	if err != nil {
		s.releaseStream(client, false)
		return nil, err
	}
	keepSession := adapter.KeepSessionFromContext(ctx)
	return &chanConnWrapper{Conn: conn, onClose: func() { s.releaseStream(client, keepSession) }}, nil
}

func (s *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

type chanConnWrapper struct {
	net.Conn
	closeOnce sync.Once
	onClose   func()
}

func (c *chanConnWrapper) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(c.onClose)
	return err
}

func (c *chanConnWrapper) SetDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *chanConnWrapper) SetReadDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *chanConnWrapper) SetWriteDeadline(t time.Time) error {
	return os.ErrInvalid
}
