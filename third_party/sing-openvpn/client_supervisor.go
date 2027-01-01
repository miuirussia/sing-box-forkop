package openvpn

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-openvpn/proto"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

var errClientSessionConfiguration = E.New("client session configuration error")

type clientSession interface {
	Initialize(ctx context.Context) error
	Start()
	Done() <-chan error
	WriteDataPackets(packets [][]byte) error
	WriteDataPacketBuffers(packetBuffers []*buf.Buffer) error
	Fail(err error)
	Close() error
	Ready() bool
}

type clientSessionErrorClass int

const (
	clientSessionErrorRetryable clientSessionErrorClass = iota
	clientSessionErrorTerminal
)

func classifyClientSessionError(err error) clientSessionErrorClass {
	if err == nil {
		return clientSessionErrorRetryable
	}
	if errors.Is(err, errClientSessionConfiguration) {
		return clientSessionErrorRetryable
	}
	_, retryableAuthFailure := E.Cast[*AuthFailedTemporaryError](err)
	if retryableAuthFailure {
		return clientSessionErrorRetryable
	}
	_, tokenAuthFailure := E.Cast[*AuthTokenAuthenticationFailedError](err)
	if tokenAuthFailure {
		return clientSessionErrorRetryable
	}
	if terminalError, isTerminalError := E.Cast[interface{ Terminal() bool }](err); isTerminalError && terminalError.Terminal() {
		return clientSessionErrorTerminal
	}
	if E.IsMulti(
		err,
		ErrServerHalt,
		ErrPeerCertificateVerification,
		ErrPeerCertificateRevoked,
		ErrPeerCertificateExtUsage,
		ErrPeerCertificateKeyUsage,
		ErrPeerCertificateNSCertType,
		ErrCRLSignatureInvalid,
		ErrCRLExpired,
		ErrCRLUnavailable,
		ErrCRLIssuerKeyUsage,
		ErrMissingServer,
		ErrUnsupportedProtocol,
		ErrUnsupportedMode,
		ErrMissingStaticKey,
		ErrCompressionNotSupported,
		ErrOptionNotSupported,
		ErrMissingCAOrPeerFingerprint,
		ErrInvalidAllowCompression,
		ErrAllowCompressionConflict,
		ErrPullFilterRejected,
		ErrCompressionPushRejected,
		ErrCipherNegotiationFailed,
		ErrChallengeCanceled,
		ErrPingExitTimeout,
		ErrInactiveTimeout,
		ErrSessionTimeout,
	) {
		return clientSessionErrorTerminal
	}
	_, isUnknownAuthorityError := E.Cast[x509.UnknownAuthorityError](err)
	if isUnknownAuthorityError {
		return clientSessionErrorTerminal
	}
	_, isHostnameError := E.Cast[x509.HostnameError](err)
	if isHostnameError {
		return clientSessionErrorTerminal
	}
	_, isCertificateInvalidError := E.Cast[x509.CertificateInvalidError](err)
	if isCertificateInvalidError {
		return clientSessionErrorTerminal
	}
	return clientSessionErrorRetryable
}

func (c *Client) runSupervisor(ctx context.Context) {
	defer close(c.lifecycle.supervisorDone)
	defer c.closeSupervisorReadableState()
	cursor := clientConnectionCursor{attempts: 1}
	var activeCtx context.Context
	for ctx.Err() == nil {
		c.lifecycle.access.Lock()
		if c.lifecycle.suspended {
			changed := c.lifecycle.stateChanged
			c.lifecycle.access.Unlock()
			select {
			case <-ctx.Done():
				return
			case <-changed:
				continue
			}
		}
		if activeCtx == nil || activeCtx.Err() != nil {
			activeCtx, c.lifecycle.cancelActive = context.WithCancel(ctx)
		}
		attemptCtx, cancel := context.WithCancel(activeCtx)
		c.lifecycle.cancelAttempt = cancel
		c.lifecycle.access.Unlock()

		retry := c.runAttempt(activeCtx, attemptCtx, &cursor)
		if attemptCtx.Err() != nil {
			cursor.attempts = 1
		}
		cancel()
		if !retry {
			return
		}
	}
}

func (c *Client) runAttempt(ctx, attemptCtx context.Context, cursor *clientConnectionCursor) bool {
	if c.mode == ModeTLS {
		var previous TunnelConfiguration
		if cursor.connected {
			previous = c.tunnel.Load().snapshot()
		}
		err := c.authentication.acquireSessionCredentials(ctx, c.options.Authentication, previous)
		if err != nil {
			return !c.setTerminalError(ctx, err)
		}
	}
	if attemptCtx.Err() != nil {
		return true
	}
	remote := c.remotes[cursor.remoteIndex]
	remote.addressIndex = cursor.addressIndex
	established, sessionErr := c.runSession(attemptCtx, remote, cursor.connected)
	if established {
		cursor.connected = true
		cursor.attempts = 0
	}
	if attemptCtx.Err() != nil {
		return true
	}
	if sessionErr == nil {
		return false
	}
	if cursor.addressIndex > 0 && errors.Is(sessionErr, ErrRemoteAddressExhausted) {
		cursor.nextRemote(len(c.remotes))
		return true
	}
	retryNow, replacementErr := c.authentication.interceptAuthChallenge(ctx, c.options.Authentication, sessionErr)
	if retryNow {
		return true
	}
	if replacementErr != nil {
		sessionErr = replacementErr
	}
	if classifyClientSessionError(sessionErr) == clientSessionErrorTerminal {
		return !c.setTerminalError(ctx, sessionErr)
	}
	c.lifecycle.access.Lock()
	if attemptCtx.Err() != nil {
		c.lifecycle.access.Unlock()
		return true
	}
	c.lifecycle.lastError = sessionErr
	c.signalStateChangedLocked()
	c.lifecycle.access.Unlock()
	delay := c.retrySession(cursor, sessionErr, established)
	if c.options.Logger != nil {
		status := " failed; retrying in "
		if established {
			status = " ended; retrying in "
		}
		if errors.Is(sessionErr, errClientSessionConfiguration) {
			c.options.Logger.ErrorContext(ctx, "session with ", remote.address, " over ", remote.remote.Protocol, status, delay, ": ", sessionErr)
		} else {
			c.options.Logger.DebugContext(ctx, "session with ", remote.address, " over ", remote.remote.Protocol, status, delay, ": ", sessionErr)
		}
	}
	select {
	case <-attemptCtx.Done():
	case <-time.After(delay):
	}
	return true
}

func (c *Client) closeSupervisorReadableState() {
	c.lifecycle.access.Lock()
	if !c.lifecycle.closed && c.lifecycle.terminalError == nil {
		c.lifecycle.closed = true
		c.lifecycle.currentSession = nil
	}
	c.signalStateChangedLocked()
	c.lifecycle.access.Unlock()
}

func (c *Client) runSession(ctx context.Context, remote clientRemote, reconnecting bool) (bool, error) {
	tunnel := c.newTunnel(remote)
	var session clientSession
	var err error
	if c.mode == ModeStaticKey {
		session, err = newStaticKeyClientSession(c.options, remote, tunnel)
	} else {
		session, err = newTLSClient(c.options, &c.authentication, reconnecting, remote, tunnel)
	}
	if err != nil {
		return false, err
	}
	defer func() {
		_ = session.Close()
		tunnel.loops.Wait()
		c.dataPlane.incomingDataPackets.Drain((*buf.Buffer).Release)
		c.clearCurrentSession(session)
	}()
	stop := context.AfterFunc(ctx, func() {
		_ = session.Close()
	})
	defer stop()
	err = session.Initialize(ctx)
	c.lifecycle.access.Lock()
	if ctx.Err() != nil {
		c.lifecycle.access.Unlock()
		return false, ctx.Err()
	}
	c.tunnel.Store(tunnel)
	if err != nil {
		c.lifecycle.access.Unlock()
		return false, err
	}
	c.authentication.completeLogin()
	c.lifecycle.lastError = nil
	c.lifecycle.currentSession = session
	c.signalStateChangedLocked()
	c.lifecycle.access.Unlock()
	session.Start()
	if c.options.Logger != nil {
		if reconnecting {
			c.options.Logger.InfoContext(ctx, "tunnel re-established to ", remote.address, " over ", remote.remote.Protocol)
		} else {
			c.options.Logger.InfoContext(ctx, "tunnel established to ", remote.address, " over ", remote.remote.Protocol)
		}
	}
	return true, <-session.Done()
}

func (c *Client) checkSessionMaterial() error {
	if c.mode == ModeStaticKey {
		_, err := loadStaticKeyMaterialFromSource(c.options.StaticKey)
		if err != nil {
			return E.Cause(err, "load static key")
		}
		return nil
	}
	_, _, err := newTLSClientProtection(c.options)
	if err != nil {
		return E.Cause(err, "load control channel key")
	}
	_, err = buildTLSClientConfiguration(c.options)
	if err != nil {
		return E.Cause(err, "load TLS configuration")
	}
	return nil
}

func (c *Client) clearCurrentSession(session clientSession) {
	c.lifecycle.access.Lock()
	if c.lifecycle.currentSession == session {
		c.lifecycle.currentSession = nil
	}
	c.signalStateChangedLocked()
	c.lifecycle.access.Unlock()
}

func (c *Client) signalStateChanged() {
	c.lifecycle.access.Lock()
	c.signalStateChangedLocked()
	c.lifecycle.access.Unlock()
}

func (c *Client) signalStateChangedLocked() {
	close(c.lifecycle.stateChanged)
	c.lifecycle.stateChanged = make(chan struct{})
}

func (c *Client) setTerminalError(ctx context.Context, err error) bool {
	c.lifecycle.access.Lock()
	defer c.lifecycle.access.Unlock()
	if ctx.Err() != nil {
		return false
	}
	c.lifecycle.terminalError = err
	c.signalStateChangedLocked()
	return true
}

func (c *Client) readySession() clientSession {
	c.lifecycle.access.Lock()
	defer c.lifecycle.access.Unlock()
	return c.readySessionLocked()
}

func (c *Client) readySessionLocked() clientSession {
	if c.lifecycle.closed || c.lifecycle.suspended || c.lifecycle.terminalError != nil || c.lifecycle.currentSession == nil || !c.lifecycle.currentSession.Ready() {
		return nil
	}
	return c.lifecycle.currentSession
}

type clientRemote struct {
	remote           Remote
	address          string
	transportNetwork string
	addressIndex     int
}

func (r clientRemote) dial(ctx context.Context, transport ClientTransportOptions) (proto.PacketConnection, error) {
	var connection net.Conn
	var err error
	if transport.DialContextWithAddressIndex != nil {
		connection, err = transport.DialContextWithAddressIndex(ctx, r.transportNetwork, r.address, r.addressIndex)
	} else if transport.DialContext != nil {
		connection, err = transport.DialContext(ctx, r.transportNetwork, r.address)
	} else {
		connection, err = (&net.Dialer{}).DialContext(ctx, r.transportNetwork, r.address)
	}
	if err != nil {
		return nil, err
	}
	packetConnection, err := proto.NewPacketConnection(connection, r.remote.Protocol)
	if err != nil {
		_ = connection.Close()
		return nil, err
	}
	return packetConnection, nil
}

func resolveClientRemotes(options *ClientOptions) ([]clientRemote, error) {
	if len(options.Transport.Remotes) == 0 {
		return nil, ErrMissingServer
	}
	globalProtocol, _, err := resolveTransportProtocol(options.Transport.Protocol)
	if err != nil {
		return nil, err
	}
	remotes := make([]clientRemote, 0, len(options.Transport.Remotes))
	for remoteIndex, remote := range options.Transport.Remotes {
		if remote.Host == "" || strings.ContainsAny(remote.Host, " \t\r\n") ||
			strings.HasPrefix(remote.Host, "[") || strings.HasSuffix(remote.Host, "]") {
			return nil, E.Extend(ErrOptionNotSupported, "invalid remote host at index ", remoteIndex)
		}
		if remote.Port == 0 {
			return nil, E.Extend(ErrOptionNotSupported, "empty remote port at index ", remoteIndex)
		}
		protocol := remote.Protocol
		if protocol == "" {
			protocol = globalProtocol
		}
		remoteProtocol, transportNetwork, protocolErr := resolveTransportProtocol(protocol)
		if protocolErr != nil {
			return nil, protocolErr
		}
		remote.Protocol = remoteProtocol
		remotes = append(remotes, clientRemote{
			remote: remote, address: net.JoinHostPort(remote.Host, strconv.Itoa(int(remote.Port))), transportNetwork: transportNetwork,
		})
	}
	if options.Transport.RemoteRandom {
		err = secureShuffleClientRemotes(remotes)
		if err != nil {
			return nil, err
		}
	}
	return remotes, nil
}

func secureShuffleClientRemotes(remotes []clientRemote) error {
	for index := len(remotes) - 1; index > 0; index-- {
		randomIndex, err := cryptorand.Int(cryptorand.Reader, big.NewInt(int64(index+1)))
		if err != nil {
			return err
		}
		swapIndex := int(randomIndex.Int64())
		remotes[index], remotes[swapIndex] = remotes[swapIndex], remotes[index]
	}
	return nil
}
