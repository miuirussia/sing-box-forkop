package openvpn

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-openvpn/proto"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

type Client struct {
	options        ClientOptions
	mode           string
	remotes        []clientRemote
	lifecycle      clientLifecycle
	dataPlane      clientDataPlane
	authentication clientAuthenticationSession
	tunnel         atomic.Pointer[clientTunnel]
	dispatcher     clientTunnelConfigurationDispatcher
}

type clientLifecycle struct {
	access           sync.Mutex
	closeOnce        sync.Once
	started          bool
	closed           bool
	suspended        bool
	cancelActive     context.CancelFunc
	cancelAttempt    context.CancelFunc
	stateChanged     chan struct{}
	terminalError    error
	lastError        error
	supervisorCancel context.CancelFunc
	supervisorDone   chan struct{}
	currentSession   clientSession
	closeErr         error
}

func NewClient(options ClientOptions) (*Client, error) {
	if options.Context == nil {
		options.Context = context.Background()
	}
	if options.IncomingPacketHeadroom == nil {
		options.IncomingPacketHeadroom = func() int { return 0 }
	}
	remotes, err := resolveClientRemotes(&options)
	if err != nil {
		return nil, err
	}
	if options.DataChannel.Fragment > 0 {
		for _, remote := range remotes {
			if strings.HasPrefix(remote.remote.Protocol, "tcp") {
				return nil, E.Extend(ErrOptionNotSupported, "fragment with tcp remote")
			}
		}
	}
	mode, err := validateMode(options.Mode)
	if err != nil {
		return nil, err
	}
	if options.Pull.RouteNoPull && !options.Pull.Enabled {
		return nil, E.Extend(ErrOptionNotSupported, "route_nopull without pull")
	}
	if mode == ModeStaticKey {
		if !options.StaticKey.IsSet() {
			return nil, ErrMissingStaticKey
		}
		if options.Timing.RenegotiationInterval > 0 {
			return nil, E.Extend(ErrOptionNotSupported, "reneg_sec in static mode")
		}
		if options.Pull.Enabled {
			return nil, E.Extend(ErrOptionNotSupported, "pull in static mode")
		}
		if options.Pull.RouteNoPull {
			return nil, E.Extend(ErrOptionNotSupported, "route_nopull in static mode")
		}
		if options.Authentication.Username != "" || options.Authentication.Password != "" || options.Authentication.StaticChallenge != "" {
			return nil, E.Extend(ErrOptionNotSupported, "username/password in static mode")
		}
	}
	compressionSettingsValue, err := resolveCompressionSettings(options.DataChannel.Compression, options.DataChannel.CompressionLZO)
	if err != nil {
		return nil, err
	}
	allowCompressionPolicyValue, err := resolveEffectiveAllowCompressionPolicy(
		options.DataChannel.AllowCompression,
		compressionSettingsValue,
	)
	if err != nil {
		return nil, err
	}
	err = validateImplementedClientOptions(options)
	if err != nil {
		return nil, err
	}
	if options.DataChannel.MSSFix == 0 && !options.DataChannel.MSSFixDisabled {
		if options.DataChannel.Fragment > 0 {
			options.DataChannel.MSSFix = options.DataChannel.Fragment
			options.DataChannel.MSSFixMode = MSSFixModeMTU
		} else if options.DataChannel.MTU == 0 || options.DataChannel.MTU == 1500 {
			options.DataChannel.MSSFix = defaultMSSFix
			options.DataChannel.MSSFixMode = MSSFixModeMTU
		} else {
			options.DataChannel.MSSFix = options.DataChannel.MTU
			options.DataChannel.MSSFixMode = MSSFixModeFixed
		}
	}
	if mode == ModeTLS {
		if options.Timing.TLSTimeout == 0 {
			options.Timing.TLSTimeout = proto.InitialRetransmissionTimeout
		}
		if options.Timing.HandWindow == 0 {
			options.Timing.HandWindow = tlsHandshakeTotalDuration
		}
		if options.Timing.RenegotiationInterval == 0 && !options.Timing.RenegotiationDisabled {
			options.Timing.RenegotiationInterval = defaultRenegotiationInterval
		}
	}
	client := &Client{
		options: options,
		mode:    mode,
		remotes: remotes,
		lifecycle: clientLifecycle{
			stateChanged: make(chan struct{}),
		},
		dataPlane: clientDataPlane{
			options:                options.DataChannel,
			incomingPacketHeadroom: options.IncomingPacketHeadroom,
			allowCompressionPolicy: allowCompressionPolicyValue,
			compression:            compressionSettingsValue,
			incomingDataPackets:    newDataPacketQueueWithCapacity[*buf.Buffer](dataPacketQueueCapacity),
		},
		authentication: clientAuthenticationSession{
			updated: make(chan struct{}),
		},
	}
	// Read here too: sing-box check builds a client and never starts it.
	err = client.checkSessionMaterial()
	if err != nil {
		return nil, err
	}
	if options.OnTunnelConfiguration != nil {
		client.dispatcher.ready = sync.NewCond(&sync.Mutex{})
	}
	client.tunnel.Store(&clientTunnel{configuration: buildInitialTunnelConfiguration(options)})
	return client, nil
}

func (c *Client) Start() error {
	c.lifecycle.access.Lock()
	if c.lifecycle.started {
		c.lifecycle.access.Unlock()
		return nil
	}
	if c.lifecycle.closed {
		c.lifecycle.access.Unlock()
		return ErrClientClosed
	}
	err := c.checkSessionMaterial()
	if err != nil {
		c.lifecycle.access.Unlock()
		return err
	}
	supervisorContext, cancelSupervisor := context.WithCancel(c.options.Context)
	c.lifecycle.supervisorCancel = cancelSupervisor
	c.lifecycle.supervisorDone = make(chan struct{})
	c.lifecycle.started = true
	c.lifecycle.access.Unlock()
	if c.options.OnTunnelConfiguration != nil {
		go c.dispatchTunnelConfigurations()
	}
	go c.runSupervisor(supervisorContext)
	return nil
}

type ClientStatus struct {
	Ready bool
	// Suspended reports that the client is idle until Resume is called.
	Suspended     bool
	TerminalError error
	// LastError is why the latest session failed or ended, until another one is established.
	LastError error
}

func (c *Client) Status() ClientStatus {
	c.lifecycle.access.Lock()
	defer c.lifecycle.access.Unlock()
	status := ClientStatus{
		Ready:         c.readySessionLocked() != nil,
		Suspended:     c.lifecycle.suspended,
		TerminalError: c.lifecycle.terminalError,
		LastError:     c.lifecycle.lastError,
	}
	if c.lifecycle.closed && status.TerminalError == nil {
		status.TerminalError = ErrClientClosed
	}
	return status
}

// StatusUpdated must be called before Status, so that no change between the two is missed.
func (c *Client) StatusUpdated() <-chan struct{} {
	c.lifecycle.access.Lock()
	defer c.lifecycle.access.Unlock()
	return c.lifecycle.stateChanged
}

func (c *Client) Ready() bool {
	return c.readySession() != nil
}

func (c *Client) WaitReady(ctx context.Context) error {
	for {
		c.lifecycle.access.Lock()
		stateChanged := c.lifecycle.stateChanged
		terminalError := c.lifecycle.terminalError
		closed := c.lifecycle.closed
		suspended := c.lifecycle.suspended
		ready := c.readySessionLocked() != nil
		c.lifecycle.access.Unlock()
		if terminalError != nil {
			return terminalError
		}
		if closed {
			return ErrClientClosed
		}
		if suspended {
			return ErrClientSuspended
		}
		if ready {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-stateChanged:
		}
	}
}

func (c *Client) Suspend() {
	c.lifecycle.access.Lock()
	defer c.lifecycle.access.Unlock()
	if c.lifecycle.suspended || c.lifecycle.closed {
		return
	}
	c.lifecycle.suspended = true
	if c.lifecycle.cancelActive != nil {
		c.lifecycle.cancelActive()
	}
	c.lifecycle.currentSession = nil
	c.authentication.access.Lock()
	c.authentication.clearChallengeLocked()
	c.authentication.access.Unlock()
	c.signalStateChangedLocked()
}

func (c *Client) Resume() {
	c.lifecycle.access.Lock()
	defer c.lifecycle.access.Unlock()
	if c.lifecycle.suspended {
		c.lifecycle.suspended = false
		c.lifecycle.lastError = nil
		c.signalStateChangedLocked()
	}
}

func (c *Client) RestartSession() {
	c.lifecycle.access.Lock()
	defer c.lifecycle.access.Unlock()
	if c.lifecycle.cancelAttempt != nil {
		c.lifecycle.cancelAttempt()
	}
	c.lifecycle.currentSession = nil
	c.lifecycle.lastError = nil
	c.signalStateChangedLocked()
}

func (c *Client) Close() error {
	c.lifecycle.closeOnce.Do(func() {
		var supervisorDone chan struct{}
		var currentSession clientSession
		c.lifecycle.access.Lock()
		c.lifecycle.closed = true
		c.signalStateChangedLocked()
		if c.lifecycle.supervisorCancel != nil {
			c.lifecycle.supervisorCancel()
		}
		supervisorDone = c.lifecycle.supervisorDone
		currentSession = c.lifecycle.currentSession
		c.lifecycle.currentSession = nil
		c.lifecycle.access.Unlock()
		c.authentication.close()
		c.dispatcher.stop()
		if currentSession != nil {
			c.lifecycle.closeErr = currentSession.Close()
		}
		if supervisorDone != nil {
			<-supervisorDone
		}
	})
	return c.lifecycle.closeErr
}
