package dialer

import (
	"context"
	"net"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type DirectDialer interface {
	IsEmpty() bool
}

type DetourDialer struct {
	outboundManager         adapter.OutboundManager
	detour                  string
	defaultOutbound         bool
	disableEmptyDirectCheck bool
	dialer                  N.Dialer
	initOnce                sync.Once
	initErr                 error
	owner                   *detourOwner
}

func NewDetour(outboundManager adapter.OutboundManager, tag string, disableEmptyDirectCheck bool) N.Dialer {
	dialer, _ := NewDetourWithReference(outboundManager, option.OutboundReference{Tag: tag}, disableEmptyDirectCheck)
	return dialer
}

func NewDetourWithReference(outboundManager adapter.OutboundManager, reference option.OutboundReference, disableEmptyDirectCheck bool) (N.Dialer, error) {
	dialer := &DetourDialer{
		outboundManager:         outboundManager,
		disableEmptyDirectCheck: disableEmptyDirectCheck,
	}
	dialer.detour = reference.Tag
	if len(reference.Parameters) > 0 {
		binder, supported := outboundManager.(adapter.OutboundReferenceBinder)
		if !supported {
			return nil, E.New("outbound manager does not support reference parameters")
		}
		if err := binder.BindReference(reference, &dialer.detour); err != nil {
			return nil, err
		}
	}
	return dialer, nil
}

func NewDefaultOutboundDetour(outboundManager adapter.OutboundManager) N.Dialer {
	return &DetourDialer{
		outboundManager: outboundManager,
		defaultOutbound: true,
	}
}

func InitializeDetour(dialer N.Dialer) error {
	detourDialer, isDetour := common.Cast[*DetourDialer](dialer)
	if !isDetour {
		return nil
	}
	return common.Error(detourDialer.Dialer())
}

func (d *DetourDialer) Dialer() (N.Dialer, error) {
	d.initOnce.Do(d.init)
	return d.dialer, d.initErr
}

func (d *DetourDialer) init() {
	var dialer adapter.Outbound
	if !d.defaultOutbound {
		var loaded bool
		dialer, loaded = d.outboundManager.Outbound(d.detour)
		if !loaded {
			d.initErr = E.New("outbound detour not found: ", d.detour)
			return
		}
	} else {
		dialer = d.outboundManager.Default()
	}
	d.dialer = dialer
}

func (d *DetourDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	dialer, err := d.Dialer()
	if err != nil {
		return nil, err
	}
	ctx, connection := contextWithDetourConnection(ctx, d, N.NetworkName(network))
	if outbound, ok := dialer.(adapter.Outbound); ok {
		TrackDetourMember(ctx, outbound, N.NetworkName(network))
	}
	conn, err := dialer.DialContext(ctx, network, destination)
	if err != nil {
		connection.track(nil)
		return nil, err
	}
	if connection.track(conn) {
		conn = &detourOwnedConn{Conn: conn, connection: connection}
	}
	return conn, nil
}

func (d *DetourDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	dialer, err := d.Dialer()
	if err != nil {
		return nil, err
	}
	ctx, connection := contextWithDetourConnection(ctx, d, N.NetworkUDP)
	if outbound, ok := dialer.(adapter.Outbound); ok {
		TrackDetourMember(ctx, outbound, N.NetworkUDP)
	}
	conn, err := dialer.ListenPacket(ctx, destination)
	if err != nil {
		connection.track(nil)
		return nil, err
	}
	if connection.track(conn) {
		conn = &detourOwnedPacketConn{PacketConn: conn, connection: connection}
	}
	return conn, nil
}

func (d *DetourDialer) Upstream() any {
	detour, _ := d.Dialer()
	return detour
}
