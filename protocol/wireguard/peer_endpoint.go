package wireguard

import (
	"context"
	"os"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/ctxmutex"
	M "github.com/sagernet/sing/common/metadata"
)

func (w *Endpoint) SetPeerEndpoint(ctx context.Context, destination M.Socksaddr) error {
	if err := ctxmutex.Lock(ctx, &w.device.bindAccess); err != nil {
		return err
	}
	defer w.device.bindAccess.Unlock()
	if !w.started.Load() {
		return os.ErrClosed
	}
	return w.endpoint.SetPeerEndpoint(ctx, destination)
}

func (w *Endpoint) WARPControl() *adapter.WARPEndpointControl {
	return &w.device.warpControl
}
