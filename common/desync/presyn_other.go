//go:build !linux

package desync

import (
	"fmt"
	"net"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/control"
)

func preSYNControl(o option.DesyncOptions) (control.Func, error) {
	if needsTTL(o) {
		return nil, fmt.Errorf("desync: route observation requires Linux")
	}
	return nil, nil
}
func observedIncomingTTL(net.Conn) (int, bool) { return 0, false }

func validateSocketWindow(*option.DesyncSocketOptions) error { return nil }
