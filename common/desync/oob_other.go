//go:build !linux && !darwin

package desync

import (
	"fmt"
	"net"
)

func writeUrgent(net.Conn) error { return fmt.Errorf("desync: OOB requires Linux or Darwin") }
