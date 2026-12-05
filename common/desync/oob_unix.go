//go:build linux || darwin

package desync

import (
	"fmt"
	"github.com/sagernet/sing/common"
	"golang.org/x/sys/unix"
	"net"
	"syscall"
)

func writeUrgent(conn net.Conn) error {
	socket, ok := common.Cast[syscall.Conn](conn)
	if !ok {
		return fmt.Errorf("desync: OOB requires an owned TCP socket")
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return err
	}
	var sendErr error
	err = raw.Write(func(fd uintptr) bool {
		var n int
		n, sendErr = unix.SendmsgN(int(fd), []byte{0}, nil, nil, unix.MSG_OOB|unix.MSG_DONTWAIT)
		if sendErr == unix.EINTR || sendErr == unix.EAGAIN {
			return false
		}
		if sendErr == nil && n != 1 {
			sendErr = fmt.Errorf("desync: short urgent write")
		}
		return true
	})
	if err != nil {
		return err
	}
	return sendErr
}
