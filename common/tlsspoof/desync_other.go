//go:build !linux

package tlsspoof

import (
	"fmt"
	"net"
)

type DesyncSession struct{}

func (*DesyncSession) ApplicationDataSent() bool { return false }

func newDesyncSession(net.Conn) (*DesyncSession, error) {
	return nil, fmt.Errorf("desync: raw TCP requires Linux with CAP_NET_RAW and CAP_NET_ADMIN")
}
func (*DesyncSession) Send(DesyncPacket) error { return fmt.Errorf("desync: raw TCP requires Linux") }
func (*DesyncSession) Read([]byte) (int, error) {
	return 0, fmt.Errorf("desync: raw TCP requires Linux")
}
func (*DesyncSession) Prepare(bool) error { return fmt.Errorf("desync: raw TCP requires Linux") }
func (*DesyncSession) Queue([]byte) error { return fmt.Errorf("desync: raw TCP requires Linux") }
func (*DesyncSession) Close() error       { return nil }

func (*DesyncSession) QueueUrgent([]byte, int) error {
	return fmt.Errorf("desync: urgent disorder requires Linux")
}
