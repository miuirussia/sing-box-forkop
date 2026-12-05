//go:build with_gvisor

package tun

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"

	"github.com/sagernet/gvisor/pkg/tcpip/stack"
)

func TestUDPHandshakeCancellationReleasesPacketOnce(t *testing.T) {
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
		for _, wrapped := range []bool{false, true} {
			t.Run(fmt.Sprintf("%v/wrapped=%v", cause, wrapped), func(t *testing.T) {
				packet := stack.NewPacketBuffer(stack.PacketBufferOptions{})
				defer packet.DecRef()
				writer := &UDPBackWriter{packet: packet.IncRef()}
				err := cause
				if wrapped {
					err = fmt.Errorf("routing: %w", cause)
				}
				var wg sync.WaitGroup
				for range 4 {
					wg.Go(func() {
						if result := writer.HandshakeFailure(err); result != nil && !errors.Is(result, os.ErrInvalid) {
							t.Errorf("unexpected failure result: %v", result)
						}
					})
				}
				wg.Wait()
				if packet.ReadRefs() != 1 || writer.packet != nil {
					t.Fatalf("cancellation retained or double-released packet: refs=%d", packet.ReadRefs())
				}
				if err := writer.HandshakeSuccess(); err != nil {
					t.Fatal(err)
				}
				if !errors.Is(writer.HandshakeFailure(fmt.Errorf("later routing error")), os.ErrInvalid) {
					t.Fatal("consumed handshake was revived")
				}
			})
		}
	}
}
