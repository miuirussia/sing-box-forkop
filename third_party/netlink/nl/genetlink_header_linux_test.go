package nl

import (
	"bytes"
	"testing"
)

func TestGenlmsgSerializeDoesNotReadAdjacentMemory(t *testing.T) {
	for _, command := range []uint8{0, 1, GENL_CTRL_CMD_GETFAMILY} {
		message := struct {
			Header Genlmsg
			After  [2]byte
		}{
			Header: Genlmsg{Command: command, Version: 3},
			After:  [2]byte{0xa5, 0x5a},
		}
		got := message.Header.Serialize()
		want := []byte{command, 3, 0, 0}
		if !bytes.Equal(got, want) {
			t.Fatalf("generic netlink header: got %x, want %x", got, want)
		}
	}
}
