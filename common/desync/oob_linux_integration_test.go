//go:build linux && integration

package desync

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"testing"

	"github.com/sagernet/sing-box/option"
)

func TestUrgentStagesPreserveApplicationStream(t *testing.T) {
	for _, kind := range []string{"oob", "disoob"} {
		t.Run(kind, func(t *testing.T) {
			for _, tc := range []struct {
				name string
				size int
				pos  string
			}{
				{name: "small", size: 5000, pos: "3000"},
				{name: "large_tail", size: 96000, pos: "3000"},
				{name: "large_prefix", size: 96000, pos: "62000"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					if kind == "disoob" && os.Geteuid() != 0 {
						t.Skip("raw disorder requires CAP_NET_ADMIN/CAP_NET_RAW")
					}
					client, server := copyTCPPair(t)
					request := append([]byte(fmt.Sprintf("POST / HTTP/1.1\r\nHost: example.org\r\nContent-Length: %d\r\n\r\n", tc.size)), bytes.Repeat([]byte("x"), tc.size)...)
					options := option.DesyncOptions{Profiles: []option.DesyncProfile{{Network: "tcp", Stages: []option.DesyncStage{{Kind: kind, Pos: tc.pos}}}}}
					wrapped, err := NewConn(context.Background(), client, options)
					if err != nil {
						t.Fatal(err)
					}
					defer wrapped.Close()
					done := make(chan error, 1)
					go func() { _, err := wrapped.Write(request); done <- err }()
					received := make([]byte, len(request))
					if _, err = io.ReadFull(server, received); err != nil {
						t.Fatal(err)
					}
					if err = <-done; err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(request, received) {
						t.Fatal("urgent byte leaked into application data or original bytes were lost")
					}
				})
			}
		})
	}
}
