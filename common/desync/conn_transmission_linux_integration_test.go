//go:build linux && integration

package desync

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/option"
)

func TestApplicationTransmissionExcludesRawFakes(t *testing.T) {
	request := []byte("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n")
	for _, name := range []string{"fake only", "raw application", "urgent disorder"} {
		t.Run(name, func(t *testing.T) {
			client, peer := copyTCPPair(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var fakes atomic.Int64
			ctx = WithFakeSendObserver(ctx, func() {
				fakes.Add(1)
				if name == "fake only" {
					cancel()
				}
			})
			stages := []option.DesyncStage{{Kind: "fake", Blob: "zero4", BadSum: true}}
			if name != "fake only" {
				stages = []option.DesyncStage{{Kind: "multidisorder", Pos: "1"}}
				if name == "urgent disorder" {
					stages[0].Kind = "disoob"
				}
			}
			wrapped, err := NewConn(ctx, client, option.DesyncOptions{Profiles: []option.DesyncProfile{{Network: "tcp", Stages: stages}}})
			if err != nil {
				t.Fatal(err)
			}
			defer wrapped.Close()
			conn := wrapped.(*Conn)
			if conn.ApplicationDataSent() {
				t.Fatal("fresh engine reports an application send")
			}
			n, err := conn.Write(request)
			if name == "fake only" {
				if n != 0 || !errors.Is(err, context.Canceled) || fakes.Load() != 1 || conn.ApplicationDataSent() {
					t.Fatalf("fake-only send supplied application evidence: n=%d err=%v fakes=%d sent=%v", n, err, fakes.Load(), conn.ApplicationDataSent())
				}
				if n, err := peer.Read(make([]byte, 1)); n != 0 || err != io.EOF {
					t.Fatalf("fake leaked into application stream: %d %v", n, err)
				}
				return
			}
			if n != len(request) || err != nil || !conn.ApplicationDataSent() {
				t.Fatalf("raw application send lost evidence: %d %v sent=%v", n, err, conn.ApplicationDataSent())
			}
			got := make([]byte, len(request))
			if _, err := io.ReadFull(peer, got); err != nil || !bytes.Equal(got, request) {
				t.Fatalf("raw application stream changed: equal=%v err=%v", bytes.Equal(got, request), err)
			}
		})
	}
}
