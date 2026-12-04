package desync

import (
	"bytes"
	"context"
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"
)

func TestHTTPHostFakePreservesRealRequest(t *testing.T) {
	real := []byte("GET / HTTP/1.1\r\nHost: www.example.com\r\nConnection: close\r\n\r\n")
	hp, err := flightHostname(real)
	if err != nil {
		t.Fatal(err)
	}
	packets, consumed, err := chainPlan(real, []option.DesyncStage{{Kind: "hostfakesplit", Host: "vk.com", MidHost: "midsld", BadSum: true}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if consumed != len(real) {
		t.Fatalf("consumed %d bytes, want %d", consumed, len(real))
	}
	var restored []byte
	fakes := 0
	for _, packet := range packets {
		if packet.Modifiers.BadSum {
			fakes++
			if packet.Offset != hp.start || len(packet.Payload) != hp.end-hp.start || !bytes.HasSuffix(packet.Payload, []byte(".vk.com")) {
				t.Fatalf("invalid HTTP host fake: %+v", packet)
			}
			continue
		}
		if packet.Offset != len(restored) {
			t.Fatalf("real request has gap or overlap at %d: %+v", len(restored), packet)
		}
		restored = append(restored, packet.Payload...)
	}
	if fakes != 2 || !bytes.Equal(restored, real) {
		t.Fatalf("fakes=%d, restored request=%q", fakes, restored)
	}
}

func TestHTTPMidsldPlans(t *testing.T) {
	for _, tc := range []struct {
		host string
		mid  int // hostname-relative upstream marker; -1 means unresolved
	}{
		{"a.com", 1},
		{"www.a.com", 5},
		{"example.com", 3},
		{"localhost", -1},
		{".com", -1},
	} {
		t.Run(tc.host, func(t *testing.T) {
			prefix := []byte("GET / HTTP/1.1\r\nHost:")
			real := append(append(bytes.Clone(prefix), tc.host...), []byte("\r\n\r\n")...)
			mid, resolved := chainPosition(real, "midsld")
			if resolved != (tc.mid >= 0) || resolved && mid != len(prefix)+tc.mid {
				t.Errorf("midsld = %d/%v, want host offset %d", mid, resolved, tc.mid)
			}
			packets, consumed, err := chainPlan(real, []option.DesyncStage{{Kind: "split", Pos: "midsld"}}, 0)
			if err != nil {
				t.Fatal(err)
			}
			if tc.mid < 0 {
				if len(packets) != 0 || consumed != 0 {
					t.Fatal("an unqualified host must not resolve a midsld split")
				}
				return
			}
			cut := len(prefix) + tc.mid
			if len(packets) != 2 || consumed != len(real) || packets[1].Offset != cut || !bytes.Equal(packets[0].Payload, real[:cut]) || !bytes.Equal(packets[1].Payload, real[cut:]) {
				t.Error("split did not use the upstream midsld boundary")
			}
			packets, _, err = chainPlan(real, []option.DesyncStage{{Kind: "hostfakesplit", MidHost: "midsld", BadSum: true}}, 0)
			if err != nil {
				t.Fatal(err)
			}
			var hostParts [][]byte
			for _, packet := range packets {
				if !packet.Modifiers.BadSum && packet.Offset >= len(prefix) && packet.Offset < len(prefix)+len(tc.host) {
					hostParts = append(hostParts, packet.Payload)
				}
			}
			if len(hostParts) != 2 || string(hostParts[0]) != tc.host[:tc.mid] || string(hostParts[1]) != tc.host[tc.mid:] {
				t.Fatalf("hostfakesplit sent hostname parts %q, want %q and %q", hostParts, tc.host[:tc.mid], tc.host[tc.mid:])
			}
		})
	}
}

func TestRawProfileRetainsReaderUntilFirstFlight(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("raw TCP profiles require Linux")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	for _, conn := range []net.Conn{client, server} {
		if err = conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	wrapped, err := NewConn(context.Background(), client, option.DesyncOptions{Profiles: []option.DesyncProfile{
		{Network: "tcp", Payload: []string{"http_req"}, Stages: []option.DesyncStage{{Kind: "split", Pos: "1"}}},
		{Network: "tcp", Payload: []string{"tls_client_hello"}, Stages: []option.DesyncStage{{Kind: "multisplit", Pos: "1"}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer wrapped.Close()
	if N.UnwrapReader(wrapped) != wrapped {
		t.Fatal("read copy can bypass TCP_REPAIR protection before profile selection")
	}
	response := []byte("server response")
	readDone := make(chan error, 1)
	go func() {
		got := make([]byte, len(response))
		_, err := io.ReadFull(wrapped, got)
		if err == nil && !bytes.Equal(got, response) {
			err = io.ErrUnexpectedEOF
		}
		readDone <- err
	}()
	request := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if _, err = wrapped.Write(request); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(request))
	if _, err = io.ReadFull(server, got); err != nil || !bytes.Equal(got, request) {
		t.Fatalf("first flight changed: %q, %v", got, err)
	}
	if _, err = server.Write(response); err != nil {
		t.Fatal(err)
	}
	if err = <-readDone; err != nil {
		t.Fatal(err)
	}
	if N.UnwrapReader(wrapped) != client {
		t.Fatal("completed first flight did not release read copy")
	}
}
