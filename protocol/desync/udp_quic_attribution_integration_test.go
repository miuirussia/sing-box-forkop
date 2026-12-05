//go:build integration && with_quic

package desync

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/sagernet/quic-go"
	engine "github.com/sagernet/sing-box/common/desync"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

func TestUnknownEchoCannotVerifyQUIC(t *testing.T) {
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	defer func() { server.Close(); <-done }()
	go func() {
		defer close(done)
		buffer := make([]byte, 65535)
		for {
			n, peer, err := server.ReadFrom(buffer)
			if err != nil {
				return
			}
			// Ignore QUIC; this endpoint provides only an opaque echo service.
			if n > 0 && buffer[0] == 'o' {
				if _, err := server.WriteTo(buffer[:n], peer); err != nil {
					return
				}
			}
		}
	}()
	peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := adaptiveForTest(t)
	a.setCatalog(udpCatalog(a.options))
	target := M.SocksaddrFromNet(server.LocalAddr())
	s := &udpLearning{adaptive: a, ctx: context.Background(), flows: map[string]*udpLearningEndpoint{}}
	conn, err := engine.NewPacketConnWithCallbacks(context.Background(), peer, a.options,
		&engine.UDPCallbacks{Select: s.selectOptions, Sent: s.sent, Fake: s.fake, ReceivePacket: s.receivePacket, Close: s.close})
	if err != nil {
		peer.Close()
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.WriteTo(initialWithSourceForTest(""), target.UDPAddr()); err != nil {
		t.Fatal(err)
	}
	payload, reply := bytes.Repeat([]byte("o"), 60000), make([]byte, 65535)
	for range 5 {
		if _, err := conn.WriteTo(payload, target.UDPAddr()); err != nil {
			t.Fatal(err)
		}
		n, _, err := conn.ReadFrom(reply)
		if err != nil || !bytes.Equal(reply[:n], payload) {
			t.Fatalf("echo mismatch: n=%d err=%v", n, err)
		}
	}
	s.expire(target.String())
	if len(a.Stats().Entries) != 0 || a.Stats().Active != 0 {
		t.Fatalf("opaque echo changed QUIC health or leaked a probe: %+v", a.Stats())
	}
}

func TestRealQUICTransferAttribution(t *testing.T) {
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	certificate := fixture.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	fixture.Close()
	for _, cidLength := range []int{0, 8} {
		t.Run(fmt.Sprintf("client CID length=%d", cidLength), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"test"}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			body := bytes.Repeat([]byte("real QUIC application body"), 20000)
			serverDone := make(chan error, 1)
			go func() {
				conn, err := listener.Accept(ctx)
				if err != nil {
					serverDone <- err
					return
				}
				stream, err := conn.AcceptStream(ctx)
				if err == nil {
					var request []byte
					request, err = io.ReadAll(stream)
					if err == nil && string(request) != "request" {
						err = fmt.Errorf("request changed")
					}
				}
				if err == nil {
					_, err = stream.Write(body)
				}
				if err == nil {
					err = stream.Close()
				}
				serverDone <- err
			}()
			a := adaptiveForTest(t)
			a.setCatalog(udpCatalog(a.options))
			var attempts atomic.Int64
			observeCtx := WithAttemptObserver(ctx, func(string, option.DesyncOptions) { attempts.Add(1) })
			socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer socket.Close()
			s := &udpLearning{adaptive: a, ctx: observeCtx, flows: map[string]*udpLearningEndpoint{}}
			wrapped, err := engine.NewPacketConnWithCallbacks(observeCtx, socket, a.options,
				&engine.UDPCallbacks{Select: s.selectOptions, Sent: s.sent, Fake: s.fake, ReceivePacket: s.receivePacket, Close: s.close})
			if err != nil {
				t.Fatal(err)
			}
			defer wrapped.Close()
			config := &tls.Config{RootCAs: roots, ServerName: "example.com", NextProtos: []string{"test"}}
			var client *quic.Conn
			if cidLength == 0 {
				// The single-use API uses zero client CIDs. Transport's default
				// instead allocates nonempty CIDs for connection multiplexing.
				client, err = quic.Dial(ctx, wrapped, listener.Addr(), config, nil)
			} else {
				transport := &quic.Transport{Conn: wrapped, ConnectionIDLength: cidLength}
				defer transport.Close()
				client, err = transport.Dial(ctx, listener.Addr(), config, nil)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseWithError(0, "done")
			stream, err := client.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := stream.Write([]byte("request")); err != nil {
				t.Fatal(err)
			}
			if err := stream.Close(); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(stream)
			if err != nil || !bytes.Equal(got, body) {
				t.Fatalf("application transfer: %d bytes, %v", len(got), err)
			}
			if err := <-serverDone; err != nil {
				t.Fatal(err)
			}
			if attempts.Load() != 1 {
				t.Fatalf("QUIC continuations created %d attempts", attempts.Load())
			}
			key := destinationKeys(M.SocksaddrFromNet(listener.Addr()), 0)[0]
			s.expire(M.SocksaddrFromNet(listener.Addr()).String())
			entry := a.Stats().Entries[key]
			if cidLength == 0 {
				if entry != nil || a.Stats().Active != 0 {
					t.Fatalf("passive zero-CID exchange supplied health evidence: %+v active=%d", entry, a.Stats().Active)
				}
			} else {
				// quic-go rotates the client's CID after the handshake. Its new
				// CID is announced in encrypted frames, unavailable to this passive
				// observer. The real body and recipe must survive, while only the
				// replies to the public Initial CID supply handshake evidence.
				if entry == nil {
					t.Fatal("real nonempty-CID handshake lost correlation")
				}
				score := entry.Strategies[a.catalogIDs[0]]
				if score.Handshakes != 1 || score.Failure != 0 || score.Verified != 0 || !score.QUICLastSuccess.IsZero() || a.Stats().Active != 0 {
					t.Fatalf("rotated-CID transfer misclassified: %+v", score)
				}
			}
		})
	}
}
