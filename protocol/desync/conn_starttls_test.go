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
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

type fragmentedTLSWriter struct{ net.Conn }

func (c fragmentedTLSWriter) Write(p []byte) (int, error) {
	for i := range p {
		if _, err := c.Conn.Write(p[i : i+1]); err != nil {
			return i, err
		}
	}
	return len(p), nil
}

func TestPlaintextTLSLookalikeStillVerifies(t *testing.T) {
	for _, parts := range [][][]byte{
		{{22, 0}},
		{{22}, {3}, {'x'}},
		{{22, 3, 3, 0, 1, 2}},
	} {
		t.Run(fmt.Sprint(parts), func(t *testing.T) {
			a := adaptiveForTest(t)
			a.options.Adaptive.VerifyBytes = 1024
			peer := &scriptedConn{reader: bytes.NewReader(bytes.Repeat([]byte("x"), 2048))}
			conn, err := a.DialContext(context.Background(), M.ParseSocksaddr("example.org:80"), 0,
				func(context.Context, context.Context, M.Socksaddr, option.DesyncOptions) (net.Conn, error) {
					return peer, nil
				})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			for _, part := range parts {
				if _, err = conn.Write(part); err != nil {
					t.Fatal(err)
				}
			}
			if _, err = io.Copy(io.Discard, conn); err != nil {
				t.Fatal(err)
			}
			score := a.Stats().Entries[conn.(*adaptiveConn).keys[0]].Strategies[a.catalogIDs[0]]
			if score.Verified != 1 || score.Failure != 0 {
				t.Fatalf("plaintext classified as a TLS upgrade: %+v", score)
			}
		})
	}
}

func TestSTARTTLSRemainsUnverified(t *testing.T) {
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	config := fixture.TLS.Clone()
	pool := x509.NewCertPool()
	pool.AddCert(fixture.Certificate())
	fixture.Close()
	config.SessionTicketsDisabled = true
	for _, large := range []bool{false, true} {
		for _, fragmented := range []bool{false, true} {
			t.Run(fmt.Sprintf("large=%v/fragmented=%v", large, fragmented), func(t *testing.T) {
				serverConfig := config.Clone()
				serverConfig.Certificates = append([]tls.Certificate(nil), config.Certificates...)
				if large {
					leaf := config.Certificates[0].Certificate[0]
					serverConfig.Certificates[0].Certificate = nil
					for size := 0; size < 40*1024; size += len(leaf) {
						serverConfig.Certificates[0].Certificate = append(serverConfig.Certificates[0].Certificate, leaf)
					}
				}
				a := adaptiveForTest(t)
				if !large {
					a.options.Adaptive.VerifyBytes = 1024
				}
				raw, peer := net.Pipe()
				defer peer.Close()
				raw.SetDeadline(time.Now().Add(5 * time.Second))
				peer.SetDeadline(time.Now().Add(5 * time.Second))
				done := make(chan error, 1)
				go func() {
					_, err := io.WriteString(peer, "220 ready\r\n")
					if err == nil {
						_, err = io.ReadFull(peer, make([]byte, len("STARTTLS\r\n")))
					}
					if err == nil {
						err = tls.Server(peer, serverConfig).Handshake()
					}
					done <- err
				}()
				conn, err := a.DialContext(context.Background(), M.ParseSocksaddr("example.com:25"), 0,
					func(context.Context, context.Context, M.Socksaddr, option.DesyncOptions) (net.Conn, error) {
						return raw, nil
					})
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if _, err = io.ReadFull(conn, make([]byte, len("220 ready\r\n"))); err != nil {
					t.Fatal(err)
				}
				if _, err = io.WriteString(conn, "STARTTLS\r\n"); err != nil {
					t.Fatal(err)
				}
				transport := conn
				if fragmented {
					transport = fragmentedTLSWriter{conn}
				}
				client := tls.Client(transport, &tls.Config{ServerName: "example.com", RootCAs: pool, MinVersion: tls.VersionTLS13})
				if err = client.Handshake(); err != nil {
					t.Fatal(err)
				}
				if err = <-done; err != nil {
					t.Fatal(err)
				}
				score := a.Stats().Entries[conn.(*adaptiveConn).keys[0]].Strategies[a.catalogIDs[0]]
				if score.Success != 0 || score.Verified != 0 || score.Failure != 0 || score.Handshakes != 1 {
					t.Fatalf("STARTTLS handshake supplied application evidence: %+v", score)
				}
			})
		}
	}
}
