package desync

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

func verificationClientCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "verification CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "verification client"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return tls.Certificate{Certificate: [][]byte{leafDER, caDER}, PrivateKey: key}, pool
}

func TestPassiveTLSVerificationIsInconclusive(t *testing.T) {
	certificate, clientCAs := verificationClientCertificate(t)
	for _, mutual := range []bool{false, true} {
		for _, application := range []bool{false, true} {
			t.Run(fmt.Sprintf("mTLS=%v/application=%v", mutual, application), func(t *testing.T) {
				body := bytes.Repeat([]byte("x"), 2048)
				server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					if !application {
						t.Error("handshake-only client sent an application request")
					}
					_, _ = w.Write(body)
				}))
				server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
				if mutual {
					server.TLS.ClientAuth = tls.RequireAndVerifyClientCert
					server.TLS.ClientCAs = clientCAs
				}
				server.StartTLS()
				defer server.Close()
				pool := x509.NewCertPool()
				pool.AddCert(server.Certificate())
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				a := adaptiveForTest(t)
				a.options.Adaptive.VerifyBytes = 1024
				conn, err := a.DialContext(ctx, M.ParseSocksaddr("example.com:443"), 0,
					func(ctx, _ context.Context, _ M.Socksaddr, _ option.DesyncOptions) (net.Conn, error) {
						return new(net.Dialer).DialContext(ctx, "tcp", server.Listener.Addr().String())
					})
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				config := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: "example.com", ClientSessionCache: tls.NewLRUClientSessionCache(1)}
				if mutual {
					config.Certificates = []tls.Certificate{certificate}
				}
				client := tls.Client(conn, config)
				if err = client.HandshakeContext(ctx); err != nil {
					t.Fatal(err)
				}
				if application {
					if _, err = io.WriteString(client, "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"); err != nil {
						t.Fatal(err)
					}
					response, err := http.ReadResponse(bufio.NewReader(client), nil)
					if err != nil {
						t.Fatal(err)
					}
					got, err := io.ReadAll(response.Body)
					response.Body.Close()
					if err != nil || !bytes.Equal(got, body) {
						t.Fatalf("application body: %d bytes, %v", len(got), err)
					}
				} else {
					// Consume encrypted session tickets without sending an application
					// request. TLS processes them internally, then waits for data.
					client.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
					n, err := client.Read(make([]byte, 1))
					if timeout, ok := err.(net.Error); n != 0 || !ok || !timeout.Timeout() {
						t.Fatalf("handshake-only read: %d, %v", n, err)
					}
				}
				c := conn.(*adaptiveConn)
				if mutual && !application && c.responseBytes < 1024 {
					t.Fatalf("mTLS fixture did not consume enough encrypted ticket traffic: %d bytes", c.responseBytes)
				}
				score := a.Stats().Entries[c.keys[0]].Strategies[a.catalogIDs[0]]
				if score.Handshakes != 1 || score.Verified != 0 || score.Success != 0 || score.Failure != 0 {
					t.Fatalf("opaque TLS was classified as an application transfer: %+v", score)
				}
			})
		}
	}
}
