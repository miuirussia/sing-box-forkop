package include

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	stdtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	boxtls "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/desync"
	"github.com/sagernet/sing-box/transport/trusttunnel"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

func TestDesyncNestedTLSUsesProxyTransportFeedback(t *testing.T) {
	for _, test := range []struct {
		name             string
		certificateBytes int
		wantHandshake    uint64
	}{
		{name: "short target handshake"},
		{name: "large target handshake is proxy payload", certificateBytes: 40000, wantHandshake: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(Context(context.Background()), 8*time.Second)
			defer cancel()
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			certificate := func(extra int) stdtls.Certificate {
				template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
				if extra > 0 {
					template.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: make([]byte, extra)}}
				}
				der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
				if err != nil {
					t.Fatal(err)
				}
				return stdtls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
			}
			outerCertificate, targetCertificate := certificate(0), certificate(test.certificateBytes)
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			done := make(chan struct{})
			defer close(done)
			serverResult := make(chan error, 1)
			go func() {
				raw, err := listener.Accept()
				if err != nil {
					serverResult <- err
					return
				}
				defer raw.Close()
				_ = raw.SetDeadline(time.Now().Add(8 * time.Second))
				outer := stdtls.Server(raw, &stdtls.Config{Certificates: []stdtls.Certificate{outerCertificate}})
				if _, err = vless.ReadRequest(outer); err == nil {
					_, err = outer.Write([]byte{0, 0})
				}
				target := stdtls.Server(outer, &stdtls.Config{Certificates: []stdtls.Certificate{targetCertificate}, SessionTicketsDisabled: true})
				if err == nil {
					err = target.HandshakeContext(ctx)
				}
				serverResult <- err
				for transfer := 0; err == nil && transfer < 3; transfer++ {
					_, err = io.ReadFull(target, make([]byte, 4))
					if err == nil {
						_, err = target.Write(make([]byte, 16384))
					}
					serverResult <- err
				}
				<-done
			}()
			on := true
			instance, err := box.New(box.Options{Context: ctx, Options: option.Options{
				Log: &option.LogOptions{Disabled: true},
				Outbounds: []option.Outbound{{Type: "desync", Tag: "dpi", Options: &option.DesyncOptions{
					Profiles: []option.DesyncProfile{}, AutoTune: &on, Adaptive: &option.DesyncAdaptiveOptions{VerifyBytes: 32768},
				}}},
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer instance.Close()
			if err = instance.Start(); err != nil {
				t.Fatal(err)
			}
			out, _ := instance.Outbound().Outbound("dpi")
			raw, err := out.DialContext(ctx, "tcp", M.ParseSocksaddr(listener.Addr().String()))
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			config, err := boxtls.NewClient(ctx, nil, "example.com", option.OutboundTLSOptions{Enabled: true, Insecure: true})
			if err != nil {
				t.Fatal(err)
			}
			outer, err := boxtls.ClientHandshake(ctx, raw, config)
			if err != nil {
				t.Fatal(err)
			}
			checkScore := func(want uint64) {
				t.Helper()
				for key, entry := range out.(interface{ DesyncStats() desync.Snapshot }).DesyncStats().Entries {
					if len(key) >= 5 && key[:5] == "host:" {
						for _, score := range entry.Strategies {
							if score.Success != want || score.Verified != want || score.Failure != 0 {
								t.Fatalf("proxy transport feedback: %+v, want %d verified transfers", score, want)
							}
							return
						}
					}
				}
				t.Fatal("missing connection statistics")
			}
			checkScore(0) // The proxy transport's own handshake remains neutral.
			client, err := vless.NewClient("test-user", "", logger.NOP())
			if err != nil {
				t.Fatal(err)
			}
			tunnel, err := client.DialConn(outer, M.ParseSocksaddr("target.example:443"))
			if err != nil {
				t.Fatal(err)
			}
			target, err := boxtls.ClientHandshake(ctx, tunnel, config.Clone())
			if err != nil {
				t.Fatal(err)
			}
			if err = <-serverResult; err != nil {
				t.Fatal(err)
			}
			vision, err := vless.NewVisionConn(target, target, [16]byte{}, logger.NOP())
			if err != nil {
				t.Fatal(err)
			}
			if vision.UpstreamReader() != target.NetConn() {
				t.Fatal("nested Vision claimed feedback from the outer proxy transport")
			}
			// Target TLS records are payload of the authenticated proxy transport.
			checkScore(test.wantHandshake)
			for transfer := 0; transfer < 3; transfer++ {
				if _, err = target.Write([]byte("ping")); err != nil {
					t.Fatal(err)
				}
				if _, err = io.ReadFull(target, make([]byte, 16384)); err != nil {
					t.Fatal(err)
				}
				if err = <-serverResult; err != nil {
					t.Fatal(err)
				}
				want := uint64(1)
				if transfer == 0 {
					want = test.wantHandshake // 16 KiB plus a short handshake is below 32 KiB.
				}
				checkScore(want)
			}
		})
	}
}

func TestDesyncOwnedTLSVerifiesApplicationTransfer(t *testing.T) {
	for _, fingerprint := range []string{"", "chrome", "firefox"} {
		t.Run("fingerprint="+fingerprint, func(t *testing.T) {
			body := bytes.Repeat([]byte("x"), 65536)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write(body)
			}))
			defer server.Close()
			ctx := Context(context.Background())
			on := true
			instance, err := box.New(box.Options{Context: ctx, Options: option.Options{
				Log: &option.LogOptions{Disabled: true},
				Outbounds: []option.Outbound{{Type: "desync", Tag: "dpi", Options: &option.DesyncOptions{
					Profiles: []option.DesyncProfile{}, AutoTune: &on,
				}}},
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer instance.Close()
			if err = instance.Start(); err != nil {
				t.Fatal(err)
			}
			out, _ := instance.Outbound().Outbound("dpi")
			conn, err := out.DialContext(ctx, "tcp", M.ParseSocksaddr(server.Listener.Addr().String()))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			tlsOptions := option.OutboundTLSOptions{Enabled: true, ServerName: "example.com",
				Certificate: []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))}}
			if fingerprint != "" {
				tlsOptions.UTLS = &option.OutboundUTLSOptions{Enabled: true, Fingerprint: fingerprint}
			}
			config, err := boxtls.NewClient(ctx, nil, "example.com", tlsOptions)
			if err != nil {
				t.Fatal(err)
			}
			tlsConn, err := boxtls.ClientHandshake(ctx, conn, config)
			if err != nil {
				t.Fatal(err)
			}
			stats := func() desync.Score {
				t.Helper()
				snapshot := out.(interface{ DesyncStats() desync.Snapshot }).DesyncStats()
				for key, entry := range snapshot.Entries {
					if len(key) >= 5 && key[:5] == "host:" {
						for _, score := range entry.Strategies {
							return score
						}
					}
				}
				t.Fatal("missing connection statistics")
				return desync.Score{}
			}
			if score := stats(); score.Success != 0 || score.Verified != 0 {
				t.Fatalf("handshake counted as a transfer: %+v", score)
			}
			if _, err = io.WriteString(tlsConn, "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			response, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if err != nil || !bytes.Equal(got, body) {
				t.Fatalf("transfer: bytes=%d error=%v", len(got), err)
			}
			if score := stats(); score.Success != 1 || score.Verified != 1 || score.Failure != 0 {
				t.Fatalf("successful TLS application transfer not counted once: %+v", score)
			}
		})
	}
}

func TestDesyncTrustTunnelTLSVerifiesApplicationTransfer(t *testing.T) {
	for _, fingerprint := range []string{"", "chrome", "firefox"} {
		t.Run("fingerprint="+fingerprint, func(t *testing.T) {
			body := bytes.Repeat([]byte("x"), 65536)
			sendBody := make(chan struct{})
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodConnect {
					http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
					return
				}
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				select {
				case <-sendBody:
					_, _ = w.Write(body)
				case <-r.Context().Done():
				}
			}))
			server.EnableHTTP2 = true
			server.StartTLS()
			defer server.Close()
			ctx, cancel := context.WithTimeout(Context(context.Background()), 5*time.Second)
			defer cancel()
			on := true
			instance, err := box.New(box.Options{Context: ctx, Options: option.Options{
				Log: &option.LogOptions{Disabled: true},
				Outbounds: []option.Outbound{{Type: "desync", Tag: "dpi", Options: &option.DesyncOptions{
					Profiles: []option.DesyncProfile{}, AutoTune: &on,
				}}},
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer instance.Close()
			if err = instance.Start(); err != nil {
				t.Fatal(err)
			}
			out, _ := instance.Outbound().Outbound("dpi")
			tlsOptions := option.OutboundTLSOptions{Enabled: true, ServerName: "example.com", ALPN: []string{"h2"},
				Certificate: []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))}}
			if fingerprint != "" {
				tlsOptions.UTLS = &option.OutboundUTLSOptions{Enabled: true, Fingerprint: fingerprint}
			}
			config, err := boxtls.NewClient(ctx, nil, "example.com", tlsOptions)
			if err != nil {
				t.Fatal(err)
			}
			client, err := trusttunnel.NewClient(trusttunnel.ClientOptions{
				Context: ctx, Dialer: out, Server: M.ParseSocksaddr(server.Listener.Addr().String()),
				TLSConfig: config, Username: "user", Password: "secret",
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			stats := func() desync.Score {
				t.Helper()
				for key, entry := range out.(interface{ DesyncStats() desync.Snapshot }).DesyncStats().Entries {
					if len(key) >= 5 && key[:5] == "host:" {
						for _, score := range entry.Strategies {
							return score
						}
					}
				}
				t.Fatal("missing connection statistics")
				return desync.Score{}
			}
			for transfer := 0; transfer < 2; transfer++ {
				conn, err := client.DialContext(ctx, M.ParseSocksaddr("target.example:443"))
				if err != nil {
					t.Fatal(err)
				}
				if transfer == 0 {
					if score := stats(); score.Success != 0 || score.Verified != 0 || score.Failure != 0 {
						t.Fatalf("handshake counted as a transfer: %+v", score)
					}
					close(sendBody)
				}
				got, err := io.ReadAll(conn)
				_ = conn.Close()
				if err != nil || !bytes.Equal(got, body) {
					t.Fatalf("transfer: bytes=%d error=%v", len(got), err)
				}
				if score := stats(); score.Success != 1 || score.Verified != 1 || score.Failure != 0 {
					t.Fatalf("TLS transfer not counted exactly once: %+v", score)
				}
			}
		})
	}
}
