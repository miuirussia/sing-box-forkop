//go:build integration && with_naive

package group_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing-box/protocol/naive"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

func TestRuntimeNaiveRetiresNativeDetour(t *testing.T) {
	for _, quic := range []bool{false, true} {
		t.Run(fmt.Sprintf("quic_%t", quic), func(t *testing.T) {
			if quic && naive.ConfigureHTTP3ListenerFunc == nil {
				t.Skip("requires with_quic")
			}
			// Use a trusted localhost certificate for a real Naive inbound.
			privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			template := &x509.Certificate{
				SerialNumber: big.NewInt(1),
				NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
				IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
				KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
				ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				BasicConstraintsValid: true, IsCA: true,
			}
			certificate, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
			require.NoError(t, err)
			key, err := x509.MarshalPKCS8PrivateKey(privateKey)
			require.NoError(t, err)
			certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate})
			keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
			port := recoverySOCKSPort(t)
			health := runtimeHealthServer(t)
			content := fmt.Sprintf(`{
			 "log":{"disabled":true},
			 "dns":{"servers":[{"type":"local","tag":"local"}],"final":"local"},
			 "inbounds":[{"type":"naive","listen":"127.0.0.1","listen_port":%d,
			   "users":[{"username":"test","password":"test"}],
			   "tls":{"enabled":true,"certificate":[%q],"key":[%q]}}],
			 "outbounds":[{"type":"direct","tag":"direct"},{"type":"direct","tag":"A"},
			  {"type":"http","tag":"B","server":"127.0.0.1","server_port":1},
			  {"type":"direct","tag":"C"},
			  {"type":"selector","tag":"External","outbounds":["A","B","C"]},
			  {"type":"naive","tag":"tunnel","server":"127.0.0.1","server_port":%d,
			   "username":"test","password":"test","detour":"External","quic":%t,
			   "domain_resolver":"local","tls":{"enabled":true,"certificate":[%q]}}],
			 "route":{"final":"direct"}
			}`, port, certPEM, keyPEM, port, quic, certPEM)
			instance, _ := newRecoveryRuntimeBox(t, content)
			tunnel, loaded := instance.Outbound().Outbound("tunnel")
			require.True(t, loaded)
			external, loaded := instance.Outbound().Outbound("External")
			require.True(t, loaded)
			selector := external.(*group.Selector)
			destination := M.ParseSocksaddr(strings.TrimPrefix(health.URL, "http://"))
			open := func() (net.Conn, error) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				return tunnel.DialContext(ctx, "tcp", destination)
			}
			exchange := func(conn net.Conn) {
				t.Helper()
				// Cronet streams do not implement socket deadlines.
				timer := time.AfterFunc(3*time.Second, func() { conn.Close() })
				defer timer.Stop()
				_, err := fmt.Fprint(conn, "HEAD / HTTP/1.1\r\nHost: local\r\n\r\n")
				require.NoError(t, err)
				response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodHead})
				require.NoError(t, err)
				response.Body.Close()
				require.Equal(t, http.StatusNoContent, response.StatusCode)
			}
			old, err := open()
			require.NoError(t, err)
			t.Cleanup(func() { old.Close() })
			exchange(old)
			// Let handshake traffic and delayed QUIC ACKs drain before retirement.
			time.Sleep(200 * time.Millisecond)
			require.True(t, selector.SelectOutbound("B"))
			// Quiet streams must fail without a new dial provoking a QUIC write.
			timer := time.AfterFunc(3*time.Second, func() { old.Close() })
			_, err = old.Read(make([]byte, 1))
			require.True(t, timer.Stop(), "old stream survived the detour switch")
			require.Error(t, err)
			// A failed detour must not be bypassed using Cronet's cached A session.
			stale, err := open()
			if stale != nil {
				stale.Close()
			}
			require.Error(t, err, "Cronet reused the native session on the old detour")
			// Repeated switches must allow fresh sessions to replace retired ones.
			previous := old
			for _, tag := range []string{"C", "A"} {
				require.True(t, selector.SelectOutbound(tag))
				var fresh net.Conn
				// Cronet can report the retired QUIC session's error once before
				// opening its replacement on the next attempt.
				require.Eventually(t, func() bool {
					fresh, err = open()
					if err != nil && fresh != nil {
						fresh.Close()
					}
					return err == nil
				}, 3*time.Second, 10*time.Millisecond)
				t.Cleanup(func() { fresh.Close() })
				exchange(fresh)
				// Late cleanup of an old stream must not invalidate its replacement.
				previous.Close()
				exchange(fresh)
				previous = fresh
			}
		})
	}
}
