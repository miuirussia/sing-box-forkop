//go:build with_quic

package warp

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/qpack"
	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/quic-go/quicvarint"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	transportHTTP "github.com/sagernet/sing-box/transport/http"
	N "github.com/sagernet/sing/common/network"
)

func TestWARPMASQUETransport(t *testing.T) {
	for _, version := range []int{2, 3} {
		t.Run(strconv.Itoa(version), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			w := &Endpoint{options: option.WARPEndpointOptions{MASQUE: &option.WARPMASQUEOptions{Version: version}}}
			options, err := w.masqueOptions(testMASQUEConfig(t))
			if err != nil {
				t.Fatal(err)
			}
			pair, err := tls.X509KeyPair([]byte(options.TLS.ClientCertificate[0]), []byte(options.TLS.ClientKey[0]))
			if err != nil {
				t.Fatal(err)
			}
			payload := []byte{0, 3, 1, 2, 3}
			observed := make(chan *http.Request, 1)
			handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				observed <- request.Clone(ctx)
				writer.WriteHeader(http.StatusOK)
				writer.(http.Flusher).Flush()
				packet := make([]byte, len(payload))
				if _, readErr := io.ReadFull(request.Body, packet); readErr == nil {
					_, _ = writer.Write(packet)
					writer.(http.Flusher).Flush()
				}
			})
			serverTLS := &tls.Config{Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAnyClientCert}
			var address string
			if version == 2 {
				server := httptest.NewUnstartedServer(handler)
				server.EnableHTTP2 = true
				server.TLS = serverTLS
				server.StartTLS()
				defer server.Close()
				address = server.Listener.Addr().String()
			} else {
				listener, listenErr := net.ListenPacket("udp", "127.0.0.1:0")
				if listenErr != nil {
					t.Fatal(listenErr)
				}
				defer listener.Close()
				server := &http3.Server{TLSConfig: serverTLS, Handler: handler, EnableDatagrams: true}
				defer server.Close()
				go func() { _ = server.Serve(listener) }()
				address = listener.LocalAddr().String()
			}
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				t.Fatal(err)
			}
			portNumber, _ := strconv.Atoi(port)
			options.Server = host
			options.ServerPort = uint16(portNumber)
			logger := log.NewNOPFactory().NewLogger("warp")
			headers := options.Headers.Build()
			headers.Del("Host")
			client, err := transportHTTP.NewClientWithTLS(
				ctx, logger, N.SystemDialer, options.ServerOptions, *options.TLS, nil,
				transportHTTP.ClientOptions{
					Version: version, Authority: "cloudflareaccess.com", Headers: headers,
					TunnelProtocol: options.Protocol, DisableVersionFallback: true,
				},
			)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			request, err := transportHTTP.NewClientTunnelRequest(options.Protocol, options.Path, options.HTTP2ConnectMode)
			if err != nil {
				t.Fatal(err)
			}
			stream, err := client.OpenTunnel(ctx, request)
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			if _, err = stream.Write(payload); err != nil {
				t.Fatal(err)
			}
			reply := make([]byte, len(payload))
			if _, err = io.ReadFull(stream, reply); err != nil || string(reply) != string(payload) {
				t.Fatalf("tunnel round trip failed: %v", err)
			}
			incoming := <-observed
			if incoming.Method != http.MethodConnect || strings.TrimSuffix(incoming.Host, ":443") != "cloudflareaccess.com" {
				t.Fatal("missing CONNECT authority or enrolled client certificate")
			}
			if version == 2 && incoming.Header.Get("cf-connect-proto") != "cf-connect-ip" {
				t.Fatal("HTTP/2 tunnel lost the Cloudflare protocol header")
			}
			if version == 3 && incoming.Proto != "cf-connect-ip" {
				t.Fatalf("incorrect HTTP/3 protocol: %s", incoming.Proto)
			}
		})
	}
}

func TestWARPMASQUEHTTP3WithoutExtendedConnectSetting(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	options, err := (&Endpoint{options: option.WARPEndpointOptions{MASQUE: &option.WARPMASQUEOptions{Version: 3}}}).masqueOptions(testMASQUEConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair([]byte(options.TLS.ClientCertificate[0]), []byte(options.TLS.ClientKey[0]))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAnyClientCert, NextProtos: []string{"h3"}}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan error, 1)
	go func() { done <- echoWithoutExtendedConnect(ctx, listener) }()
	host, port, _ := net.SplitHostPort(listener.Addr().String())
	pn, _ := strconv.Atoi(port)
	options.Server, options.ServerPort = host, uint16(pn)
	client, err := transportHTTP.NewClientWithTLS(ctx, log.NewNOPFactory().NewLogger("test"), N.SystemDialer, options.ServerOptions, *options.TLS, nil, transportHTTP.ClientOptions{Version: 3, Authority: "cloudflareaccess.com", TunnelProtocol: options.Protocol, DisableVersionFallback: true})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	request, _ := transportHTTP.NewClientTunnelRequest(options.Protocol, "/", "")
	stream, err := client.OpenTunnel(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if _, err = stream.Write([]byte("warp")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 4)
	if _, err = io.ReadFull(stream, reply); err != nil || string(reply) != "warp" {
		t.Fatalf("round trip: %q %v", reply, err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}

func echoWithoutExtendedConnect(ctx context.Context, listener *quic.Listener) error {
	conn, err := listener.Accept(ctx)
	if err != nil {
		return err
	}
	control, err := conn.OpenUniStreamSync(ctx)
	if err != nil {
		return err
	}
	// Control stream, SETTINGS frame, empty payload: no setting 0x8.
	if _, err = control.Write([]byte{0, 4, 0}); err != nil {
		return err
	}
	stream, err := conn.AcceptStream(ctx)
	if err != nil {
		return err
	}
	reader := quicvarint.NewReader(stream)
	kind, err := quicvarint.Read(reader)
	if err != nil {
		return err
	}
	if kind != 1 {
		return fmt.Errorf("expected HEADERS, got %d", kind)
	}
	size, err := quicvarint.Read(reader)
	if err != nil {
		return err
	}
	block := make([]byte, size)
	if _, err = io.ReadFull(reader, block); err != nil {
		return err
	}
	protocol := ""
	decode := qpack.NewDecoder().Decode(block)
	for {
		field, decodeErr := decode()
		if decodeErr == io.EOF {
			break
		}
		if decodeErr != nil {
			return decodeErr
		}
		if field.Name == ":protocol" {
			protocol = field.Value
		}
	}
	if protocol != "cf-connect-ip" {
		return fmt.Errorf("incorrect protocol %q", protocol)
	}
	var headers bytes.Buffer
	encoder := qpack.NewEncoder(&headers)
	if err = encoder.WriteField(qpack.HeaderField{Name: ":status", Value: "200"}); err != nil {
		return err
	}
	response := quicvarint.Append(nil, 1)
	response = quicvarint.Append(response, uint64(headers.Len()))
	response = append(response, headers.Bytes()...)
	if _, err = stream.Write(response); err != nil {
		return err
	}
	kind, err = quicvarint.Read(reader)
	if err != nil {
		return err
	}
	if kind != 0 {
		return fmt.Errorf("expected DATA, got %d", kind)
	}
	size, err = quicvarint.Read(reader)
	if err != nil {
		return err
	}
	payload := make([]byte, size)
	if _, err = io.ReadFull(reader, payload); err != nil {
		return err
	}
	frame := quicvarint.Append(nil, 0)
	frame = quicvarint.Append(frame, size)
	frame = append(frame, payload...)
	_, err = stream.Write(frame)
	return err
}
