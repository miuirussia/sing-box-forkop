//go:build go1.25 && badlinkname

package tls

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

type feedbackTransport struct {
	net.Conn
	readBytes, writeBytes atomic.Int64
	claimed               atomic.Bool
}

func (c *feedbackTransport) ClaimTLSApplicationData() bool {
	return c.claimed.CompareAndSwap(false, true)
}

func (c *feedbackTransport) ReportTLSApplicationData(readBytes, writeBytes int64) {
	c.readBytes.Add(readBytes)
	c.writeBytes.Add(writeBytes)
}

func TestTLSApplicationFeedbackSurvivesReadWaiter(t *testing.T) {
	serverSide, clientSide := net.Pipe()
	defer serverSide.Close()
	defer clientSide.Close()
	_ = clientSide.SetDeadline(time.Now().Add(5 * time.Second))
	certificate := testCertificate(t)
	body := bytes.Repeat([]byte("x"), 65536)
	done := make(chan error, 1)
	go func() {
		server := tls.Server(serverSide, &tls.Config{Certificates: []tls.Certificate{certificate}})
		defer server.Close()
		_, err := io.ReadFull(server, make([]byte, 4))
		if err == nil {
			_, err = server.Write(body)
		}
		done <- err
	}()
	transport := &feedbackTransport{Conn: clientSide}
	client := tls.Client(transport, &tls.Config{InsecureSkipVerify: true})
	if err := client.HandshakeContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	conn := withApplicationFeedback(transport, withReadWait(client))
	if _, err := io.WriteString(conn, "ping"); err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if _, err := bufio.Copy(&got, conn); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), body) || transport.readBytes.Load() != int64(len(body)) || transport.writeBytes.Load() != 4 {
		t.Fatalf("copy lost or duplicated application feedback: bytes=%d read=%d write=%d", got.Len(), transport.readBytes.Load(), transport.writeBytes.Load())
	}
}

// Coalesce the last outer TLS record and the first direct bytes so TLS reads
// ahead into rawInput before Vision authenticates its direct-read switch.
type feedbackHoldingConn struct {
	net.Conn
	hold    bool
	pending bytes.Buffer
}

func (c *feedbackHoldingConn) Write(p []byte) (int, error) {
	if c.hold {
		return c.pending.Write(p)
	}
	return c.Conn.Write(p)
}

type feedbackReadWaitTransport struct {
	*feedbackTransport
	options N.ReadWaitOptions
	waits   atomic.Int64
}

func (c *feedbackReadWaitTransport) InitializeReadWaiter(options N.ReadWaitOptions) bool {
	c.options = options
	return false
}

func (c *feedbackReadWaitTransport) WaitReadBuffer() (*buf.Buffer, error) {
	c.waits.Add(1)
	buffer := c.options.NewBuffer()
	n, err := c.Conn.Read(buffer.FreeBytes())
	if n > 0 {
		buffer.Truncate(n)
		return buffer, nil
	}
	buffer.Release()
	return nil, err
}

func TestTLSApplicationFeedbackVisionBufferedSwitch(t *testing.T) {
	testTLSApplicationFeedbackVisionBufferedSwitch(t, "")
}

func testTLSApplicationFeedbackVisionBufferedSwitch(t *testing.T, fingerprint string) {
	t.Helper()
	for _, mode := range []string{"read", "copy", "read waiter"} {
		t.Run(mode, func(t *testing.T) {
			// Use TCP so Chrome's compatibility CCS and the server flight can
			// cross during the handshake without net.Pipe's unbuffered deadlock.
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			clientSide, err := net.Dial("tcp", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer clientSide.Close()
			serverSide, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer serverSide.Close()
			_ = clientSide.SetDeadline(time.Now().Add(5 * time.Second))
			_ = serverSide.SetDeadline(time.Now().Add(5 * time.Second))
			certificate := testCertificate(t)
			var id [16]byte
			id[0] = 42
			content := bytes.Repeat([]byte("x"), 1000)
			direct := bytes.Repeat([]byte("y"), 32768-len(content))
			frame := append(id[:], 2, 3, 232, 0, 0) // Direct, 1000 content bytes, no padding.
			frame = append(frame, content...)
			done := make(chan error, 1)
			go func() {
				raw := &feedbackHoldingConn{Conn: serverSide}
				defer raw.Close()
				server := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{certificate}})
				_, err := io.ReadFull(server, make([]byte, 4))
				if err == nil {
					raw.hold = true
					_, err = server.Write(frame)
				}
				if err == nil {
					_, _ = raw.pending.Write(direct)
					_, err = raw.Conn.Write(raw.pending.Bytes())
				}
				done <- err
			}()
			transport := &feedbackTransport{Conn: clientSide}
			var raw net.Conn = transport
			var readWaitTransport *feedbackReadWaitTransport
			if mode == "read waiter" {
				readWaitTransport = &feedbackReadWaitTransport{feedbackTransport: transport}
				raw = readWaitTransport
			}
			options := option.OutboundTLSOptions{Enabled: true, Insecure: true}
			if fingerprint != "" {
				options.UTLS = &option.OutboundUTLSOptions{Enabled: true, Fingerprint: fingerprint}
			}
			config, err := NewClient(context.Background(), nil, "example.com", options)
			if err != nil {
				t.Fatal(err)
			}
			conn, err := ClientHandshake(context.Background(), raw, config)
			if err != nil {
				t.Fatal(err)
			}
			if transport.readBytes.Load() != 0 || transport.writeBytes.Load() != 0 {
				t.Fatal("outer TLS handshake supplied application feedback")
			}
			if _, err := conn.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			vision, err := vless.NewVisionConn(conn, conn, id, logger.NOP())
			if err != nil {
				t.Fatal(err)
			}
			var got bytes.Buffer
			if mode == "read" {
				var data []byte
				data, err = io.ReadAll(vision)
				_, _ = got.Write(data)
			} else {
				_, err = bufio.Copy(&got, vision)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = <-done; err != nil {
				t.Fatal(err)
			}
			want := append(append([]byte{}, content...), direct...)
			// The boundary counts outer TLS plaintext, including Vision framing,
			// plus direct bytes. It excludes outer TLS records and session tickets.
			wantRead := int64(len(frame) + len(direct))
			if !bytes.Equal(got.Bytes(), want) || transport.readBytes.Load() != wantRead || transport.writeBytes.Load() != 4 {
				t.Fatalf("Vision feedback: delivered=%d read=%d want=%d write=%d", got.Len(), transport.readBytes.Load(), wantRead, transport.writeBytes.Load())
			}
			if readWaitTransport != nil && readWaitTransport.waits.Load() == 0 {
				t.Fatal("direct copy bypassed the underlying read waiter")
			}
		})
	}
}
