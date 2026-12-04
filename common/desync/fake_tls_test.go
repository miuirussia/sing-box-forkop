package desync

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func fakeTLSFixture(extra ...[]byte) []byte {
	key := []byte{0, 29, 0, 32}
	key = append(key, bytes.Repeat([]byte{0xc3}, 32)...)
	key = append(key, 0, 23, 0, 65, 4)
	key = append(key, bytes.Repeat([]byte{0xd4}, 64)...)
	return fakeTLSFixtureBuild(append(binary.BigEndian.AppendUint16(nil, uint16(len(key))), key...), extra...)
}

func fakeTLSFixtureWithKeyShare(key []byte) []byte {
	return fakeTLSFixtureBuild(key)
}

func fakeTLSFixtureBuild(key []byte, extra ...[]byte) []byte {
	sni := []byte("www.example.com")
	name := append([]byte{0, 0, byte(len(sni))}, sni...)
	ext := fakeTLSTestExtension(0, append(binary.BigEndian.AppendUint16(nil, uint16(len(name))), name...))
	for _, e := range [][]byte{
		fakeTLSTestExtension(10, []byte{0, 4, 0, 29, 0, 23}),
		fakeTLSTestExtension(13, []byte{0, 4, 8, 4, 4, 3}),
		fakeTLSTestExtension(43, []byte{4, 3, 4, 3, 3}),
		fakeTLSTestExtension(45, []byte{1, 1}),
		fakeTLSTestExtension(51, key),
		fakeTLSTestExtension(16, []byte{0, 3, 2, 'h', '2'}),
	} {
		ext = append(ext, e...)
	}
	for _, e := range extra {
		ext = append(ext, e...)
	}
	body := append([]byte{3, 3}, bytes.Repeat([]byte{0xa1}, 32)...)
	body = append(body, 32)
	body = append(body, bytes.Repeat([]byte{0xb2}, 32)...)
	body = append(body, 0, 6, 0x13, 1, 0x13, 2, 0xc0, 0x2f, 1, 0)
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)
	handshake := append([]byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	wire := []byte{22, 3, 1, byte(len(handshake) >> 8), byte(len(handshake))}
	return append(wire, handshake...)
}

func fakeTLSTestExtension(typ uint16, data []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	return append(b, data...)
}

func fakeTLSTestPSK() []byte {
	identity := []byte("fixture-psk-identity")
	identities := binary.BigEndian.AppendUint16(nil, uint16(len(identity)))
	identities = append(identities, identity...)
	identities = append(identities, 0, 0, 0, 0)
	b := binary.BigEndian.AppendUint16(nil, uint16(len(identities)))
	b = append(b, identities...)
	b = append(b, 0, 33, 32)
	return append(b, bytes.Repeat([]byte{0xee}, 32)...)
}

// Use crypto/tls, rather than the production parser, to verify that transformed
// messages remain parseable. Stop after parsing, before fake keys authenticate.
func fakeTLSInspect(t *testing.T, wire []byte) *tls.ClientHelloInfo {
	t.Helper()
	var info *tls.ClientHelloInfo
	stop := errors.New("test: ClientHello parsed")
	conn := &fakeTLSMemoryConn{input: bytes.NewReader(wire)}
	err := tls.Server(conn, &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		info = hello
		return nil, stop
	}}).HandshakeContext(context.Background())
	if !errors.Is(err, stop) || info == nil {
		t.Fatalf("crypto/tls rejected transformed ClientHello: %v", err)
	}
	return info
}

type fakeTLSMemoryConn struct {
	input  *bytes.Reader
	output bytes.Buffer
}

func (c *fakeTLSMemoryConn) Read(b []byte) (int, error) {
	if c.input == nil {
		return 0, io.EOF
	}
	return c.input.Read(b)
}

func (c *fakeTLSMemoryConn) Write(b []byte) (int, error) { return c.output.Write(b) }
func (c *fakeTLSMemoryConn) Close() error                { return nil }
func (c *fakeTLSMemoryConn) LocalAddr() net.Addr         { return &net.TCPAddr{} }
func (c *fakeTLSMemoryConn) RemoteAddr() net.Addr        { return &net.TCPAddr{} }
func (c *fakeTLSMemoryConn) SetDeadline(time.Time) error { return nil }
func (c *fakeTLSMemoryConn) SetReadDeadline(time.Time) error {
	return nil
}
func (c *fakeTLSMemoryConn) SetWriteDeadline(time.Time) error { return nil }
