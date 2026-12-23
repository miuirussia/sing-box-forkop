package phobos

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/wireguard-go/conn"
)

type testBind struct {
	conn.Bind
	access sync.Mutex
	sent   [][]byte
	closed bool
}

func (b *testBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.access.Lock()
	b.closed = false
	b.access.Unlock()
	return nil, 1234, nil
}
func (b *testBind) Close() error {
	b.access.Lock()
	defer b.access.Unlock()
	b.closed = true
	return nil
}
func (b *testBind) Send(bufs [][]byte, _ conn.Endpoint, offset int) error {
	b.access.Lock()
	defer b.access.Unlock()
	if b.closed {
		return net.ErrClosed
	}
	for _, p := range bufs {
		b.sent = append(b.sent, bytes.Clone(p[offset:]))
	}
	return nil
}

type testEndpoint struct{ conn.Endpoint }

func (testEndpoint) DstToString() string { return "127.0.0.1:1234" }
func (testEndpoint) DstIP() netip.Addr   { return netip.MustParseAddr("127.0.0.1") }

func TestBindUpstream(t *testing.T) {
	standard := conn.NewStdNetBind(nil)
	for _, test := range []struct {
		name string
		bind conn.Bind
		want conn.Bind
	}{
		{"standard", standard, standard},
		{"phobos standard", NewBind(standard, Options{}), standard},
		{"nested phobos", NewBind(NewBind(standard, Options{}), Options{}), standard},
		{"phobos detour", NewBind(new(testBind), Options{}), nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, ok := common.Cast[*conn.StdNetBind](test.bind)
			if test.want == nil {
				if ok {
					t.Fatal("non-standard bind reported as a standard bind")
				}
			} else if !ok || got != test.want {
				t.Fatal("underlying standard bind is not discoverable")
			}
		})
	}
}

func TestBindFramingAndLifecycle(t *testing.T) {
	for _, mode := range []string{"STUN", "NONE", "AUTO", "MEDIA"} {
		t.Run(mode, func(t *testing.T) {
			inner := new(testBind)
			b := NewBind(inner, Options{Key: "test", Masking: mode, MaxDummy: 4})
			if _, _, err := b.Open(0); err != nil {
				t.Fatal(err)
			}
			original := []byte{9, 9, 4, 0, 0, 0, 5, 6, 7, 8}
			if err := b.Send([][]byte{original}, testEndpoint{}, 2); err != nil {
				t.Fatal(err)
			}
			if original[2] != 4 || original[3] != 0 {
				t.Fatal("mutated input")
			}
			wire := bytes.Clone(inner.sent[len(inner.sent)-1])
			if got := b.unwrap(wire, testEndpoint{}); !bytes.Equal(got, original[2:]) {
				t.Fatalf("unwrap: %x", got)
			}
			if mode == "MEDIA" {
				first := binary.BigEndian.Uint16(inner.sent[0][2:])
				b.Send([][]byte{original}, testEndpoint{}, 2)
				if binary.BigEndian.Uint16(inner.sent[1][2:]) != first+1 {
					t.Fatal("RTP sequence did not advance")
				}
			}
			if err := b.Close(); err != nil {
				t.Fatal(err)
			}
			if err := b.Send([][]byte{original}, testEndpoint{}, 2); err != net.ErrClosed {
				t.Fatalf("send after close: %v", err)
			}
			if _, _, err := b.Open(0); err != nil {
				t.Fatal(err)
			}
			if len(b.peers) != 0 {
				t.Fatal("peer state survived reopen")
			}
			if err := b.Send([][]byte{original}, testEndpoint{}, 2); err != nil {
				t.Fatal(err)
			}
			b.Close()
		})
	}
}
func TestInvalidFraming(t *testing.T) {
	b := NewBind(new(testBind), Options{Key: "test", Masking: "STUN"})
	for _, packet := range [][]byte{nil, {}, {0, 1}, stun(0x115, []byte{1}), stun(0x101, nil)} {
		if got := b.unwrap(packet, testEndpoint{}); len(got) != 0 {
			t.Fatalf("accepted %x", packet)
		}
	}
	packet := stun(0x115, []byte{1, 2, 3, 4})
	binary.BigEndian.PutUint16(packet[22:], 100)
	if got := b.unwrap(packet, testEndpoint{}); len(got) != 0 {
		t.Fatal("accepted oversized attribute")
	}
}

func TestSTUNReplyLimit(t *testing.T) {
	for _, mode := range []string{"STUN", "MEDIA"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				inner := new(testBind)
				b := NewBind(inner, Options{Key: "test", Masking: mode})
				if _, _, err := b.Open(0); err != nil {
					t.Fatal(err)
				}
				defer b.Close()
				standard := conn.NewStdNetBind(nil)
				unknown := make([]conn.Endpoint, 2)
				for i, address := range []string{"127.0.0.1:2345", "127.0.0.1:3456"} {
					var err error
					unknown[i], err = standard.ParseEndpoint(address)
					if err != nil {
						t.Fatal(err)
					}
				}
				for i := range 100 {
					request := stun(1, nil)
					if got := b.unwrap(bytes.Clone(request), unknown[i%len(unknown)]); len(got) != 0 {
						t.Fatal("STUN request delivered to WireGuard")
					}
					if i < 50 {
						response := inner.sent[i]
						if binary.BigEndian.Uint16(response) != 0x101 || !bytes.Equal(response[8:20], request[8:20]) {
							t.Fatal("invalid STUN binding response")
						}
					}
				}
				if got := len(inner.sent); got != 50 {
					t.Fatalf("unbound replies in one second: got %d, want 50", got)
				}
				if err := b.Send([][]byte{{4, 0, 0, 0}}, testEndpoint{}, 0); err != nil {
					t.Fatal(err)
				}
				before := len(inner.sent)
				for range 60 {
					b.unwrap(stun(1, nil), testEndpoint{})
				}
				if got := len(inner.sent) - before; got != 60 {
					t.Fatalf("known peer replies: got %d, want 60", got)
				}
				b.unwrap(stun(1, nil), unknown[0])
				if len(inner.sent) != before+60 {
					t.Fatal("known peer reset the unbound reply limit")
				}
				time.Sleep(time.Second)
				before = len(inner.sent)
				for range 60 {
					b.unwrap(stun(1, nil), unknown[0])
				}
				if got := len(inner.sent) - before; got != 50 {
					t.Fatalf("unbound replies after one second: got %d, want 50", got)
				}
				if err := b.Close(); err != nil {
					t.Fatal(err)
				}
				if _, _, err := b.Open(0); err != nil {
					t.Fatal(err)
				}
				before = len(inner.sent)
				b.unwrap(stun(1, nil), unknown[0])
				if len(inner.sent) != before+1 {
					t.Fatal("reply limit survived reopen")
				}
			})
		})
	}
}

func TestReceiverDecodesSharedSlabWithoutTouchingOtherPackets(t *testing.T) {
	for _, mode := range []string{"STUN", "NONE", "AUTO", "MEDIA"} {
		t.Run(mode, func(t *testing.T) {
			inner := new(testBind)
			bind := NewBind(inner, Options{Key: "test", Masking: mode})
			if _, _, err := bind.Open(0); err != nil {
				t.Fatal(err)
			}
			defer bind.Close()
			payloads := [][]byte{{4, 0, 0, 0, 1, 2, 3, 4}, {4, 0, 0, 0, 5, 6, 7, 8}}
			wires := make([][]byte, len(payloads))
			for i, payload := range payloads {
				if err := bind.Send([][]byte{payload}, testEndpoint{}, 0); err != nil {
					t.Fatal(err)
				}
				wires[i] = bytes.Clone(inner.sent[len(inner.sent)-1])
			}
			slab := bytes.Repeat([]byte{0xcc}, 512)
			packets := make([]conn.ReceivedPacket, 3)
			receive := bind.receiver(func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
				for i, wire := range wires {
					offset := 8 + i*128
					copy(slab[offset:], wire)
					packets[i] = conn.ReceivedPacket{Offset: offset, Size: len(wire), Endpoint: testEndpoint{}}
				}
				packets[2] = conn.ReceivedPacket{Offset: len(slab) + 1, Size: 1}
				return 3, nil
			})
			n, err := receive(slab, packets)
			if err != nil || n != 3 {
				t.Fatalf("receive: count=%d error=%v", n, err)
			}
			for i, payload := range payloads {
				if packets[i].Offset != 8+i*128 || !bytes.Equal(packets[i].Bytes(slab), payload) {
					t.Fatalf("packet %d: %+v", i, packets[i])
				}
			}
			if packets[2].Size != 0 {
				t.Fatal("invalid packet was accepted")
			}
			if !bytes.Equal(slab[:8], bytes.Repeat([]byte{0xcc}, 8)) || !bytes.Equal(slab[264:], bytes.Repeat([]byte{0xcc}, len(slab)-264)) {
				t.Fatal("receive wrote outside packet regions")
			}
		})
	}
}
