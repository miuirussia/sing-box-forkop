//go:build linux && integration

package desync

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"golang.org/x/sys/unix"
)

// Inspect packets after IP_HDRINCL processing: an in-memory frame with ID zero
// alone cannot prove that Linux did not replace it while sending.
func TestStageIPv4IDOnWire(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("CAP_NET_RAW/CAP_NET_ADMIN required")
	}
	request := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	for _, policy := range []string{"zero", "rnd"} {
		for _, kind := range []string{"fake", "multisplit", "fakedsplit"} {
			t.Run(policy+"/"+kind, func(t *testing.T) {
				client, peer := copyTCPPair(t)
				device, err := net.InterfaceByName("lo")
				if err != nil {
					t.Fatal(err)
				}
				protocol := binary.NativeEndian.Uint16([]byte{0x08, 0x00})
				fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, int(protocol))
				if err != nil {
					t.Fatal(err)
				}
				defer unix.Close(fd)
				if err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: protocol, Ifindex: device.Index}); err != nil {
					t.Fatal(err)
				}
				stage := option.DesyncStage{Kind: kind, IPID: policy, Pos: "1"}
				wantPayloads := [][]byte{request[:1], request[1:]}
				if kind == "fake" {
					stage.Pos, stage.Blob, stage.BadSum = "", "hex:49502d49442d46414b45", true
					wantPayloads = [][]byte{[]byte("IP-ID-FAKE")}
				} else if kind == "fakedsplit" {
					stage.BadSum = true
					wantPayloads = append(wantPayloads, []byte{0}, make([]byte, len(request)-1))
				}
				wrapped, err := NewConn(context.Background(), client, option.DesyncOptions{Profiles: []option.DesyncProfile{{Network: "tcp", Stages: []option.DesyncStage{stage}}}})
				if err != nil {
					t.Fatal(err)
				}
				defer wrapped.Close()
				if _, err = wrapped.Write(request); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, len(request))
				if _, err = io.ReadFull(peer, got); err != nil || !bytes.Equal(got, request) {
					t.Fatalf("original request changed: %q, %v", got, err)
				}
				port := client.LocalAddr().(*net.TCPAddr).Port
				seen := make([]bool, len(wantPayloads))
				remaining := len(seen)
				deadline := time.Now().Add(time.Second)
				buffer := make([]byte, 65536)
				for remaining > 0 && time.Now().Before(deadline) {
					poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
					if _, err = unix.Poll(poll, 50); err != nil && err != unix.EINTR {
						t.Fatal(err)
					}
					n, _, err := unix.Recvfrom(fd, buffer, 0)
					if err == unix.EAGAIN || err == unix.EINTR {
						continue
					}
					if err != nil {
						t.Fatal(err)
					}
					if n < 40 || buffer[0]>>4 != 4 || buffer[9] != unix.IPPROTO_TCP {
						continue
					}
					iplen := int(buffer[0]&15) * 4
					if iplen < 20 || n < iplen+20 || int(binary.BigEndian.Uint16(buffer[iplen:])) != port {
						continue
					}
					headerEnd := iplen + int(buffer[iplen+12]>>4)*4
					if headerEnd > n {
						continue
					}
					for i, payload := range wantPayloads {
						if seen[i] || !bytes.Equal(buffer[headerEnd:n], payload) {
							continue
						}
						id := binary.BigEndian.Uint16(buffer[4:])
						if policy == "zero" && id != 0 || policy == "rnd" && id == 0 {
							t.Fatalf("%s packet %d has wire IPv4 ID %d", policy, i, id)
						}
						seen[i], remaining = true, remaining-1
					}
				}
				if remaining > 0 {
					t.Fatalf("missing %d expected raw payloads; seen=%v", remaining, seen)
				}
			})
		}
	}
}
