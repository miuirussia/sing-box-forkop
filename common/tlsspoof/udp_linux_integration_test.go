//go:build linux && integration

package tlsspoof

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestUDPInjectorFragmentedDatagram(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("CAP_NET_RAW required")
	}
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			host := "127.0.0.1:0"
			mtu := 576
			if network == "udp6" {
				host = "[::1]:0"
				mtu = 1280
			}
			server, err := net.ListenPacket(network, host)
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			_ = server.SetDeadline(time.Now().Add(2 * time.Second))
			raw, err := net.Dial(network, server.LocalAddr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			injector, err := NewUDPInjector(raw, server.LocalAddr())
			if err != nil {
				t.Fatal(err)
			}
			defer injector.Close()
			if injector.mtu <= 0 {
				t.Fatal("path MTU was not discovered")
			}
			injector.mtu = mtu
			payload := bytes.Repeat([]byte("raw UDP fake fragmented payload"), 200)
			if err = injector.Send(payload, 64); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 10000)
			n, from, err := server.ReadFrom(buf)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(buf[:n], payload) {
				t.Fatal("UDP fragments did not reassemble exactly")
			}
			if from.String() != raw.LocalAddr().String() {
				t.Fatalf("source tuple %s want %s", from, raw.LocalAddr())
			}
		})
	}
}

func TestUDPIPv6ExtensionsRespectPathMTU(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("CAP_NET_RAW and CAP_SYS_ADMIN required")
	}
	if os.Getenv("DESYNC_UDP_MTU_CHILD") != "1" {
		command := exec.Command("unshare", "-n", os.Args[0], "-test.run=^TestUDPIPv6ExtensionsRespectPathMTU$", "-test.v")
		command.Env = append(os.Environ(), "DESYNC_UDP_MTU_CHILD=1")
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("isolated MTU regression: %v\n%s", err, output)
		}
		return
	}
	if output, err := exec.Command("ip", "link", "set", "lo", "up", "mtu", "1280").CombinedOutput(); err != nil {
		t.Fatalf("configure isolated loopback: %v: %s", err, output)
	}
	for _, extension := range []string{"destopt", "hopbyhop", "hopbyhop2"} {
		t.Run(extension, func(t *testing.T) {
			server, err := net.ListenPacket("udp6", "[::1]:0")
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			socket, err := net.Dial("udp6", server.LocalAddr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer socket.Close()
			injector, err := NewUDPInjector(socket, server.LocalAddr())
			if err != nil {
				t.Fatal(err)
			}
			defer injector.Close()
			if injector.mtu != 1280 {
				t.Fatalf("path MTU=%d", injector.mtu)
			}
			payload := bytes.Repeat([]byte("large IPv6 fake"), 200)
			if err = injector.SendWithExtension(payload, 64, extension); err != nil {
				t.Fatal(err)
			}
			// Duplicate Hop-by-Hop headers are deliberate decoys and may be dropped.
			if extension == "hopbyhop2" {
				return
			}
			if err = server.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			data := make([]byte, len(payload)+1)
			n, from, err := server.ReadFrom(data)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(data[:n], payload) || from.String() != socket.LocalAddr().String() {
				t.Fatal("fragmented fake changed payload or source tuple")
			}
		})
	}
}
