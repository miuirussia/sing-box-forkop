package desync

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/sagernet/sing-box/option"
	"golang.org/x/sys/unix"
)

func TestSocketWindowClampExactOrRejected(t *testing.T) {
	for _, size := range []int{64, 4096} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fd)
			if err := unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_WINDOW_CLAMP, size); err != nil {
				t.Fatal(err)
			}
			effective, err := unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_WINDOW_CLAMP)
			if err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadDir("/proc/self/fd")
			if err != nil {
				t.Fatal(err)
			}
			for range 3 {
				for _, program := range []bool{false, true} {
					o := option.DesyncOptions{Socket: &option.DesyncSocketOptions{WindowSize: size}}
					if program {
						o.Adaptive = &option.DesyncAdaptiveOptions{Programs: []option.DesyncCandidate{{Profiles: []option.DesyncProfile{}, Socket: o.Socket}}}
						o.Socket = nil
					}
					_, err := SocketControl(o)
					if effective != size {
						if !errors.Is(err, errors.ErrUnsupported) || !strings.Contains(err.Error(), "effective") {
							t.Fatalf("requested=%d effective=%d accepted or unclear error: %v", size, effective, err)
						}
					} else if err != nil {
						t.Fatal(err)
					}
				}
			}
			after, err := os.ReadDir("/proc/self/fd")
			if err != nil {
				t.Fatal(err)
			}
			if len(after) != len(before) {
				t.Fatalf("validation leaked descriptors: %d -> %d", len(before), len(after))
			}
		})
	}
}

func TestSocketWindowClampAppliedToOwnedSocket(t *testing.T) {
	ctrl, err := SocketControl(option.DesyncOptions{Socket: &option.DesyncSocketOptions{WindowSize: 4096}})
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "window-clamp")
	defer file.Close()
	var socket syscall.RawConn
	socket, err = file.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if err := ctrl("tcp4", "127.0.0.1:443", socket); err != nil {
		t.Fatal(err)
	}
	effective, err := unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_WINDOW_CLAMP)
	if err != nil {
		t.Fatal(err)
	}
	if effective != 4096 {
		t.Fatalf("owned socket clamp=%d", effective)
	}
}
