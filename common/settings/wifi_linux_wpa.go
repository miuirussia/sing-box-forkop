//nolint:unused
package settings

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

var wpaSocketCounter atomic.Uint64

type wpaSupplicantMonitor struct {
	socketPath string
	callback   func(adapter.WIFIState)
	cancel     context.CancelFunc
	done       chan struct{}
	connMutex  sync.Mutex
}

func newWpaSupplicantMonitor(callback func(adapter.WIFIState)) (WIFIMonitor, error) {
	socketDirs := []string{"/var/run/wpa_supplicant", "/run/wpa_supplicant"}
	for _, socketDir := range socketDirs {
		entries, err := os.ReadDir(socketDir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() || entry.Name() == "." || entry.Name() == ".." {
				continue
			}
			socketPath := filepath.Join(socketDir, entry.Name())
			id := wpaSocketCounter.Add(1)
			localAddr := &net.UnixAddr{Name: fmt.Sprintf("@sing-box-wpa-%d-%d", os.Getpid(), id), Net: "unixgram"}
			remoteAddr := &net.UnixAddr{Name: socketPath, Net: "unixgram"}
			conn, err := net.DialUnix("unixgram", localAddr, remoteAddr)
			if err != nil {
				continue
			}
			conn.Close()
			return &wpaSupplicantMonitor{socketPath: socketPath, callback: callback}, nil
		}
	}
	return nil, os.ErrNotExist
}

func (m *wpaSupplicantMonitor) ReadWIFIState(ctx context.Context) adapter.WIFIState {
	id := wpaSocketCounter.Add(1)
	localAddr := &net.UnixAddr{Name: fmt.Sprintf("@sing-box-wpa-%d-%d", os.Getpid(), id), Net: "unixgram"}
	remoteAddr := &net.UnixAddr{Name: m.socketPath, Net: "unixgram"}
	conn, err := net.DialUnix("unixgram", localAddr, remoteAddr)
	if err != nil {
		return adapter.WIFIState{}
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(3 * time.Second))
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			conn.SetDeadline(time.Now())
		case <-done:
		}
	}()

	status, err := m.sendCommand(conn, "STATUS")
	if err != nil {
		return adapter.WIFIState{}
	}

	var ssid, bssid string
	var connected bool
	scanner := bufio.NewScanner(strings.NewReader(status))
	for scanner.Scan() {
		line := scanner.Text()
		if after, ok := strings.CutPrefix(line, "wpa_state="); ok {
			state := after
			connected = state == "COMPLETED"
		} else if after, ok := strings.CutPrefix(line, "ssid="); ok {
			ssid = after
		} else if after, ok := strings.CutPrefix(line, "bssid="); ok {
			bssid = after
		}
	}

	if !connected || ssid == "" {
		return adapter.WIFIState{}
	}

	return adapter.WIFIState{
		SSID:  ssid,
		BSSID: strings.ToUpper(strings.ReplaceAll(bssid, ":", "")),
	}
}

// sendCommand sends a command to wpa_supplicant and returns the response.
// Commands are sent without trailing newlines per the wpa_supplicant control
// interface protocol - the official wpa_ctrl.c sends raw command strings.
func (m *wpaSupplicantMonitor) sendCommand(conn *net.UnixConn, command string) (string, error) {
	_, err := conn.Write([]byte(command))
	if err != nil {
		return "", err
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return "", err
	}

	response := string(buf[:n])
	if strings.HasPrefix(response, "FAIL") {
		return "", os.ErrInvalid
	}

	return strings.TrimSpace(response), nil
}

func (m *wpaSupplicantMonitor) Start() error {
	if m.callback == nil {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.connMutex.Lock()
	m.cancel = cancel
	m.done = make(chan struct{})
	done := m.done
	m.connMutex.Unlock()

	state := m.ReadWIFIState(ctx)
	if ctx.Err() == nil {
		m.callback(state)
	}
	go func() {
		defer close(done)
		m.monitorEvents(ctx, state)
	}()

	return nil
}

func (m *wpaSupplicantMonitor) monitorEvents(ctx context.Context, lastState adapter.WIFIState) {
	var consecutiveErrors int
	var debounceAt time.Time
	if ctx.Err() != nil {
		return
	}

	id := wpaSocketCounter.Add(1)
	localAddr := &net.UnixAddr{Name: fmt.Sprintf("@sing-box-wpa-mon-%d-%d", os.Getpid(), id), Net: "unixgram"}
	remoteAddr := &net.UnixAddr{Name: m.socketPath, Net: "unixgram"}
	conn, err := net.DialUnix("unixgram", localAddr, remoteAddr)
	if err != nil {
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	// ATTACH/DETACH commands use os_strcmp() for exact matching in wpa_supplicant,
	// so they must be sent without trailing newlines.
	// See: https://w1.fi/cgit/hostap/tree/wpa_supplicant/ctrl_iface_unix.c
	_, err = conn.Write([]byte("ATTACH"))
	if err != nil {
		return
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil || !strings.HasPrefix(string(buf[:n]), "OK") {
		return
	}

	for ctx.Err() == nil {
		deadline := time.Now().Add(30 * time.Second)
		// Debounce on this loop so state queries and callbacks stay ordered.
		if !debounceAt.IsZero() {
			deadline = debounceAt
		}
		conn.SetReadDeadline(deadline)
		n, err := conn.Read(buf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				if !debounceAt.IsZero() && !time.Now().Before(debounceAt) {
					debounceAt = time.Time{}
					state := m.ReadWIFIState(ctx)
					if ctx.Err() != nil {
						return
					}
					if state != lastState {
						lastState = state
						m.callback(state)
					}
				}
				continue
			}
			select {
			case <-ctx.Done():
				return
			default:
			}
			consecutiveErrors++
			if consecutiveErrors > 10 {
				return
			}
			timer := time.NewTimer(time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		consecutiveErrors = 0

		msg := string(buf[:n])
		if strings.Contains(msg, "CTRL-EVENT-CONNECTED") || strings.Contains(msg, "CTRL-EVENT-DISCONNECTED") {
			debounceAt = time.Now().Add(500 * time.Millisecond)
		}
	}
}

func (m *wpaSupplicantMonitor) Close() error {
	m.connMutex.Lock()
	cancel, done := m.cancel, m.done
	m.connMutex.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
	return nil
}
