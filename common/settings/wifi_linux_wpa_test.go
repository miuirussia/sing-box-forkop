//go:build linux

package settings

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"

	"github.com/stretchr/testify/require"
)

type wpaRequest struct {
	command string
	peer    *net.UnixAddr
}

type wpaTestServer struct {
	conn     *net.UnixConn
	requests chan wpaRequest
}

func newWPATestServer(t *testing.T) *wpaTestServer {
	t.Helper()
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "wpa"), Net: "unixgram"})
	require.NoError(t, err)
	server := &wpaTestServer{conn: conn, requests: make(chan wpaRequest, 16)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(server.requests)
		buffer := make([]byte, 4096)
		for {
			n, peer, readErr := conn.ReadFromUnix(buffer)
			if readErr != nil {
				return
			}
			server.requests <- wpaRequest{command: string(buffer[:n]), peer: peer}
		}
	}()
	t.Cleanup(func() {
		conn.Close()
		<-done
	})
	return server
}

func (s *wpaTestServer) request(t *testing.T, command string) wpaRequest {
	t.Helper()
	select {
	case request := <-s.requests:
		require.Equal(t, command, request.command)
		return request
	case <-time.After(4 * time.Second):
		t.Fatalf("waiting for %s", command)
		return wpaRequest{}
	}
}

func (s *wpaTestServer) reply(t *testing.T, request wpaRequest, response string) {
	t.Helper()
	_, err := s.conn.WriteToUnix([]byte(response), request.peer)
	require.NoError(t, err)
}

func wpaConnectedState(ssid string) string {
	return "wpa_state=COMPLETED\nssid=" + ssid + "\nbssid=aa:bb:cc:dd:ee:ff\n"
}

func startWPATestMonitor(t *testing.T, server *wpaTestServer) (*wpaSupplicantMonitor, <-chan adapter.WIFIState, wpaRequest) {
	t.Helper()
	states := make(chan adapter.WIFIState, 16)
	monitor := &wpaSupplicantMonitor{
		socketPath: server.conn.LocalAddr().String(),
		callback:   func(state adapter.WIFIState) { states <- state },
	}
	t.Cleanup(func() { require.NoError(t, monitor.Close()) })
	started := make(chan error, 1)
	go func() { started <- monitor.Start() }()
	server.reply(t, server.request(t, "STATUS"), wpaConnectedState("initial"))
	select {
	case err := <-started:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("monitor did not start")
	}
	select {
	case state := <-states:
		require.Equal(t, "initial", state.SSID)
	case <-time.After(time.Second):
		t.Fatal("missing initial state")
	}
	return monitor, states, server.request(t, "ATTACH")
}

func TestWPAMonitorSerializesUpdates(t *testing.T) {
	server := newWPATestServer(t)
	_, states, attached := startWPATestMonitor(t, server)
	server.reply(t, attached, "OK\n")
	server.reply(t, attached, "<3>CTRL-EVENT-CONNECTED")
	first := server.request(t, "STATUS")
	server.reply(t, attached, "<3>CTRL-EVENT-DISCONNECTED")
	select {
	case request := <-server.requests:
		t.Fatalf("overlapping state query while the first is pending: %s", request.command)
	case <-time.After(650 * time.Millisecond):
	}
	server.reply(t, first, wpaConnectedState("first"))
	select {
	case state := <-states:
		require.Equal(t, "first", state.SSID)
	case <-time.After(time.Second):
		t.Fatal("missing first update")
	}
	server.reply(t, server.request(t, "STATUS"), wpaConnectedState("latest"))
	select {
	case state := <-states:
		require.Equal(t, "latest", state.SSID)
	case <-time.After(time.Second):
		t.Fatal("missing latest update")
	}
}

func TestWPAMonitorsHaveIndependentControlSockets(t *testing.T) {
	server := newWPATestServer(t)
	first, firstStates, firstAttached := startWPATestMonitor(t, server)
	server.reply(t, firstAttached, "OK\n")
	_, secondStates, secondAttached := startWPATestMonitor(t, server)
	server.reply(t, secondAttached, "OK\n")
	server.reply(t, firstAttached, "<3>CTRL-EVENT-CONNECTED")
	server.reply(t, secondAttached, "<3>CTRL-EVENT-CONNECTED")
	for i := 0; i < 2; i++ {
		server.reply(t, server.request(t, "STATUS"), wpaConnectedState("updated"))
	}
	for _, states := range []<-chan adapter.WIFIState{firstStates, secondStates} {
		select {
		case state := <-states:
			require.Equal(t, "updated", state.SSID)
		case <-time.After(time.Second):
			t.Fatal("monitor did not publish update")
		}
	}
	require.NoError(t, first.Close())
	server.reply(t, secondAttached, "<3>CTRL-EVENT-CONNECTED")
	server.reply(t, server.request(t, "STATUS"), wpaConnectedState("survivor"))
	select {
	case state := <-secondStates:
		require.Equal(t, "survivor", state.SSID)
	case <-time.After(time.Second):
		t.Fatal("surviving monitor stopped after the other closed")
	}
	select {
	case state := <-firstStates:
		t.Fatalf("closed monitor published state: %+v", state)
	default:
	}
}

func TestWPAMonitorCloseCancelsPendingWork(t *testing.T) {
	for _, stage := range []string{"attach", "debounce", "status"} {
		t.Run(stage, func(t *testing.T) {
			server := newWPATestServer(t)
			monitor, states, attached := startWPATestMonitor(t, server)
			if stage != "attach" {
				server.reply(t, attached, "OK\n")
				server.reply(t, attached, "<3>CTRL-EVENT-DISCONNECTED")
				if stage == "status" {
					server.request(t, "STATUS")
				} else {
					time.Sleep(100 * time.Millisecond)
				}
			}
			closed := make(chan error, 1)
			go func() { closed <- monitor.Close() }()
			select {
			case err := <-closed:
				require.NoError(t, err)
			case <-time.After(time.Second):
				t.Fatal("close did not cancel pending control I/O")
			}
			select {
			case state := <-states:
				t.Fatalf("state published after close: %+v", state)
			case <-time.After(650 * time.Millisecond):
			}
		})
	}
}

func TestWPAMonitorCloseCancelsStartup(t *testing.T) {
	server := newWPATestServer(t)
	states := make(chan adapter.WIFIState, 1)
	monitor := &wpaSupplicantMonitor{
		socketPath: server.conn.LocalAddr().String(),
		callback:   func(state adapter.WIFIState) { states <- state },
	}
	started := make(chan error, 1)
	go func() { started <- monitor.Start() }()
	server.request(t, "STATUS")
	closed := make(chan error, 1)
	go func() { closed <- monitor.Close() }()
	select {
	case err := <-closed:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("close did not cancel startup STATUS")
	}
	select {
	case err := <-started:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("startup did not return after close")
	}
	select {
	case state := <-states:
		t.Fatalf("cancelled startup published state: %+v", state)
	default:
	}
}

func TestWPAReadStateCancellation(t *testing.T) {
	server := newWPATestServer(t)
	monitor := &wpaSupplicantMonitor{socketPath: server.conn.LocalAddr().String()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	state := make(chan adapter.WIFIState, 1)
	go func() { state <- monitor.ReadWIFIState(ctx) }()
	server.request(t, "STATUS")
	cancel()
	select {
	case result := <-state:
		require.Empty(t, result)
	case <-time.After(time.Second):
		t.Fatal("cancelled STATUS request did not return")
	}
}
