package xhttp

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/xray/buf"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestHTTP1UploadChecksResponses(t *testing.T) {
	for _, status := range []int{200, 413, 500} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var connections atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				w.WriteHeader(status)
			}))
			server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					connections.Add(1)
				}
			}
			server.Start()
			defer server.Close()
			client := createHTTPClient(context.Background(), M.ParseSocksaddr(server.Listener.Addr().String()), N.SystemDialer, &option.V2RayXHTTPBaseOptions{}, nil)
			defer client.Close()
			for i := 0; i < 2; i++ {
				err := client.PostPacket(context.Background(), server.URL, "session", strconv.Itoa(i), buf.MergeBytes(nil, []byte("upload")))
				if status == 200 {
					require.NoError(t, err)
				} else {
					require.ErrorContains(t, err, strconv.Itoa(status))
				}
			}
			if status == 200 {
				require.EqualValues(t, 1, connections.Load(), "successful uploads should reuse their connection")
			}
		})
	}
}

func TestHTTP1UploadStopsOnCancellationAndClose(t *testing.T) {
	for _, action := range []string{"cancel", "close"} {
		t.Run(action, func(t *testing.T) {
			started := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				close(started)
				<-r.Context().Done()
			}))
			defer server.Close()
			client := createHTTPClient(context.Background(), M.ParseSocksaddr(server.Listener.Addr().String()), N.SystemDialer, &option.V2RayXHTTPBaseOptions{}, nil)
			defer client.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			finished := make(chan error, 1)
			go func() {
				finished <- client.PostPacket(ctx, server.URL, "session", "0", buf.MergeBytes(nil, []byte("upload")))
			}()
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("upload did not start")
			}
			if action == "cancel" {
				cancel()
			} else {
				client.Close()
			}
			select {
			case err := <-finished:
				require.ErrorIs(t, err, context.Canceled)
			case <-time.After(time.Second):
				t.Fatal("upload did not stop")
			}
			if action == "cancel" {
				require.False(t, client.IsClosed())
			}
		})
	}
}

func TestFailedDialReleasesXmuxUsage(t *testing.T) {
	for _, mode := range []string{"stream-one", "stream-up", "packet-up"} {
		t.Run(mode, func(t *testing.T) {
			client, err := NewClient(context.Background(), &markDialer{}, M.ParseSocksaddr("127.0.0.1:80"), option.V2RayXHTTPOptions{Mode: mode}, nil)
			require.NoError(t, err)
			xhttp := client.(*Client)
			xmux := xhttp.xmuxManager.GetXmuxClient(context.Background())
			_, err = client.DialContext(context.Background())
			require.Error(t, err)
			require.Equal(t, 0, xmux.GetOpenUsage())
			require.NoError(t, client.Close())
			require.True(t, xmux.XmuxConn.IsClosed())
		})
	}
}

func TestUploadHeapReleasesConsumedPackets(t *testing.T) {
	const packets = 30
	queue := NewUploadQueue(packets)
	defer queue.Close()
	for i := packets - 1; i >= 0; i-- {
		require.NoError(t, queue.Push(Packet{Seq: uint64(i), Payload: make([]byte, 1024)}))
	}
	for range packets {
		n, err := queue.Read(make([]byte, 1024))
		require.NoError(t, err)
		require.Equal(t, 1024, n)
	}
	require.Empty(t, queue.heap)
	for _, packet := range queue.heap[:cap(queue.heap)] {
		require.Nil(t, packet.Payload)
	}
}
