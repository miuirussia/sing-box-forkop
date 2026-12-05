//go:build linux && integration

package desync

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
)

func TestExtendedPresetsDeliverTLSApplicationData(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(w, r.Body)
	}))
	defer server.Close()
	for _, name := range []string{"fake-md5-badack", "fake-badack", "fake-badsum", "fake-noack", "fake-finrst", "split-overlap"} {
		t.Run(name, func(t *testing.T) {
			off := false
			options, err := option.NormalizeDesyncOptions(option.DesyncOptions{Preset: name, AutoTune: &off})
			if err != nil {
				t.Fatal(err)
			}
			conn, err := net.DialTimeout("tcp", server.Listener.Addr().String(), 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			wrapped, err := NewConn(context.Background(), conn, options)
			if err != nil {
				t.Fatal(err)
			}
			client := tls.Client(wrapped, &tls.Config{ServerName: "stream.example.org", InsecureSkipVerify: true})
			defer client.Close()
			if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			payload := bytes.Repeat([]byte("original body\x00\xff"), 4096)
			request, err := http.NewRequest(http.MethodPost, server.URL, bytes.NewReader(payload))
			if err != nil {
				t.Fatal(err)
			}
			request.Close = true
			if err := request.Write(client); err != nil {
				t.Fatal(err)
			}
			response, err := http.ReadResponse(bufio.NewReader(client), request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			got, err := io.ReadAll(response.Body)
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("preset corrupted the application stream: %d bytes, %v", len(got), err)
			}
		})
	}
}
