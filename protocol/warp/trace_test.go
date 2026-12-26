package warp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

type warpTraceCertificateStore struct {
	adapter.CertificateStore
	pool *x509.CertPool
}

func (s *warpTraceCertificateStore) Pool() *x509.CertPool { return s.pool }

type warpTraceDialer struct {
	target string
	calls  atomic.Int32
}

type junkTraceEndpoint struct {
	adapter.Endpoint
	dialer *warpTraceDialer
	onPeer func()
}

func (e *junkTraceEndpoint) SetPeerEndpoint(context.Context, M.Socksaddr) error {
	if e.onPeer != nil {
		e.onPeer()
	}
	return nil
}
func (e *junkTraceEndpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return e.dialer.DialContext(ctx, network, destination)
}

func (d *warpTraceDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if destination.String() != "1.1.1.1:443" {
		return nil, net.ErrClosed
	}
	d.calls.Add(1)
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, d.target)
}
func (d *warpTraceDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

func TestWARPCheckUsesVerifiedTLSAndBoundedTrace(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("1.1.1.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	if err != nil {
		t.Fatal(err)
	}
	var body atomic.Value
	body.Store("ip=198.51.100.1\nloc=FI\ncolo=HEL\nwarp=on\n")
	var status atomic.Int32
	status.Store(http.StatusOK)
	var stall atomic.Bool
	var stalled atomic.Bool
	var delay atomic.Int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cdn-cgi/trace" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if d := time.Duration(delay.Load()); d != 0 {
			timer := time.NewTimer(d)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-r.Context().Done():
				return
			}
		}
		w.WriteHeader(int(status.Load()))
		if stall.Load() {
			w.(http.Flusher).Flush()
			stalled.Store(true)
			<-r.Context().Done()
			return
		}
		io.WriteString(w, body.Load().(string))
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
	server.StartTLS()
	defer server.Close()
	pool := x509.NewCertPool()
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool.AddCert(parsed)
	ctx := service.ContextWith[adapter.CertificateStore](context.Background(), &warpTraceCertificateStore{pool: pool})
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	dialer := &warpTraceDialer{target: server.Listener.Addr().String()}
	if result := checkWARP(ctx, dialer); !result.OK || result.Colo != "HEL" {
		t.Fatalf("confirmed trace: %+v", result)
	}
	// An untrusted server must not count as a working WARP endpoint.
	untrusted, cancelUntrusted := context.WithTimeout(context.Background(), time.Second)
	defer cancelUntrusted()
	if result := checkWARP(untrusted, dialer); result.OK || result.Error != "WARP TLS certificate verification failed" {
		t.Fatalf("untrusted TLS certificate diagnostic: %+v", result)
	}
	body.Store(strings.Repeat("x", 4097))
	if checkWARP(ctx, dialer).OK {
		t.Fatal("oversized trace accepted")
	}
	body.Store("ip=198.51.100.1\nloc=FI\ncolo=HEL\nwarp=off\n")
	if checkWARP(ctx, dialer).OK {
		t.Fatal("direct traffic accepted as WARP")
	}
	if dialer.calls.Load() != 4 {
		t.Fatal("check did not use the specified outbound")
	}
	expired, cancelExpired := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer cancelExpired()
	if result := checkWARP(expired, dialer); result.OK || result.Error != "WARP connectivity check timed out" {
		t.Fatalf("expired check diagnostic: %+v", result)
	}
	for _, test := range []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"HTTP error", http.StatusServiceUnavailable, strings.Repeat("remote secret", 1000), "Cloudflare trace returned an error"},
		{"oversized trace", http.StatusOK, strings.Repeat("x", 4097), "Invalid Cloudflare trace response"},
		{"unconfirmed trace", http.StatusOK, "ip=198.51.100.1\nloc=FI\ncolo=HEL\nwarp=off\n", "Cloudflare trace did not confirm WARP"},
	} {
		t.Run("junk diagnostics/"+test.name, func(t *testing.T) {
			status.Store(int32(test.status))
			body.Store(test.body)
			attempt := adapter.WARPJunkAttempt{Total: 2, Incomplete: true}
			probe := junkProbe{scanners: []adapter.Endpoint{&junkTraceEndpoint{dialer: dialer}}, sample: junkSample(1)[:2]}
			var progress []adapter.WARPJunkAttempt
			if err := probe.run(ctx, &attempt, func(a adapter.WARPJunkAttempt) { progress = append(progress, a) }); err != nil {
				t.Fatal(err)
			}
			if len(progress) != 2 || attempt.Incomplete || attempt.Scanned != 2 || attempt.Working != 0 {
				t.Fatalf("failed probes must complete without aborting: %+v", attempt)
			}
			for _, current := range progress {
				encoded, err := json.Marshal(current)
				if err != nil {
					t.Fatal(err)
				}
				var decoded map[string]any
				if err := json.Unmarshal(encoded, &decoded); err != nil {
					t.Fatal(err)
				}
				if decoded["last_error"] != test.want {
					t.Fatalf("missing bounded diagnostic in progress/completed result: %s", encoded)
				}
			}
		})
	}
	t.Run("partial success retains only the last failed check", func(t *testing.T) {
		body.Store("ip=198.51.100.1\nloc=FI\ncolo=HEL\nwarp=on\n")
		status.Store(http.StatusOK)
		peer := 0
		endpoint := &junkTraceEndpoint{dialer: dialer, onPeer: func() {
			peer++
			if peer == 1 {
				status.Store(http.StatusServiceUnavailable)
			} else {
				status.Store(http.StatusOK)
			}
		}}
		attempt := adapter.WARPJunkAttempt{Total: 3, Incomplete: true}
		var progress []adapter.WARPJunkAttempt
		probe := junkProbe{scanners: []adapter.Endpoint{endpoint}, sample: junkSample(1)[:3]}
		if err := probe.run(ctx, &attempt, func(a adapter.WARPJunkAttempt) { progress = append(progress, a) }); err != nil {
			t.Fatal(err)
		}
		if len(progress) != 3 || progress[0].LastError != "" || progress[1].Working != 1 ||
			attempt.Working != 2 || attempt.Scanned != 3 || attempt.Pct != 66 || !attempt.Usable() ||
			attempt.LastError != "Cloudflare trace returned an error" {
			t.Fatalf("partial success: %+v, progress: %+v", attempt, progress)
		}
	})
	t.Run("timeout reading trace body", func(t *testing.T) {
		stall.Store(true)
		defer stall.Store(false)
		deadline, cancelDeadline := context.WithTimeout(ctx, 250*time.Millisecond)
		defer cancelDeadline()
		if result := checkWARP(deadline, dialer); result.OK || result.Error != "WARP connectivity check timed out" {
			t.Fatalf("stalled body diagnostic: %+v", result)
		}
		if !stalled.Load() {
			t.Fatal("check timed out before reading the trace body")
		}
	})
	t.Run("junk search allows a slow HTTPS response after connecting", func(t *testing.T) {
		body.Store("ip=198.51.100.1\nloc=FI\ncolo=HEL\nwarp=on\n")
		status.Store(http.StatusOK)
		delay.Store(int64(3500 * time.Millisecond))
		defer delay.Store(0)
		ctx := service.ContextWith[adapter.CertificateStore](t.Context(), &warpTraceCertificateStore{pool: pool})
		attempt := adapter.WARPJunkAttempt{Total: 1, Incomplete: true}
		probe := junkProbe{scanners: []adapter.Endpoint{&junkTraceEndpoint{dialer: dialer}}, sample: junkSample(1)[:1]}
		if err := probe.run(ctx, &attempt, func(adapter.WARPJunkAttempt) {}); err != nil {
			t.Fatal(err)
		}
		if !attempt.Usable() || attempt.Working != 1 || attempt.Latency < 3500 {
			t.Fatalf("rejected a working endpoint because HTTPS took more than three seconds: %+v", attempt)
		}
	})
}
