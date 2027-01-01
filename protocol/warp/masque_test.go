package warp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/cloudflare"
	aTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

func testMASQUEConfig(t *testing.T) *Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	config := validWARPTestConfig(t)
	config.PrivateKey = base64.StdEncoding.EncodeToString(privateKey)
	config.Peers[0].PublicKey = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicKey}))
	config.Peers[0].Endpoint.V4 = "162.159.198.1:0"
	return config
}

func TestWARPMASQUEOptions(t *testing.T) {
	config := testMASQUEConfig(t)
	for _, version := range []int{2, 3} {
		w := &Endpoint{options: option.WARPEndpointOptions{MASQUE: &option.WARPMASQUEOptions{Version: version}}}
		options, err := w.masqueOptions(config)
		if err != nil {
			t.Fatal(err)
		}
		if options.Version != version || options.Protocol != "cf-connect-ip" || options.Path != "/" || options.ServerPort != 443 || len(options.Address) != 2 {
			t.Fatalf("incomplete MASQUE options: %+v", options)
		}
		if version == 2 && (options.Server != "162.159.198.2" || options.HTTP2ConnectMode != "plain" || *options.CapsuleIncludeContextID) {
			t.Fatal("HTTP/2 must use the WARP TCP endpoint and capsule format")
		}
		if version == 3 && options.Server != "162.159.198.1" {
			t.Fatal("HTTP/3 must use the registered UDP endpoint")
		}
		if options.TLS.Insecure || len(options.TLS.CertificatePublicKeySHA256) != 1 {
			t.Fatal("endpoint authentication must pin the registered public key")
		}
		pair, err := tls.X509KeyPair([]byte(options.TLS.ClientCertificate[0]), []byte(options.TLS.ClientKey[0]))
		if err != nil {
			t.Fatal(err)
		}
		certificate, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		expectedPin := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
		if string(options.TLS.CertificatePublicKeySHA256[0]) != string(expectedPin[:]) {
			t.Fatal("pin does not match the registered peer key")
		}
		logger := log.NewNOPFactory().NewLogger("warp")
		tlsClient, err := aTLS.NewClient(context.Background(), logger, options.Server, *options.TLS)
		if err != nil {
			t.Fatal(err)
		}
		stdConfig, err := tlsClient.STDConfig()
		if err != nil {
			t.Fatal(err)
		}
		if err = stdConfig.VerifyPeerCertificate(pair.Certificate, nil); err != nil {
			t.Fatal("registered peer key rejected", err)
		}
		otherOptions, err := w.masqueOptions(testMASQUEConfig(t))
		if err != nil {
			t.Fatal(err)
		}
		other, err := tls.X509KeyPair([]byte(otherOptions.TLS.ClientCertificate[0]), []byte(otherOptions.TLS.ClientKey[0]))
		if err != nil {
			t.Fatal(err)
		}
		if err = stdConfig.VerifyPeerCertificate(other.Certificate, nil); err == nil {
			t.Fatal("accepted an unrelated endpoint key")
		}
	}
}

func TestWARPMASQUERejectsWireGuardOptions(t *testing.T) {
	for _, options := range []option.WARPEndpointOptions{
		{MASQUE: &option.WARPMASQUEOptions{Version: 1}},
		{MASQUE: &option.WARPMASQUEOptions{Version: 2}, Kernel: true},
		{MASQUE: &option.WARPMASQUEOptions{Version: 2}, Amnezia: &option.OneSidedAmnezia{}},
		{MASQUE: &option.WARPMASQUEOptions{Version: 2}, Profile: option.CloudflareProfile{PrivateKey: validWARPTestConfig(t).PrivateKey}},
		{MASQUE: &option.WARPMASQUEOptions{Version: 2}, PersistentKeepaliveInterval: &option.Range[uint32]{From: 25, To: 25}},
	} {
		if _, err := NewEndpoint(context.Background(), nil, log.NewNOPFactory().NewLogger("warp"), "warp", options); err == nil {
			t.Fatal("accepted incompatible WARP MASQUE settings")
		}
	}
}

func TestWARPMASQUEDetourNetworks(t *testing.T) {
	w := &Endpoint{options: option.WARPEndpointOptions{MASQUE: &option.WARPMASQUEOptions{Version: 2}, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "proxy"}}}}
	if got := w.DetourNetworks("proxy", ""); len(got) != 1 || got[0] != "tcp" {
		t.Fatalf("HTTP/2 must work with a TCP-only detour: %v", got)
	}
	if _, err := w.WARPEndpoint(); err == nil {
		t.Fatal("MASQUE must refuse WireGuard-only control without a panic")
	}
}

// Redirect the API transport to a local fixture without changing global API URLs.
type localMASQUETransport struct{ target *url.URL }

func (r localMASQUETransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.URL.Scheme, req.URL.Host = r.target.Scheme, r.target.Host
	return (&http.Transport{DisableKeepAlives: true}).RoundTrip(req)
}

func TestMASQUEEnrollmentSurvivesProfileFetchFailure(t *testing.T) {
	config := testMASQUEConfig(t)
	registrations, enrollments, reads := 0, 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			registrations++
			_, _ = w.Write([]byte(`{"id":"device","token":"token"}`))
		case http.MethodPatch:
			enrollments++
			_, _ = w.Write([]byte(`{}`))
		case http.MethodGet:
			reads++
			if r.URL.Path != "/v0a4471/reg/device" || r.Header.Get("Authorization") != "Bearer token" {
				t.Error("lost enrolled credentials")
			}
			if reads == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(cloudflare.CloudflareProfile{ID: "device", TunType: "masque", Config: cloudflare.Config{Interface: config.Interface, Peers: config.Peers}})
		}
	}))
	defer server.Close()
	target, _ := url.Parse(server.URL)
	previous := http.DefaultTransport
	http.DefaultTransport = localMASQUETransport{target}
	t.Cleanup(func() { http.DefaultTransport = previous })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	previousDelay := profileRetryInitialDelay
	profileRetryInitialDelay = time.Millisecond
	t.Cleanup(func() { profileRetryInitialDelay = previousDelay })
	w := &Endpoint{ctx: ctx, options: option.WARPEndpointOptions{MASQUE: &option.WARPMASQUEOptions{Version: 2}}, await: make(chan struct{})}
	api := cloudflare.NewCloudflareApi()
	if got := w.fetchConfig(log.NewNOPFactory().NewLogger("test"), func() (*Config, error) { return w.createMASQUEConfig(api) }); got == nil {
		t.Fatal("profile retry did not recover")
	}
	if w.options.Profile.ID != "" {
		t.Fatal("retry mutated configured credentials")
	}
	if registrations != 1 || enrollments != 1 || reads != 2 {
		t.Fatalf("retry enrolled another device: registrations=%d enrollments=%d reads=%d", registrations, enrollments, reads)
	}
}
