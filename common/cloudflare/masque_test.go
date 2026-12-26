package cloudflare

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestGenerateMASQUEProfile(t *testing.T) {
	var enrolled []byte
	requests := 0
	api := &CloudflareApi{client: http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		requests++
		var body map[string]string
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		switch requests {
		case 1:
			if request.Method != http.MethodPost || body["tunnel_type"] != "wireguard" {
				t.Fatalf("expected initial WireGuard registration")
			}
		case 2:
			if request.Method != http.MethodPatch || !strings.HasSuffix(request.URL.Path, "/reg/device-id") {
				t.Fatalf("unexpected enrollment URL or method")
			}
			if request.Header.Get("Authorization") != "Bearer token" || body["key_type"] != "secp256r1" || body["tunnel_type"] != "masque" {
				t.Fatal("missing MASQUE enrollment fields")
			}
			var err error
			enrolled, err = base64.StdEncoding.DecodeString(body["key"])
			if err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatal("unexpected API request")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"id":"device-id","token":"token"}`)), Header: make(http.Header)}, nil
	})}}
	generated, err := api.GenerateMASQUEProfile(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	key, err := ParseMASQUEPrivateKey(generated.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := x509.ParsePKIXPublicKey(enrolled)
	if err != nil {
		t.Fatal(err)
	}
	if requests != 2 || generated.ID != "device-id" || generated.AuthToken != "token" || !publicKey.(*ecdsa.PublicKey).Equal(&key.PublicKey) {
		t.Fatal("generated credentials do not match the enrolled device")
	}
}

func TestMASQUEEnrollmentFailureReturnsNoCredentials(t *testing.T) {
	requests := 0
	api := &CloudflareApi{client: http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		requests++
		status := http.StatusOK
		if request.Method == http.MethodPatch {
			status = http.StatusForbidden
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(`{"id":"device-id","token":"secret"}`)), Header: make(http.Header)}, nil
	})}}
	profile, err := api.GenerateMASQUEProfile(context.Background())
	if err == nil || requests != 2 || profile != (GeneratedWARPProfile{}) || strings.Contains(err.Error(), "secret") {
		t.Fatalf("failed enrollment must not return credentials: %v", err)
	}
	if _, err = ParseMASQUEPrivateKey("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="); err == nil {
		t.Fatal("accepted a WireGuard key as a MASQUE key")
	}
}
