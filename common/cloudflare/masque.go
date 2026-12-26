package cloudflare

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
)

func ParseMASQUEPrivateKey(value string) (*ecdsa.PrivateKey, error) {
	content, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("decode MASQUE private key: %w", err)
	}
	key, err := x509.ParseECPrivateKey(content)
	if err != nil {
		return nil, fmt.Errorf("parse MASQUE private key: %w", err)
	}
	if key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("MASQUE requires a P-256 private key")
	}
	return key, nil
}

func (api *CloudflareApi) EnrollMASQUE(ctx context.Context, profile *CloudflareProfile, key *ecdsa.PrivateKey) error {
	if profile == nil || profile.ID == "" || profile.Token == "" {
		return fmt.Errorf("Cloudflare returned an incomplete WARP registration")
	}
	publicKey, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return err
	}
	content, err := json.Marshal(map[string]string{
		"key":         base64.StdEncoding.EncodeToString(publicKey),
		"key_type":    "secp256r1",
		"tunnel_type": "masque",
	})
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(
		ctx,
		http.MethodPatch,
		ApiUrl+"/"+ApiVersion+"/reg/"+url.PathEscape(profile.ID),
		bytes.NewReader(content),
	)
	if err != nil {
		return err
	}
	for key, value := range Headers {
		request.Header.Set(key, value)
	}
	request.Header.Set("Authorization", "Bearer "+profile.Token)
	response, err := api.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("failed to enroll WARP MASQUE key: %d", response.StatusCode)
	}
	return nil
}

func (api *CloudflareApi) GenerateMASQUEProfile(ctx context.Context) (GeneratedWARPProfile, error) {
	// WARP first registers a WireGuard device, then enrolls its MASQUE key.
	registration, err := generateWARPProfile(ctx, api)
	if err != nil {
		return GeneratedWARPProfile{}, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return GeneratedWARPProfile{}, err
	}
	profile := &CloudflareProfile{ID: registration.ID, Token: registration.AuthToken}
	if err = api.EnrollMASQUE(ctx, profile, key); err != nil {
		return GeneratedWARPProfile{}, err
	}
	encoded, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return GeneratedWARPProfile{}, err
	}
	registration.PrivateKey = base64.StdEncoding.EncodeToString(encoded)
	return registration, nil
}
