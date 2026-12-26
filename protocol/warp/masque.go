package warp

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net/netip"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/cloudflare"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/masque"
	transportHTTP "github.com/sagernet/sing-box/transport/http"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
)

const masqueServerName = "consumer-masque.cloudflareclient.com"

func masqueHTTP3Available() bool { return transportHTTP.NewHTTP3Client != nil }

func (w *Endpoint) validateConfig(config *Config) error {
	if w.options.MASQUE == nil {
		return validateConfig(config)
	}
	if config == nil || len(config.Peers) == 0 {
		return E.New("incomplete WARP MASQUE profile")
	}
	if _, err := cloudflare.ParseMASQUEPrivateKey(config.PrivateKey); err != nil {
		return err
	}
	if _, err := masquePublicKey(config.Peers[0].PublicKey); err != nil {
		return err
	}
	v4, err := netip.ParseAddr(strings.TrimSpace(config.Interface.Addresses.V4))
	if err != nil || !v4.Is4() {
		return E.New("invalid WARP MASQUE IPv4 interface address")
	}
	v6, err := netip.ParseAddr(strings.TrimSpace(config.Interface.Addresses.V6))
	if err != nil || !v6.Is6() {
		return E.New("invalid WARP MASQUE IPv6 interface address")
	}
	if w.options.MASQUE.Version != 2 && w.options.Address == "" {
		if _, err = netip.ParseAddr(warpPeerAddress(config.Peers[0].Endpoint.V4)); err != nil {
			return E.Cause(err, "invalid WARP MASQUE server address")
		}
	}
	return nil
}

func masquePublicKey(value string) ([]byte, error) {
	block, _ := pem.Decode([]byte(value))
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, E.New("invalid WARP MASQUE endpoint public key")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	if _, ok := key.(*ecdsa.PublicKey); !ok {
		return nil, E.New("WARP MASQUE endpoint requires an ECDSA public key")
	}
	return block.Bytes, nil
}

func (w *Endpoint) createMASQUEConfig(api *cloudflare.CloudflareApi) (*Config, error) {
	credentials := w.options.Profile
	if w.masqueProfile != nil {
		credentials = *w.masqueProfile
	}
	if credentials.ID == "" {
		generated, err := api.GenerateMASQUEProfile(w.ctx)
		if err != nil {
			return nil, err
		}
		credentials.ID = generated.ID
		credentials.AuthToken = generated.AuthToken
		credentials.PrivateKey = generated.PrivateKey
		// Keep the enrolled device across later fetch/validation/license retries.
		w.masqueProfile = &credentials
	}
	profile, err := api.GetProfile(w.ctx, credentials.AuthToken, credentials.ID)
	if err != nil {
		return nil, err
	}
	if profile.TunType != "masque" {
		return nil, E.New("WARP profile is not enrolled for MASQUE; generate a MASQUE profile")
	}
	if credentials.LicenseKey != "" && profile.Account.License != credentials.LicenseKey {
		if _, err = api.UpdateAccount(w.ctx, profile.Token, profile.ID, credentials.LicenseKey); err != nil {
			return nil, err
		}
	}
	return &Config{
		PrivateKey: credentials.PrivateKey,
		Interface:  profile.Config.Interface,
		Peers:      profile.Config.Peers,
	}, nil
}

func (w *Endpoint) newMASQUEEndpoint(config *Config) (adapter.Endpoint, error) {
	options, err := w.masqueOptions(config)
	if err != nil {
		return nil, err
	}
	return masque.NewClientEndpoint(
		w.ctx,
		w.router,
		w.logger,
		w.Tag(),
		options,
	)
}

func (w *Endpoint) masqueOptions(config *Config) (option.MASQUEClientEndpointOptions, error) {
	options := option.MASQUEClientEndpointOptions{}
	if err := w.validateConfig(config); err != nil {
		return options, err
	}
	key, err := cloudflare.ParseMASQUEPrivateKey(config.PrivateKey)
	if err != nil {
		return options, err
	}
	publicKey, err := masquePublicKey(config.Peers[0].PublicKey)
	if err != nil {
		return options, err
	}
	now := time.Now()
	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    now.Add(-time.Hour),
		// The enrolled key remains valid across reconnects of a long-running router.
		NotAfter: now.AddDate(10, 0, 0),
	}
	der, err := x509.CreateCertificate(
		rand.Reader,
		certificate,
		certificate,
		&key.PublicKey,
		key,
	)
	if err != nil {
		return options, err
	}
	privateDER, err := base64.StdEncoding.DecodeString(config.PrivateKey)
	if err != nil {
		return options, err
	}
	pin := sha256.Sum256(publicKey)
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privateDER})
	options.TLS = &option.OutboundTLSOptions{
		Enabled: true, ServerName: masqueServerName,
		CertificatePublicKeySHA256: badoption.Listable[[]byte]{pin[:]},
		ClientCertificate:          []string{string(certificatePEM)},
		ClientKey:                  []string{string(privateKeyPEM)},
	}
	options.Version = w.options.MASQUE.Version
	if options.Version == 0 {
		options.Version = 3
	}
	options.Server = warpPeerAddress(config.Peers[0].Endpoint.V4)
	if options.Version == 2 {
		options.Server = "162.159.198.2"
		options.HTTP2ConnectMode = "plain"
		includeContext := false
		options.CapsuleIncludeContextID = &includeContext
		options.Headers = badoption.HTTPHeader{
			"Host": {"cloudflareaccess.com"}, "cf-connect-proto": {"cf-connect-ip"}, "pq-enabled": {"false"},
		}
	} else {
		options.Headers = badoption.HTTPHeader{"Host": {"cloudflareaccess.com"}}
	}
	if w.options.Address != "" {
		options.Server = w.options.Address
	}
	options.ServerPort = w.options.Port
	if options.ServerPort == 0 {
		options.ServerPort = 443
	}
	options.System = w.options.System
	options.Name = w.options.Name
	options.MTU = 1280
	options.OnDemand = true
	options.UDPTimeout = w.options.UDPTimeout
	options.DialerOptions = w.options.DialerOptions
	options.Protocol = "cf-connect-ip"
	options.Path = "/"
	options.DisableVersionFallback = true
	options.Address = []netip.Prefix{
		netip.PrefixFrom(netip.MustParseAddr(strings.TrimSpace(config.Interface.Addresses.V4)), 32),
		netip.PrefixFrom(netip.MustParseAddr(strings.TrimSpace(config.Interface.Addresses.V6)), 128),
	}
	return options, nil
}
