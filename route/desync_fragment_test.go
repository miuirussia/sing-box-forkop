package route

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	engine "github.com/sagernet/sing-box/common/desync"
	"github.com/sagernet/sing-box/common/qtls"
	"github.com/sagernet/sing-box/common/sniff"
	"github.com/sagernet/sing-box/log"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/crypto/hkdf"
)

// Produce real, independently decryptable Initials carrying two CRYPTO fragments.
func fragmentedInitials(t *testing.T) [][]byte {
	t.Helper()
	client := tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "example.org", NextProtos: []string{"h3"}}})
	defer client.Close()
	client.SetTransportParameters(nil)
	if err := client.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	var hello []byte
	for event := client.NextEvent(); event.Kind != tls.QUICNoEvent; event = client.NextEvent() {
		if event.Kind == tls.QUICWriteData && event.Level == tls.QUICEncryptionLevelInitial {
			hello = append(hello, event.Data...)
		}
	}
	if len(hello) == 0 {
		t.Fatal("no ClientHello")
	}
	varint := func(b []byte, n int) []byte { return binary.BigEndian.AppendUint16(b, uint16(n)|0x4000) }
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	secret := hkdf.Extract(crypto.SHA256.New, dcid, qtls.SaltV1)
	secret = qtls.HKDFExpandLabel(crypto.SHA256, secret, nil, "client in", 32)
	key := qtls.HKDFExpandLabel(crypto.SHA256, secret, nil, qtls.HKDFLabelKeyV1, 16)
	iv := qtls.HKDFExpandLabel(crypto.SHA256, secret, nil, qtls.HKDFLabelIVV1, 12)
	hpKey := qtls.HKDFExpandLabel(crypto.SHA256, secret, nil, qtls.HKDFLabelHeaderProtectionV1, 16)
	hp, err := aes.NewCipher(hpKey)
	if err != nil {
		t.Fatal(err)
	}
	var packets [][]byte
	for _, off := range []int{0, len(hello) / 2} {
		end := len(hello)
		if off == 0 {
			end = len(hello) / 2
		}
		frames := varint([]byte{6}, off)
		frames = varint(frames, end-off)
		frames = append(frames, hello[off:end]...)
		frames = append(frames, make([]byte, 1200)...)
		hdr := append([]byte{0xc0, 0, 0, 0, 1, 8}, dcid...)
		hdr = varint(append(hdr, 0, 0), 1+len(frames)+16)
		pnAt := len(hdr)
		hdr = append(hdr, byte(len(packets)))
		aead := qtls.AEADAESGCMTLS13(key, iv)
		nonce := make([]byte, aead.NonceSize())
		nonce[len(nonce)-1] = byte(len(packets))
		packet := aead.Seal(hdr, nonce, frames, hdr)
		mask := make([]byte, 16)
		hp.Encrypt(mask, packet[pnAt+4:pnAt+20])
		packet[0] ^= mask[0] & 15
		packet[pnAt] ^= mask[1]
		packets = append(packets, packet)
	}
	return packets
}

type fragmentDNS struct{ adapter.DNSRouter }

func (fragmentDNS) LookupReverseMapping(netip.Addr) (string, bool) { return "", false }

type fragmentTransports struct{ adapter.DNSTransportManager }

func (fragmentTransports) FakeIP() adapter.FakeIPTransport { return nil }

type fragmentRule struct {
	adapter.Rule
	action adapter.RuleAction
}

func (r fragmentRule) Match(*adapter.InboundContext) bool { return true }
func (r fragmentRule) String() string                     { return "fragment test" }
func (r fragmentRule) Action() adapter.RuleAction         { return r.action }

type fragmentRejectOutbound struct {
	groupTestOutbound
	domain string
	allow  bool
}

func (o *fragmentRejectOutbound) RejectFlow(metadata *adapter.InboundContext, packet []byte) bool {
	o.domain = metadata.Domain
	return !o.allow && metadata.Domain == "example.org" && engine.IsQUICInitial(packet)
}

type fragmentConnections struct {
	adapter.ConnectionManager
	dispatched bool
}

func (m *fragmentConnections) NewPacketConnection(context.Context, N.Dialer, N.PacketConn, adapter.InboundContext, N.CloseHandlerFunc) {
	m.dispatched = true
}

func fragmentRouter(out adapter.Outbound) *Router {
	started := make(chan struct{})
	close(started)
	return &Router{
		ctx: context.Background(), logger: log.NewNOPFactory().NewLogger("test"), started: started,
		outbound: &referenceOutboundManager{outbounds: []adapter.Outbound{out}}, defaultOutbound: out,
		dns: fragmentDNS{}, dnsTransport: fragmentTransports{}, connection: new(fragmentConnections),
		rules: []adapter.Rule{fragmentRule{action: &R.RuleActionSniff{PacketSniffers: []sniff.PacketSniffer{sniff.QUICClientHello}, Timeout: time.Second}}},
	}
}

type fragmentPacketConn struct {
	N.PacketConn
	packets [][]byte
}

func (c *fragmentPacketConn) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	if len(c.packets) == 0 {
		return M.Socksaddr{}, errors.New("unexpected extra read")
	}
	b.Write(c.packets[0])
	c.packets = c.packets[1:]
	return M.ParseSocksaddr("198.51.100.1:443"), nil
}
func (*fragmentPacketConn) SetReadDeadline(time.Time) error { return nil }

func TestFragmentedQUICRejectsBeforePacketHandshake(t *testing.T) {
	packets := fragmentedInitials(t)
	metadata := adapter.InboundContext{Network: "udp", Destination: M.ParseSocksaddr("198.51.100.1:443")}
	if err := sniff.QUICClientHello(context.Background(), new(adapter.InboundContext), packets[0]); !errors.Is(err, sniff.ErrNeedMoreData) {
		t.Fatalf("fixture is not fragmented: %v", err)
	}
	for _, name := range []string{"rejected", "allowed"} {
		t.Run(name, func(t *testing.T) {
			allow := name == "allowed"
			out := &fragmentRejectOutbound{groupTestOutbound: newGroupTestOutbound("desync", "dpi"), allow: allow}
			router := fragmentRouter(out)
			if result := router.PreMatch(metadata, packets[0]); result.Action != adapter.PreMatchContinue {
				t.Fatalf("first fragment action=%v", result.Action)
			}
			err := router.routePacketConnection(context.Background(), &fragmentPacketConn{packets: packets}, metadata, nil)
			if allow && err != nil || !allow && !R.IsRejected(err) {
				t.Fatalf("allow=%v: fragmented QUIC routing error=%v", allow, err)
			}
			if out.domain != "example.org" || router.connection.(*fragmentConnections).dispatched != allow {
				t.Fatalf("domain=%q, dispatched=%v", out.domain, router.connection.(*fragmentConnections).dispatched)
			}
		})
	}
}
