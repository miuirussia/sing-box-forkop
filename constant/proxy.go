package constant

const (
	TypeTun                = "tun"
	TypeRedirect           = "redirect"
	TypeTProxy             = "tproxy"
	TypeDirect             = "direct"
	TypeDesync             = "desync"
	TypeBridge             = "bridge"
	TypeBlock              = "block"
	TypeDNS                = "dns"
	TypeSOCKS              = "socks"
	TypeHTTP               = "http"
	TypeMixed              = "mixed"
	TypeShadowsocks        = "shadowsocks"
	TypeSnell              = "snell"
	TypeVMess              = "vmess"
	TypeTrojan             = "trojan"
	TypeTrustTunnel        = "trusttunnel"
	TypeNaive              = "naive"
	TypePhobos             = "phobos"
	TypeAmneziaWG          = "amneziawg"
	TypeWireGuard          = "wireguard"
	TypeWARP               = "warp"
	TypeParser             = "parser"
	TypeHysteria           = "hysteria"
	TypeTor                = "tor"
	TypeSSH                = "ssh"
	TypeShadowTLS          = "shadowtls"
	TypeMieru              = "mieru"
	TypeAnyTLS             = "anytls"
	TypeShadowsocksR       = "shadowsocksr"
	TypeVLESS              = "vless"
	TypeTUIC               = "tuic"
	TypeHysteria2          = "hysteria2"
	TypeIKEv2Client        = "ikev2-client"
	TypeIKEv2Server        = "ikev2-server"
	TypeSSTPClient         = "sstp-client"
	TypeSSTPServer         = "sstp-server"
	TypeOpenConnect        = "openconnect"
	TypeOpenVPNClient      = "openvpn-client"
	TypeOpenVPNServer      = "openvpn-server"
	TypeMASQUEClient       = "masque-client"
	TypeMASQUEServer       = "masque-server"
	TypeTailscale          = "tailscale"
	TypeTailcat            = "tailcat"
	TypeNetBird            = "netbird"
	TypeCloudflared        = "cloudflared"
	TypeDERP               = "derp"
	TypeResolved           = "resolved"
	TypeSSMAPI             = "ssm-api"
	TypeAPI                = "api"
	TypeCCM                = "ccm"
	TypeOCM                = "ocm"
	TypeOOMKiller          = "oom-killer"
	TypeUSBIPServer        = "usbip-server"
	TypeUSBIPClient        = "usbip-client"
	TypeHysteriaRealm      = "hysteria-realm"
	TypeACME               = "acme"
	TypeCloudflareOriginCA = "cloudflare-origin-ca"
)

const (
	TypeFallback  = "fallback"
	TypeSelector  = "selector"
	TypeURLTest   = "urltest"
	TypeSpeedTest = "speedtest"
)

func ProxyDisplayName(proxyType string) string {
	switch proxyType {
	case TypeTun:
		return "TUN"
	case TypeRedirect:
		return "Redirect"
	case TypeTProxy:
		return "TProxy"
	case TypeDirect:
		return "Direct"
	case TypeDesync:
		return "Desync"
	case TypeBridge:
		return "Bridge"
	case TypeBlock:
		return "Block"
	case TypeDNS:
		return "DNS"
	case TypeSOCKS:
		return "SOCKS"
	case TypeHTTP:
		return "HTTP"
	case TypeMixed:
		return "Mixed"
	case TypeShadowsocks:
		return "Shadowsocks"
	case TypeSnell:
		return "Snell"
	case TypeVMess:
		return "VMess"
	case TypeTrojan:
		return "Trojan"
	case TypeTrustTunnel:
		return "TrustTunnel"
	case TypeNaive:
		return "Naive"
	case TypeWireGuard:
		return "WireGuard"
	case TypePhobos:
		return "Phobos"
	case TypeAmneziaWG:
		return "AmneziaWG"
	case TypeWARP:
		return "WARP"
	case TypeParser:
		return "Parser"
	case TypeHysteria:
		return "Hysteria"
	case TypeTor:
		return "Tor"
	case TypeSSH:
		return "SSH"
	case TypeShadowTLS:
		return "ShadowTLS"
	case TypeShadowsocksR:
		return "ShadowsocksR"
	case TypeVLESS:
		return "VLESS"
	case TypeTUIC:
		return "TUIC"
	case TypeHysteria2:
		return "Hysteria2"
	case TypeMieru:
		return "Mieru"
	case TypeAnyTLS:
		return "AnyTLS"
	case TypeFallback:
		return "Fallback"
	case TypeIKEv2Client:
		return VPNIKEv2 + " Client"
	case TypeIKEv2Server:
		return VPNIKEv2 + " Server"
	case TypeSSTPClient:
		return VPNSSTP + " Client"
	case TypeSSTPServer:
		return VPNSSTP + " Server"
	case TypeOpenConnect:
		return VPNOpenConnect
	case TypeOpenVPNClient:
		return VPNOpenVPN + " Client"
	case TypeOpenVPNServer:
		return VPNOpenVPN + " Server"
	case TypeMASQUEClient:
		return "MASQUE Client"
	case TypeMASQUEServer:
		return "MASQUE Server"
	case TypeTailscale:
		return "Tailscale"
	case TypeTailcat:
		return "Tailcat"
	case TypeNetBird:
		return "NetBird"
	case TypeCloudflared:
		return "Cloudflared"
	case TypeSelector:
		return "Selector"
	case TypeSpeedTest:
		return "SpeedTest"
	case TypeURLTest:
		return "URLTest"
	default:
		return "Unknown"
	}
}
