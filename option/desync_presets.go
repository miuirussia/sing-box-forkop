package option

// Pinned strategy sources. The profiles adapt transport/payload selection to a
// routed outbound; hostlists and IP sets belong in sing-box routing rules.
const DesyncFlowsealCommit = "7c8937de28e0cf6534e565f2ee3820450018e7f0"
const DesyncZapretCommit = "4d635a68095c1828ce715d5a595ffcb4a1671ad7"

var DesyncPresets = []string{"auto", "none", "split", "tlsrec", "flowseal-general", "flowseal-youtube", "flowseal-simple", "flowseal-fake-tls-auto"}

func desyncPreset(name string) ([]DesyncProfile, bool) {
	tcp := func(stages ...DesyncStage) DesyncProfile {
		return DesyncProfile{Network: "tcp", Payload: []string{"tls_client_hello", "http_req"}, Stages: stages}
	}
	switch name {
	case "none":
		return []DesyncProfile{}, true
	case "auto", "split":
		return []DesyncProfile{tcp(DesyncStage{Kind: "split", Pos: "1,midsld"})}, true
	case "tlsrec":
		return []DesyncProfile{{Network: "tcp", Payload: []string{"tls_client_hello"}, Stages: []DesyncStage{{Kind: "tlsrec", Pos: "midsld"}}}}, true
	case "flowseal-general":
		return []DesyncProfile{
			{Name: "QUIC", Network: "udp", Ports: []string{"443"}, Payload: []string{"quic_initial"}, Stages: []DesyncStage{{Kind: "fake", Blob: "quic_google", Repeats: 6}}},
			{Name: "Discord Voice", Network: "udp", Ports: []string{"19294-19344", "50000-50100"}, Payload: []string{"discord_ip_discovery", "stun"}, Stages: []DesyncStage{{Kind: "fake", Blob: "discord", Repeats: 6}}},
			{Name: "TLS", Network: "tcp", Payload: []string{"tls_client_hello"}, Stages: []DesyncStage{{Kind: "multisplit", Pos: "1", SeqOvl: 568, SeqOvlPattern: "tls_4pda"}}},
			{Name: "HTTP", Network: "tcp", Payload: []string{"http_req"}, Stages: []DesyncStage{{Kind: "multisplit", Pos: "1", SeqOvl: 568, SeqOvlPattern: "tls_4pda"}}},
		}, true
	case "flowseal-youtube":
		profiles, _ := desyncPreset("flowseal-general")
		profiles[2] = DesyncProfile{Name: "YouTube TLS", Network: "tcp", Payload: []string{"tls_client_hello"}, Stages: []DesyncStage{{Kind: "multisplit", Pos: "1", SeqOvl: 681, SeqOvlPattern: "tls_google", IPID: "zero"}}}
		return profiles, true
	case "flowseal-simple":
		return []DesyncProfile{
			{Name: "QUIC", Network: "udp", Ports: []string{"443"}, Payload: []string{"quic_initial"}, Stages: []DesyncStage{{Kind: "fake", Blob: "quic_google", Repeats: 6}}},
			{Name: "Discord Voice", Network: "udp", Ports: []string{"19294-19344", "50000-50100"}, Payload: []string{"discord_ip_discovery", "stun"}, Stages: []DesyncStage{{Kind: "fake", Blob: "discord", Repeats: 6}}},
			tcp(DesyncStage{Kind: "fake", Blob: "tls_google", Payload: []string{"tls_client_hello"}, TCPTS: -600000, Repeats: 6}, DesyncStage{Kind: "fake", Blob: "tls_sferum", Payload: []string{"http_req"}, TCPTS: -600000, Repeats: 6}),
		}, true
	case "flowseal-fake-tls-auto":
		return []DesyncProfile{
			{Name: "QUIC", Network: "udp", Ports: []string{"443"}, Payload: []string{"quic_initial"}, Stages: []DesyncStage{{Kind: "fake", Blob: "quic_google2", Repeats: 2}, {Kind: "fake", Blob: "quic_google3"}, {Kind: "udplen", Increment: 32, Min: 1200, Max: 1300, Pattern: "zero4"}}},
			{Name: "Discord Voice", Network: "udp", Ports: []string{"19294-19344", "50000-50100"}, Payload: []string{"discord_ip_discovery", "stun"}, Stages: []DesyncStage{{Kind: "fake", Blob: "discord", Repeats: 6}, {Kind: "fake", Blob: "quic_google2", Repeats: 3}}},
			tcp(DesyncStage{Kind: "fake", Blob: "zero4", Payload: []string{"tls_client_hello"}, TCPSeq: -10000, TCPAck: -66000, Repeats: 11}, DesyncStage{Kind: "fake", Blob: "fake_default_tls", TLSMod: "rnd,dupsid,sni=www.google.com", Payload: []string{"tls_client_hello"}, TCPSeq: -10000, TCPAck: -66000, Repeats: 11}, DesyncStage{Kind: "fake", Blob: "tls_sferum", Payload: []string{"http_req"}, TCPSeq: -10000, TCPAck: -66000, Repeats: 11}, DesyncStage{Kind: "multidisorder", Pos: "1,midsld"}),
		}, true
	}
	return nil, false
}
