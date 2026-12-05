package desync

import (
	"runtime"

	"github.com/sagernet/sing-box/option"
)

func Capabilities() map[string]any {
	strategySchema, err := option.DesyncStrategySchema()
	if err != nil {
		return map[string]any{"capability": Capability, "version": 2, "supported": false, "reason": err.Error()}
	}
	return map[string]any{
		"capability": Capability, "version": 2, "supported": true, "platform": runtime.GOOS,
		"presets": option.DesyncPresets, "payloads": option.DesyncPayloads, "blobs": option.DesyncBlobs,
		"schema": strategySchema, "active_api": "/desync", "editor_version": 2,
		"probe_presets":             option.DesyncProbePresets(),
		"stage_parameters":          option.DesyncStageParameters(),
		"tcp":                       map[string]any{"portable": []string{"split", "tlsrec"}, "raw": []string{"fake", "multisplit", "multidisorder", "fakedsplit", "fakeddisorder", "hostfakesplit", "tcpseg", "disoob"}, "raw_supported": runtime.GOOS == "linux", "requirements": "Linux CAP_NET_RAW and CAP_NET_ADMIN"},
		"udp":                       []string{"fake", "udplen", "stunpad"},
		"oob_supported":             runtime.GOOS == "linux" || runtime.GOOS == "darwin",
		"socket_controls_supported": runtime.GOOS == "linux",
		"ipv6_extensions":           []string{"hopbyhop", "hopbyhop2", "destopt", "destopt2", "ah"},
		"adaptive_networks":         []string{"tcp", "udp"},
		"control_actions":           []string{"pin", "unpin", "forget", "unban", "relearn"},
		"sources": map[string]any{
			"flowseal": map[string]string{"url": "https://github.com/Flowseal/zapret-discord-youtube", "commit": option.DesyncFlowsealCommit},
			"zapret2":  map[string]string{"url": "https://github.com/bol-van/zapret2", "commit": option.DesyncZapretCommit},
		},
	}
}
