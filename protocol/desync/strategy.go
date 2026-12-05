package desync

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	engine "github.com/sagernet/sing-box/common/desync"
	"github.com/sagernet/sing-box/option"
)

const maxAdaptiveStrategies = 544

// Hash the effective ordered program, excluding names, dialer and learning
// settings. Changing any packet parameter creates a fresh learning identity.
func strategyID(o option.DesyncOptions) string {
	cloned := cloneDesyncOptions(o).Profiles
	profiles := make([]option.DesyncProfile, 0, len(cloned))
	// TCP and UDP filters are disjoint. Preserve order within each network,
	// while ignoring interleaving that cannot change either execution path.
	for _, network := range []string{"tcp", "udp"} {
		for _, profile := range cloned {
			if profile.Network != network {
				continue
			}
			profile.Name = ""
			profiles = append(profiles, profile)
		}
	}
	data, _ := json.Marshal(profiles)
	if o.Socket != nil {
		data, _ = json.Marshal(struct {
			Profiles []option.DesyncProfile
			Socket   *option.DesyncSocketOptions
		}{Profiles: profiles, Socket: o.Socket})
	}
	sum := sha256.Sum256(data)
	return "v2:" + hex.EncodeToString(sum[:16])
}

func cloneDesyncOptions(o option.DesyncOptions) option.DesyncOptions {
	data, _ := json.Marshal(o)
	var result option.DesyncOptions
	_ = json.Unmarshal(data, &result)
	result.SocketControl = o.SocketControl
	result.SocketControlOwnsBind = o.SocketControlOwnsBind
	result.TCPKeepAliveSystemDefaults = o.TCPKeepAliveSystemDefaults
	result.UDPBindPort = o.UDPBindPort
	result.UDPFragmentDefault = o.UDPFragmentDefault
	return result
}

// Keep the existing ranking/retry/persistence machinery and replace its old
// parameter search with bounded programs derived from the requested sources.
// UDP is fixed throughout TCP learning, so a TCP result cannot select a UDP plan.
func adaptiveCatalog(o option.DesyncOptions) []option.DesyncOptions {
	catalog := make([]option.DesyncOptions, 0, len(option.DesyncPresets))
	seen := make(map[string]bool)
	add := func(candidate option.DesyncOptions) {
		candidate.AutoTune, candidate.Adaptive = nil, nil
		candidate.Preset = ""
		if engine.Validate(candidate) != nil {
			return
		}
		id := strategyID(candidate)
		if seen[id] {
			return
		}
		seen[id] = true
		catalog = append(catalog, cloneDesyncOptions(candidate))
	}
	add(o)
	names := []string{"split", "tlsrec", "flowseal-general", "flowseal-youtube", "flowseal-simple", "flowseal-fake-tls-auto", "fake-md5", "fake-autottl", "fake-tlsrec", "seven-disorder", "hostfake-md5", "sni-delete", "oob", "disoob", "ipfrag"}
	names = append(names, "fake-md5-badack", "fake-badack", "fake-badsum", "fake-noack", "fake-finrst", "split-overlap")
	if o.Adaptive != nil && o.Adaptive.Candidates != nil {
		names = o.Adaptive.Candidates
	}
	for _, name := range names {
		off := false
		candidate, err := option.NormalizeDesyncOptions(option.DesyncOptions{Preset: name, AutoTune: &off})
		if err != nil {
			continue
		}
		profiles := make([]option.DesyncProfile, 0, len(candidate.Profiles)+len(o.Profiles))
		for _, p := range candidate.Profiles {
			if p.Network == "tcp" {
				profiles = append(profiles, p)
			}
		}
		for _, p := range o.Profiles {
			if p.Network == "udp" {
				profiles = append(profiles, p)
			}
		}
		candidate.Profiles = profiles
		candidate.DialerOptions = o.DialerOptions
		candidate.Socket = o.Socket
		add(candidate)
	}
	if o.Adaptive != nil {
		for _, program := range o.Adaptive.Programs {
			candidate := option.DesyncOptions{Profiles: program.Profiles, Socket: program.Socket, DialerOptions: o.DialerOptions}
			if candidate.Socket == nil {
				candidate.Socket = o.Socket
			}
			profiles := make([]option.DesyncProfile, 0, len(program.Profiles)+len(o.Profiles))
			for _, profile := range candidate.Profiles {
				if profile.Network == "tcp" {
					profiles = append(profiles, profile)
				}
			}
			for _, profile := range o.Profiles {
				if profile.Network == "udp" {
					profiles = append(profiles, profile)
				}
			}
			candidate.Profiles = profiles
			add(candidate)
		}
	}
	if len(catalog) == 0 {
		catalog = append(catalog, cloneDesyncOptions(o))
	}
	return catalog
}
