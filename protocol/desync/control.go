package desync

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

type ControlRequest struct {
	Host     string `json:"host"`
	Strategy string `json:"strategy,omitempty"`
	Network  string `json:"network,omitempty"`
}

func controlDestination(host string) (M.Socksaddr, error) {
	if strings.ContainsAny(host, "\x00\r\n /|\\") || len(host) > 512 {
		return M.Socksaddr{}, fmt.Errorf("invalid desync host")
	}
	port := uint16(443)
	if hostname, portText, err := net.SplitHostPort(host); err == nil {
		parsed, err := strconv.ParseUint(portText, 10, 16)
		if err != nil || parsed == 0 {
			return M.Socksaddr{}, fmt.Errorf("port must be a number from 1 to 65535")
		}
		host, port = hostname, uint16(parsed)
	}
	destination := M.ParseSocksaddrHostPort(host, port)
	if !destination.IsValid() || destination.Port == 0 || (destination.IsDomain() && !M.IsDomainName(destination.Fqdn)) {
		return M.Socksaddr{}, fmt.Errorf("host must be a hostname or IP with an optional port")
	}
	destination.Fqdn = strings.TrimSuffix(strings.ToLower(destination.Fqdn), ".")
	return destination, nil
}

func (a *Adaptive) control(keys []string, action, id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return fmt.Errorf("desync learning is closed")
	}
	if id != "" {
		found := false
		for _, known := range a.catalogIDs {
			if known == id {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("unknown strategy %q; use a candidate ID from GET /desync", id)
		}
	}
	entry := a.entries[keys[0]]
	switch action {
	case "pin":
		if id == "" {
			return fmt.Errorf("pin requires strategy")
		}
		if entry == nil {
			entry = &Entry{Strategies: map[string]Score{}}
			a.entries[keys[0]] = entry
		}
		entry.Pinned = id
		entry.Fallback = false
		entry.Updated = time.Now()
		if _, ok := entry.Strategies[id]; !ok {
			entry.Strategies[id] = Score{}
		}
	case "forget":
		delete(a.entries, keys[0])
	case "unban":
		if entry != nil {
			entry.Fallback = false
			for known, score := range entry.Strategies {
				if id != "" && known != id {
					continue
				}
				score.ConsecutiveFailures = 0
				score.BannedUntil = time.Time{}
				score.LastFailure = time.Time{}
				score.QUICLastFailure = time.Time{}
				if score.Protocols != nil {
					for _, protocol := range []string{"quic", "stun", "discord"} {
						p := score.forProtocol(protocol)
						p.ConsecutiveFailures = 0
						p.BannedUntil, p.LastFailure = time.Time{}, time.Time{}
						score.setProtocol(protocol, p)
					}
				}
				entry.Strategies[known] = score
			}
		}
	case "unpin":
		if entry != nil {
			entry.Pinned = ""
		}
	default:
		return fmt.Errorf("unknown desync control action %q", action)
	}
	a.pruneLocked(time.Now())
	a.scheduleFlushLocked()
	return nil
}

func (a *Adaptive) candidates() map[string]option.DesyncCandidate {
	result := make(map[string]option.DesyncCandidate, len(a.catalog))
	for i, program := range a.catalog {
		cloned := cloneDesyncOptions(program)
		result[a.catalogIDs[i]] = option.DesyncCandidate{Profiles: cloned.Profiles, Socket: cloned.Socket}
	}
	return result
}

func (h *Outbound) ControlDesync(action string, request ControlRequest) error {
	destination, err := controlDestination(request.Host)
	if err != nil {
		return err
	}
	adaptive := h.adaptive
	switch request.Network {
	case "", "tcp":
	case "udp":
		adaptive = h.udpAdaptive
	default:
		return fmt.Errorf("network must be tcp or udp")
	}
	if adaptive == nil {
		return fmt.Errorf("adaptive learning is disabled for this network")
	}
	keys := destinationKeys(destination, h.networkPartition())
	if action == "relearn" {
		if request.Network == "udp" {
			return adaptive.control(keys, "unban", "")
		}
		return h.scheduleRelearn(keys, true)
	}
	return adaptive.control(keys, action, request.Strategy)
}
