package desync

import (
	"fmt"
	"runtime"

	"github.com/sagernet/sing-box/option"
)

func Validate(o option.DesyncOptions) error {
	return validatePlatform(o, runtime.GOOS)
}

func validatePlatform(o option.DesyncOptions, platform string) error {
	if err := option.ValidateDesyncSocket(o.Socket); err != nil {
		return err
	}
	if o.Socket != nil && platform != "linux" {
		return fmt.Errorf("desync: socket window and SYN controls require Linux")
	}
	if platform == "linux" {
		if err := validateSocketWindow(o.Socket); err != nil {
			return err
		}
	}
	for i, p := range o.Profiles {
		if err := option.ValidateDesyncProfile(p); err != nil {
			return fmt.Errorf("desync profile %d: %w", i+1, err)
		}
		for _, s := range p.Stages {
			if p.Network == "udp" && s.IPTTL != 0 && platform != "linux" && platform != "darwin" {
				return fmt.Errorf("desync: UDP TTL requires Linux or Darwin")
			}
			if p.Network == "udp" && s.IPv6Ext != "" && platform != "linux" {
				return fmt.Errorf("desync: UDP IPv6 extensions require Linux with CAP_NET_RAW")
			}
			if p.Network == "tcp" && rawStage(s) && platform != "linux" {
				return fmt.Errorf("desync: %s requires Linux, CAP_NET_RAW and CAP_NET_ADMIN", s.Kind)
			}
			if s.Kind == "oob" && platform != "linux" && platform != "darwin" {
				return fmt.Errorf("desync: OOB requires Linux or Darwin")
			}
		}
	}
	if o.Adaptive != nil {
		for i, program := range o.Adaptive.Programs {
			socket := program.Socket
			if socket == nil {
				socket = o.Socket
			}
			if err := validatePlatform(option.DesyncOptions{Profiles: program.Profiles, Socket: socket}, platform); err != nil {
				return fmt.Errorf("desync adaptive program %d: %w", i+1, err)
			}
		}
	}
	return nil
}

func rawStage(s option.DesyncStage) bool {
	return s.Kind != "split" && s.Kind != "tlsrec" && s.Kind != "oob"
}
func hasNetwork(o option.DesyncOptions, network string) bool {
	for _, p := range o.Profiles {
		if p.Network == network {
			return true
		}
	}
	return false
}
func needsTTL(o option.DesyncOptions) bool {
	if o.Socket != nil && o.Socket.ObserveTTL {
		return true
	}
	for _, p := range o.Profiles {
		if chainNeedsTTL(p.Stages) {
			return true
		}
	}
	return false
}
