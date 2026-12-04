package desync

import (
	"fmt"
	"runtime"

	"github.com/sagernet/sing-box/option"
)

func Validate(o option.DesyncOptions) error {
	for i, p := range o.Profiles {
		if err := option.ValidateDesyncProfile(p); err != nil {
			return fmt.Errorf("desync profile %d: %w", i+1, err)
		}
		for _, s := range p.Stages {
			if p.Network == "tcp" && rawStage(s) && runtime.GOOS != "linux" {
				return fmt.Errorf("desync: %s requires Linux, CAP_NET_RAW and CAP_NET_ADMIN", s.Kind)
			}
		}
	}
	return nil
}

func rawStage(s option.DesyncStage) bool { return s.Kind != "split" && s.Kind != "tlsrec" }
func hasNetwork(o option.DesyncOptions, network string) bool {
	for _, p := range o.Profiles {
		if p.Network == network {
			return true
		}
	}
	return false
}
func needsTTL(o option.DesyncOptions) bool {
	for _, p := range o.Profiles {
		if chainNeedsTTL(p.Stages) {
			return true
		}
	}
	return false
}
