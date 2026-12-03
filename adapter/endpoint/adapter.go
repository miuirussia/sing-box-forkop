package endpoint

import "github.com/sagernet/sing-box/option"

type Adapter struct {
	endpointType   string
	endpointTag    string
	network        []string
	dependencies   []string
	detourNetworks []string
}

func NewAdapter(endpointType string, endpointTag string, network []string, dependencies []string) Adapter {
	return Adapter{
		endpointType: endpointType,
		endpointTag:  endpointTag,
		network:      network,
		dependencies: dependencies,
	}
}

func NewAdapterWithDialerOptions(endpointType string, endpointTag string, network []string, dialOptions option.DialerOptions, detourNetworks ...string) Adapter {
	var dependencies []string
	if dialOptions.Detour != "" {
		dependencies = []string{dialOptions.Detour}
	}
	a := NewAdapter(endpointType, endpointTag, network, dependencies)
	a.detourNetworks = detourNetworks
	return a
}

func (a *Adapter) DetourNetworks(string, string) []string {
	return a.detourNetworks
}

func (a *Adapter) Type() string {
	return a.endpointType
}

func (a *Adapter) Tag() string {
	return a.endpointTag
}

func (a *Adapter) Network() []string {
	return a.network
}

func (a *Adapter) Dependencies() []string {
	return a.dependencies
}
