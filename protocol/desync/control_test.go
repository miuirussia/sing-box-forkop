package desync

import (
	"testing"

	M "github.com/sagernet/sing/common/metadata"
)

func TestControlDestinationPorts(t *testing.T) {
	for _, host := range []string{
		"example.org:65537", "example.org:131515", "example.org:-1",
		"example.org:0", "example.org:", "example.org:https", "example.org:+443",
		"example.org:18446744073709552059", "192.0.2.1:65537", "[2001:db8::1]:65537",
	} {
		t.Run(host, func(t *testing.T) {
			if destination, err := controlDestination(host); err == nil {
				t.Fatalf("accepted invalid port as %s", destination)
			}
		})
	}
	for _, tc := range []struct{ host, want string }{
		{"EXAMPLE.ORG.", "example.org:443"}, {"example.org:1", "example.org:1"},
		{"example.org:65535", "example.org:65535"}, {"192.0.2.1", "192.0.2.1:443"},
		{"2001:db8::1", "[2001:db8::1]:443"}, {"[2001:db8::1]", "[2001:db8::1]:443"},
		{"[2001:db8::1]:8443", "[2001:db8::1]:8443"},
	} {
		t.Run(tc.host, func(t *testing.T) {
			destination, err := controlDestination(tc.host)
			if err != nil || destination != M.ParseSocksaddr(tc.want) {
				t.Fatalf("destination=%s err=%v, want %s", destination, err, tc.want)
			}
		})
	}
}

func TestControlInvalidPortDoesNotChangeLearning(t *testing.T) {
	for _, action := range []string{"pin", "forget", "relearn"} {
		t.Run(action, func(t *testing.T) {
			a := adaptiveForTest(t)
			h := &Outbound{options: a.options, udpAdaptive: a}
			keys := destinationKeys(M.ParseSocksaddr("example.org:1"), h.networkPartition())
			if err := a.control(keys, "pin", a.catalogIDs[0]); err != nil {
				t.Fatal(err)
			}
			if err := h.ControlDesync(action, ControlRequest{Host: "example.org:65537", Network: "udp", Strategy: a.catalogIDs[0]}); err == nil {
				t.Fatal("control accepted an overflowing port")
			}
			if entry := a.Stats().Entries[keys[0]]; entry == nil || entry.Pinned != a.catalogIDs[0] {
				t.Fatal("invalid request changed another service's learning")
			}
		})
	}
}
