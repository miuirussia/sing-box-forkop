package route

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

type keaTestFormat struct {
	name    string
	address string
	other   string
	row     func(address, mac, hostname, state, lifetime string) string
}

func keaTestFormats() []keaTestFormat {
	return []keaTestFormat{
		{
			name: "kea-leases4.csv", address: "192.0.2.1", other: "192.0.2.2",
			row: func(address, mac, hostname, state, lifetime string) string {
				return strings.Join([]string{address, mac, "01:02", lifetime, "4102444800", "1", "0", "0", hostname, state}, ",")
			},
		},
		{
			name: "kea-leases6.csv", address: "2001:db8::1", other: "2001:db8::2",
			row: func(address, mac, hostname, state, lifetime string) string {
				// A UUID DUID does not supply a fallback MAC address.
				return strings.Join([]string{address, "00:04:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10", lifetime,
					"4102444800", "1", "1800", "0", "1", "128", "0", "0", hostname, mac, state}, ",")
			},
		},
	}
}

func writeLeaseTestFile(t *testing.T, name string, rows ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, []byte(strings.Join(rows, "\n")+"\n"), 0o600))
	return path
}

func TestKeaLeaseJournalInvalidation(t *testing.T) {
	for _, format := range keaTestFormats() {
		t.Run(format.name, func(t *testing.T) {
			for _, state := range []string{"1", "2", "3", "deleted"} {
				t.Run(state, func(t *testing.T) {
					lifetime := "3600"
					rowState := state
					if state == "deleted" {
						rowState, lifetime = "0", "0"
					}
					path := writeLeaseTestFile(t, format.name, "header",
						format.row(format.address, "02:00:00:00:00:01", "old-host", "0", "3600"),
						format.row(format.address, "", "", rowState, lifetime))
					macs, hosts, macHosts := ReloadLeaseFiles([]string{path})
					require.Empty(t, macs)
					require.Empty(t, hosts)
					require.Empty(t, macHosts)
				})
			}
		})
	}
}

func TestKeaLeaseJournalReassignment(t *testing.T) {
	for _, format := range keaTestFormats() {
		t.Run(format.name, func(t *testing.T) {
			for _, owner := range []struct{ mac, hostname string }{
				{mac: "02:00:00:00:00:02"},
				{hostname: "new-host"},
				{},
			} {
				t.Run(owner.mac+owner.hostname, func(t *testing.T) {
					path := writeLeaseTestFile(t, format.name, "header",
						format.row(format.address, "02:00:00:00:00:01", "old-host", "0", "3600"),
						format.row(format.address, owner.mac, owner.hostname, "0", "3600"))
					macs, hosts, macHosts := ReloadLeaseFiles([]string{path})
					address := netip.MustParseAddr(format.address)
					require.Equal(t, owner.mac, macs[address].String())
					require.Equal(t, owner.hostname, hosts[address])
					require.Empty(t, macHosts)
				})
			}
		})
	}
}

func TestKeaLeaseJournalSurvivingHostname(t *testing.T) {
	for _, format := range keaTestFormats() {
		t.Run(format.name, func(t *testing.T) {
			path := writeLeaseTestFile(t, format.name, "header",
				format.row(format.other, "02:00:00:00:00:01", "current-host", "0", "3600"),
				format.row(format.address, "02:00:00:00:00:01", "old-host", "0", "3600"),
				format.row(format.address, "02:00:00:00:00:01", "old-host", "3", "3600"))
			macs, hosts, macHosts := ReloadLeaseFiles([]string{path})
			require.Len(t, macs, 1)
			require.Len(t, hosts, 1)
			require.Equal(t, map[string]string{"02:00:00:00:00:01": "current-host"}, macHosts)
			require.Equal(t, []netip.Addr{netip.MustParseAddr(format.other)},
				lookupAddressesByHostname("current-host", hosts, macHosts, macs))
			require.Empty(t, lookupAddressesByHostname("old-host", hosts, macHosts, macs))
		})
	}
}

func TestKeaLeaseJournalRenewalOrder(t *testing.T) {
	for _, format := range keaTestFormats() {
		t.Run(format.name, func(t *testing.T) {
			path := writeLeaseTestFile(t, format.name, "header",
				format.row(format.address, "02:00:00:00:00:01", "removed-name", "0", "3600"),
				format.row(format.other, "02:00:00:00:00:01", "other-name", "0", "3600"),
				format.row(format.address, "", "", "3", "3600"),
				format.row(format.address, "02:00:00:00:00:01", "renewed-name", "0", "3600"))
			macs, hosts, macHosts := ReloadLeaseFiles([]string{path})
			require.Len(t, macs, 2)
			require.Equal(t, "renewed-name", hosts[netip.MustParseAddr(format.address)])
			require.Equal(t, "other-name", hosts[netip.MustParseAddr(format.other)])
			require.Equal(t, map[string]string{"02:00:00:00:00:01": "renewed-name"}, macHosts)
		})
	}
}

func TestKeaLeaseJournalIPv6TypeTransition(t *testing.T) {
	format := keaTestFormats()[1]
	prefixFields := strings.Split(format.row(format.address, "02:00:00:00:00:01", "prefix-owner", "0", "3600"), ",")
	prefixFields[6], prefixFields[8] = "2", "64"
	path := writeLeaseTestFile(t, format.name, "header", strings.Join(prefixFields, ","),
		format.row(format.address, "", "address-owner", "0", "3600"))
	macs, hosts, macHosts := ReloadLeaseFiles([]string{path})
	require.Empty(t, macs, "a different lease type must replace the former owner of the address")
	require.Equal(t, map[netip.Addr]string{netip.MustParseAddr(format.address): "address-owner"}, hosts)
	require.Empty(t, macHosts)
}

func TestKeaLeaseJournalIPv6DUIDFallback(t *testing.T) {
	format := keaTestFormats()[1]
	fields := strings.Split(format.row(format.address, "", "current-host", "0", "3600"), ",")
	fields[1] = "00:03:00:01:02:00:00:00:00:02"
	path := writeLeaseTestFile(t, format.name, "header",
		format.row(format.address, "02:00:00:00:00:01", "old-host", "0", "3600"),
		strings.Join(fields, ","))
	macs, hosts, macHosts := ReloadLeaseFiles([]string{path})
	require.Equal(t, "02:00:00:00:00:02", macs[netip.MustParseAddr(format.address)].String())
	require.Equal(t, "current-host", hosts[netip.MustParseAddr(format.address)])
	require.Equal(t, map[string]string{"02:00:00:00:00:02": "current-host"}, macHosts)
}

func TestKeaLeaseJournalPreservesOtherFiles(t *testing.T) {
	for _, format := range keaTestFormats() {
		t.Run(format.name, func(t *testing.T) {
			kea := writeLeaseTestFile(t, format.name, "header",
				format.row(format.address, "", "", "3", "3600"))
			previous := "header\n" + format.row(format.address, "02:00:00:00:00:01", "old-host", "0", "3600") + "\n"
			require.NoError(t, os.WriteFile(kea+".2", []byte(previous), 0o600))
			dnsmasq := writeLeaseTestFile(t, "dhcp.leases",
				"0 02:00:00:00:00:02 "+format.address+" other-backend *")
			for _, paths := range [][]string{{dnsmasq, kea}, {kea, dnsmasq}} {
				macs, hosts, macHosts := ReloadLeaseFiles(paths)
				address := netip.MustParseAddr(format.address)
				require.Equal(t, "02:00:00:00:00:02", macs[address].String())
				require.Equal(t, "other-backend", hosts[address])
				require.Equal(t, map[string]string{"02:00:00:00:00:02": "other-backend"}, macHosts)
			}
		})
	}
}

func TestKeaLeaseJournalGenerations(t *testing.T) {
	for _, format := range keaTestFormats() {
		t.Run(format.name, func(t *testing.T) {
			assigned := format.row(format.address, "02:00:00:00:00:01", "current-host", "0", "3600")
			released := format.row(format.address, "", "", "3", "3600")
			reassigned := format.row(format.address, "02:00:00:00:00:02", "", "0", "3600")
			other := format.row(format.other, "02:00:00:00:00:03", "other-host", "0", "3600")
			for _, test := range []struct {
				name       string
				files      map[string][]string
				wantMAC    string
				wantHost   string
				otherHosts int
			}{
				{name: "previous", files: map[string][]string{".2": {assigned}, "": {}},
					wantMAC: "02:00:00:00:00:01", wantHost: "current-host"},
				{name: "input", files: map[string][]string{".2": {other}, ".1": {assigned}, "": {}},
					wantMAC: "02:00:00:00:00:01", wantHost: "current-host", otherHosts: 1},
				{name: "completed", files: map[string][]string{".2": {assigned}, ".1": {assigned}, ".completed": {other}, "": {}},
					otherHosts: 1},
				{name: "primary_release", files: map[string][]string{".2": {assigned}, "": {released}}},
				{name: "input_release", files: map[string][]string{".2": {assigned}, ".1": {released}, "": {}}},
				{name: "primary_reassignment", files: map[string][]string{".2": {assigned}, "": {reassigned}},
					wantMAC: "02:00:00:00:00:02"},
				{name: "completed_release", files: map[string][]string{".2": {assigned}, ".completed": {assigned}, "": {released}}},
				{name: "primary_missing", files: map[string][]string{".2": {assigned}, ".1": {other}},
					wantMAC: "02:00:00:00:00:01", wantHost: "current-host", otherHosts: 1},
			} {
				t.Run(test.name, func(t *testing.T) {
					path := filepath.Join(t.TempDir(), format.name)
					for suffix, rows := range test.files {
						content := "header\n" + strings.Join(rows, "\n") + "\n"
						require.NoError(t, os.WriteFile(path+suffix, []byte(content), 0o600))
					}
					require.True(t, leaseFileAvailable(path))
					macs, hosts, macHosts := ReloadLeaseFiles([]string{path})
					address := netip.MustParseAddr(format.address)
					require.Equal(t, test.wantMAC, macs[address].String())
					require.Equal(t, test.wantHost, hosts[address])
					wantMACs := test.otherHosts
					if test.wantMAC != "" {
						wantMACs++
					}
					wantHosts := test.otherHosts
					if test.wantHost != "" {
						wantHosts++
					}
					require.Len(t, macs, wantMACs)
					require.Len(t, hosts, wantHosts)
					require.Len(t, macHosts, wantHosts)
				})
			}
		})
	}
}
