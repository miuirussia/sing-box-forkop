//go:build linux

package route

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

func TestKeaLeaseWatcherGenerationUpdates(t *testing.T) {
	for _, format := range keaTestFormats() {
		t.Run(format.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), format.name)
			content := "header\n" + format.row(format.address, "02:00:00:00:00:01", "current-host", "0", "3600") + "\n"
			require.NoError(t, os.WriteFile(path+".2", []byte(content), 0o600))
			resolver, err := newNeighborResolver(logger.NOP(), []string{path})
			require.NoError(t, err)
			require.NoError(t, resolver.Start())
			t.Cleanup(func() { require.NoError(t, resolver.Close()) })
			address := netip.MustParseAddr(format.address)
			hostname, found := resolver.LookupHostname(address)
			require.True(t, found)
			require.Equal(t, "current-host", hostname)
			// Only a generation changes; the primary may still be absent during LFC.
			content = "header\n" + format.row(format.address, "02:00:00:00:00:02", "next-host", "0", "3600") + "\n"
			require.NoError(t, os.WriteFile(path+".completed", []byte(content), 0o600))
			require.Eventually(t, func() bool {
				hostname, found := resolver.LookupHostname(address)
				return found && hostname == "next-host"
			}, 2*time.Second, 10*time.Millisecond)
		})
	}
}
