package provider

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"

	"github.com/stretchr/testify/require"
)

func TestRejectedFileKeepsPublishedTimestamp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "subscription.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"outbounds": [`), 0o600))
	previous := time.Unix(1, 0)
	p := &ProviderLocal{ctx: context.Background(), logger: log.NewNOPFactory().NewLogger("test"), lastUpdated: previous}
	var readers sync.WaitGroup
	readers.Go(func() {
		for range 100 {
			_ = p.UpdatedAt()
		}
	})
	for range 100 {
		require.Error(t, p.reloadFile(path))
	}
	readers.Wait()
	require.Equal(t, previous, p.UpdatedAt())
}
