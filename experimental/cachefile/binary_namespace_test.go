package cachefile

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/bbolt"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

type binaryCacheAccess struct {
	name string
	load func(string) *adapter.SavedBinary
	save func(string, *adapter.SavedBinary) error
}

func binaryCacheKinds(cache *CacheFile) []binaryCacheAccess {
	return []binaryCacheAccess{
		{"rule-set", cache.LoadRuleSet, cache.SaveRuleSet},
		{"subscription", cache.LoadSubscription, cache.SaveSubscription},
		{"warp", cache.LoadWARPConfig, cache.SaveWARPConfig},
	}
}

func binaryCacheValue(content string) *adapter.SavedBinary {
	return &adapter.SavedBinary{
		Content:     []byte(content),
		LastUpdated: time.Unix(100, 0),
		LastEtag:    content + "-etag",
		URLHash:     []byte(content + "-source"),
	}
}

func requireBinaryCacheValue(t *testing.T, want, got *adapter.SavedBinary) {
	t.Helper()
	require.NotNil(t, got)
	require.Equal(t, want.Content, got.Content)
	require.Equal(t, want.LastEtag, got.LastEtag)
	require.Equal(t, want.URLHash, got.URLHash)
	require.True(t, want.LastUpdated.Equal(got.LastUpdated))
}

func openBinaryTestCache(t *testing.T, path, cacheID string) *testCacheFile {
	t.Helper()
	cache := New(context.Background(), logger.NOP(), option.CacheFileOptions{Path: path, CacheID: cacheID})
	scope := adapter.NewScope(context.Background(), logger.NOP())
	require.NoError(t, cache.Start(adapter.StartStateInitialize, scope))
	return &testCacheFile{cache, scope}
}

func TestBinaryCacheKindsRemainIndependent(t *testing.T) {
	cache := openTestCacheFile(t, filepath.Join(t.TempDir(), "cache.db"))
	defer cache.Close()
	for _, kind := range binaryCacheKinds(cache.CacheFile) {
		require.NoError(t, kind.save("main", binaryCacheValue(kind.name)))
	}
	for _, kind := range binaryCacheKinds(cache.CacheFile) {
		requireBinaryCacheValue(t, binaryCacheValue(kind.name), kind.load("main"))
	}
}

func TestBinaryCacheKindsConcurrentWrites(t *testing.T) {
	cache := openTestCacheFile(t, filepath.Join(t.TempDir(), "cache.db"))
	defer cache.Close()
	kinds := binaryCacheKinds(cache.CacheFile)
	failures := make(chan error, len(kinds))
	var writers sync.WaitGroup
	for _, kind := range kinds {
		writers.Go(func() {
			for range 5 {
				if err := kind.save("main", binaryCacheValue(kind.name)); err != nil {
					failures <- err
					return
				}
			}
		})
	}
	writers.Wait()
	close(failures)
	for err := range failures {
		require.NoError(t, err)
	}
	for _, kind := range kinds {
		requireBinaryCacheValue(t, binaryCacheValue(kind.name), kind.load("main"))
	}
}

func TestBinaryCacheKindPersistenceAndCacheIDIsolation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	cacheIDs := []string{"", "other"}
	tags := []string{"main", "subscription:main", "warp:main", "rule-set:main"}
	for _, cacheID := range cacheIDs {
		cache := openBinaryTestCache(t, path, cacheID)
		for _, kind := range binaryCacheKinds(cache.CacheFile) {
			for _, tag := range tags {
				content := cacheID + "/" + kind.name + "/" + tag
				require.NoError(t, kind.save(tag, binaryCacheValue(content)))
			}
		}
		require.NoError(t, cache.Close())
	}
	// Each reopen also prunes unreferenced files; records belonging to another
	// cache ID or kind must survive that cleanup.
	for _, cacheID := range cacheIDs {
		cache := openBinaryTestCache(t, path, cacheID)
		for _, kind := range binaryCacheKinds(cache.CacheFile) {
			for _, tag := range tags {
				content := cacheID + "/" + kind.name + "/" + tag
				requireBinaryCacheValue(t, binaryCacheValue(content), kind.load(tag))
			}
		}
		require.NoError(t, cache.Close())
	}
}

func TestBinaryCacheLegacyReadsPreserveIdentities(t *testing.T) {
	for _, cacheID := range []string{"", "other"} {
		for _, fileBacked := range []bool{false, true} {
			for _, writeBeforeRead := range []bool{false, true} {
				path := filepath.Join(t.TempDir(), "cache.db")
				cache := openBinaryTestCache(t, path, cacheID)
				for _, kind := range binaryCacheKinds(cache.CacheFile)[1:] {
					saved := binaryCacheValue("legacy-" + kind.name)
					if fileBacked {
						require.NoError(t, cache.saveBinaryFile(kind.name, saved, legacyBinaryFiles))
					} else {
						value, err := saved.MarshalBinary()
						require.NoError(t, err)
						require.NoError(t, cache.batch(func(tx *bbolt.Tx) error {
							bucket, err := cache.createBucket(tx, bucketRuleSet)
							if err != nil {
								return err
							}
							return bucket.Put([]byte(kind.name), value)
						}))
					}
				}
				require.NoError(t, cache.Close())
				cache = openBinaryTestCache(t, path, cacheID)
				for _, kind := range binaryCacheKinds(cache.CacheFile)[1:] {
					saved := binaryCacheValue("legacy-" + kind.name)
					if writeBeforeRead {
						require.NoError(t, cache.SaveRuleSet(kind.name, binaryCacheValue("new-rule-set")))
					}
					requireBinaryCacheValue(t, saved, kind.load(kind.name))
					if !writeBeforeRead {
						require.NoError(t, cache.SaveRuleSet(kind.name, binaryCacheValue("new-rule-set")))
					}
				}
				require.NoError(t, cache.Close())
				cache = openBinaryTestCache(t, path, cacheID)
				for _, kind := range binaryCacheKinds(cache.CacheFile)[1:] {
					requireBinaryCacheValue(t, binaryCacheValue("legacy-"+kind.name), kind.load(kind.name))
					requireBinaryCacheValue(t, binaryCacheValue("new-rule-set"), cache.LoadRuleSet(kind.name))
				}
				require.NoError(t, cache.Close())
			}
		}
	}
}
