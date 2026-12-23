package cachefile

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/sagernet/bbolt"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

func TestPrivateCacheArtifacts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix file permissions")
	}
	path := filepath.Join(t.TempDir(), "cache.db")
	cache := openTestCacheFile(t, path)
	stores := []binaryFileStore{ruleSetFiles, subscriptionFiles, warpFiles, legacyBinaryFiles}
	for _, store := range stores {
		require.NoError(t, cache.saveBinaryFile("secret", &adapter.SavedBinary{Content: []byte(store.name)}, store))
	}
	require.NoError(t, cache.Close())
	assertPrivate := func() {
		t.Helper()
		info, err := os.Stat(path)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "cache database")
		for _, store := range stores {
			directory := path + store.suffix
			info, err = os.Stat(directory)
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0o700), info.Mode().Perm(), store.name+" directory")
			info, err = os.Stat(filepath.Join(directory, ruleSetFileName(nil, "secret")))
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0o600), info.Mode().Perm(), store.name+" payload")
		}
	}
	assertPrivate()
	// An older installation can already have public files, including legacy
	// payloads that no future update will overwrite.
	require.NoError(t, os.Chmod(path, 0o666))
	compact := path + ".compact"
	require.NoError(t, os.WriteFile(compact, []byte("old private database pages"), 0o644))
	require.NoError(t, os.Chmod(compact, 0o644))
	for _, store := range stores {
		directory := path + store.suffix
		require.NoError(t, os.Chmod(directory, 0o755))
		require.NoError(t, os.Chmod(filepath.Join(directory, ruleSetFileName(nil, "secret")), 0o644))
	}
	cache = openTestCacheFile(t, path)
	defer cache.Close()
	assertPrivate()
	info, err := os.Stat(compact)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "interrupted compaction")
	for _, store := range stores {
		saved, found := cache.loadBinaryFile("secret", store)
		require.True(t, found)
		require.NotNil(t, saved)
		require.Equal(t, store.name, string(saved.Content))
		// Normal writes also repair a pre-existing directory and interrupted
		// temporary file before placing credentials in them.
		directory := path + store.suffix
		require.NoError(t, os.Chmod(directory, 0o755))
		writing := filepath.Join(directory, ruleSetFileName(nil, "secret")) + ruleSetFileWriting
		require.NoError(t, os.WriteFile(writing, nil, 0o644))
		require.NoError(t, os.Chmod(writing, 0o644))
		require.NoError(t, cache.saveBinaryFile("secret", saved, store))
	}
	assertPrivate()
}

// A big list changed again and again takes its size once in the file beside the cache file,
// and the cache file stays small; what is saved comes back across a reopen.
func TestRuleSetFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	cacheFile := openTestCacheFile(t, path)
	list := bytes.Repeat([]byte("203.0.113.0/24\n"), 300000)
	for round := byte(0); round < 4; round++ {
		list[0] = '0' + round
		require.NoError(t, cacheFile.SaveRuleSet("big", &adapter.SavedBinary{Content: list, LastUpdated: time.Unix(100+int64(round), 0), LastEtag: "e", URLHash: []byte{1, 2}}))
	}
	require.NoError(t, cacheFile.Close())
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Less(t, info.Size(), int64(len(list)/4), "the list is not in the cache file")
	entries, err := os.ReadDir(path + ruleSetFileSuffix)
	require.NoError(t, err)
	require.Len(t, entries, 1)

	cacheFile = openTestCacheFile(t, path)
	defer cacheFile.Close()
	saved := cacheFile.LoadRuleSet("big")
	require.NotNil(t, saved)
	require.Equal(t, list, saved.Content)
	require.True(t, time.Unix(103, 0).Equal(saved.LastUpdated))
	require.Equal(t, "e", saved.LastEtag)
	require.Equal(t, []byte{1, 2}, saved.URLHash)
	require.Nil(t, cacheFile.LoadRuleSet("other"))
}

func TestUpdateRuleSetLastUpdatedKeepsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	cacheFile := openTestCacheFile(t, path)
	defer cacheFile.Close()
	const tag = "test"
	content := []byte("203.0.113.0/24\n")
	require.NoError(t, cacheFile.SaveRuleSet(tag, &adapter.SavedBinary{
		Content:     content,
		LastUpdated: time.Unix(100, 0),
		LastEtag:    "original-etag",
	}))
	contentPath := filepath.Join(cacheFile.ruleSetDirectory(), ruleSetFileName(cacheFile.cacheID, tag))
	before, err := os.Stat(contentPath)
	require.NoError(t, err)

	updatedAt := time.Unix(200, 0)
	urlHash := []byte{1, 2, 3}
	found, err := cacheFile.UpdateRuleSetLastUpdated(tag, updatedAt, urlHash)
	require.NoError(t, err)
	require.True(t, found)
	after, err := os.Stat(contentPath)
	require.NoError(t, err)
	require.True(t, os.SameFile(before, after), "updating metadata replaced the content file")
	saved := cacheFile.LoadRuleSet(tag)
	require.NotNil(t, saved)
	require.Equal(t, content, saved.Content)
	require.Equal(t, "original-etag", saved.LastEtag)
	require.True(t, updatedAt.Equal(saved.LastUpdated))
	require.Equal(t, urlHash, saved.URLHash)

	found, err = cacheFile.UpdateRuleSetLastUpdated(tag, updatedAt.Add(time.Second), []byte{4, 5, 6})
	require.NoError(t, err)
	require.True(t, found)
	require.True(t, updatedAt.Equal(cacheFile.LoadRuleSet(tag).LastUpdated))

	found, err = cacheFile.UpdateRuleSetLastUpdated("missing", updatedAt, urlHash)
	require.NoError(t, err)
	require.False(t, found)
}

// A rule set an earlier version kept in the database is read from there until it is saved
// again; the save moves it into its file.
func TestRuleSetFileFromDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	cacheFile := openTestCacheFile(t, path)
	old, err := (&adapter.SavedBinary{Content: []byte("old.lab.example\n"), LastUpdated: time.Unix(50, 0)}).MarshalBinary()
	require.NoError(t, err)
	require.NoError(t, cacheFile.batch(func(tx *bbolt.Tx) error {
		bucket, err := cacheFile.createBucket(tx, bucketRuleSet)
		if err != nil {
			return err
		}
		return bucket.Put([]byte("lists"), old)
	}))
	saved := cacheFile.LoadRuleSet("lists")
	require.NotNil(t, saved)
	require.Equal(t, "old.lab.example\n", string(saved.Content))

	require.NoError(t, cacheFile.SaveRuleSet("lists", &adapter.SavedBinary{Content: []byte("new.lab.example\n"), LastUpdated: time.Unix(60, 0)}))
	require.Equal(t, "new.lab.example\n", string(cacheFile.LoadRuleSet("lists").Content))
	require.NoError(t, cacheFile.view(func(tx *bbolt.Tx) error {
		require.NotNil(t, cacheFile.bucket(tx, bucketRuleSet).Get([]byte("lists")), "a new rule set must leave the shared legacy payload available to other kinds")
		return nil
	}))
	require.NoError(t, cacheFile.Close())
}

// A file cut by a power loss is not read; a reopen removes the files no record names and the
// writes that were cut, and keeps those of every cache ID.
func TestRuleSetFileBroken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	cacheFile := openTestCacheFile(t, path)
	require.NoError(t, cacheFile.SaveRuleSet("lists", &adapter.SavedBinary{Content: []byte("one.lab.example\ntwo.lab.example\n")}))
	directory := path + ruleSetFileSuffix
	file := filepath.Join(directory, ruleSetFileName(nil, "lists"))
	require.NoError(t, os.WriteFile(file, []byte("one.lab.example\n"), 0o644))
	require.Nil(t, cacheFile.LoadRuleSet("lists"))
	require.NoError(t, cacheFile.Close())

	other := New(context.Background(), logger.NOP(), option.CacheFileOptions{Enabled: true, Path: path, CacheID: "other"})
	scope := adapter.NewScope(context.Background(), logger.NOP())
	require.NoError(t, other.Start(adapter.StartStateInitialize, scope))
	require.NoError(t, other.SaveRuleSet("lists", &adapter.SavedBinary{Content: []byte("three.lab.example\n")}))
	require.NoError(t, scope.Close())

	require.NoError(t, os.WriteFile(filepath.Join(directory, "gone-01020304"), []byte("x"), 0o644))
	require.NoError(t, os.WriteFile(file+ruleSetFileWriting, []byte("x"), 0o644))
	cacheFile = openTestCacheFile(t, path)
	defer cacheFile.Close()
	entries, err := os.ReadDir(directory)
	require.NoError(t, err)
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	require.ElementsMatch(t, []string{ruleSetFileName(nil, "lists"), ruleSetFileName([]byte("\x00other"), "lists")}, names)
}

// The startup move keeps old subscriptions and WARP profiles in the legacy
// shared store; their first normal update writes into the corresponding kind.
func TestSubscriptionAndWARPProfileMovedWithTheLists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	cacheFile := openTestCacheFile(t, path)
	saved := map[string]string{"provider": "vless://node", "warp": `{"private_key":"key"}`}
	for tag, content := range saved {
		value, err := (&adapter.SavedBinary{Content: []byte(content), LastUpdated: time.Unix(70, 0)}).MarshalBinary()
		require.NoError(t, err)
		require.NoError(t, cacheFile.batch(func(tx *bbolt.Tx) error {
			bucket, err := cacheFile.createBucket(tx, bucketRuleSet)
			if err != nil {
				return err
			}
			return bucket.Put([]byte(tag), value)
		}))
	}
	require.NoError(t, cacheFile.Close())

	cacheFile = openTestCacheFile(t, path)
	defer cacheFile.Close()
	subscription := cacheFile.LoadSubscription("provider")
	require.NotNil(t, subscription, "the subscription is lost")
	require.Equal(t, saved["provider"], string(subscription.Content))
	profile := cacheFile.LoadWARPConfig("warp")
	require.NotNil(t, profile, "the WARP profile is lost")
	require.Equal(t, saved["warp"], string(profile.Content))
	require.NoError(t, cacheFile.SaveSubscription("provider", &adapter.SavedBinary{Content: []byte("vless://other")}))
	require.Equal(t, "vless://other", string(cacheFile.LoadSubscription("provider").Content))
}

// File names keep what a file name can have of a tag and differ for every tag and cache ID.
func TestRuleSetFileName(t *testing.T) {
	require.Regexp(t, `^main-subnets_list\.lst-[0-9a-f]{8}$`, ruleSetFileName(nil, "main-subnets/list.lst"))
	require.NotEqual(t, ruleSetFileName(nil, "a/b"), ruleSetFileName(nil, "a_b"))
	require.NotEqual(t, ruleSetFileName(nil, "a"), ruleSetFileName([]byte("\x00x"), "a"))
}

// The cache file an earlier version left at three times its lists is written anew at the start,
// small, with the lists in their files and the rest of the database as it was.
func TestRuleSetFileMovedAndCompacted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	cacheFile := openTestCacheFile(t, path)
	list := bytes.Repeat([]byte("203.0.113.0/24\n"), 300000)
	for round := byte(0); round < 3; round++ {
		list[0] = '0' + round
		value, err := (&adapter.SavedBinary{Content: list, LastUpdated: time.Unix(100+int64(round), 0)}).MarshalBinary()
		require.NoError(t, err)
		require.NoError(t, cacheFile.batch(func(tx *bbolt.Tx) error {
			bucket, err := cacheFile.createBucket(tx, bucketRuleSet)
			if err != nil {
				return err
			}
			return bucket.Put([]byte("big"), value)
		}))
	}
	require.NoError(t, cacheFile.StoreSelected("proxy", "main"))
	require.NoError(t, cacheFile.Close())
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Greater(t, info.Size(), int64(2*len(list)), "the database of an earlier version is not as big")

	cacheFile = openTestCacheFile(t, path)
	defer cacheFile.Close()
	info, err = os.Stat(path)
	require.NoError(t, err)
	require.Less(t, info.Size(), int64(len(list)/4), "the cache file is not compacted")
	if runtime.GOOS != "windows" {
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "compacted cache database")
	}
	saved := cacheFile.LoadRuleSet("big")
	require.NotNil(t, saved)
	require.Equal(t, list, saved.Content)
	require.True(t, time.Unix(102, 0).Equal(saved.LastUpdated))
	require.Equal(t, "main", cacheFile.LoadSelected("proxy"))
	require.NoError(t, cacheFile.view(func(tx *bbolt.Tx) error {
		require.Nil(t, cacheFile.bucket(tx, bucketRuleSet).Get([]byte("big")))
		return nil
	}))
}
