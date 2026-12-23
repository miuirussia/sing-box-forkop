package cachefile

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sagernet/bbolt"
	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service/filemanager"
)

// The content of a remote rule set goes into a file beside the cache file, the rest and the size of
// the content into this bucket: bbolt never gives back the pages a changed list freed (podkop-engine).
var (
	bucketLegacyBinaryFile = []byte("rule_set_file")
	bucketRuleSetFile      = []byte("rule_set_file_v2")
	bucketSubscriptionFile = []byte("subscription_file")
	bucketWARPFile         = []byte("warp_file")
)

type binaryFileStore struct {
	bucket []byte
	suffix string
	name   string
}

var (
	ruleSetFiles      = binaryFileStore{bucketRuleSetFile, ruleSetFileSuffix, "rule-set"}
	legacyBinaryFiles = binaryFileStore{bucketLegacyBinaryFile, ".rule-sets", "legacy"}
	subscriptionFiles = binaryFileStore{bucketSubscriptionFile, ".subscriptions", "subscription"}
	warpFiles         = binaryFileStore{bucketWARPFile, ".warp", "WARP"}
)

// ruleSetFileSuffix names the directory of the files: the path of the cache file with it.
const ruleSetFileSuffix = ".rule-sets-v2"

// a file being written has this added to its name until it is complete
const ruleSetFileWriting = ".new"

func (c *CacheFile) ruleSetDirectory() string {
	return c.path + ruleSetFileSuffix
}

// ruleSetFileName is the tag with what a file name cannot have replaced and a hash of the tag
// and the cache ID, as tags may differ only in such characters and cache IDs share tags.
func ruleSetFileName(cacheID []byte, tag string) string {
	sum := sha256.Sum256(append(append([]byte{}, cacheID...), "\x00"+tag...))
	var name strings.Builder
	for _, char := range tag {
		if name.Len() >= 64 {
			break
		}
		switch {
		case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z', char >= '0' && char <= '9', char == '-', char == '_', char == '.':
			name.WriteRune(char)
		default:
			name.WriteByte('_')
		}
	}
	return name.String() + "-" + hex.EncodeToString(sum[:4])
}

// ruleSetRecord is what the bucket keeps of a rule set: the size of its content, then the
// rest of adapter.SavedBinary as it writes itself, without the content.
func ruleSetRecord(set *adapter.SavedBinary, size uint64) ([]byte, error) {
	rest, err := (&adapter.SavedBinary{LastUpdated: set.LastUpdated, LastEtag: set.LastEtag, URLHash: set.URLHash}).MarshalBinary()
	if err != nil {
		return nil, err
	}
	record := binary.AppendUvarint([]byte{1}, size)
	return append(record, rest...), nil
}

func parseRuleSetRecord(record []byte) (*adapter.SavedBinary, uint64, error) {
	reader := bytes.NewReader(record)
	version, err := reader.ReadByte()
	if err != nil {
		return nil, 0, err
	}
	if version != 1 {
		return nil, 0, E.New("unknown version of a rule-set record: ", version)
	}
	size, err := binary.ReadUvarint(reader)
	if err != nil {
		return nil, 0, err
	}
	rest, err := io.ReadAll(reader)
	if err != nil {
		return nil, 0, err
	}
	var saved adapter.SavedBinary
	err = saved.UnmarshalBinary(rest)
	if err != nil {
		return nil, 0, err
	}
	return &saved, size, nil
}

// loadRuleSetFile reads a rule set saved in a file; found tells that it has a record,
// which is then the only place it is read from (nil when its file is not whole).
func (c *CacheFile) loadRuleSetFile(tag string) (saved *adapter.SavedBinary, found bool) {
	return c.loadBinaryFile(tag, ruleSetFiles)
}

func (c *CacheFile) loadBinaryFile(tag string, store binaryFileStore) (saved *adapter.SavedBinary, found bool) {
	var record []byte
	_ = c.view(func(t *bbolt.Tx) error {
		bucket := c.bucket(t, store.bucket)
		if bucket == nil {
			return nil
		}
		record = bytes.Clone(bucket.Get([]byte(tag)))
		return nil
	})
	if record == nil {
		return nil, false
	}
	saved, size, err := parseRuleSetRecord(record)
	if err != nil {
		c.logger.Warn(store.name, " cache ", tag, ": ", err)
		return nil, true
	}
	path := filepath.Join(c.path+store.suffix, ruleSetFileName(c.cacheID, tag))
	content, err := os.ReadFile(path)
	if err != nil {
		c.logger.Warn(store.name, " cache ", tag, ": ", err)
		return nil, true
	}
	if uint64(len(content)) != size {
		c.logger.Warn(store.name, " cache ", tag, ": the file of the content has ", len(content), " bytes of ", size, ", it is downloaded again")
		return nil, true
	}
	saved.Content = content
	return saved, true
}

// Older versions shared a bucket and directory across kinds. Future writes use
// separate stores, so the legacy payload stays available regardless of startup
// order, including when a same-tag rule set updates before WARP reads its cache.
func (c *CacheFile) loadLegacyBinary(tag string, store binaryFileStore) *adapter.SavedBinary {
	if saved, found := c.loadBinaryFile(tag, store); found {
		return saved
	}
	return c.loadLegacyRuleSet(tag)
}

// UpdateRuleSetLastUpdated updates the metadata of a file-backed rule set.
// It reports whether the file-backed record was found, even if its file is missing.
func (c *CacheFile) UpdateRuleSetLastUpdated(tag string, updatedAt time.Time, urlHash []byte) (found bool, err error) {
	err = c.batch(func(tx *bbolt.Tx) error {
		found = false
		bucket := c.bucket(tx, bucketRuleSetFile)
		if bucket == nil {
			return nil
		}
		key := []byte(tag)
		metadata := bucket.Get(key)
		if metadata == nil {
			return nil
		}
		found = true
		saved, size, err := parseRuleSetRecord(metadata)
		if err != nil {
			return err
		}
		if len(saved.URLHash) != 0 && !bytes.Equal(saved.URLHash, urlHash) {
			return nil
		}
		path := filepath.Join(c.ruleSetDirectory(), ruleSetFileName(c.cacheID, tag))
		stat, err := os.Stat(path)
		if err != nil {
			return err
		}
		if !stat.Mode().IsRegular() || uint64(stat.Size()) != size {
			return E.New("invalid rule-set cache file: ", path)
		}
		saved.LastUpdated = updatedAt
		saved.URLHash = urlHash
		metadata, err = ruleSetRecord(saved, size)
		if err != nil {
			return err
		}
		return bucket.Put(key, metadata)
	})
	return found, err
}

// saveRuleSetFile writes the content of a rule set into its file, then its record.
func (c *CacheFile) saveRuleSetFile(tag string, set *adapter.SavedBinary) error {
	return c.saveBinaryFile(tag, set, ruleSetFiles)
}

func (c *CacheFile) saveBinaryFile(tag string, set *adapter.SavedBinary, store binaryFileStore) error {
	record, err := ruleSetRecord(set, uint64(len(set.Content)))
	if err != nil {
		return err
	}
	directory := c.path + store.suffix
	err = filemanager.MkdirAll(c.ctx, directory, 0o700)
	if err != nil {
		return err
	}
	if err = os.Chmod(directory, 0o700); err != nil {
		return err
	}
	path := filepath.Join(directory, ruleSetFileName(c.cacheID, tag))
	writing := path + ruleSetFileWriting
	file, err := filemanager.OpenFile(c.ctx, writing, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, cacheFileMode)
	if err != nil {
		return err
	}
	// An interrupted write from an older version may have left a public file.
	err = file.Chmod(cacheFileMode)
	if err == nil {
		_, err = file.Write(set.Content)
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(writing, path)
	}
	if err != nil {
		_ = os.Remove(writing)
		return err
	}
	return c.batch(func(t *bbolt.Tx) error {
		bucket, err := c.createBucket(t, store.bucket)
		if err != nil {
			return err
		}
		err = bucket.Put([]byte(tag), record)
		if err != nil {
			return err
		}
		if store.suffix == legacyBinaryFiles.suffix {
			if legacy := c.bucket(t, bucketRuleSet); legacy != nil && legacy.Get([]byte(tag)) != nil {
				return legacy.Delete([]byte(tag))
			}
		}
		return nil
	})
}

// Legacy shared files may still contain profiles or subscription credentials,
// including payloads that are retained for compatibility and never rewritten.
func (c *CacheFile) secureCacheFiles() error {
	if err := os.Chmod(c.path+".compact", cacheFileMode); err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, store := range []binaryFileStore{ruleSetFiles, subscriptionFiles, warpFiles, legacyBinaryFiles} {
		directory := c.path + store.suffix
		if err := os.Chmod(directory, 0o700); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		entries, err := os.ReadDir(directory)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if !entry.IsDir() {
				if err := os.Chmod(filepath.Join(directory, entry.Name()), cacheFileMode); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// moveRuleSetsToFiles moves the shared payloads an earlier version kept in the
// database into legacy files, without guessing their kind. One that cannot be
// written stays and is read from the database.
func (c *CacheFile) moveRuleSetsToFiles() {
	var tags []string
	_ = c.view(func(t *bbolt.Tx) error {
		bucket := c.bucket(t, bucketRuleSet)
		if bucket == nil {
			return nil
		}
		return bucket.ForEach(func(tag []byte, _ []byte) error {
			tags = append(tags, string(tag))
			return nil
		})
	})
	for _, tag := range tags {
		var saved adapter.SavedBinary
		err := c.view(func(t *bbolt.Tx) error {
			return saved.UnmarshalBinary(c.bucket(t, bucketRuleSet).Get([]byte(tag)))
		})
		if err != nil {
			continue
		}
		err = c.saveBinaryFile(tag, &saved, legacyBinaryFiles)
		if err != nil {
			c.logger.Warn("rule-set cache ", tag, ": move it into its file: ", err)
			return
		}
	}
}

// compactFrom is the size from which a cache file that is mostly free pages is written anew: the
// lists an earlier version kept in it left it at three to four times their size.
const compactFrom = 8 << 20

// compactSparse writes the database anew into a file of the size of what it holds when
// more than half of a big file is free pages, and returns the database to use.
func (c *CacheFile) compactSparse(db *bbolt.DB) (*bbolt.DB, error) {
	info, err := os.Stat(c.path)
	if err != nil || info.Size() < compactFrom {
		return db, nil
	}
	stats := db.Stats()
	free := int64(stats.FreePageN+stats.PendingPageN) * int64(db.Info().PageSize)
	if free*2 < info.Size() {
		return db, nil
	}
	compact := c.path + ".compact"
	_ = os.Remove(compact)
	destination, err := bbolt.Open(compact, cacheFileMode, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		return db, nil
	}
	err = bbolt.Compact(destination, db, 4<<20)
	closeErr := destination.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(compact)
		c.logger.Warn("compact the cache file: ", err)
		return db, nil
	}
	db.Close()
	err = os.Rename(compact, c.path)
	if err != nil {
		_ = os.Remove(compact)
	}
	db, openErr := bbolt.Open(c.path, cacheFileMode, &bbolt.Options{Timeout: time.Second})
	if openErr != nil {
		return nil, openErr
	}
	if err == nil {
		c.logger.Info("cache file compacted: ", info.Size()>>20, " MiB, most of it free pages")
		_ = filemanager.Chown(c.ctx, c.path)
	}
	return db, nil
}

// pruneRuleSetFiles removes the files of the directory that no record names (of any cache
// ID), and files whose write was cut.
func (c *CacheFile) pruneRuleSetFiles(db *bbolt.DB) {
	for _, store := range []binaryFileStore{ruleSetFiles, subscriptionFiles, warpFiles, legacyBinaryFiles} {
		c.pruneBinaryFiles(db, store)
	}
}

func (c *CacheFile) pruneBinaryFiles(db *bbolt.DB, store binaryFileStore) {
	directory := c.path + store.suffix
	entries, err := os.ReadDir(directory)
	if err != nil {
		return
	}
	named := make(map[string]bool)
	_ = db.View(func(t *bbolt.Tx) error {
		collect := func(cacheID []byte, bucket *bbolt.Bucket) {
			if bucket == nil {
				return
			}
			_ = bucket.ForEach(func(tag []byte, _ []byte) error {
				named[ruleSetFileName(cacheID, string(tag))] = true
				return nil
			})
		}
		collect(nil, t.Bucket(store.bucket))
		return t.ForEach(func(name []byte, bucket *bbolt.Bucket) error {
			if len(name) > 0 && name[0] == 0 {
				collect(bytes.Clone(name), bucket.Bucket(store.bucket))
			}
			return nil
		})
	})
	for _, entry := range entries {
		if !named[entry.Name()] {
			_ = os.Remove(filepath.Join(directory, entry.Name()))
		}
	}
}
