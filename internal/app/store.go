package app

import (
	"encoding/json"
	"errors"
	"net-router/internal/logging"
	"net-router/internal/network"
	"net-router/internal/storage"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"
)

type cachedBackupEntry struct {
	size    int64
	modTime int64
	valid   bool
	backup  Backup
}

var (
	backupInventoryCacheMu sync.Mutex
	backupInventoryCache   = make(map[string]cachedBackupEntry)
)

// backupFileNamePattern matches the "<timestamp>.json" names Backup records use.
// Every other JSON file in the data directory is a program state file, not a
// backup, so it must not be counted as a damaged entry.
var backupFileNamePattern = regexp.MustCompile(`^\d{8}-\d{6}\.\d{9}\.json$`)

type Backup struct {
	Version       int
	ID            string
	Kind          string
	Created       string
	State         string
	Adapter       network.Adapter
	AppliedMetric uint32
	Route         *network.Route
}

type Store struct{ Root string }

func (s Store) Save(b Backup) error {
	if !backupFileNamePattern.MatchString(b.ID + ".json") {
		// A name Inventory cannot recognise would be written and then invisible
		// to restore, the backup list and the cleanup guard.
		return errors.New("无效备份标识")
	}
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(s.Root, b.ID+".json")
	err = storage.WritePrivateFileAtomic(path, raw)
	backupInventoryCacheMu.Lock()
	delete(backupInventoryCache, path)
	backupInventoryCacheMu.Unlock()
	return err
}

func (s Store) List() ([]Backup, error) {
	backups, _, err := s.Inventory()
	return backups, err
}

func putBackupInventoryCache(fullPath string, entry cachedBackupEntry) {
	backupInventoryCacheMu.Lock()
	if len(backupInventoryCache) >= 2048 {
		// Evict half instead of wiping the whole map to avoid cold-cache thrashing.
		removed := 0
		for k := range backupInventoryCache {
			delete(backupInventoryCache, k)
			removed++
			if removed >= 1024 {
				break
			}
		}
	}
	backupInventoryCache[fullPath] = entry
	backupInventoryCacheMu.Unlock()
}

// Inventory lists the healthy backups and reports how many entries had to be
// skipped. Callers that infer a value across the whole history (for example the
// original adapter metric) must not guess when entries are missing.
func (s Store) Inventory() ([]Backup, int, error) {
	files, err := os.ReadDir(s.Root)
	if os.IsNotExist(err) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	out := make([]Backup, 0, len(files))
	skipped := 0
	for _, file := range files {
		name := file.Name()
		// State files share the directory but are not backups; only the
		// timestamped names written by Save belong here.
		if !backupFileNamePattern.MatchString(name) {
			continue
		}
		fullPath := filepath.Join(s.Root, name)
		info, infoErr := file.Info()
		if infoErr == nil {
			backupInventoryCacheMu.Lock()
			cached, hit := backupInventoryCache[fullPath]
			backupInventoryCacheMu.Unlock()
			if hit && cached.size == info.Size() && cached.modTime == info.ModTime().UnixNano() {
				if cached.valid {
					out = append(out, cached.backup)
				} else {
					skipped++
				}
				continue
			}
		}
		raw, readErr := os.ReadFile(fullPath)
		if readErr != nil {
			logging.AppendRuntimeLog(s.Root, "跳过无法读取的备份："+name+"："+readErr.Error())
			skipped++
			continue
		}
		var b Backup
		// One damaged backup must not hide the others: restore, cleanup and the
		// backup list all rely on every healthy entry staying visible.
		if err = json.Unmarshal(raw, &b); err != nil {
			logging.AppendRuntimeLog(s.Root, "跳过损坏的备份："+name)
			if infoErr == nil {
				putBackupInventoryCache(fullPath, cachedBackupEntry{size: info.Size(), modTime: info.ModTime().UnixNano(), valid: false})
			}
			skipped++
			continue
		}
		if b.Version != 1 || b.ID+".json" != name {
			logging.AppendRuntimeLog(s.Root, "跳过标识不匹配的备份："+name)
			if infoErr == nil {
				putBackupInventoryCache(fullPath, cachedBackupEntry{size: info.Size(), modTime: info.ModTime().UnixNano(), valid: false})
			}
			skipped++
			continue
		}
		if infoErr == nil {
			putBackupInventoryCache(fullPath, cachedBackupEntry{size: info.Size(), modTime: info.ModTime().UnixNano(), valid: true, backup: b})
		}
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out, skipped, nil
}

func newBackup(kind string) Backup {
	now := time.Now()
	return Backup{Version: 1, ID: now.Format("20060102-150405.000000000"), Kind: kind, Created: now.Format(time.RFC3339), State: "prepared"}
}
