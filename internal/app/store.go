package app

import (
	"encoding/json"
	"errors"
	"net-router/internal/logging"
	"net-router/internal/network"
	"net-router/internal/storage"
	"os"
	"path/filepath"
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
	backupInventoryCacheMu  sync.Mutex
	backupInventoryCache    = make(map[string]cachedBackupEntry)
	backupInventoryCacheGen uint64
)

// isBackupFileName matches the "<YYYYMMDD>-<HHMMSS>.<9-digit-ns>.json" names
// Backup records use (equivalent to `^\d{8}-\d{6}\.\d{9}\.json$`) without regex overhead.
// Every other JSON file in the data directory is a program state file, not a
// backup, so it must not be counted as a damaged entry.
func isBackupFileName(name string) bool {
	if len(name) != 30 || name[8] != '-' || name[15] != '.' || name[25:] != ".json" {
		return false
	}
	for i := 0; i < 25; i++ {
		if i == 8 || i == 15 {
			continue
		}
		if name[i] < '0' || name[i] > '9' {
			return false
		}
	}
	return true
}

func cloneBackup(b Backup) Backup {
	if len(b.Adapter.Addresses) > 0 {
		b.Adapter.Addresses = append([]string(nil), b.Adapter.Addresses...)
	}
	if len(b.Adapter.DNS) > 0 {
		b.Adapter.DNS = append([]string(nil), b.Adapter.DNS...)
	}
	if b.Route != nil {
		r := *b.Route
		b.Route = &r
	}
	return b
}

func cloneBackups(src []Backup) []Backup {
	if len(src) == 0 {
		return []Backup{}
	}
	out := make([]Backup, len(src))
	for i := range src {
		out[i] = cloneBackup(src[i])
	}
	return out
}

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
	if !isBackupFileName(b.ID + ".json") {
		// A name Inventory cannot recognise would be written and then invisible
		// to restore, the backup list and the cleanup guard.
		return errors.New("无效备份标识")
	}
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	cleanRoot := filepath.Clean(s.Root)
	path := filepath.Join(cleanRoot, b.ID+".json")
	invalidateBackupCaches(path)
	err = storage.WritePrivateFileAtomic(path, raw)
	invalidateBackupCaches(path)
	return err
}

func invalidateBackupCaches(path string) {
	backupInventoryCacheMu.Lock()
	delete(backupInventoryCache, path)
	backupInventoryCacheGen++
	backupInventoryCacheMu.Unlock()
}

func (s Store) List() ([]Backup, error) {
	backups, _, err := s.Inventory()
	return backups, err
}

func putBackupInventoryCacheLocked(fullPath string, entry cachedBackupEntry) {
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
}

// Inventory lists the healthy backups and reports how many entries had to be
// skipped. Callers that infer a value across the whole history (for example the
// original adapter metric) must not guess when entries are missing.
func (s Store) Inventory() ([]Backup, int, error) {
	cleanRoot := filepath.Clean(s.Root)
	backupInventoryCacheMu.Lock()
	genBefore := backupInventoryCacheGen
	backupInventoryCacheMu.Unlock()

	files, err := os.ReadDir(cleanRoot)
	if os.IsNotExist(err) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}

	type candidateFile struct {
		name     string
		fullPath string
		size     int64
		modTime  int64
		hasInfo  bool
		hit      bool
		cached   cachedBackupEntry
	}
	candidates := make([]candidateFile, 0, len(files))
	for _, file := range files {
		name := file.Name()
		// State files share the directory but are not backups; only the
		// timestamped names written by Save belong here.
		if !isBackupFileName(name) {
			continue
		}
		c := candidateFile{
			name:     name,
			fullPath: filepath.Join(cleanRoot, name),
		}
		if info, infoErr := file.Info(); infoErr == nil {
			c.hasInfo = true
			c.size = info.Size()
			c.modTime = info.ModTime().UnixNano()
		}
		candidates = append(candidates, c)
	}

	// Single batched cache lookup instead of per-file locking.
	backupInventoryCacheMu.Lock()
	for i := range candidates {
		c := &candidates[i]
		if !c.hasInfo {
			continue
		}
		if entry, ok := backupInventoryCache[c.fullPath]; ok && entry.size == c.size && entry.modTime == c.modTime {
			c.hit = true
			c.cached = entry
		}
	}
	backupInventoryCacheMu.Unlock()

	out := make([]Backup, 0, len(candidates))
	skipped := 0
	type cacheUpdate struct {
		path  string
		entry cachedBackupEntry
	}
	var updates []cacheUpdate

	for i := range candidates {
		c := &candidates[i]
		if c.hit {
			if c.cached.valid {
				out = append(out, cloneBackup(c.cached.backup))
			} else {
				skipped++
			}
			continue
		}
		raw, readErr := os.ReadFile(c.fullPath)
		if readErr != nil {
			logging.AppendRuntimeLog(s.Root, "跳过无法读取的备份："+c.name+"："+readErr.Error())
			skipped++
			continue
		}
		var b Backup
		// One damaged backup must not hide the others: restore, cleanup and the
		// backup list all rely on every healthy entry staying visible.
		if err = json.Unmarshal(raw, &b); err != nil {
			logging.AppendRuntimeLog(s.Root, "跳过损坏的备份："+c.name)
			if c.hasInfo && int64(len(raw)) == c.size {
				updates = append(updates, cacheUpdate{c.fullPath, cachedBackupEntry{size: c.size, modTime: c.modTime, valid: false}})
			}
			skipped++
			continue
		}
		if b.Version != 1 || b.ID+".json" != c.name {
			logging.AppendRuntimeLog(s.Root, "跳过标识不匹配的备份："+c.name)
			if c.hasInfo && int64(len(raw)) == c.size {
				updates = append(updates, cacheUpdate{c.fullPath, cachedBackupEntry{size: c.size, modTime: c.modTime, valid: false}})
			}
			skipped++
			continue
		}
		if c.hasInfo && int64(len(raw)) == c.size {
			updates = append(updates, cacheUpdate{c.fullPath, cachedBackupEntry{size: c.size, modTime: c.modTime, valid: true, backup: cloneBackup(b)}})
		}
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })

	if len(updates) > 0 {
		backupInventoryCacheMu.Lock()
		if backupInventoryCacheGen == genBefore {
			for _, u := range updates {
				putBackupInventoryCacheLocked(u.path, u.entry)
			}
		}
		backupInventoryCacheMu.Unlock()
	}

	return out, skipped, nil
}

func newBackup(kind string) Backup {
	now := time.Now()
	return Backup{Version: 1, ID: now.Format("20060102-150405.000000000"), Kind: kind, Created: now.Format(time.RFC3339), State: "prepared"}
}
