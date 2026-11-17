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
	"time"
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
	if err := os.MkdirAll(s.Root, 0700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	name := filepath.Join(s.Root, b.ID+".json")
	f, err := os.CreateTemp(s.Root, ".backup-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(raw)
	}
	if err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return storage.ReplaceFile(tmp, name)
}

func (s Store) List() ([]Backup, error) {
	backups, _, err := s.Inventory()
	return backups, err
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
	out := []Backup{}
	skipped := 0
	for _, file := range files {
		name := file.Name()
		// State files share the directory but are not backups; only the
		// timestamped names written by Save belong here.
		if !backupFileNamePattern.MatchString(name) {
			continue
		}
		raw, readErr := os.ReadFile(filepath.Join(s.Root, name))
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
			skipped++
			continue
		}
		if b.Version != 1 || b.ID+".json" != name {
			logging.AppendRuntimeLog(s.Root, "跳过标识不匹配的备份："+name)
			skipped++
			continue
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
