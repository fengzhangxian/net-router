package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"net-router/internal/network"
	"net-router/internal/storage"
	"os"
	"path/filepath"
	"sort"
	"time"
)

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
	if b.ID == "" || filepath.Base(b.ID) != b.ID {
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
	files, err := os.ReadDir(s.Root)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := []Backup{}
	for _, file := range files {
		if filepath.Ext(file.Name()) != ".json" {
			continue
		}
		if file.Name() == schemeFileName || file.Name() == routeRulesFileName || file.Name() == proxyRoutesFileName ||
			file.Name() == routingPolicyFileName || file.Name() == appSettingsFileName || file.Name() == flClashAppliedRuntimeFileName ||
			file.Name() == forwardingGuardFileName || file.Name() == ipv6EgressGuardFileName || file.Name() == applyJournalFileName ||
			file.Name() == defaultEgressDraftName || file.Name() == boardViewFileName {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(s.Root, file.Name()))
		if err != nil {
			return nil, err
		}
		var b Backup
		if err = json.Unmarshal(raw, &b); err != nil {
			return nil, fmt.Errorf("备份 %s 损坏：%w", file.Name(), err)
		}
		if b.Version != 1 || b.ID+".json" != file.Name() {
			return nil, fmt.Errorf("备份 %s 版本或标识不匹配", file.Name())
		}
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out, nil
}

func newBackup(kind string) Backup {
	now := time.Now()
	return Backup{Version: 1, ID: now.Format("20060102-150405.000000000"), Kind: kind, Created: now.Format(time.RFC3339), State: "prepared"}
}
