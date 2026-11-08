package app

import (
	"encoding/json"
	"errors"
	"net-router/internal/storage"
	"os"
	"path/filepath"
	"time"
)

const schemeFileName = "desktop-plan.json"

type DesktopScheme struct {
	Version           int
	ID                string
	Name              string
	Mode              string
	Enabled           bool
	WiredID           string
	WiredName         string
	WifiID            string
	WifiName          string
	ProfileMode       string
	SubscriptionURL   string
	ProfileSource     string
	CompanyDNS        string
	ProfileExclusions string
	FailoverToWired   bool
	StartOnLogin      bool
	LastProfileSync   string
	UpdatedAt         string
}

type SchemeStore struct {
	Root string
}

func (s SchemeStore) Path() string {
	return filepath.Join(s.Root, schemeFileName)
}

func (s SchemeStore) Load() (*DesktopScheme, error) {
	raw, err := os.ReadFile(s.Path())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var scheme DesktopScheme
	if err = json.Unmarshal(raw, &scheme); err != nil {
		return nil, errors.New("已保存的双网卡方案损坏")
	}
	if (scheme.Version < 1 || scheme.Version > 3) || scheme.WiredID == "" || scheme.WiredID == scheme.WifiID {
		return nil, errors.New("已保存的双网卡方案校验失败")
	}
	if scheme.Mode == "" {
		scheme.Mode = "split"
	}
	if scheme.Name == "" {
		scheme.Name = "智能分流"
	}
	if scheme.ProfileMode == "" {
		if scheme.SubscriptionURL != "" {
			scheme.ProfileMode = "subscription"
		} else {
			scheme.ProfileMode = "local"
		}
	}
	if scheme.Version == 1 {
		scheme.StartOnLogin = scheme.Enabled
	}
	if scheme.Version < 3 {
		scheme.FailoverToWired = true
	}
	if scheme.Mode == "split" && scheme.WifiID == "" {
		return nil, errors.New("智能分流方案缺少 Wi-Fi 网卡")
	}
	return &scheme, nil
}

func (s SchemeStore) Save(scheme DesktopScheme) error {
	scheme.Version = 3
	if scheme.ID == "" {
		scheme.ID = "default"
	}
	if scheme.Name == "" {
		scheme.Name = "智能分流"
	}
	if scheme.Mode == "" {
		scheme.Mode = "split"
	}
	scheme.UpdatedAt = time.Now().Format(time.RFC3339)
	raw, err := json.MarshalIndent(scheme, "", "  ")
	if err != nil {
		return err
	}
	if err = os.MkdirAll(s.Root, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(s.Root, ".desktop-plan-*")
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
	return storage.ReplaceFile(tmp, s.Path())
}
