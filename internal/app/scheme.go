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

type SubscriptionSource struct {
	ID            string
	Name          string
	URL           string
	ProfileSource string
	Enabled       bool
	Priority      int
}

type DesktopScheme struct {
	Version         int
	ID              string
	Name            string
	Mode            string
	Enabled         bool
	WiredID         string
	WiredName       string
	WifiID          string
	WifiName        string
	ProfileMode     string
	SubscriptionURL string
	ProfileSource   string
	Subscriptions   []SubscriptionSource
	CompanyDNS      string
	// CompanyDNSManual keeps a user-typed fallback DNS. When false the
	// fallback follows the DNS of the line currently carrying traffic, so
	// leaving the office does not require editing an address.
	CompanyDNSManual  bool
	ProfileExclusions string
	FailoverToWired   bool
	StartOnLogin      bool
	// DefaultEgress is the user-ordered default egress priority. Adapter IDs
	// are authoritative; Name only keeps an offline adapter recognizable.
	// An empty list keeps the legacy wired/Wi-Fi priority plan in charge.
	DefaultEgress   []EgressPreference
	LastProfileSync string
	UpdatedAt       string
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
	if (scheme.Version < 1 || scheme.Version > 4) || scheme.WiredID == "" || scheme.WiredID == scheme.WifiID {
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
	if scheme.Version < 4 && len(scheme.Subscriptions) == 0 {
		scheme.Subscriptions = legacySubscriptionSources(scheme)
	}
	if scheme.Mode == "split" && scheme.WifiID == "" {
		return nil, errors.New("智能分流方案缺少 Wi-Fi 网卡")
	}
	scheme.DefaultEgress = normalizeEgressPreferences(scheme.DefaultEgress)
	return &scheme, nil
}

func (s SchemeStore) Save(scheme DesktopScheme) error {
	scheme.Version = 4
	if scheme.ID == "" {
		scheme.ID = "default"
	}
	if scheme.Name == "" {
		scheme.Name = "智能分流"
	}
	if scheme.Mode == "" {
		scheme.Mode = "split"
	}
	scheme.Subscriptions = normalizeSubscriptionSources(scheme.Subscriptions)
	scheme.DefaultEgress = normalizeEgressPreferences(scheme.DefaultEgress)
	if len(scheme.Subscriptions) == 0 {
		scheme.Subscriptions = legacySubscriptionSources(scheme)
	}
	primary := primarySubscriptionSource(scheme.Subscriptions)
	if len(scheme.Subscriptions) > 0 {
		scheme.SubscriptionURL, scheme.ProfileSource = "", ""
	}
	if primary != nil {
		scheme.SubscriptionURL = primary.URL
		scheme.ProfileSource = primary.ProfileSource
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
