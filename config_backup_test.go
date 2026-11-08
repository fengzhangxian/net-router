package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfigurationBundleRoundTrip(t *testing.T) {
	source := t.TempDir()
	if err := (AppSettingsStore{Root: source}).Save(AppSettings{
		WiredDisplayName: "主线路", WifiDisplayName: "无线线路",
		DefaultProxyGroup: "默认代理组", AutoFallback: true,
		SubscriptionIntervalMinutes: 30,
	}); err != nil {
		t.Fatal(err)
	}
	if err := (SchemeStore{Root: source}).Save(DesktopScheme{
		ID: "default", Name: "智能分流", Mode: "split", Enabled: true,
		WiredID: "wired-id", WiredName: "以太网",
		WifiID: "wifi-id", WifiName: "WLAN",
		FailoverToWired: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := (RouteRuleStore{Root: source}).Save([]RouteRule{{
		ID: "rule-1", Match: "47.0.0.0/9", TargetID: "wired-id", TargetName: "以太网", Enabled: true,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := (RoutingPolicyStore{Root: source}).Save(NetworkPolicy{
		DirectDomains: []string{"example.test"},
		Programs: []ProgramRule{{
			ID: "program-1", Process: "example.exe", Mode: "direct", Enabled: true,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := saveProxyRouteState(filepath.Join(source, proxyRoutesFileName), []ManagedNetworkRoute{{
		Scope: "rule:rule-1", Prefix: "47.0.0.0/9", NextHop: "192.168.30.1",
		InterfaceID: "wired-id", InterfaceIndex: 2,
	}}); err != nil {
		t.Fatal(err)
	}

	archive := filepath.Join(t.TempDir(), "config.zip")
	if err := writeConfigurationBundle(source, archive); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(archive); err != nil || info.Size() == 0 {
		t.Fatalf("backup archive was not created: info=%v err=%v", info, err)
	}

	target := t.TempDir()
	if _, err := restoreConfigurationBundle(target, archive); err != nil {
		t.Fatal(err)
	}
	policy, err := (RoutingPolicyStore{Root: target}).Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(policy.DirectDomains) != 1 || policy.DirectDomains[0] != "example.test" ||
		len(policy.Programs) != 1 || policy.Programs[0].Process != "example.exe" {
		t.Fatalf("restored policy = %+v", policy)
	}
	rules, err := (RouteRuleStore{Root: target}).Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 1 || rules[0].Match != "47.0.0.0/9" {
		t.Fatalf("restored rules = %+v", rules)
	}
}

func TestConfigurationBundleRejectsTamperedFile(t *testing.T) {
	root := t.TempDir()
	if err := (RoutingPolicyStore{Root: root}).Save(NetworkPolicy{
		DirectDomains: []string{"example.test"},
	}); err != nil {
		t.Fatal(err)
	}
	raw, err := createConfigurationBundle(root)
	if err != nil {
		t.Fatal(err)
	}
	for index := len(raw) - 20; index < len(raw); index++ {
		raw[index] ^= 0xff
	}
	archive := filepath.Join(t.TempDir(), "tampered.zip")
	if err = os.WriteFile(archive, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = restoreConfigurationBundle(t.TempDir(), archive); err == nil {
		t.Fatal("tampered backup was accepted")
	}
}

func TestRollbackConfigurationFilesRestoresAndRemoves(t *testing.T) {
	root := t.TempDir()
	existingName := configurationBundleFiles[0]
	createdName := configurationBundleFiles[1]
	if err := os.WriteFile(filepath.Join(root, existingName), []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, createdName), []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	originals := map[string]configurationFileSnapshot{
		existingName: {Exists: true, Body: []byte("old")},
		createdName:  {},
	}
	if err := rollbackConfigurationFiles(root, []string{existingName, createdName}, originals); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(root, existingName))
	if err != nil || string(body) != "old" {
		t.Fatalf("restored file=%q err=%v", body, err)
	}
	if _, err := os.Stat(filepath.Join(root, createdName)); !os.IsNotExist(err) {
		t.Fatalf("new file was not removed: %v", err)
	}
}
