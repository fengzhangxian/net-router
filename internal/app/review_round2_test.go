package app

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"net-router/internal/storage"
)

func TestInspectSubscriptionsKeepsRollbackSlotAndPin(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source.yaml")
	writeProfileFixture(t, source, "proxies:\n  - {name: a, type: direct}\n")
	scheme := DesktopScheme{Subscriptions: []SubscriptionSource{{Name: "本地", ProfileSource: source, Enabled: true, Priority: 1}}}
	if _, err := prepareSubscriptions(root, scheme, true); err != nil {
		t.Fatal(err)
	}
	writeProfileFixture(t, source, "proxies:\n  - {name: b, type: direct}\n")
	if _, err := prepareSubscriptions(root, scheme, true); err != nil {
		t.Fatal(err)
	}
	if _, err := rollbackMergedSubscription(root, subscriptionIdentityForScheme(scheme)); err != nil {
		t.Fatal(err)
	}
	cacheBefore, _ := os.ReadFile(filepath.Join(root, subscriptionCacheFileName))
	previousBefore, _ := os.ReadFile(filepath.Join(root, subscriptionPreviousFileName))
	writeProfileFixture(t, source, "proxies:\n  - {name: c, type: direct}\n")
	for i := 0; i < 2; i++ {
		result, err := inspectSubscriptions(root, scheme)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := os.ReadFile(result.Path)
		if !strings.Contains(string(raw), "name: c") {
			t.Fatalf("inspect did not read latest source:\n%s", raw)
		}
	}
	cacheAfter, _ := os.ReadFile(filepath.Join(root, subscriptionCacheFileName))
	previousAfter, _ := os.ReadFile(filepath.Join(root, subscriptionPreviousFileName))
	if string(cacheBefore) != string(cacheAfter) || string(previousBefore) != string(previousAfter) {
		t.Fatal("subscription check changed the applied cache or rollback slot")
	}
	if !subscriptionPinnedForScheme(root, scheme) {
		t.Fatal("subscription check cleared the rollback pin")
	}
}

func TestReadOnlyGuardStateReadsDoNotQuarantine(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, ipv6EgressGuardFileName)
	future, _ := json.Marshal(map[string]any{"Version": ipv6EgressGuardStateVersion + 1, "AdapterIDs": []string{"wifi"}})
	if err := os.WriteFile(path, future, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := peekIPv6EgressGuardState(path); !errors.Is(err, errStateUnsupportedVersion) {
		t.Fatalf("peek err=%v", err)
	}
	if _, _, err := loadIPv6EgressGuardState(path); err == nil {
		t.Fatal("newer guard state accepted")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("newer-version guard state was renamed; its routes could never be restored")
	}
	corrupt := filepath.Join(root, forwardingGuardFileName)
	if err := os.WriteFile(corrupt, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := peekForwardingGuardState(corrupt); !errors.Is(err, errStateUnreadable) {
		t.Fatalf("peek err=%v", err)
	}
	if _, err := os.Stat(corrupt); err != nil {
		t.Fatal("read-only peek quarantined the forwarding guard state")
	}
}

func TestRecoverInterruptedApplyKeepsNetworkRecords(t *testing.T) {
	root := t.TempDir()
	before := ManagedNetworkRoute{Scope: "proxy", Prefix: "198.51.100.1/32", NextHop: "192.168.43.1", InterfaceID: "wifi"}
	if err := saveProxyRouteState(filepath.Join(root, proxyRoutesFileName), []ManagedNetworkRoute{before}); err != nil {
		t.Fatal(err)
	}
	runtimePath := filepath.Join(root, "flclash-split-runtime.yaml")
	if err := storage.WritePrivateFileAtomic(runtimePath, []byte("before")); err != nil {
		t.Fatal(err)
	}
	files := []string{proxyRoutesFileName, ipv6EgressGuardFileName, "flclash-split-runtime.yaml"}
	if _, err := beginApplyTransaction(root, files); err != nil {
		t.Fatal(err)
	}
	// Crash mid-sync: a route was added to Windows, the IPv6 guard saved the
	// original routes it removed, and a runtime file was half rewritten.
	added := ManagedNetworkRoute{Scope: "proxy", Prefix: "203.0.113.9/32", NextHop: "192.168.43.1", InterfaceID: "wifi"}
	if err := saveProxyRouteState(filepath.Join(root, proxyRoutesFileName), []ManagedNetworkRoute{added}); err != nil {
		t.Fatal(err)
	}
	guard := []byte(`{"Version":1,"AdapterIDs":["wifi"],"Routes":[{"InterfaceID":"wifi","Prefix":"::/0","NextHop":"fe80::1"}]}`)
	if err := storage.WritePrivateFileAtomic(filepath.Join(root, ipv6EgressGuardFileName), guard); err != nil {
		t.Fatal(err)
	}
	if err := storage.WritePrivateFileAtomic(runtimePath, []byte("half")); err != nil {
		t.Fatal(err)
	}
	recovered, err := recoverInterruptedApply(root)
	if err != nil || !recovered {
		t.Fatalf("recovered=%t err=%v", recovered, err)
	}
	routes := loadProxyRouteState(filepath.Join(root, proxyRoutesFileName)).Routes
	keys := map[string]bool{}
	for _, route := range routes {
		keys[route.Prefix] = true
	}
	if !keys[before.Prefix] || !keys[added.Prefix] {
		t.Fatalf("recovery lost track of a route; untracked routes would never be removed: %+v", routes)
	}
	raw, _ := os.ReadFile(filepath.Join(root, ipv6EgressGuardFileName))
	if string(raw) != string(guard) {
		t.Fatal("recovery dropped the IPv6 guard record holding the removed default routes")
	}
	runtime, _ := os.ReadFile(runtimePath)
	if string(runtime) != "before" {
		t.Fatalf("half-written runtime not restored: %q", runtime)
	}
	if again, _ := recoverInterruptedApply(root); again {
		t.Fatal("finished journal recovered twice")
	}
}

func TestRecoverInterruptedApplyRestoresGuardRecordRemovedMidSync(t *testing.T) {
	root := t.TempDir()
	record := []byte(`{"Version":1,"AdapterID":"wired","Original":true}`)
	path := filepath.Join(root, forwardingGuardFileName)
	if err := storage.WritePrivateFileAtomic(path, record); err != nil {
		t.Fatal(err)
	}
	if _, err := beginApplyTransaction(root, []string{forwardingGuardFileName}); err != nil {
		t.Fatal(err)
	}
	// The sync deleted the record before restoring forwarding, then crashed.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := recoverInterruptedApply(root); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if string(raw) != string(record) {
		t.Fatal("forwarding original value lost after crash")
	}
}
func TestAddedSubscriptionKeepsExistingPrimary(t *testing.T) {
	sources := normalizeSubscriptionSources([]SubscriptionSource{
		{Name: "zzz 主订阅", URL: "https://b.example/sub", Enabled: true, Priority: 2},
	})
	next := append(sources, SubscriptionSource{Name: "aaa 新订阅", URL: "https://c.example/sub", Enabled: true, Priority: 3})
	normalized := normalizeSubscriptionSources(next)
	if normalized[0].URL != "https://b.example/sub" {
		t.Fatalf("new source displaced the primary: %+v", normalized)
	}
}
