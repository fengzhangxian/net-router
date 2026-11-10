package app

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"net-router/internal/storage"
)

func TestTransactionBackupSurvivesAtomicReplace(t *testing.T) {
	root := t.TempDir()
	name := subscriptionCacheFileName
	if err := storage.WritePrivateFileAtomic(filepath.Join(root, name), []byte("old")); err != nil {
		t.Fatal(err)
	}
	tx, err := beginApplyTransaction(root, []string{name})
	if err != nil {
		t.Fatal(err)
	}
	if err = storage.WritePrivateFileAtomic(filepath.Join(root, name), []byte("new")); err != nil {
		t.Fatal(err)
	}
	if err = tx.Rollback(fmt.Errorf("boom")); err == nil {
		t.Fatal("rollback must report the cause")
	}
	raw, _ := os.ReadFile(filepath.Join(root, name))
	if string(raw) != "old" {
		t.Fatalf("hard-link backup lost the original content: %q", raw)
	}
}

func TestLegacySingleURLCacheIdentityStillMatches(t *testing.T) {
	root := t.TempDir()
	url := "https://sub.example/config"
	sum := sha256.Sum256([]byte(url))
	if err := os.WriteFile(filepath.Join(root, subscriptionSourceFileName), []byte(fmt.Sprintf("%x", sum)), 0o600); err != nil {
		t.Fatal(err)
	}
	scheme := DesktopScheme{SubscriptionURL: url}
	if !subscriptionCacheMatchesIdentity(root, subscriptionIdentityForScheme(scheme)) {
		t.Fatal("0.3 cache identity rejected after upgrade")
	}
	other := DesktopScheme{SubscriptionURL: "https://other.example/config"}
	if subscriptionCacheMatchesIdentity(root, subscriptionIdentityForScheme(other)) {
		t.Fatal("legacy identity matched a different subscription")
	}
}

func TestLocalSourceEditsBypassMergedCache(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "local.yaml")
	writeProfileFixture(t, source, "proxies:\n  - {name: first, type: direct}\n")
	scheme := DesktopScheme{Subscriptions: []SubscriptionSource{{Name: "本地", ProfileSource: source, Enabled: true, Priority: 1}}}
	if _, err := prepareSubscriptions(root, scheme, true); err != nil {
		t.Fatal(err)
	}
	writeProfileFixture(t, source, "proxies:\n  - {name: second, type: direct}\n")
	result, err := prepareSubscriptions(root, scheme, false)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(result.Path)
	if !strings.Contains(string(raw), "name: second") {
		t.Fatalf("local edit hidden by merged cache:\n%s", raw)
	}
}

func TestSyncMetadataKeepsConcurrentSubscriptionEdits(t *testing.T) {
	store := SchemeStore{Root: t.TempDir()}
	edited := DesktopScheme{ID: "default", Mode: "split", WiredID: "wired", WifiID: "wifi",
		Subscriptions: []SubscriptionSource{{Name: "新增", URL: "https://new.example/sub", Enabled: true, Priority: 1}}}
	if err := store.Save(edited); err != nil {
		t.Fatal(err)
	}
	stale := edited
	stale.Subscriptions = []SubscriptionSource{{Name: "旧", URL: "https://old.example/sub", Enabled: true, Priority: 1}}
	if err := saveSchemeSyncMetadata(store, stale, "split", "2026-11-10T12:00:00+08:00"); err != nil {
		t.Fatal(err)
	}
	saved, err := store.Load()
	if err != nil || saved == nil || len(saved.Subscriptions) != 1 || saved.Subscriptions[0].URL != "https://new.example/sub" {
		t.Fatalf("sync overwrote subscription edits: %+v err=%v", saved, err)
	}
}

func TestRollbackSkipsFlClashReloadWhenUntouched(t *testing.T) {
	ctx := applyRollbackContext{root: t.TempDir(), previousRuntime: "flclash-split-runtime.yaml"}
	// No runtime file exists; a reload attempt would fail reading it.
	if err := ctx.restoreFlClashRuntime(); err != nil {
		t.Fatalf("rollback reloaded FlClash before it was touched: %v", err)
	}
	ctx.flClashTouched = true
	if err := ctx.restoreFlClashRuntime(); err == nil {
		t.Fatal("touched runtime was not restored")
	}
}
