package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"net-router/internal/network"
	"net-router/internal/storage"
)

func TestProgramRulePathWithCommaUsesProcessName(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "A,B")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "app.exe")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	guards, err := programRuleGuards(ProgramRule{Process: "app.exe", Path: path}, "DIRECT")
	if err != nil {
		t.Fatal(err)
	}
	if len(guards) != 1 || strings.Contains(guards[0], "PROCESS-PATH") || guards[0] != "PROCESS-NAME,app.exe,DIRECT" {
		t.Fatalf("comma path broke the rule: %v", guards)
	}
}

func TestRollbackPrunesFailedTransactionBackups(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < applyBackupRetention+3; i++ {
		tx, err := beginApplyTransaction(root, []string{proxyRoutesFileName})
		if err != nil {
			t.Fatal(err)
		}
		_ = tx.Rollback(os.ErrPermission)
	}
	entries, _ := os.ReadDir(filepath.Join(root, applyBackupDirName))
	if len(entries) > applyBackupRetention {
		t.Fatalf("failed transactions piled up %d backups", len(entries))
	}
}

func TestPeekProxyRouteStateDoesNotQuarantine(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, proxyRoutesFileName)
	if err := storage.WritePrivateFileAtomic(path, []byte(`{"Version":2,"Routes":[{"Prefix":"203.0.113.9/32"}]}`)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := peekForwardingGuardState(path); err == nil {
		t.Fatal("unrelated parse check passed")
	}
	_ = peekProxyRouteState(path)
	if _, err := os.Stat(path); err != nil {
		t.Fatal("read-only peek quarantined the route list; routes would be forgotten")
	}
	loadProxyRouteState(path)
	if matches, _ := filepath.Glob(path + ".corrupt-*"); len(matches) == 0 {
		t.Fatal("reconcile path no longer quarantines a newer route list")
	}
}

func TestIPv6RestoreSkipsRemovedAdapter(t *testing.T) {
	root := t.TempDir()
	fake := ipv6GuardFixture()
	if err := reconcileIPv6EgressGuard(root, true, []string{"wired", "wifi"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	// The wireless adapter disappears before protection is turned off.
	ops := fake.ops()
	ops.HasAdapter = func(id string) bool { return id != "wifi" }
	ops.Add = func(route network.Route) error {
		if route.InterfaceID == "wifi" {
			return os.ErrNotExist
		}
		return fake.add(route)
	}
	if err := reconcileIPv6EgressGuard(root, false, nil, ops); err != nil {
		t.Fatalf("removed adapter blocked disabling the guard: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, ipv6EgressGuardFileName)); !os.IsNotExist(err) {
		t.Fatal("guard record not cleared")
	}
}

func TestPreviewDoesNotPersistScheme(t *testing.T) {
	app := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	app.snapshot = fixture()
	app.wired, app.wifi = "Ethernet", "WLAN"
	app.subscriptions = []SubscriptionSource{{Name: "本地", URL: "https://sub.example/config", Enabled: true, Priority: 1}}
	if _, err := app.currentSchemeFromForm(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(app.schemeStore.Path()); !os.IsNotExist(err) {
		t.Fatal("building the preview saved the scheme")
	}
	if app.scheme != nil {
		t.Fatal("building the preview replaced the active scheme")
	}
}
