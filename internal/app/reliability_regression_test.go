package app

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSerialRunnerSurvivesPanic(t *testing.T) {
	runner := newSerialRunner()
	if err := runner.Do("panic", func() error { panic("boom") }); err == nil {
		t.Fatal("panic must be reported as an error")
	}
	// The consumer goroutine has to keep serving after a panic; otherwise every
	// later apply, sync and inspection blocks forever.
	done := make(chan error, 1)
	go func() { done <- runner.Do("ok", func() error { return nil }) }()
	if err := <-done; err != nil {
		t.Fatalf("runner stopped after panic: %v", err)
	}
}

func TestAppSettingsUpdatePreservesUnrelatedFields(t *testing.T) {
	store := AppSettingsStore{Root: t.TempDir()}
	seeded, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	seeded.DefaultProxyGroup = "Saved Group"
	seeded.ConfigurationHistoryLimit = 123
	if err = store.Save(seeded); err != nil {
		t.Fatal(err)
	}
	// A partial save (window bounds) must merge into the on-disk settings
	// instead of writing a stale snapshot over unrelated fields.
	if _, err = store.Update(func(settings *AppSettings) error {
		settings.WindowX, settings.WindowY = 42, 24
		settings.WindowWidth, settings.WindowHeight = 1280, 720
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	saved, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if saved.DefaultProxyGroup != "Saved Group" || saved.ConfigurationHistoryLimit != 123 {
		t.Fatalf("unrelated settings lost: %+v", saved)
	}
	if saved.WindowX != 42 || saved.WindowWidth != 1280 {
		t.Fatalf("window fields not applied: %+v", saved)
	}
}

func TestCorruptRouteRulesQuarantinedAndRebuilt(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, routeRulesFileName), []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	store := RouteRuleStore{Root: root}
	// A plain read must report the damage without rewriting the file: backup
	// validation inspects files through Load.
	if _, err := store.Load(); !errors.Is(err, errRouteRulesCorrupt) {
		t.Fatalf("read-only load must report the damage: %v", err)
	}
	if hasQuarantinedFile(t, root) {
		t.Fatal("a read must not quarantine the rules file")
	}
	if _, err := store.LoadOrRepair(); err != nil {
		t.Fatalf("corrupt rules must not block loading: %v", err)
	}
	// The rebuilt file must load cleanly on the next attempt.
	if _, err := store.Load(); err != nil {
		t.Fatalf("rebuilt rules must load: %v", err)
	}
	if !hasQuarantinedFile(t, root) {
		t.Fatal("damaged file should be kept as .corrupt-*")
	}
}

func TestCorruptAppliedRuntimesQuarantined(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, flClashAppliedRuntimeFileName)
	if err := os.WriteFile(path, []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	state, err := loadFlClashAppliedRuntimes(path)
	if err != nil {
		t.Fatalf("corrupt state must not block sync: %v", err)
	}
	if len(state.Runtimes) != 0 {
		t.Fatalf("expected empty state, got %+v", state.Runtimes)
	}
	if !hasQuarantinedFile(t, dir) {
		t.Fatal("damaged file should be kept as .corrupt-*")
	}
}

func TestNormalizeProfileYAMLDecodesANSICodePage(t *testing.T) {
	raw := []byte("proxies:\n  - {name: ")
	raw = append(raw, 0xBD, 0xDA, 0xB5, 0xE3) // "节点" in GBK
	raw = append(raw, []byte("}\n")...)
	expected, ok := decodeCodePage(raw, codePageANSI)
	if !ok || !strings.Contains(expected, "节点") {
		t.Skip("当前系统 ANSI 代码页不是 GBK")
	}
	got := normalizeProfileYAML(raw)
	if !parsableProfileYAML(got) {
		t.Fatalf("ANSI profile rejected: %q", got)
	}
	if !strings.Contains(string(got), "节点") {
		t.Fatalf("decoded profile lost content: %q", got)
	}
}

func TestCorruptAppSettingsRepairedOnSave(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, appSettingsFileName), []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	store := AppSettingsStore{Root: root}
	// Reading must not rename the damaged file: it still holds the user's
	// preferences, which a manual recovery may need.
	if _, err := store.Load(); !errors.Is(err, errAppSettingsCorrupt) {
		t.Fatalf("unexpected load error: %v", err)
	}
	if hasQuarantinedFile(t, root) {
		t.Fatal("a read must not quarantine the settings file")
	}
	// Saving has to rebuild instead of failing forever.
	settings, err := store.Update(func(current *AppSettings) error {
		current.WindowX, current.WindowY = 7, 9
		current.WindowWidth, current.WindowHeight = 1280, 720
		return nil
	})
	if err != nil {
		t.Fatalf("a damaged settings file must not block saving: %v", err)
	}
	if settings.WindowX != 7 || settings.WindowWidth != 1280 {
		t.Fatalf("update not applied: %+v", settings)
	}
	saved, err := store.Load()
	if err != nil || saved.WindowX != 7 {
		t.Fatalf("rebuilt settings unreadable: %+v %v", saved, err)
	}
	if !hasQuarantinedFile(t, root) {
		t.Fatal("damaged file should be kept as .corrupt-*")
	}
}

func TestFlClashLaunchRecordRoundTrip(t *testing.T) {
	root := t.TempDir()
	saveFlClashLaunchRecord(root, `C:\Apps\FlClash.exe`, 4242)
	record, ok := loadFlClashLaunchRecord(root)
	if !ok || record.PID != 4242 || record.Path == "" {
		t.Fatalf("record not stored: %+v %t", record, ok)
	}
	// A pid that is not running (or was reused by another process) must never be
	// treated as an instance this program may restart.
	if _, owned := ownedFlClashPID(root, []uint32{4242}); owned {
		t.Fatal("a non-running pid must not be treated as owned")
	}
	if got := joinProcessIDs([]uint32{7, 9}); got != "7、9" {
		t.Fatalf("pid list = %q", got)
	}
	if err := os.WriteFile(filepath.Join(root, flClashLaunchRecordName), []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := loadFlClashLaunchRecord(root); ok {
		t.Fatal("a damaged launch record must be ignored")
	}
}

func TestStoreListSkipsCorruptBackups(t *testing.T) {
	root := t.TempDir()
	store := Store{Root: root}
	if err := store.Save(Backup{Version: 1, ID: "20260101-000000.000000000", Kind: "metric"}); err != nil {
		t.Fatal(err)
	}
	// A damaged backup keeps its timestamp name, so it is still recognised as a
	// backup entry and reported as skipped.
	if err := os.WriteFile(filepath.Join(root, "20260101-000000.000000001.json"), []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	// State files share the directory; they are not backups and must never be
	// counted as damaged, or cleanup would stop restoring adapter metrics.
	if err := os.WriteFile(filepath.Join(root, managedDNSPublicationFileName), []byte(`{"version":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ruleDraftFileName), []byte(`{"version":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	backups, skipped, err := store.Inventory()
	if err != nil {
		t.Fatalf("one damaged backup must not hide the others: %v", err)
	}
	if len(backups) != 1 || backups[0].ID != "20260101-000000.000000000" {
		t.Fatalf("unexpected backups: %+v", backups)
	}
	if skipped != 1 {
		t.Fatalf("state files counted as damaged backups: skipped=%d", skipped)
	}
	list, err := store.List()
	if err != nil || len(list) != 1 {
		t.Fatalf("list diverged from inventory: %+v %v", list, err)
	}
}

func hasQuarantinedFile(t *testing.T, dir string) bool {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".corrupt-") {
			return true
		}
	}
	return false
}
