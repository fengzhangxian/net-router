package app

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"net-router/internal/storage"
)

func testHistory(t *testing.T, retention int) *ConfigurationHistory {
	t.Helper()
	runner := newSerialRunner()
	t.Cleanup(func() { close(runner.commands) })
	h, err := NewConfigurationHistory(t.TempDir(), runner, retention)
	if err != nil {
		t.Fatal(err)
	}
	return h
}
func saveHistorySettings(t *testing.T, h *ConfigurationHistory, name string) []byte {
	t.Helper()
	if err := (AppSettingsStore{Root: h.root}).Save(AppSettings{WiredDisplayName: name}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(h.root, appSettingsFileName))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestConfigurationHistorySavePreviewRestore(t *testing.T) {
	h := testHistory(t, 2)
	original := saveHistorySettings(t, h, "secret-not-for-preview")
	runtimePath := filepath.Join(h.root, proxyRoutesFileName)
	if err := os.WriteFile(runtimePath, []byte(`{"version":1,"routes":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	id, err := h.SaveBeforeApply()
	if err != nil {
		t.Fatal(err)
	}
	files, err := h.read(id)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := files[proxyRoutesFileName]; ok {
		t.Fatal("history contains runtime routes")
	}
	saveHistorySettings(t, h, "changed")
	// A new runtime state must survive restoration unchanged.
	runtime := []byte(`{"version":1,"routes":[],"marker":"current"}`)
	if err := os.WriteFile(runtimePath, runtime, 0600); err != nil {
		t.Fatal(err)
	}
	preview, err := h.Preview(id)
	if err != nil {
		t.Fatal(err)
	}
	if preview.Changes[0].Action != "替换" || preview.Notice != ConfigurationHistoryNotice {
		t.Fatalf("bad preview: %+v", preview)
	}
	for _, change := range preview.Changes {
		if strings.Contains(change.Section+change.Action, "secret") {
			t.Fatal("sensitive preview")
		}
	}
	before, _ := os.ReadFile(filepath.Join(h.root, appSettingsFileName))
	if bytes.Equal(before, original) {
		t.Fatal("preview changed configuration")
	}
	safety, err := h.Restore(preview)
	if err != nil || safety == "" {
		t.Fatalf("restore safety=%q err=%v", safety, err)
	}
	got, _ := os.ReadFile(filepath.Join(h.root, appSettingsFileName))
	if !bytes.Equal(got, original) {
		t.Fatal("configuration not restored")
	}
	got, _ = os.ReadFile(runtimePath)
	if !bytes.Equal(got, runtime) {
		t.Fatal("runtime was restored")
	}
	list := h.CachedList()
	if len(list) != 1 {
		t.Fatalf("list=%v", list)
	}
	list[0].ID = "mutated"
	if h.CachedList()[0].ID != id {
		t.Fatal("cache aliased")
	}
}

func TestConfigurationHistoryPreservesFilesAbsentFromSnapshot(t *testing.T) {
	h := testHistory(t, 2)
	saveHistorySettings(t, h, "original")
	id, err := h.SaveBeforeApply()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(h.root, schemeFileName)
	current := []byte(`{"id":"current"}`)
	if err := os.WriteFile(path, current, 0600); err != nil {
		t.Fatal(err)
	}
	preview, err := h.Preview(id)
	if err != nil {
		t.Fatal(err)
	}
	if preview.Changes[1].Action != "保留当前值" {
		t.Fatal("missing-file semantics not disclosed")
	}
	if _, err := h.Restore(preview); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, current) {
		t.Fatalf("current scheme changed: %s %v", got, err)
	}
}

func TestConfigurationHistoryRetentionAndEmpty(t *testing.T) {
	h := testHistory(t, 2)
	if id, err := h.SaveBeforeApply(); err != nil || id != "" {
		t.Fatalf("empty: %s %v", id, err)
	}
	for i := 0; i < 5; i++ {
		saveHistorySettings(t, h, "setting")
		if _, err := h.SaveBeforeApply(); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := h.entries()
	if err != nil || len(entries) != 2 || len(h.CachedList()) != 2 {
		t.Fatalf("retention: %d %v", len(entries), err)
	}
	// Rendering is independent from disk after a refresh.
	if err := os.RemoveAll(h.directory()); err != nil {
		t.Fatal(err)
	}
	if len(h.CachedList()) != 2 {
		t.Fatal("cache unexpectedly read disk")
	}
}

func TestConfigurationHistoryRejectsStaleAndCorrupt(t *testing.T) {
	h := testHistory(t, 3)
	saveHistorySettings(t, h, "first")
	id, err := h.SaveBeforeApply()
	if err != nil {
		t.Fatal(err)
	}
	preview, err := h.Preview(id)
	if err != nil {
		t.Fatal(err)
	}
	current := saveHistorySettings(t, h, "second")
	if _, err = h.Restore(preview); !errors.Is(err, ErrConfigurationHistoryStale) {
		t.Fatalf("stale: %v", err)
	}
	preview, err = h.Preview(id)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(h.directory(), id), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = h.Restore(preview); err == nil {
		t.Fatal("corrupt restore accepted")
	}
	got, _ := os.ReadFile(filepath.Join(h.root, appSettingsFileName))
	if !bytes.Equal(got, current) {
		t.Fatal("failed restore changed configuration")
	}
	if _, err = h.Preview("../bad.zip"); err == nil {
		t.Fatal("traversal accepted")
	}
	h.restoring.Store(true)
	if _, err = h.Restore(preview); !errors.Is(err, ErrConfigurationHistoryBusy) {
		t.Fatalf("busy: %v", err)
	}
}

type gatedHistoryRunner struct {
	runner  *serialRunner
	entered chan struct{}
	release chan struct{}
}

func (r *gatedHistoryRunner) Do(name string, fn func() error) error {
	if name == "恢复历史配置" {
		close(r.entered)
		<-r.release
	}
	return r.runner.Do(name, fn)
}

func TestConfigurationHistoryRejectsConcurrentRestore(t *testing.T) {
	h := testHistory(t, 2)
	saveHistorySettings(t, h, "saved")
	id, err := h.SaveBeforeApply()
	if err != nil {
		t.Fatal(err)
	}
	saveHistorySettings(t, h, "current")
	preview, err := h.Preview(id)
	if err != nil {
		t.Fatal(err)
	}
	gate := &gatedHistoryRunner{runner: h.runner.(*serialRunner), entered: make(chan struct{}), release: make(chan struct{})}
	h.runner = gate
	done := make(chan error, 1)
	go func() { _, err := h.Restore(preview); done <- err }()
	<-gate.entered
	_, secondErr := h.Restore(preview)
	close(gate.release)
	firstErr := <-done
	if !errors.Is(secondErr, ErrConfigurationHistoryBusy) || firstErr != nil {
		t.Fatalf("concurrent restore: first=%v second=%v", firstErr, secondErr)
	}
}

func TestConfigurationHistoryWriteFailureRollsBack(t *testing.T) {
	root := t.TempDir()
	original := []byte(`{"wiredDisplayName":"original"}`)
	if err := os.WriteFile(filepath.Join(root, appSettingsFileName), original, 0600); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{appSettingsFileName: []byte(`{}`), schemeFileName: []byte(`{}`)}
	calls := 0
	_, err := restoreConfigurationFilesWithWriter(root, files, func(path string, raw []byte) error {
		calls++
		if calls == 2 {
			return errors.New("injected write failure")
		}
		return storage.WritePrivateFileAtomic(path, raw)
	})
	if err == nil || calls != 2 {
		t.Fatalf("failure injection: %d %v", calls, err)
	}
	got, _ := os.ReadFile(filepath.Join(root, appSettingsFileName))
	if !bytes.Equal(got, original) {
		t.Fatal("partial restore not rolled back")
	}
	if _, err = os.Stat(filepath.Join(root, schemeFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("new file left behind")
	}
}
