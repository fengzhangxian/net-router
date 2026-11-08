package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBackupListIgnoresFlClashAppliedRuntimeState(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, flClashAppliedRuntimeFileName), []byte(`{"version":1,"runtimes":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	store := Store{Root: root}
	backup := newBackup("metric")
	if err := store.Save(backup); err != nil {
		t.Fatal(err)
	}
	entries, err := store.List()
	if err != nil || len(entries) != 1 || entries[0].ID != backup.ID {
		t.Fatalf("entries=%v err=%v", entries, err)
	}
}
