package app

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"net-router/internal/storage"
)

func TestTransactionBackupSurvivesAtomicReplace(t *testing.T) {
	root := t.TempDir()
	name := proxyRoutesFileName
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
