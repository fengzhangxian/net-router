package app

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

func TestInstallCrashOutputCreatesAndRotatesLog(t *testing.T) {
	dir := t.TempDir()
	defer func() { _ = debug.SetCrashOutput(nil, debug.CrashOptions{}) }()

	if err := installCrashOutput(dir); err != nil {
		t.Fatalf("installCrashOutput: %v", err)
	}
	crashPath := filepath.Join(dir, crashLogFileName)
	if _, err := os.Stat(crashPath); err != nil {
		t.Fatalf("expected crash.log created: %v", err)
	}

	appendCrashStack(dir, "test-panic", []byte("goroutine 1 [running]:\ntest stack"))
	raw, err := os.ReadFile(crashPath)
	if err != nil {
		t.Fatalf("read crash.log: %v", err)
	}
	if !strings.Contains(string(raw), "test-panic") || !strings.Contains(string(raw), "test stack") {
		t.Fatalf("unexpected crash.log content: %q", string(raw))
	}

	// Simulate an oversized crash.log and verify rotation on next install.
	if err := os.WriteFile(crashPath, make([]byte, crashLogMaxBytes+16), 0o600); err != nil {
		t.Fatalf("seed oversize crash.log: %v", err)
	}
	if err := installCrashOutput(dir); err != nil {
		t.Fatalf("installCrashOutput rotate: %v", err)
	}
	if _, err := os.Stat(crashPath + ".1"); err != nil {
		t.Fatalf("expected rotated crash.log.1: %v", err)
	}
	info, err := os.Stat(crashPath)
	if err != nil || info.Size() != 0 {
		t.Fatalf("expected fresh empty crash.log after rotation, err=%v size=%d", err, info.Size())
	}
}
