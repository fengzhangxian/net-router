package logging

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestRuntimeLogRotatesAtSizeLimit(t *testing.T) {
	previous := maxRuntimeLogBytes
	maxRuntimeLogBytes = 512
	defer func() { maxRuntimeLogBytes = previous }()

	root := t.TempDir()
	payload := strings.Repeat("x", 400)
	for i := 0; i < 3; i++ {
		AppendRuntimeLog(root, payload)
	}
	path := filepath.Join(root, "net-router.log")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() > maxRuntimeLogBytes {
		t.Fatalf("current log not rotated: %d bytes", info.Size())
	}
	if _, err = os.Stat(path + ".1"); err != nil {
		t.Fatalf("previous generation missing: %v", err)
	}
	// A rotation must keep writing to the fresh file, not lose the line that
	// triggered it.
	raw, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(raw), payload[:32]) {
		t.Fatalf("fresh log unusable: %v", err)
	}
}

func TestRuntimeLogIgnoresEmptyInput(t *testing.T) {
	root := t.TempDir()
	AppendRuntimeLog(root, "   ")
	AppendRuntimeLog("", "text")
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("empty input created files: %d", len(entries))
	}
}

func TestRuntimeLogConcurrentRotation(t *testing.T) {
	previous := maxRuntimeLogBytes
	maxRuntimeLogBytes = 512
	defer func() { maxRuntimeLogBytes = previous }()

	root := t.TempDir()
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				AppendRuntimeLog(root, fmt.Sprintf("worker=%d seq=%d payload=%s", worker, i, strings.Repeat("a", 80)))
			}
		}(worker)
	}
	wg.Wait()

	path := filepath.Join(root, "net-router.log")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("current log missing after concurrent rotation: %v", err)
	}
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("rotated log missing after concurrent rotation: %v", err)
	}
}
