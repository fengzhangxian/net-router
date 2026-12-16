//go:build windows && amd64

package gateway

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/windows"
)

//go:embed embed/wintun_amd64.dll
var embeddedWintunDLL []byte

var (
	wintunLoadMu sync.Mutex
	wintunLoaded bool
)

// ensureWintunLoaded extracts the official signed WireGuard wintun.dll into
// <dataRoot>/runtime/wintun.dll (verifying SHA256) and preloads it into the
// current process so golang.zx2c4.com/wintun resolves it deterministically.
// Transient failures (e.g. AV lock) are retryable on subsequent Start calls.
func ensureWintunLoaded(dataRoot string) error {
	wintunLoadMu.Lock()
	defer wintunLoadMu.Unlock()
	if wintunLoaded {
		return nil
	}
	if len(embeddedWintunDLL) == 0 {
		return fmt.Errorf("embedded wintun.dll is empty")
	}
	if dataRoot == "" {
		dataRoot = os.TempDir()
	}
	dir, err := filepath.Abs(filepath.Join(dataRoot, "runtime"))
	if err != nil {
		return fmt.Errorf("resolve runtime dir: %w", err)
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("create runtime dir: %w", err)
	}
	dllPath := filepath.Join(dir, "wintun.dll")
	wantSum := sha256.Sum256(embeddedWintunDLL)
	wantHex := hex.EncodeToString(wantSum[:])

	verifyMatch := func(path string) bool {
		existing, readErr := os.ReadFile(path)
		if readErr != nil {
			return false
		}
		got := sha256.Sum256(existing)
		return hex.EncodeToString(got[:]) == wantHex
	}

	if !verifyMatch(dllPath) {
		f, tmpErr := os.CreateTemp(dir, "wintun-*.tmp")
		if tmpErr != nil {
			return fmt.Errorf("create temp wintun.dll: %w", tmpErr)
		}
		tmpPath := f.Name()
		_, writeErr := f.Write(embeddedWintunDLL)
		closeErr := f.Close()
		if writeErr != nil || closeErr != nil {
			_ = os.Remove(tmpPath)
			if writeErr != nil {
				return fmt.Errorf("write wintun.dll: %w", writeErr)
			}
			return fmt.Errorf("close temp wintun.dll: %w", closeErr)
		}
		if err := os.Rename(tmpPath, dllPath); err != nil {
			_ = os.Remove(tmpPath)
			if !verifyMatch(dllPath) {
				return fmt.Errorf("install wintun.dll: %w", err)
			}
		}
	}
	if _, err := windows.LoadLibrary(dllPath); err != nil {
		return fmt.Errorf("load wintun.dll (%s): %w", dllPath, err)
	}
	wintunLoaded = true
	return nil
}
