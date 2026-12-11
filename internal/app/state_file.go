package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"net-router/internal/logging"
	"net-router/internal/storage"
)

const stateFileVersion = 1

var errStateQuarantined = errors.New("状态文件已隔离")

func quarantineStateFile(path string) (string, error) {
	// Nanosecond precision keeps two damaged copies found in the same second
	// from overwriting each other's evidence.
	destination := fmt.Sprintf("%s.corrupt-%s", path, time.Now().Format("20060102-150405.000000000"))
	if err := os.Rename(path, destination); err != nil {
		return "", err
	}
	return destination, nil
}

// errStateUnsupportedVersion marks a file written by a newer build. It is left
// in place so a later upgrade can still restore from it.
var errStateUnsupportedVersion = errors.New("状态文件版本不受支持")

// errStateUnreadable reports a damaged state file found by a read-only
// caller. Only the reconcile paths may quarantine it.
var errStateUnreadable = errors.New("状态文件无法读取")

// peekVersionedState decodes a state file without changing it. Previews,
// diagnostics and status displays use it so that looking at state can never
// rename a guard record that still holds the original routes.
func peekVersionedState(path string, maxVersion int, target any) (bool, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var header struct {
		Version int
	}
	if err = json.Unmarshal(raw, &header); err != nil {
		return false, fmt.Errorf("%w：%s", errStateUnreadable, filepath.Base(path))
	}
	if header.Version > maxVersion {
		return false, fmt.Errorf("%w：%s 版本 %d", errStateUnsupportedVersion, filepath.Base(path), header.Version)
	}
	if header.Version < 1 {
		return false, fmt.Errorf("%w：%s", errStateUnreadable, filepath.Base(path))
	}
	if err = json.Unmarshal(raw, target); err != nil {
		return false, fmt.Errorf("%w：%s", errStateUnreadable, filepath.Base(path))
	}
	return true, nil
}

func loadVersionedState(path string, maxVersion int, target any) (bool, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var header struct {
		Version int
	}
	if err = json.Unmarshal(raw, &header); err != nil {
		if _, quarantineErr := quarantineStateFile(path); quarantineErr != nil {
			return false, fmt.Errorf("状态文件 %s 损坏且无法隔离：%w", filepath.Base(path), quarantineErr)
		}
		return false, fmt.Errorf("%w：%s", errStateQuarantined, filepath.Base(path))
	}
	if header.Version > maxVersion {
		// A newer build wrote this file; keep it so the routes it records
		// can still be restored after upgrading again.
		return false, fmt.Errorf("%w：%s 版本 %d", errStateUnsupportedVersion, filepath.Base(path), header.Version)
	}
	if header.Version < 1 {
		if _, quarantineErr := quarantineStateFile(path); quarantineErr != nil {
			return false, fmt.Errorf("状态文件 %s 版本不受支持且无法隔离：%w", filepath.Base(path), quarantineErr)
		}
		return false, fmt.Errorf("%w：%s 版本 %d 不受支持", errStateQuarantined, filepath.Base(path), header.Version)
	}
	if err = json.Unmarshal(raw, target); err != nil {
		if _, quarantineErr := quarantineStateFile(path); quarantineErr != nil {
			return false, fmt.Errorf("状态文件 %s 损坏且无法隔离：%w", filepath.Base(path), quarantineErr)
		}
		return false, fmt.Errorf("%w：%s", errStateQuarantined, filepath.Base(path))
	}
	return true, nil
}

func saveVersionedState(path string, value any) error {
	body, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return storage.WritePrivateFileAtomic(path, body)
}

func saveVersionedStateFast(path string, value any) error {
	body, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return storage.WritePrivateFileFast(path, body)
}

func reportQuarantinedState(root string, err error) {
	if err == nil {
		return
	}
	if errors.Is(err, errStateQuarantined) {
		logging.AppendRuntimeLog(root, "状态文件异常："+err.Error())
	}
}
