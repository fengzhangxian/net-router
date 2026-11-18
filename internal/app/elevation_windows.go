package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

func isElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }
func requestElevation(dataRoot string) error {
	return requestElevationArgs([]string{"--elevated", "--data-dir", dataRoot}...)
}

func requestElevationArgs(args ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	operation, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	paramText := ""
	for _, arg := range args {
		if paramText != "" {
			paramText += " "
		}
		paramText += windows.EscapeArg(arg)
	}
	if paramText != "" {
		paramText += " "
	}
	paramText += "--allow-existing"
	params, _ := windows.UTF16PtrFromString(paramText)
	if err = windows.ShellExecute(0, operation, file, params, nil, windows.SW_SHOWNORMAL); err != nil {
		return fmt.Errorf("管理员窗口未打开：%w", err)
	}
	return nil
}

const desktopLocationMarkerFileName = "desktop-location-repair.done"

// beginDesktopLocationRepair launches the elevated repair helper and returns
// the completion marker the caller has to wait for. The helper writes its
// result there, so an unelevated window learns the outcome instead of only
// seeing that UAC was requested.
func beginDesktopLocationRepair(dataRoot string) (string, error) {
	marker := filepath.Join(dataRoot, desktopLocationMarkerFileName)
	_ = os.Remove(marker)
	if err := requestElevationArgs("--enable-desktop-location", "--data-dir", dataRoot, "--desktop-location-marker", marker); err != nil {
		return "", err
	}
	return marker, nil
}

func waitForDesktopLocationMarker(path string) error {
	if path == "" {
		return errors.New("位置权限修复缺少完成标记")
	}
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(path)
		if err == nil && strings.TrimSpace(string(raw)) != "" {
			text := strings.TrimSpace(string(raw))
			_ = os.Remove(path)
			if strings.HasPrefix(text, "error: ") {
				return errors.New(strings.TrimPrefix(text, "error: "))
			}
			return nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	return errors.New("等待位置权限修复超时")
}
