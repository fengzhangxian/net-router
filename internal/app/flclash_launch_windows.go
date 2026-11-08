package app

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"net-router/internal/network"
)

const flClashLaunchTimeout = 45 * time.Second

// detectFlClashExecutable resolves the FlClash program. The configured path
// wins, then the startup entries written by FlClash itself, then the usual
// install locations.
func detectFlClashExecutable(settings AppSettings) string {
	if path := strings.TrimSpace(settings.FlClashExePath); path != "" {
		if isExecutableFile(path) {
			return path
		}
	}
	for _, key := range []registry.Key{registry.CURRENT_USER, registry.LOCAL_MACHINE} {
		if path := readFlClashRunEntry(key); path != "" && isExecutableFile(path) {
			return path
		}
	}
	candidates := []string{
		`D:\software\FlClash\FlClash.exe`,
		`C:\Program Files\FlClash\FlClash.exe`,
		filepath.Join(os.Getenv("LOCALAPPDATA"), "Programs", "FlClash", "FlClash.exe"),
	}
	for _, candidate := range candidates {
		if isExecutableFile(candidate) {
			return candidate
		}
	}
	return ""
}

func readFlClashRunEntry(key registry.Key) string {
	handle, err := registry.OpenKey(key, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer handle.Close()
	value, _, err := handle.GetStringValue("FlClash")
	if err != nil {
		return ""
	}
	return strings.Trim(strings.TrimSpace(value), `"`)
}

func isExecutableFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// waitForFlClashTunnel waits until the FlClash tunnel adapter shows up.
func waitForFlClashTunnel(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		snapshot, err := (network.WindowsNetwork{}).Snapshot()
		if err == nil {
			for _, adapter := range snapshot.Adapters {
				label := strings.ToLower(adapter.Name + " " + adapter.Description)
				if strings.Contains(label, "flclash") && adapter.Up {
					return true
				}
			}
		}
		time.Sleep(time.Second)
	}
	return false
}

// startFlClashExecutable launches FlClash detached so it keeps running after
// Net Router exits.
func startFlClashExecutable(path string) error {
	command := exec.Command(path)
	command.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.DETACHED_PROCESS,
	}
	if err := command.Start(); err != nil {
		return fmt.Errorf("启动 FlClash 失败：%w", err)
	}
	go func() { _ = command.Wait() }()
	return nil
}

// ensureFlClashRunning starts FlClash when its controller is unreachable and
// waits until the controller answers again.
func ensureFlClashRunning(dataRoot string, timeout time.Duration) (string, error) {
	settings, err := (AppSettingsStore{Root: dataRoot}).Load()
	if err != nil {
		return "", err
	}
	if !settings.AutoStartFlClash {
		return "", nil
	}
	if err = checkFlClashController(dataRoot); err == nil {
		return "", nil
	}
	path := detectFlClashExecutable(settings)
	if path == "" {
		return "", errors.New("未找到 FlClash 程序，请在设置中填写 FlClash 程序路径")
	}
	if err = startFlClashExecutable(path); err != nil {
		return path, err
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if err = checkFlClashController(dataRoot); err == nil {
			return path, nil
		}
		time.Sleep(time.Second)
	}
	return path, errors.New("FlClash 已启动，但控制器仍未就绪")
}
