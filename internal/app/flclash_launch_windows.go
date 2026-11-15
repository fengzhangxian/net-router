package app

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"net-router/internal/network"
)

const flClashLaunchTimeout = 45 * time.Second

const defaultProxyExecutableName = "FlClash.exe"

// Explicit paths win; process images and Windows installation metadata supply
// discovery paths without assuming an installation drive or directory.
func detectFlClashExecutable(settings AppSettings) string {
	return discoverProxyExecutable(settings, runningProxyExecutable, installedProxyExecutable)
}

func discoverProxyExecutable(settings AppSettings, running, installed func(string) string) string {
	for _, path := range []string{settings.ProxyExecutablePath, settings.FlClashExePath} {
		if path = strings.TrimSpace(path); isExecutableFile(path) {
			return path
		}
	}
	name := strings.TrimSpace(settings.ProxyExecutableName)
	if name == "" {
		name = defaultProxyExecutableName
	}
	if filepath.Base(name) != name || strings.ContainsAny(name, `/\:`) || !strings.EqualFold(filepath.Ext(name), ".exe") {
		return ""
	}
	for _, discover := range []func(string) string{running, installed} {
		if path := discover(name); isExecutableFile(path) && strings.EqualFold(filepath.Base(path), name) {
			return path
		}
	}
	return ""
}

func runningProxyExecutable(name string) string {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		if !strings.EqualFold(windows.UTF16ToString(entry.ExeFile[:]), name) {
			continue
		}
		handle, openErr := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, entry.ProcessID)
		if openErr != nil {
			continue
		}
		buffer := make([]uint16, 32768)
		size := uint32(len(buffer))
		queryErr := windows.QueryFullProcessImageName(handle, 0, &buffer[0], &size)
		windows.CloseHandle(handle)
		if queryErr == nil {
			path := windows.UTF16ToString(buffer[:size])
			if isExecutableFile(path) {
				return path
			}
		}
	}
	return ""
}

func installedProxyExecutable(name string) string {
	for _, root := range []registry.Key{registry.CURRENT_USER, registry.LOCAL_MACHINE} {
		for _, view := range []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY} {
			key, err := registry.OpenKey(root, `Software\Microsoft\Windows\CurrentVersion\App Paths\`+name, registry.READ|view)
			if err == nil {
				value, _, _ := key.GetStringValue("")
				key.Close()
				if path := proxyRegistryExecutable(value, name); path != "" {
					return path
				}
			}
			key, err = registry.OpenKey(root, `Software\Microsoft\Windows\CurrentVersion\Uninstall`, registry.READ|view)
			if err != nil {
				continue
			}
			names, _ := key.ReadSubKeyNames(-1)
			for _, sub := range names {
				item, openErr := registry.OpenKey(key, sub, registry.READ|view)
				if openErr != nil {
					continue
				}
				location, _, _ := item.GetStringValue("InstallLocation")
				icon, _, _ := item.GetStringValue("DisplayIcon")
				item.Close()
				for _, value := range []string{filepath.Join(expandProxyRegistryPath(location), name), icon} {
					if path := proxyRegistryExecutable(value, name); path != "" {
						key.Close()
						return path
					}
				}
			}
			key.Close()
		}
	}
	return ""
}

func expandProxyRegistryPath(value string) string {
	value = strings.Trim(strings.TrimSpace(value), `"`)
	if expanded, err := registry.ExpandString(value); err == nil {
		return expanded
	}
	return value
}

func proxyRegistryExecutable(value, name string) string {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, `"`) {
		if end := strings.Index(value[1:], `"`); end >= 0 {
			value = value[1 : end+1]
		}
	} else if comma := strings.LastIndex(value, ","); comma >= 0 {
		if _, err := strconv.Atoi(strings.TrimSpace(value[comma+1:])); err == nil {
			value = value[:comma]
		}
	}
	path := expandProxyRegistryPath(value)
	if strings.EqualFold(filepath.Base(path), name) && isExecutableFile(path) {
		return path
	}
	return ""
}

func isExecutableFile(path string) bool {
	if !filepath.IsAbs(path) || !strings.EqualFold(filepath.Ext(path), ".exe") {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// waitForFlClashTunnel waits until the managed proxy tunnel adapter shows up.
// It uses the same type-plus-fake-IP rule as the rest of the program, so a
// rename of the tunnel adapter cannot make the wait succeed or fail.
func waitForFlClashTunnel(timeout time.Duration) bool {
	return WaitForProxyTunnel(AppSettings{}, timeout)
}

// WaitForProxyTunnel polls the adapter snapshot until the proxy tunnel is
// online. Callers that know the configured interface should pass their settings
// so an explicitly named tunnel is honoured before it receives fake-IP
// addresses.
func WaitForProxyTunnel(settings AppSettings, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		snapshot, err := (network.WindowsNetwork{}).Snapshot()
		if err == nil && ResolveProxyTunnel(snapshot, settings).Online() {
			return true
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
	if err = probeFlClashController(dataRoot); err == nil {
		return "", nil
	}
	path := detectFlClashExecutable(settings)
	if path == "" {
		return "", errors.New("未找到代理程序，请在设置中填写存在的代理程序 .exe 路径，或配置用于自动发现的程序文件名")
	}
	if err = startFlClashExecutable(path); err != nil {
		return path, err
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if err = probeFlClashController(dataRoot); err == nil {
			return path, nil
		}
		time.Sleep(time.Second)
	}
	return path, errors.New("FlClash 已启动，但控制器仍未就绪")
}
