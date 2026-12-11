package app

import (
	"encoding/json"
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

	"net-router/internal/logging"
	"net-router/internal/network"
	"net-router/internal/storage"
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

// WaitForProxyTunnel polls the adapter snapshot until the proxy tunnel is
// online. Callers pass the data root so ranges declared by the generated
// runtime files are recognised, and their settings so an explicitly named
// tunnel is honoured before it receives fake-IP addresses.
func WaitForProxyTunnel(dataRoot string, settings AppSettings, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		snapshot, err := (network.WindowsNetwork{}).Snapshot()
		if err == nil && ResolveProxyTunnel(dataRoot, snapshot, settings).Online() {
			return true
		}
		time.Sleep(time.Second)
	}
	return false
}

// matchingProcessIDs lists the processes whose image name matches path, and
// reports whether the enumeration itself succeeded. The image name is enough
// here: the goal is to avoid a duplicate instance, not to identify a specific
// installation.
func matchingProcessIDs(path string) (pids []uint32, known bool) {
	name := strings.ToLower(filepath.Base(path))
	if name == "" || name == "." {
		return nil, true
	}
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, false
	}
	defer windows.CloseHandle(snapshot)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err = windows.Process32First(snapshot, &entry); err != nil {
		return nil, false
	}
	for {
		if strings.EqualFold(windows.UTF16ToString(entry.ExeFile[:]), name) {
			pids = append(pids, entry.ProcessID)
		}
		if err = windows.Process32Next(snapshot, &entry); err != nil {
			return pids, true
		}
	}
}

const flClashLaunchRecordName = "flclash-launch.json"

// flClashLaunchRecord remembers the instance this program started, so a stuck
// instance of its own can be restarted without touching one the user started.
type flClashLaunchRecord struct {
	Version   int    `json:"version"`
	Path      string `json:"path"`
	PID       uint32 `json:"pid"`
	StartedAt int64  `json:"startedAtUnixNano"`
}

func saveFlClashLaunchRecord(dataRoot, path string, pid uint32) {
	if strings.TrimSpace(dataRoot) == "" || pid == 0 {
		return
	}
	record := flClashLaunchRecord{Version: 1, Path: path, PID: pid, StartedAt: time.Now().UnixNano()}
	raw, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return
	}
	_ = storage.WritePrivateFileAtomic(filepath.Join(dataRoot, flClashLaunchRecordName), raw)
}

func loadFlClashLaunchRecord(dataRoot string) (flClashLaunchRecord, bool) {
	raw, err := os.ReadFile(filepath.Join(dataRoot, flClashLaunchRecordName))
	if err != nil {
		return flClashLaunchRecord{}, false
	}
	var record flClashLaunchRecord
	if json.Unmarshal(raw, &record) != nil || record.Version != 1 || record.PID == 0 {
		return flClashLaunchRecord{}, false
	}
	return record, true
}

// ownedFlClashPID returns the running pid this program started, matched by pid
// and process start time so a recycled pid is never mistaken for it.
func ownedFlClashPID(dataRoot string, pids []uint32) (uint32, bool) {
	record, ok := loadFlClashLaunchRecord(dataRoot)
	if !ok {
		return 0, false
	}
	for _, pid := range pids {
		if pid != record.PID {
			continue
		}
		started, ok := processStartTime(pid)
		if !ok {
			continue
		}
		if started.UnixNano() >= record.StartedAt-int64(5*time.Second) &&
			started.UnixNano() <= record.StartedAt+int64(time.Minute) {
			return pid, true
		}
	}
	return 0, false
}

func processStartTime(pid uint32) (time.Time, bool) {
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return time.Time{}, false
	}
	defer windows.CloseHandle(process)
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(process, &creation, &exit, &kernel, &user); err != nil {
		return time.Time{}, false
	}
	return time.Unix(0, creation.Nanoseconds()), true
}

func terminateProcess(pid uint32) error {
	process, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(process)
	if err := windows.TerminateProcess(process, 1); err != nil {
		return err
	}
	state, err := windows.WaitForSingleObject(process, 10_000)
	if err != nil {
		return err
	}
	if state != windows.WAIT_OBJECT_0 {
		return fmt.Errorf("代理程序 PID %d 未在 10 秒内退出", pid)
	}
	return nil
}

// startFlClashExecutable launches FlClash detached so it keeps running after
// Net Router exits.
func startFlClashExecutable(path string) (uint32, error) {
	command := exec.Command(path)
	command.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.DETACHED_PROCESS,
	}
	if err := command.Start(); err != nil {
		return 0, fmt.Errorf("启动 FlClash 失败：%w", err)
	}
	pid := uint32(command.Process.Pid)
	go func() { _ = command.Wait() }()
	return pid, nil
}

// ensureFlClashRunning starts FlClash when its controller is unreachable and
// waits until the controller answers again.
func ensureFlClashRunning(dataRoot string, timeout time.Duration) (string, error) {
	settings, err := (AppSettingsStore{Root: dataRoot}).Load()
	if err != nil {
		return "", err
	}
	if settings.ProxyCoreDisabled || !settings.AutoStartFlClash {
		return "", nil
	}
	if err = probeFlClashController(dataRoot); err == nil {
		return "", nil
	}
	var statusErr *flClashControllerStatusError
	if errors.As(err, &statusErr) && (statusErr.StatusCode == 401 || statusErr.StatusCode == 403) {
		return "", fmt.Errorf("代理控制器拒绝访问，请核对地址与密钥：%w", err)
	}
	path := detectFlClashExecutable(settings)
	if path == "" {
		return "", errors.New("未找到代理程序，请在设置中填写存在的代理程序 .exe 路径，或配置用于自动发现的程序文件名")
	}
	// An unreachable controller can also mean a wrong address, port or secret
	// while the program is already running. Starting a second instance would
	// fight over the TUN adapter and the routes, so only launch when the
	// process is genuinely absent. A stuck instance this program started itself
	// is restarted: that is the sleep/wake and crash case the app has to recover
	// from without the user ending the process by hand.
	pids, known := matchingProcessIDs(path)
	if !known {
		return path, errors.New("无法确认代理程序是否已在运行，已跳过自动启动；请稍后重试")
	}
	launched := false
	if len(pids) == 0 {
		pid, startErr := startFlClashExecutable(path)
		if startErr != nil {
			return path, startErr
		}
		saveFlClashLaunchRecord(dataRoot, path, pid)
		launched = true
	} else if pid, owned := ownedFlClashPID(dataRoot, pids); owned {
		logging.AppendRuntimeLog(dataRoot, fmt.Sprintf("代理程序（PID %d）无响应，正在重启", pid))
		if terminateErr := terminateProcess(pid); terminateErr != nil {
			logging.AppendRuntimeLog(dataRoot, "结束无响应的代理程序失败："+terminateErr.Error())
			return path, fmt.Errorf("代理程序仍在运行，已跳过重复启动：%w", terminateErr)
		}
		pid, startErr := startFlClashExecutable(path)
		if startErr != nil {
			return path, startErr
		}
		saveFlClashLaunchRecord(dataRoot, path, pid)
		launched = true
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if err = probeFlClashController(dataRoot); err == nil {
			return path, nil
		}
		time.Sleep(time.Second)
	}
	if launched {
		return path, errors.New("FlClash 已启动，但控制器仍未就绪")
	}
	return path, fmt.Errorf("代理程序已在运行（PID %s）但控制器无法访问；请结束该进程或检查控制器地址、端口与密钥设置", joinProcessIDs(pids))
}

func joinProcessIDs(pids []uint32) string {
	values := make([]string, 0, len(pids))
	for _, pid := range pids {
		values = append(values, strconv.FormatUint(uint64(pid), 10))
	}
	return strings.Join(values, "、")
}
