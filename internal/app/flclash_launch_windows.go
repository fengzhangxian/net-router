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

	"net-router/internal/logging"
	"net-router/internal/network"
)

const flClashLaunchTimeout = 45 * time.Second

const defaultProxyExecutableName = "FlClash.exe"

// Explicit paths win; process images and Windows installation metadata supply
// discovery paths without assuming an installation drive or directory.
func detectFlClashExecutable(settings AppSettings) string {
	for _, path := range []string{settings.ProxyExecutablePath, settings.FlClashExePath} {
		if path = strings.TrimSpace(path); isExecutableFile(path) {
			return path
		}
	}
	if name := strings.TrimSpace(settings.ProxyExecutableName); name != "" {
		return discoverProxyExecutable(settings, runningProxyExecutable, installedProxyExecutable)
	}
	names := defaultProxyCandidateExeNames(settings)
	if path := runningProxyExecutableAny(names); path != "" {
		return path
	}
	return installedProxyExecutableAny(names)
}

func defaultProxyCandidateExeNames(settings AppSettings) []string {
	var names []string
	if spec, ok := proxyClientByID(settings.ProxyClientID); ok {
		names = append(names, spec.WindowsExeNames...)
	} else {
		for _, spec := range OpenSourceProxyCatalog {
			if spec.SupportsController {
				names = append(names, spec.WindowsExeNames...)
			}
		}
	}
	return names
}

func discoverProxyExecutable(settings AppSettings, running, installed func(string) string) string {
	for _, path := range []string{settings.ProxyExecutablePath, settings.FlClashExePath} {
		if path = strings.TrimSpace(path); isExecutableFile(path) {
			return path
		}
	}
	if name := strings.TrimSpace(settings.ProxyExecutableName); name != "" {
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
	names := defaultProxyCandidateExeNames(settings)
	for _, discover := range []func(string) string{running, installed} {
		for _, name := range names {
			if path := discover(name); isExecutableFile(path) && strings.EqualFold(filepath.Base(path), name) {
				return path
			}
		}
	}
	return ""
}

func runningProxyExecutable(name string) string {
	return runningProxyExecutableAny([]string{name})
}

// runningProxyExecutablesMap takes a single process snapshot and resolves full
// executable paths for every matching exe name (keyed by lowercase exe name).
func runningProxyExecutablesMap(names []string) map[string]string {
	if len(names) == 0 {
		return nil
	}
	want := make(map[string]struct{}, len(names))
	for _, name := range names {
		if lower := strings.ToLower(strings.TrimSpace(name)); lower != "" {
			want[lower] = struct{}{}
		}
	}
	if len(want) == 0 {
		return nil
	}
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snapshot)
	found := make(map[string]string, len(want))
	var buffer []uint16
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		exeLower := strings.ToLower(windows.UTF16ToString(entry.ExeFile[:]))
		if _, ok := want[exeLower]; !ok {
			continue
		}
		if _, already := found[exeLower]; already {
			continue
		}
		handle, openErr := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, entry.ProcessID)
		if openErr != nil {
			continue
		}
		if buffer == nil {
			buffer = make([]uint16, 32768)
		}
		size := uint32(len(buffer))
		queryErr := windows.QueryFullProcessImageName(handle, 0, &buffer[0], &size)
		windows.CloseHandle(handle)
		if queryErr == nil {
			path := windows.UTF16ToString(buffer[:size])
			if isExecutableFile(path) {
				found[exeLower] = path
				if len(found) == len(want) {
					break
				}
			}
		}
	}
	return found
}

func runningProxyExecutableAny(names []string) string {
	if len(names) == 0 {
		return ""
	}
	found := runningProxyExecutablesMap(names)
	for _, want := range names {
		if path := found[strings.ToLower(strings.TrimSpace(want))]; path != "" {
			return path
		}
	}
	return ""
}

func installedProxyExecutable(name string) string {
	return installedProxyExecutableAny([]string{name})
}

func installedProxyExecutableAny(names []string) string {
	if len(names) == 0 {
		return ""
	}
	bestRank := len(names)
	bestPath := ""
	for _, root := range []registry.Key{registry.CURRENT_USER, registry.LOCAL_MACHINE} {
		for _, view := range []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY} {
			for i, name := range names {
				if i >= bestRank {
					break
				}
				key, err := registry.OpenKey(root, `Software\Microsoft\Windows\CurrentVersion\App Paths\`+name, registry.READ|view)
				if err == nil {
					value, _, _ := key.GetStringValue("")
					key.Close()
					if path := proxyRegistryExecutable(value, name); path != "" {
						bestRank = i
						bestPath = path
						if bestRank == 0 {
							return bestPath
						}
					}
				}
			}
			key, err := registry.OpenKey(root, `Software\Microsoft\Windows\CurrentVersion\Uninstall`, registry.READ|view)
			if err != nil {
				continue
			}
			subNames, _ := key.ReadSubKeyNames(-1)
			for _, sub := range subNames {
				item, openErr := registry.OpenKey(key, sub, registry.READ|view)
				if openErr != nil {
					continue
				}
				location, _, _ := item.GetStringValue("InstallLocation")
				icon, _, _ := item.GetStringValue("DisplayIcon")
				item.Close()
				if location == "" && icon == "" {
					continue
				}
				expandedLoc := ""
				if location != "" {
					expandedLoc = expandProxyRegistryPath(location)
				}
				cleanedIcon := ""
				if icon != "" {
					cleanedIcon = cleanProxyRegistryPath(icon)
				}
				for i, name := range names {
					if i >= bestRank {
						break
					}
					var matched string
					if expandedLoc != "" {
						candidate := filepath.Join(expandedLoc, name)
						if strings.EqualFold(filepath.Base(candidate), name) && isExecutableFile(candidate) {
							matched = candidate
						}
					}
					if matched == "" && cleanedIcon != "" && strings.EqualFold(filepath.Base(cleanedIcon), name) && isExecutableFile(cleanedIcon) {
						matched = cleanedIcon
					}
					if matched != "" {
						bestRank = i
						bestPath = matched
						if bestRank == 0 {
							key.Close()
							return bestPath
						}
						break
					}
				}
			}
			key.Close()
		}
	}
	return bestPath
}

func expandProxyRegistryPath(value string) string {
	value = strings.Trim(strings.TrimSpace(value), `"`)
	if value == "" || !strings.ContainsRune(value, '%') {
		return value
	}
	if expanded, err := registry.ExpandString(value); err == nil {
		return expanded
	}
	return value
}

func cleanProxyRegistryPath(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if strings.HasPrefix(value, `"`) {
		if end := strings.Index(value[1:], `"`); end >= 0 {
			value = value[1 : end+1]
		}
	} else if comma := strings.LastIndex(value, ","); comma >= 0 {
		if _, err := strconv.Atoi(strings.TrimSpace(value[comma+1:])); err == nil {
			value = value[:comma]
		}
	}
	return expandProxyRegistryPath(value)
}

func proxyRegistryExecutable(value, name string) string {
	path := cleanProxyRegistryPath(value)
	if path != "" && strings.EqualFold(filepath.Base(path), name) && isExecutableFile(path) {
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
	_ = command.Process.Release()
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
