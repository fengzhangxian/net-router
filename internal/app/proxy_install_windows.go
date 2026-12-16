//go:build windows

package app

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows/registry"
)

var (
	versionDLL                 = syscall.NewLazyDLL("version.dll")
	procGetFileVersionInfoSize = versionDLL.NewProc("GetFileVersionInfoSizeW")
	procGetFileVersionInfo     = versionDLL.NewProc("GetFileVersionInfoW")
	procVerQueryValue          = versionDLL.NewProc("VerQueryValueW")
)

type vsFixedFileInfo struct {
	Signature        uint32
	StrucVersion     uint32
	FileVersionMS    uint32
	FileVersionLS    uint32
	ProductVersionMS uint32
	ProductVersionLS uint32
	FileFlagsMask    uint32
	FileFlags        uint32
	FileOS           uint32
	FileType         uint32
	FileSubtype      uint32
	FileDateMS       uint32
	FileDateLS       uint32
}

func init() {
	batchDetectProxyClientsHook = detectInstalledProxyClientsWindows
}

type windowsRegisteredProxy struct {
	exePath        string
	displayVersion string
}

func detectInstalledProxyClientsWindows(specs []ProxyClientSpec, dataRoot string, settings AppSettings, managed managedProxyInstallState) []ProxyClientStatus {
	if len(specs) == 0 {
		return nil
	}
	allExeNames := make([]string, 0, len(specs)*2)
	for _, spec := range specs {
		allExeNames = append(allExeNames, spec.WindowsExeNames...)
	}
	runningMap := runningProxyExecutablesMap(allExeNames)
	registered := findWindowsRegisteredProxies(specs)

	// Pre-resolve explicit configured paths once instead of per-spec os.Stat.
	explicitPaths := make(map[string]string, 2)
	for _, explicit := range []string{settings.ProxyExecutablePath, settings.FlClashExePath} {
		if explicit = strings.TrimSpace(explicit); isExecutableFile(explicit) {
			if matched, ok := proxyClientByExecutable(explicit); ok {
				if _, exists := explicitPaths[matched.ID]; !exists {
					explicitPaths[matched.ID] = explicit
				}
			}
		}
	}

	out := make([]ProxyClientStatus, len(specs))
	for i, spec := range specs {
		out[i] = buildWindowsProxyClientStatus(spec, dataRoot, managed.Clients[spec.ID], runningMap, explicitPaths[spec.ID], registered[i])
	}
	return out
}

func buildWindowsProxyClientStatus(spec ProxyClientSpec, dataRoot string, managed managedProxyInstallRecord, runningMap map[string]string, explicitPath string, reg windowsRegisteredProxy) ProxyClientStatus {
	st := ProxyClientStatus{Spec: spec}

	// 1. Check currently running processes first (also marks Running=true).
	for _, exeName := range spec.WindowsExeNames {
		if path := runningMap[strings.ToLower(strings.TrimSpace(exeName))]; path != "" {
			st.Installed = true
			st.Running = true
			st.ExecutablePath = path
			break
		}
	}

	// 2. Check explicit configured path if it belongs to this client.
	if st.ExecutablePath == "" && explicitPath != "" {
		st.Installed = true
		st.ExecutablePath = explicitPath
	}

	// 3. Check managed portable directory (<dataRoot>/proxy-apps/<id>).
	if st.ExecutablePath == "" && managed.ExecutablePath != "" && isExecutableFile(managed.ExecutablePath) {
		st.Installed = true
		st.ExecutablePath = managed.ExecutablePath
	}
	if st.ExecutablePath == "" && dataRoot != "" {
		if path := findExecutableInDir(filepath.Join(managedProxyAppsRoot(dataRoot), spec.ID), spec.WindowsExeNames); isExecutableFile(path) {
			st.Installed = true
			st.ExecutablePath = path
		}
	}

	// 4. Check Windows Registry (App Paths + Uninstall) for path & DisplayVersion.
	if st.ExecutablePath == "" && reg.exePath != "" {
		st.Installed = true
		st.ExecutablePath = reg.exePath
	}

	// 5. Resolve installed version: Registry DisplayVersion -> Managed state -> PE FileVersion.
	switch {
	case reg.displayVersion != "":
		st.InstalledVersion = normalizeProxyVersion(reg.displayVersion)
	case managed.Version != "" && (managed.ExecutablePath == "" || strings.EqualFold(managed.ExecutablePath, st.ExecutablePath)):
		st.InstalledVersion = normalizeProxyVersion(managed.Version)
	case st.ExecutablePath != "":
		st.InstalledVersion = normalizeProxyVersion(readWindowsPEVersion(st.ExecutablePath))
	}

	return st
}

func detectSingleProxyClient(spec ProxyClientSpec, dataRoot string, settings AppSettings, managed managedProxyInstallRecord) ProxyClientStatus {
	res := detectInstalledProxyClientsWindows([]ProxyClientSpec{spec}, dataRoot, settings, managedProxyInstallState{
		Clients: map[string]managedProxyInstallRecord{spec.ID: managed},
	})
	return res[0]
}

func findWindowsRegisteredProxy(spec ProxyClientSpec) (exePath, displayVersion string) {
	res := findWindowsRegisteredProxies([]ProxyClientSpec{spec})
	return res[0].exePath, res[0].displayVersion
}

// findWindowsRegisteredProxies performs a single 4-hive App Paths + Uninstall
// registry walk collecting matches for all catalog clients simultaneously.
func findWindowsRegisteredProxies(specs []ProxyClientSpec) []windowsRegisteredProxy {
	results := make([]windowsRegisteredProxy, len(specs))
	if len(specs) == 0 {
		return results
	}
	lowerHints := make([][]string, len(specs))
	iconExeTargets := make(map[string][]int, len(specs)*2)
	for i, spec := range specs {
		hints := make([]string, 0, len(spec.RegistryHints))
		for _, hint := range spec.RegistryHints {
			if lh := strings.ToLower(hint); lh != "" {
				hints = append(hints, lh)
			}
		}
		lowerHints[i] = hints
		for _, exeName := range spec.WindowsExeNames {
			lowerExe := strings.ToLower(exeName)
			iconExeTargets[lowerExe] = append(iconExeTargets[lowerExe], i)
		}
	}

	unresolved := len(specs)
	for _, root := range []registry.Key{registry.CURRENT_USER, registry.LOCAL_MACHINE} {
		for _, view := range []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY} {
			for i, spec := range specs {
				if results[i].exePath != "" {
					continue
				}
				for _, exeName := range spec.WindowsExeNames {
					key, err := registry.OpenKey(root, `Software\Microsoft\Windows\CurrentVersion\App Paths\`+exeName, registry.READ|view)
					if err == nil {
						val, _, _ := key.GetStringValue("")
						key.Close()
						if p := proxyRegistryExecutable(val, exeName); p != "" {
							results[i].exePath = p
							if results[i].displayVersion != "" {
								unresolved--
							}
							break
						}
					}
				}
			}
			if unresolved <= 0 {
				return results
			}
			key, err := registry.OpenKey(root, `Software\Microsoft\Windows\CurrentVersion\Uninstall`, registry.READ|view)
			if err != nil {
				continue
			}
			names, _ := key.ReadSubKeyNames(-1)
			for _, sub := range names {
				if unresolved <= 0 {
					break
				}
				item, openErr := registry.OpenKey(key, sub, registry.READ|view)
				if openErr != nil {
					continue
				}
				dispName, _, _ := item.GetStringValue("DisplayName")
				dispVer, _, _ := item.GetStringValue("DisplayVersion")
				location, _, _ := item.GetStringValue("InstallLocation")
				icon, _, _ := item.GetStringValue("DisplayIcon")
				item.Close()

				if dispName == "" && location == "" && icon == "" {
					continue
				}
				lowerDispName := ""
				if dispName != "" {
					lowerDispName = strings.ToLower(dispName)
				}
				expandedLoc := ""
				if location != "" {
					expandedLoc = expandProxyRegistryPath(location)
				}
				// Parse DisplayIcon once per subkey and only stat if its base filename
				// matches one of the known proxy executables.
				iconPath := ""
				var iconMatchedSpecs []int
				if icon != "" {
					if cleaned := cleanProxyRegistryPath(icon); cleaned != "" {
						baseLower := strings.ToLower(filepath.Base(cleaned))
						if candidates := iconExeTargets[baseLower]; len(candidates) > 0 && isExecutableFile(cleaned) {
							iconPath = cleaned
							iconMatchedSpecs = candidates
						}
					}
				}

				for i, spec := range specs {
					if results[i].exePath != "" && results[i].displayVersion != "" {
						continue
					}
					matchedByExe := ""
					if expandedLoc != "" {
						for _, exeName := range spec.WindowsExeNames {
							candidate := filepath.Join(expandedLoc, exeName)
							if strings.EqualFold(filepath.Base(candidate), exeName) && isExecutableFile(candidate) {
								matchedByExe = candidate
								break
							}
						}
					}
					if matchedByExe == "" && iconPath != "" {
						for _, targetIdx := range iconMatchedSpecs {
							if targetIdx == i {
								matchedByExe = iconPath
								break
							}
						}
					}
					matchedByName := false
					if lowerDispName != "" {
						for _, hint := range lowerHints[i] {
							if strings.Contains(lowerDispName, hint) {
								matchedByName = true
								break
							}
						}
					}
					if matchedByExe != "" || matchedByName {
						wasComplete := results[i].exePath != "" && results[i].displayVersion != ""
						if matchedByExe != "" && results[i].exePath == "" {
							results[i].exePath = matchedByExe
						}
						if dispVer != "" && results[i].displayVersion == "" {
							results[i].displayVersion = dispVer
						}
						if !wasComplete && results[i].exePath != "" && results[i].displayVersion != "" {
							unresolved--
						}
					}
				}
			}
			key.Close()
			if unresolved <= 0 {
				return results
			}
		}
	}
	return results
}

func readWindowsPEVersion(exePath string) string {
	if strings.TrimSpace(exePath) == "" {
		return ""
	}
	pathUTF16, err := syscall.UTF16PtrFromString(exePath)
	if err != nil {
		return ""
	}
	var handle uint32
	size, _, _ := procGetFileVersionInfoSize.Call(uintptr(unsafe.Pointer(pathUTF16)), uintptr(unsafe.Pointer(&handle)))
	if size == 0 || size > 4*1024*1024 {
		return ""
	}
	buf := make([]byte, size)
	r, _, _ := procGetFileVersionInfo.Call(uintptr(unsafe.Pointer(pathUTF16)), 0, size, uintptr(unsafe.Pointer(&buf[0])))
	if r == 0 {
		return ""
	}
	rootUTF16, _ := syscall.UTF16PtrFromString(`\`)
	var infoPtr *vsFixedFileInfo
	var infoLen uint32
	qr, _, _ := procVerQueryValue.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(rootUTF16)),
		uintptr(unsafe.Pointer(&infoPtr)),
		uintptr(unsafe.Pointer(&infoLen)),
	)
	if qr == 0 || infoPtr == nil || infoLen < uint32(unsafe.Sizeof(vsFixedFileInfo{})) {
		return ""
	}
	major := (infoPtr.ProductVersionMS >> 16) & 0xFFFF
	minor := infoPtr.ProductVersionMS & 0xFFFF
	patch := (infoPtr.ProductVersionLS >> 16) & 0xFFFF
	if major == 0 && minor == 0 && patch == 0 {
		major = (infoPtr.FileVersionMS >> 16) & 0xFFFF
		minor = infoPtr.FileVersionMS & 0xFFFF
		patch = (infoPtr.FileVersionLS >> 16) & 0xFFFF
	}
	if major == 0 && minor == 0 && patch == 0 {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d", major, minor, patch)
}

func normalizeProxyVersion(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if idx := strings.IndexAny(s, " \t+"); idx > 0 {
		s = s[:idx]
	}
	return strings.TrimSpace(s)
}

// installDownloadedProxyPackage runs an official Windows installer (.exe/.msi)
// or extracts a portable .zip archive into <dataRoot>/proxy-apps/<id>/.
func installDownloadedProxyPackage(dataRoot string, spec ProxyClientSpec, downloadedPath, version string, isPortableZip bool) (installedExe string, message string, err error) {
	if _, statErr := os.Stat(downloadedPath); statErr != nil {
		return "", "", fmt.Errorf("安装包不存在：%w", statErr)
	}
	if isPortableZip || strings.EqualFold(filepath.Ext(downloadedPath), ".zip") {
		targetDir := filepath.Join(managedProxyAppsRoot(dataRoot), spec.ID)
		exe, extErr := extractPortableProxyZip(downloadedPath, targetDir, spec.WindowsExeNames)
		if extErr != nil {
			return "", "", extErr
		}
		_ = saveManagedProxyInstallRecord(dataRoot, spec.ID, version, exe)
		if exe != "" {
			return exe, fmt.Sprintf("已解压安装 %s %s 到 %s", spec.Name, version, targetDir), nil
		}
		return "", fmt.Sprintf("已解压 %s %s 到 %s", spec.Name, version, targetDir), nil
	}
	if err := shellLaunchExe(downloadedPath, filepath.Dir(downloadedPath)); err != nil {
		return "", "", fmt.Errorf("启动官方安装程序失败：%w", err)
	}
	_ = saveManagedProxyInstallRecord(dataRoot, spec.ID, version, "")
	return "", fmt.Sprintf("已启动 %s %s 官方安装程序，完成后点击「重新扫描」即可识别", spec.Name, version), nil
}

func launchProxyClientApp(exePath string) error {
	if !isExecutableFile(exePath) {
		return fmt.Errorf("未找到可执行文件：%s", exePath)
	}
	return shellLaunchExe(exePath, filepath.Dir(exePath))
}
