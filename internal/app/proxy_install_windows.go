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

func detectSingleProxyClient(spec ProxyClientSpec, dataRoot string, settings AppSettings, managed managedProxyInstallRecord) ProxyClientStatus {
	st := ProxyClientStatus{Spec: spec}

	// 1. Check currently running processes first (also marks Running=true).
	for _, exeName := range spec.WindowsExeNames {
		if path := runningProxyExecutable(exeName); path != "" {
			st.Installed = true
			st.Running = true
			st.ExecutablePath = path
			break
		}
	}

	// 2. Check explicit configured path if it belongs to this client.
	if st.ExecutablePath == "" {
		for _, explicit := range []string{settings.ProxyExecutablePath, settings.FlClashExePath} {
			if explicit = strings.TrimSpace(explicit); isExecutableFile(explicit) {
				if matched, ok := proxyClientByExecutable(explicit); ok && matched.ID == spec.ID {
					st.Installed = true
					st.ExecutablePath = explicit
					break
				}
			}
		}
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
	regPath, regVer := findWindowsRegisteredProxy(spec)
	if st.ExecutablePath == "" && regPath != "" {
		st.Installed = true
		st.ExecutablePath = regPath
	}

	// 5. Resolve installed version: Registry DisplayVersion -> Managed state -> PE FileVersion.
	switch {
	case regVer != "":
		st.InstalledVersion = normalizeProxyVersion(regVer)
	case managed.Version != "" && (managed.ExecutablePath == "" || strings.EqualFold(managed.ExecutablePath, st.ExecutablePath)):
		st.InstalledVersion = normalizeProxyVersion(managed.Version)
	case st.ExecutablePath != "":
		st.InstalledVersion = normalizeProxyVersion(readWindowsPEVersion(st.ExecutablePath))
	}

	return st
}

func findWindowsRegisteredProxy(spec ProxyClientSpec) (exePath, displayVersion string) {
	for _, root := range []registry.Key{registry.CURRENT_USER, registry.LOCAL_MACHINE} {
		for _, view := range []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY} {
			for _, exeName := range spec.WindowsExeNames {
				key, err := registry.OpenKey(root, `Software\Microsoft\Windows\CurrentVersion\App Paths\`+exeName, registry.READ|view)
				if err == nil {
					val, _, _ := key.GetStringValue("")
					key.Close()
					if p := proxyRegistryExecutable(val, exeName); p != "" && exePath == "" {
						exePath = p
					}
				}
			}
			key, err := registry.OpenKey(root, `Software\Microsoft\Windows\CurrentVersion\Uninstall`, registry.READ|view)
			if err != nil {
				continue
			}
			names, _ := key.ReadSubKeyNames(-1)
			for _, sub := range names {
				item, openErr := registry.OpenKey(key, sub, registry.READ|view)
				if openErr != nil {
					continue
				}
				dispName, _, _ := item.GetStringValue("DisplayName")
				dispVer, _, _ := item.GetStringValue("DisplayVersion")
				location, _, _ := item.GetStringValue("InstallLocation")
				icon, _, _ := item.GetStringValue("DisplayIcon")
				item.Close()

				matchedByExe := ""
				for _, exeName := range spec.WindowsExeNames {
					for _, candidate := range []string{filepath.Join(expandProxyRegistryPath(location), exeName), icon} {
						if p := proxyRegistryExecutable(candidate, exeName); p != "" {
							matchedByExe = p
							break
						}
					}
					if matchedByExe != "" {
						break
					}
				}
				matchedByName := false
				if dispName != "" {
					for _, hint := range spec.RegistryHints {
						if strings.Contains(strings.ToLower(dispName), strings.ToLower(hint)) {
							matchedByName = true
							break
						}
					}
				}
				if matchedByExe != "" || matchedByName {
					if matchedByExe != "" && exePath == "" {
						exePath = matchedByExe
					}
					if dispVer != "" && displayVersion == "" {
						displayVersion = dispVer
					}
					if exePath != "" && displayVersion != "" {
						key.Close()
						return exePath, displayVersion
					}
				}
			}
			key.Close()
		}
	}
	return exePath, displayVersion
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
