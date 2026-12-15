//go:build !windows

package app

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

var plistShortVersionRe = regexp.MustCompile(`<key>CFBundleShortVersionString</key>\s*<string>([^<]+)</string>`)

func detectSingleProxyClient(spec ProxyClientSpec, dataRoot string, settings AppSettings, managed managedProxyInstallRecord) ProxyClientStatus {
	st := ProxyClientStatus{Spec: spec}

	// 1. Check explicit configured path if it belongs to this client.
	for _, explicit := range []string{settings.ProxyExecutablePath, settings.FlClashExePath} {
		if explicit = strings.TrimSpace(explicit); isDarwinExecutableOrApp(explicit) {
			if matched, ok := proxyClientByExecutable(explicit); ok && matched.ID == spec.ID {
				st.Installed = true
				st.ExecutablePath = explicit
				break
			}
		}
	}

	// 2. Check /Applications and ~/Applications.
	if st.ExecutablePath == "" {
		home, _ := os.UserHomeDir()
		for _, appName := range spec.DarwinAppNames {
			candidates := []string{filepath.Join("/Applications", appName)}
			if home != "" {
				candidates = append(candidates, filepath.Join(home, "Applications", appName))
			}
			for _, c := range candidates {
				if isDarwinExecutableOrApp(c) {
					st.Installed = true
					st.ExecutablePath = c
					break
				}
			}
			if st.ExecutablePath != "" {
				break
			}
		}
	}

	// 3. Check managed directory.
	if st.ExecutablePath == "" && managed.ExecutablePath != "" && isDarwinExecutableOrApp(managed.ExecutablePath) {
		st.Installed = true
		st.ExecutablePath = managed.ExecutablePath
	}

	// 4. Running status.
	for _, appName := range spec.DarwinAppNames {
		if pids, ok := darwinProcessPIDs(appName); ok && len(pids) > 0 {
			st.Running = true
			break
		}
	}

	// 5. Local version from Info.plist or managed state.
	if st.ExecutablePath != "" && strings.HasSuffix(strings.ToLower(st.ExecutablePath), ".app") {
		if raw, err := os.ReadFile(filepath.Join(st.ExecutablePath, "Contents", "Info.plist")); err == nil {
			if m := plistShortVersionRe.FindSubmatch(raw); len(m) == 2 {
				st.InstalledVersion = normalizeProxyVersion(string(m[1]))
			}
		}
	}
	if st.InstalledVersion == "" && managed.Version != "" {
		st.InstalledVersion = normalizeProxyVersion(managed.Version)
	}
	return st
}

func normalizeProxyVersion(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if idx := strings.IndexAny(s, " \t+"); idx > 0 {
		s = s[:idx]
	}
	return strings.TrimSpace(s)
}

func installDownloadedProxyPackage(dataRoot string, spec ProxyClientSpec, downloadedPath, version string, isPortableZip bool) (string, string, error) {
	if _, statErr := os.Stat(downloadedPath); statErr != nil {
		return "", "", fmt.Errorf("安装包不存在：%w", statErr)
	}
	if isPortableZip || strings.EqualFold(filepath.Ext(downloadedPath), ".zip") {
		targetDir := filepath.Join(managedProxyAppsRoot(dataRoot), spec.ID)
		exe, extErr := extractPortableProxyZip(downloadedPath, targetDir, spec.DarwinAppNames)
		if extErr != nil {
			return "", "", extErr
		}
		_ = saveManagedProxyInstallRecord(dataRoot, spec.ID, version, exe)
		return exe, fmt.Sprintf("已解压 %s %s 到 %s", spec.Name, version, targetDir), nil
	}
	if err := exec.Command("/usr/bin/open", downloadedPath).Start(); err != nil {
		return "", "", fmt.Errorf("打开安装包失败：%w", err)
	}
	_ = saveManagedProxyInstallRecord(dataRoot, spec.ID, version, "")
	return "", fmt.Sprintf("已打开 %s %s 安装包，完成安装后点击「重新扫描」即可识别", spec.Name, version), nil
}

func launchProxyClientApp(appPath string) error {
	if strings.TrimSpace(appPath) == "" {
		return fmt.Errorf("未找到可执行路径")
	}
	return exec.Command("/usr/bin/open", "-a", appPath).Start()
}
