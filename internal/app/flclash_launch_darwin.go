//go:build darwin

package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"net-router/internal/network"
)

const flClashLaunchTimeout = 45 * time.Second
const defaultProxyExecutableName = "FlClash"

func isDarwinExecutableOrApp(path string) bool {
	path = strings.TrimSpace(path)
	if !filepath.IsAbs(path) {
		return false
	}
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	if info.IsDir() {
		return strings.HasSuffix(strings.ToLower(path), ".app")
	}
	return info.Mode()&0111 != 0
}

func detectFlClashExecutable(settings AppSettings) string {
	for _, explicit := range []string{settings.ProxyExecutablePath, settings.FlClashExePath} {
		if explicit = strings.TrimSpace(explicit); isDarwinExecutableOrApp(explicit) {
			return explicit
		}
	}
	home, _ := os.UserHomeDir()
	rawName := strings.TrimSpace(settings.ProxyExecutableName)
	if rawName != "" {
		name := rawName
		if strings.EqualFold(filepath.Ext(name), ".exe") {
			name = name[:len(name)-len(".exe")]
		}
		baseApp := name
		if !strings.HasSuffix(strings.ToLower(baseApp), ".app") {
			baseApp += ".app"
		}
		var candidates []string
		candidates = append(candidates, filepath.Join("/Applications", baseApp))
		if home != "" {
			candidates = append(candidates, filepath.Join(home, "Applications", baseApp))
		}
		for _, candidate := range candidates {
			if isDarwinExecutableOrApp(candidate) {
				return candidate
			}
		}
		if found, err := exec.LookPath(name); err == nil && isDarwinExecutableOrApp(found) {
			return found
		}
		return ""
	}

	var appNames []string
	if spec, ok := proxyClientByID(settings.ProxyClientID); ok {
		appNames = append(appNames, spec.DarwinAppNames...)
	} else {
		for _, spec := range OpenSourceProxyCatalog {
			if spec.SupportsController {
				appNames = append(appNames, spec.DarwinAppNames...)
			}
		}
	}
	for _, appName := range appNames {
		candidates := []string{filepath.Join("/Applications", appName)}
		if home != "" {
			candidates = append(candidates, filepath.Join(home, "Applications", appName))
		}
		for _, candidate := range candidates {
			if isDarwinExecutableOrApp(candidate) {
				return candidate
			}
		}
	}
	return ""
}

func WaitForProxyTunnel(dataRoot string, settings AppSettings, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		snapshot, err := network.DefaultNetwork().Snapshot()
		if err == nil && ResolveProxyTunnel(dataRoot, snapshot, settings).Online() {
			return true
		}
		time.Sleep(time.Second)
	}
	return false
}

func darwinProcessPIDs(name string) ([]uint32, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/bin/ps", "-axo", "pid=,comm=").Output()
	if err != nil {
		return nil, false
	}
	target := strings.ToLower(strings.TrimSuffix(filepath.Base(name), ".app"))
	var pids []uint32
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		pidNum, convErr := strconv.ParseUint(fields[0], 10, 32)
		if convErr != nil {
			continue
		}
		comm := strings.ToLower(filepath.Base(strings.Join(fields[1:], " ")))
		if comm == target {
			pids = append(pids, uint32(pidNum))
		}
	}
	return pids, true
}

func processStartTime(pid uint32) (time.Time, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/bin/ps", "-p", strconv.FormatUint(uint64(pid), 10), "-o", "lstart=").Output()
	if err != nil {
		return time.Time{}, false
	}
	raw := strings.TrimSpace(string(out))
	if raw == "" {
		return time.Time{}, false
	}
	if t, err := time.ParseInLocation("Mon Jan _2 15:04:05 2006", raw, time.Local); err == nil {
		return t, true
	}
	return time.Time{}, false
}

func startDarwinProxyExecutable(path string) error {
	if strings.HasSuffix(strings.ToLower(path), ".app") {
		cmd := exec.Command("/usr/bin/open", "-a", path)
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("启动代理应用失败：%w", err)
		}
		return nil
	}
	cmd := exec.Command(path)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("启动代理程序失败：%w", err)
	}
	_ = cmd.Process.Release()
	return nil
}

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
		return "", errors.New("未找到代理程序，请在设置中填写代理应用（.app 或可执行文件）路径")
	}
	pids, known := darwinProcessPIDs(path)
	if !known {
		return path, errors.New("无法确认代理程序是否已在运行，已跳过自动启动；请稍后重试")
	}
	launched := false
	if len(pids) == 0 {
		if startErr := startDarwinProxyExecutable(path); startErr != nil {
			return path, startErr
		}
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
		return path, errors.New("代理程序已启动，但控制器仍未就绪")
	}
	return path, errors.New("代理程序已在运行但控制器无法访问；请检查控制器地址、端口与密钥设置")
}
