//go:build darwin

package app

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const updaterHelperDarwinName = "net-router-updater"

func openExternalURL(raw string) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (!strings.EqualFold(parsed.Scheme, "https") && !strings.EqualFold(parsed.Scheme, "http")) || parsed.Host == "" {
		return errors.New("无效的外部链接")
	}
	return exec.Command("/usr/bin/open", parsed.String()).Start()
}

func openLocalDir(dir string) error {
	clean := filepath.Clean(strings.TrimSpace(dir))
	if clean == "" || clean == "." {
		return errors.New("无效目录")
	}
	return exec.Command("/usr/bin/open", clean).Start()
}

func darwinAppBundlePath(exePath string) string {
	clean := filepath.Clean(exePath)
	// Match .../Net Router.app/Contents/MacOS/Net Router
	if filepath.Base(filepath.Dir(clean)) == "MacOS" && filepath.Base(filepath.Dir(filepath.Dir(clean))) == "Contents" {
		bundle := filepath.Dir(filepath.Dir(filepath.Dir(clean)))
		if strings.HasSuffix(strings.ToLower(bundle), ".app") {
			return bundle
		}
	}
	return ""
}

func launchDownloadedUpdate(downloadedPath string, isInstaller bool, updatesDir string) error {
	if _, err := os.Stat(downloadedPath); err != nil {
		return fmt.Errorf("更新文件不存在：%w", err)
	}
	lower := strings.ToLower(downloadedPath)
	// For .dmg disk images, mount and open in Finder so the user can drag into Applications.
	if strings.HasSuffix(lower, ".dmg") {
		if err := exec.Command("/usr/bin/open", downloadedPath).Start(); err != nil {
			return fmt.Errorf("打开 macOS 安装镜像失败：%w", err)
		}
		return nil
	}
	// For .zip bundles, spawn a detached self-helper to wait for exit, swap the .app, and relaunch.
	currentExe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("无法定位当前程序路径：%w", err)
	}
	if resolved, evalErr := filepath.EvalSymlinks(currentExe); evalErr == nil {
		currentExe = resolved
	}
	helperPath := filepath.Join(updatesDir, updaterHelperDarwinName)
	rawExe, err := os.ReadFile(currentExe)
	if err != nil {
		return fmt.Errorf("准备 macOS 更新程序失败：%w", err)
	}
	if err := os.WriteFile(helperPath, rawExe, 0700); err != nil {
		return fmt.Errorf("写入 macOS 更新辅助程序失败：%w", err)
	}
	args := []string{
		"--apply-update",
		"--update-pid", strconv.Itoa(os.Getpid()),
		"--update-file", downloadedPath,
		"--update-target", currentExe,
		"--update-installer=" + strconv.FormatBool(isInstaller),
	}
	cmd := exec.Command(helperPath, args...)
	cmd.Dir = updatesDir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		_ = os.Remove(helperPath)
		return fmt.Errorf("启动更新辅助程序失败：%w", err)
	}
	_ = cmd.Process.Release()
	return nil
}

func waitForPIDExitDarwin(pid int, timeout time.Duration) {
	if pid <= 0 {
		return
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); err != nil {
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func runApplyUpdateHelper(parentPID int, downloadedPath, targetExe string, isInstaller bool) {
	updatesDir := filepath.Dir(downloadedPath)
	waitForPIDExitDarwin(parentPID, 20*time.Second)
	time.Sleep(300 * time.Millisecond)

	targetBundle := darwinAppBundlePath(targetExe)
	if targetBundle == "" || !strings.HasSuffix(strings.ToLower(downloadedPath), ".zip") {
		_ = exec.Command("/usr/bin/open", downloadedPath).Start()
		return
	}

	extractDir := filepath.Join(updatesDir, "extracted")
	_ = os.RemoveAll(extractDir)
	if err := os.MkdirAll(extractDir, 0700); err != nil {
		_ = exec.Command("/usr/bin/open", downloadedPath).Start()
		return
	}
	defer os.RemoveAll(extractDir)

	// ditto preserves macOS code signatures, symlinks, and bundle metadata cleanly.
	if err := exec.Command("/usr/bin/ditto", "-xk", downloadedPath, extractDir).Run(); err != nil {
		_ = exec.Command("/usr/bin/open", downloadedPath).Start()
		return
	}
	var newApp string
	if entries, err := os.ReadDir(extractDir); err == nil {
		for _, e := range entries {
			if e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".app") {
				newApp = filepath.Join(extractDir, e.Name())
				break
			}
		}
	}
	if newApp == "" {
		_ = exec.Command("/usr/bin/open", downloadedPath).Start()
		return
	}
	backupBundle := targetBundle + ".old"
	_ = os.RemoveAll(backupBundle)
	if err := os.Rename(targetBundle, backupBundle); err != nil {
		_ = exec.Command("/usr/bin/open", downloadedPath).Start()
		return
	}
	if err := exec.Command("/usr/bin/ditto", newApp, targetBundle).Run(); err != nil {
		_ = os.RemoveAll(targetBundle)
		_ = os.Rename(backupBundle, targetBundle)
		_ = exec.Command("/usr/bin/open", downloadedPath).Start()
		return
	}
	_ = os.RemoveAll(backupBundle)
	_ = os.Remove(downloadedPath)
	_ = exec.Command("/usr/bin/xattr", "-dr", "com.apple.quarantine", targetBundle).Run()
	_ = exec.Command("/usr/bin/open", "-n", targetBundle).Start()
}

func cleanupUpdateArtifacts(dataRoot string) {
	updatesDir := filepath.Join(dataRoot, "updates")
	_ = os.Remove(filepath.Join(updatesDir, updaterHelperDarwinName))
	_ = os.RemoveAll(filepath.Join(updatesDir, "extracted"))
}
