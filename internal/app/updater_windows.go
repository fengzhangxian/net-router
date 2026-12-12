//go:build windows

package app

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

const updaterHelperExeName = "net-router-updater.exe"

func openExternalURL(raw string) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (!strings.EqualFold(parsed.Scheme, "https") && !strings.EqualFold(parsed.Scheme, "http")) || parsed.Host == "" {
		return errors.New("无效的外部链接")
	}
	verb, err := windows.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	target, err := windows.UTF16PtrFromString(parsed.String())
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verb, target, nil, nil, windows.SW_SHOWNORMAL)
}

func openLocalDir(dir string) error {
	clean := filepath.Clean(strings.TrimSpace(dir))
	if clean == "" || clean == "." {
		return errors.New("无效目录")
	}
	verb, err := windows.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	target, err := windows.UTF16PtrFromString(clean)
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verb, target, nil, nil, windows.SW_SHOWNORMAL)
}

func shellLaunchExe(exePath, workDir string) error {
	verb, err := windows.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	file, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return err
	}
	var dir *uint16
	if strings.TrimSpace(workDir) != "" {
		if dir, err = windows.UTF16PtrFromString(workDir); err != nil {
			return err
		}
	}
	return windows.ShellExecute(0, verb, file, nil, dir, windows.SW_SHOWNORMAL)
}

func copyFileAtomic(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
		return err
	}
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0700)
	if err != nil {
		return err
	}
	if _, err = io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err = out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err = os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// launchDownloadedUpdate copies the running GUI-subsystem binary to updatesDir
// and launches it with --apply-update so NO cmd.exe or console window ever
// appears. The helper waits for the current PID at the Windows kernel level,
// silently installs or swaps the binary, and relaunches the updated app.
func launchDownloadedUpdate(downloadedPath string, isInstaller bool, updatesDir string) error {
	if _, err := os.Stat(downloadedPath); err != nil {
		return fmt.Errorf("更新文件不存在：%w", err)
	}
	currentExe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("无法定位当前程序路径：%w", err)
	}
	if resolved, evalErr := filepath.EvalSymlinks(currentExe); evalErr == nil {
		currentExe = resolved
	}
	helperPath := filepath.Join(updatesDir, updaterHelperExeName)
	if err := copyFileAtomic(currentExe, helperPath); err != nil {
		return fmt.Errorf("准备静默更新辅助程序失败：%w", err)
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
	if err := cmd.Start(); err != nil {
		_ = os.Remove(helperPath)
		return fmt.Errorf("启动更新辅助程序失败：%w", err)
	}
	_ = cmd.Process.Release()
	return nil
}

func appendUpdateLog(updatesDir, message string) {
	if strings.TrimSpace(updatesDir) == "" {
		return
	}
	_ = os.MkdirAll(updatesDir, 0700)
	line := fmt.Sprintf("%s %s\n", time.Now().Format(time.RFC3339), message)
	f, err := os.OpenFile(filepath.Join(updatesDir, "update.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	_, _ = f.WriteString(line)
	_ = f.Close()
}

func waitForPIDExit(pid int, timeout time.Duration) {
	if pid <= 0 {
		return
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	ms := uint32(timeout / time.Millisecond)
	if ms == 0 {
		ms = 15000
	}
	_, _ = windows.WaitForSingleObject(h, ms)
}

func runApplyUpdateHelper(parentPID int, downloadedPath, targetExe string, isInstaller bool) {
	updatesDir := filepath.Dir(downloadedPath)
	appendUpdateLog(updatesDir, fmt.Sprintf("update helper started: parentPID=%d installer=%t file=%s target=%s", parentPID, isInstaller, downloadedPath, targetExe))

	waitForPIDExit(parentPID, 20*time.Second)
	// Allow Windows a brief moment to release all image section handles.
	time.Sleep(350 * time.Millisecond)

	if isInstaller {
		installDir := filepath.Dir(targetExe)
		cmd := exec.Command(downloadedPath)
		cmd.Dir = updatesDir
		cmd.SysProcAttr = &syscall.SysProcAttr{
			CmdLine: buildNSISSilentCmdLine(downloadedPath, installDir),
		}
		if err := cmd.Run(); err != nil {
			appendUpdateLog(updatesDir, fmt.Sprintf("silent NSIS failed (%v); falling back to interactive installer", err))
			_ = shellLaunchExe(downloadedPath, updatesDir)
			return
		}
		appendUpdateLog(updatesDir, "silent NSIS upgrade completed; relaunching "+targetExe)
		_ = os.Remove(downloadedPath)
		time.Sleep(300 * time.Millisecond)
		if err := shellLaunchExe(targetExe, installDir); err != nil {
			appendUpdateLog(updatesDir, fmt.Sprintf("relaunch failed: %v", err))
		}
		return
	}

	// Portable mode: swap executable atomically with retry and relaunch.
	backupExe := targetExe + ".old"
	var swapErr error
	for attempt := 0; attempt < 20; attempt++ {
		_ = os.Remove(backupExe)
		if err := os.Rename(targetExe, backupExe); err != nil {
			swapErr = err
			time.Sleep(150 * time.Millisecond)
			continue
		}
		if err := os.Rename(downloadedPath, targetExe); err != nil {
			// Cross-volume fallback: copy then remove downloadedPath.
			if copyErr := copyFileAtomic(downloadedPath, targetExe); copyErr != nil {
				_ = os.Rename(backupExe, targetExe)
				swapErr = copyErr
				time.Sleep(150 * time.Millisecond)
				continue
			}
			_ = os.Remove(downloadedPath)
		}
		swapErr = nil
		break
	}
	if swapErr != nil {
		appendUpdateLog(updatesDir, fmt.Sprintf("portable swap failed: %v", swapErr))
		return
	}
	appendUpdateLog(updatesDir, "portable swap completed; relaunching "+targetExe)
	if err := shellLaunchExe(targetExe, filepath.Dir(targetExe)); err != nil {
		appendUpdateLog(updatesDir, fmt.Sprintf("portable relaunch failed: %v", err))
	}
}

// cleanupUpdateArtifacts silently removes temporary updater helpers and old
// portable backups left over from a completed update.
func cleanupUpdateArtifacts(dataRoot string) {
	updatesDir := filepath.Join(dataRoot, "updates")
	_ = os.Remove(filepath.Join(updatesDir, updaterHelperExeName))
	_ = os.Remove(filepath.Join(updatesDir, "apply-update.cmd"))
	if exe, err := os.Executable(); err == nil && exe != "" {
		_ = os.Remove(exe + ".old")
	}
}
