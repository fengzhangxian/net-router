//go:build windows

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

	"golang.org/x/sys/windows"
)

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

// launchDownloadedUpdate starts a detached Windows helper that waits for the
// current Net Router process to exit cleanly, then either runs the NSIS setup
// executable or swaps the portable binary in place and relaunches it.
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
	pid := os.Getpid()
	scriptPath := filepath.Join(updatesDir, "apply-update.cmd")

	var script string
	if isInstaller {
		// Wait until current PID disappears (up to ~10s) before starting NSIS so
		// the installer never encounters "Net Router is still running".
		script = fmt.Sprintf(`@echo off
chcp 65001 >nul
set "TARGET_PID=%d"
for /L %%%%i in (1,1,20) do (
  tasklist /FI "PID eq %%TARGET_PID%%" /NH 2>nul | find /I "%%TARGET_PID%%" >nul
  if errorlevel 1 goto :launch
  ping -n 2 127.0.0.1 >nul
)
:launch
start "" "%s"
del /F /Q "%%~f0" >nul 2>&1
`, pid, downloadedPath)
	} else {
		backupExe := currentExe + ".old"
		script = fmt.Sprintf(`@echo off
chcp 65001 >nul
set "TARGET_PID=%d"
for /L %%%%i in (1,1,20) do (
  tasklist /FI "PID eq %%TARGET_PID%%" /NH 2>nul | find /I "%%TARGET_PID%%" >nul
  if errorlevel 1 goto :swap
  ping -n 2 127.0.0.1 >nul
)
:swap
del /F /Q "%s" >nul 2>&1
move /Y "%s" "%s" >nul 2>&1
move /Y "%s" "%s" >nul 2>&1
if exist "%s" (
  start "" "%s"
  ping -n 2 127.0.0.1 >nul
  del /F /Q "%s" >nul 2>&1
) else (
  move /Y "%s" "%s" >nul 2>&1
)
del /F /Q "%%~f0" >nul 2>&1
`, pid, backupExe, currentExe, backupExe, downloadedPath, currentExe, currentExe, currentExe, backupExe, backupExe, currentExe)
	}

	if err := os.WriteFile(scriptPath, []byte(script), 0600); err != nil {
		return fmt.Errorf("写入更新启动脚本失败：%w", err)
	}

	cmd := exec.Command("cmd.exe", "/C", scriptPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW | windows.DETACHED_PROCESS,
	}
	if err := cmd.Start(); err != nil {
		_ = os.Remove(scriptPath)
		return fmt.Errorf("启动更新程序失败（PID %s）：%w", strconv.Itoa(pid), err)
	}
	return nil
}
