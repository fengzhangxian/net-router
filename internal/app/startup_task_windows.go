package app

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

func queryStartupTask() ([]byte, bool, error) {
	script := `
$ErrorActionPreference = 'Stop'
$task = Get-ScheduledTask -TaskName '` + startupTaskName + `' -ErrorAction SilentlyContinue
if ($null -eq $task) { exit 3 }
$raw = Export-ScheduledTask -TaskName '` + startupTaskName + `' -ErrorAction Stop
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::Out.Write($raw)
`
	var stderr bytes.Buffer
	output, err := runStartupPowerShell(script, &stderr)
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 3 {
			return nil, false, nil
		}
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = err.Error()
		}
		return nil, false, fmt.Errorf("读取计划任务失败：%s", detail)
	}
	return output, true, nil
}

func registerStartupTask(xmlText string) error {
	encodedXML := base64.StdEncoding.EncodeToString([]byte(xmlText))
	script := `
$ErrorActionPreference = 'Stop'
$xml = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('` + encodedXML + `'))
Register-ScheduledTask -TaskName '` + startupTaskName + `' -Xml $xml -Force | Out-Null
`
	if _, err := runStartupPowerShell(script, nil); err != nil {
		return fmt.Errorf("创建计划任务失败：%w", err)
	}
	return nil
}

func deleteStartupTask() error {
	script := `
$ErrorActionPreference = 'Stop'
$task = Get-ScheduledTask -TaskName '` + startupTaskName + `' -ErrorAction SilentlyContinue
if ($null -ne $task) {
    Unregister-ScheduledTask -TaskName '` + startupTaskName + `' -Confirm:$false -ErrorAction Stop
}
`
	if _, err := runStartupPowerShell(script, nil); err != nil {
		return fmt.Errorf("删除计划任务失败：%w", err)
	}
	return nil
}

func setStartupTaskEnabled(enabled bool) error {
	verb := "Disable-ScheduledTask"
	if enabled {
		verb = "Enable-ScheduledTask"
	}
	script := `
$ErrorActionPreference = 'Stop'
try {
    ` + verb + ` -TaskName '` + startupTaskName + `' -ErrorAction Stop | Out-Null
} catch {
    [Console]::Error.Write($_.Exception.Message)
    exit 4
}
`
	var stderr bytes.Buffer
	if _, err := runStartupPowerShell(script, &stderr); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = err.Error()
		}
		return fmt.Errorf("更新计划任务状态失败：%s", detail)
	}
	return nil
}

func runStartupPowerShell(script string, stderr *bytes.Buffer) ([]byte, error) {
	units := utf16.Encode([]rune(script))
	raw := make([]byte, len(units)*2)
	for i, unit := range units {
		raw[i*2] = byte(unit)
		raw[i*2+1] = byte(unit >> 8)
	}
	encoded := base64.StdEncoding.EncodeToString(raw)
	windowsDir, err := windows.GetWindowsDirectory()
	if err != nil {
		return nil, fmt.Errorf("读取 Windows 系统目录失败：%w", err)
	}
	cmd := exec.Command(
		filepath.Join(windowsDir, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
		"-NoProfile",
		"-NonInteractive",
		"-EncodedCommand", encoded,
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
	if stderr != nil {
		cmd.Stderr = stderr
	}
	return cmd.Output()
}
