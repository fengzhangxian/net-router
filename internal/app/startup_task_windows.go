package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// The Windows PowerShell module that wraps the Task Scheduler ships with
// Windows PowerShell 5.1, which is an optional feature on modern Windows.
// Net Router drives the in-box schtasks.exe instead, so the startup entry keeps
// working on machines where 5.1 has been removed. Task definitions move
// through a UTF-16 file rather than the console, which removes the code page
// dependency the PowerShell path had.

type schtasksOutput struct {
	stdout []byte
	stderr []byte
}

func system32Path(name string) (string, error) {
	windowsDir, err := windows.GetWindowsDirectory()
	if err != nil {
		return "", fmt.Errorf("读取 Windows 系统目录失败：%w", err)
	}
	return filepath.Join(windowsDir, "System32", name), nil
}

const schtasksTimeout = 15 * time.Second

// runSchtasks invokes the scheduler CLI without showing a console window. The
// messages it prints are localized, so callers act on the exit status and on
// structural checks instead of matching text.
func runSchtasks(args ...string) (schtasksOutput, error) {
	var result schtasksOutput
	path, err := system32Path("schtasks.exe")
	if err != nil {
		return result, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), schtasksTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, path, args...)
	command.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	runErr := command.Run()
	result.stdout = stdout.Bytes()
	result.stderr = stderr.Bytes()
	if runErr != nil && ctx.Err() == context.DeadlineExceeded {
		return result, fmt.Errorf("计划任务命令执行超时：%w", ctx.Err())
	}
	return result, runErr
}

func schtasksDetail(result schtasksOutput, runErr error) string {
	for _, raw := range [][]byte{result.stderr, result.stdout} {
		if text := strings.TrimSpace(decodeWindowsConsoleText(raw)); text != "" {
			return text
		}
	}
	if runErr != nil {
		return runErr.Error()
	}
	return "系统未返回详细原因"
}

// startupTaskRegistered checks the scheduler database directly. It separates
// "task is missing" from "the command failed" because schtasks reports both
// with the same exit status.
func startupTaskRegistered() (bool, error) {
	path, err := system32Path(filepath.Join("Tasks", startupTaskName))
	if err != nil {
		return false, err
	}
	if _, err = os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func containsTaskXML(raw []byte) bool {
	text := decodeWindowsConsoleText(raw)
	return strings.Contains(text, "<Task ") || strings.Contains(text, "<Task>")
}

func queryStartupTask() ([]byte, bool, error) {
	// Fast path: read the Task Scheduler XML directly from System32\Tasks
	// (~0.1ms) instead of spawning schtasks.exe (~200-400ms) on every check.
	if taskPath, pathErr := system32Path(filepath.Join("Tasks", startupTaskName)); pathErr == nil {
		if raw, readErr := os.ReadFile(taskPath); readErr == nil && containsTaskXML(raw) {
			return raw, true, nil
		} else if errors.Is(readErr, os.ErrNotExist) {
			return nil, false, nil
		}
	}
	result, runErr := runSchtasks("/Query", "/TN", startupTaskName, "/XML")
	if runErr == nil && containsTaskXML(result.stdout) {
		return result.stdout, true, nil
	}
	registered, checkErr := startupTaskRegistered()
	if checkErr == nil && !registered {
		return nil, false, nil
	}
	if checkErr != nil {
		return nil, false, fmt.Errorf("读取计划任务失败：%s（状态检查：%v）", schtasksDetail(result, runErr), checkErr)
	}
	return nil, false, fmt.Errorf("读取计划任务失败：%s", schtasksDetail(result, runErr))
}

func registerStartupTask(dataDir, xmlText string) error {
	path, err := writeTaskXMLFile(dataDir, xmlText)
	if err != nil {
		return err
	}
	defer os.Remove(path)
	result, runErr := runSchtasks("/Create", "/TN", startupTaskName, "/XML", path, "/F")
	if runErr != nil {
		return fmt.Errorf("创建计划任务失败：%s", schtasksDetail(result, runErr))
	}
	return nil
}

func deleteStartupTask() error {
	result, runErr := runSchtasks("/Delete", "/TN", startupTaskName, "/F")
	if runErr == nil {
		return nil
	}
	registered, checkErr := startupTaskRegistered()
	if checkErr == nil && !registered {
		return nil
	}
	if checkErr != nil {
		return fmt.Errorf("删除计划任务失败：%s（状态检查：%v）", schtasksDetail(result, runErr), checkErr)
	}
	return fmt.Errorf("删除计划任务失败：%s", schtasksDetail(result, runErr))
}

func setStartupTaskEnabled(enabled bool) error {
	verb := "/DISABLE"
	if enabled {
		verb = "/ENABLE"
	}
	result, runErr := runSchtasks("/Change", "/TN", startupTaskName, verb)
	if runErr != nil {
		return fmt.Errorf("更新计划任务状态失败：%s", schtasksDetail(result, runErr))
	}
	return nil
}
