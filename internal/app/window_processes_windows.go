package app

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

type WindowProgram struct {
	Title   string
	Process string
	Path    string
}

var (
	user32DLL               = windows.NewLazySystemDLL("user32.dll")
	procGetForegroundWindow = user32DLL.NewProc("GetForegroundWindow")
	procGetWindowTextLength = user32DLL.NewProc("GetWindowTextLengthW")
	procGetWindowText       = user32DLL.NewProc("GetWindowTextW")
	procGetWindowThreadPID  = user32DLL.NewProc("GetWindowThreadProcessId")
)

func foregroundWindowProgram() (WindowProgram, error) {
	hwnd, _, _ := procGetForegroundWindow.Call()
	if hwnd == 0 {
		return WindowProgram{}, fmt.Errorf("没有检测到前台窗口")
	}
	var pid uint32
	procGetWindowThreadPID.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	process, err := processName(pid)
	if err != nil {
		return WindowProgram{}, err
	}
	if strings.EqualFold(process, "Net Router.exe") {
		return WindowProgram{}, fmt.Errorf("检测到 Net Router 自身；请在倒计时内切换到目标程序")
	}
	path, _ := processImagePath(pid)
	return WindowProgram{Title: windowText(hwnd), Process: process, Path: path}, nil
}

func windowText(hwnd uintptr) string {
	length, _, _ := procGetWindowTextLength.Call(hwnd)
	if length == 0 {
		return ""
	}
	buffer := make([]uint16, length+1)
	procGetWindowText.Call(hwnd, uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)))
	return strings.TrimSpace(windows.UTF16ToString(buffer))
}

func processName(pid uint32) (string, error) {
	path, err := processImagePath(pid)
	if err != nil {
		return "", err
	}
	return filepath.Base(path), nil
}

func processImagePath(pid uint32) (string, error) {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(handle)
	buffer := make([]uint16, 32768)
	size := uint32(len(buffer))
	if err = windows.QueryFullProcessImageName(handle, 0, &buffer[0], &size); err != nil {
		return "", err
	}
	name := filepath.Base(windows.UTF16ToString(buffer[:size]))
	if name == "." || name == string(filepath.Separator) || name == "" {
		return "", os.ErrInvalid
	}
	return windows.UTF16ToString(buffer[:size]), nil
}
