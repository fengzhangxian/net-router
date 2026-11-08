package app

import (
	"fmt"
	"golang.org/x/sys/windows"
	"os"
)

func isElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }
func requestElevation(dataRoot string) error {
	return requestElevationArgs([]string{"--elevated", "--data-dir", dataRoot}...)
}

func requestElevationArgs(args ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	operation, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	paramText := ""
	for _, arg := range args {
		if paramText != "" {
			paramText += " "
		}
		paramText += windows.EscapeArg(arg)
	}
	if paramText != "" {
		paramText += " "
	}
	paramText += "--allow-existing"
	params, _ := windows.UTF16PtrFromString(paramText)
	if err = windows.ShellExecute(0, operation, file, params, nil, windows.SW_SHOWNORMAL); err != nil {
		return fmt.Errorf("管理员窗口未打开：%w", err)
	}
	return nil
}
