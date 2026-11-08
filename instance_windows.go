package main

import (
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func anotherNetRouterRunning() bool {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(snapshot)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err = windows.Process32First(snapshot, &entry); err != nil {
		return false
	}
	for {
		name := strings.TrimRight(windows.UTF16ToString(entry.ExeFile[:]), "\x00")
		if strings.EqualFold(name, "Net Router.exe") && entry.ProcessID != uint32(os.Getpid()) {
			return true
		}
		if err = windows.Process32Next(snapshot, &entry); err != nil {
			return false
		}
	}
}
