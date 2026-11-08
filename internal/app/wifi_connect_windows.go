package app

import (
	"fmt"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"net-router/internal/network"
)

// connectWifiProfile asks Windows to join a saved wireless profile.
func connectWifiProfile(ssid string) error {
	ssid = strings.TrimSpace(ssid)
	if ssid == "" {
		return nil
	}
	if !isElevated() {
		return ErrElevationRequired
	}
	command := exec.Command("netsh.exe", "wlan", "connect", "name="+ssid)
	command.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
	output, err := command.CombinedOutput()
	if err != nil {
		message := strings.TrimSpace(string(output))
		if message == "" {
			message = err.Error()
		}
		return fmt.Errorf("连接无线网络 %s 失败：%s", ssid, message)
	}
	return nil
}

// waitForWifiAdapter waits until the wireless adapter reports an active link.
func waitForWifiAdapter(adapterID string, timeout time.Duration) bool {
	if strings.TrimSpace(adapterID) == "" {
		return false
	}
	deadline := time.Now().Add(timeout)
	for {
		snapshot, err := (network.WindowsNetwork{}).Snapshot()
		if err == nil {
			if adapter, adapterErr := snapshot.Adapter(adapterID); adapterErr == nil && adapter.Up {
				return true
			}
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Second)
	}
}
