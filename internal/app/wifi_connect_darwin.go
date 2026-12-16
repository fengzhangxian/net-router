//go:build darwin

package app

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"net-router/internal/network"
)

var ErrDesktopLocationRequired = errors.New("系统未允许访问位置信息，无法连接无线网络")

func desktopLocationAccessEnabled() bool { return true }
func wifiLocationUsable() bool           { return true }
func enableDesktopLocationAccess(string) error {
	return nil
}

func listSavedWifiProfiles(_ network.Snapshot) []string {
	return nil
}

func connectWifiProfile(ssid string, interfaceID string) error {
	ssid = strings.TrimSpace(ssid)
	if ssid == "" {
		return nil
	}
	dev := strings.TrimSpace(interfaceID)
	if dev == "" {
		dev = "en0"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/networksetup", "-setairportnetwork", dev, ssid).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("连接无线网络 %s 失败：%s", ssid, msg)
	}
	return nil
}

func waitForWifiAdapter(adapterID string, timeout time.Duration) bool {
	if strings.TrimSpace(adapterID) == "" {
		return false
	}
	netMac := network.DarwinNetwork{}
	deadline := time.Now().Add(timeout)
	step := 100 * time.Millisecond
	for {
		if up, err := netMac.AdapterUp(adapterID); err == nil && up {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(step)
		if step < 500*time.Millisecond {
			step *= 2
			if step > 500*time.Millisecond {
				step = 500 * time.Millisecond
			}
		}
	}
}
