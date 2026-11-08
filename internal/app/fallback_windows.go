package app

import (
	"net-router/internal/network"
	"strings"
)

func resolveEffectiveMode(dataRoot string, scheme DesktopScheme, snapshot network.Snapshot, settings AppSettings) (string, string) {
	if scheme.Mode != "split" || !settings.AutoFallback {
		return scheme.Mode, ""
	}
	wifi, err := snapshot.Adapter(scheme.WifiID)
	if err != nil || !wifi.Up {
		return "wired", "备用无线网卡不可用"
	}
	if !profileConfigured(scheme) {
		return scheme.Mode, ""
	}
	tunnelUp := false
	for _, adapter := range snapshot.Adapters {
		label := strings.ToLower(adapter.Name + " " + adapter.Description)
		if strings.Contains(label, "flclash") && adapter.Up {
			tunnelUp = true
			break
		}
	}
	if !tunnelUp {
		return "wired", "代理隧道不可用"
	}
	if err := checkFlClashController(dataRoot); err != nil {
		return "wired", "FlClash 控制服务不可用"
	}
	return scheme.Mode, ""
}
