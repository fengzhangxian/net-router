package app

import (
	"net-router/internal/network"
	"net/netip"
	"strings"
)

// adapterCarriesTraffic reports whether the adapter is connected and has an
// IPv4 default route. A cable that is plugged in but never received a DHCP
// lease (a dead switch port, for example) cannot carry traffic and must not be
// treated as the primary line.
func adapterCarriesTraffic(snapshot network.Snapshot, id string) bool {
	if strings.TrimSpace(id) == "" {
		return false
	}
	adapter, err := snapshot.Adapter(id)
	if err != nil || !adapter.Up {
		return false
	}
	for _, route := range snapshot.Routes {
		if route.InterfaceID != adapter.ID || route.Prefix != "0.0.0.0/0" {
			continue
		}
		address, parseErr := netip.ParseAddr(route.NextHop)
		if parseErr == nil && address.Is4() && !address.IsUnspecified() {
			return true
		}
	}
	return false
}

// hasUsableLine reports whether either configured physical line can currently
// carry traffic.
func hasUsableLine(snapshot network.Snapshot, scheme DesktopScheme) bool {
	return adapterCarriesTraffic(snapshot, scheme.WiredID) || adapterCarriesTraffic(snapshot, scheme.WifiID)
}

// effectiveModeDirect reports whether the effective mode sends ordinary
// traffic directly over the physical line instead of following subscription
// rules. The temporary wireless line keeps the persisted policy: a wired
// scheme that prefers direct traffic stays direct over Wi-Fi.
func effectiveModeDirect(persistedMode, effectiveMode string) bool {
	return effectiveMode == "wired" || (effectiveMode == "wifi" && persistedMode == "wired")
}

func resolveEffectiveMode(dataRoot string, scheme DesktopScheme, snapshot network.Snapshot, settings AppSettings) (string, string) {
	wiredUsable := adapterCarriesTraffic(snapshot, scheme.WiredID)
	wifiUsable := adapterCarriesTraffic(snapshot, scheme.WifiID)
	// The wireless line takes over whenever the wired line cannot carry
	// traffic, even before the failover option is consulted: without it the
	// machine would keep a dead primary configuration.
	if !wiredUsable && wifiUsable {
		return "wifi", "有线线路不可用，使用无线线路"
	}
	if scheme.Mode != "split" || !settings.AutoFallback {
		return scheme.Mode, ""
	}
	if !wifiUsable {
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
