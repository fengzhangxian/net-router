package app

import (
	"net-router/internal/network"
	"net/netip"
	"strconv"
	"strings"
)

// ProxyTunnelState keeps "we could not identify the tunnel" apart from "the
// tunnel is known to be down". Callers must not treat Unknown as Offline: an
// unrecognised tunnel is not a reason to move ordinary traffic to the direct
// line.
type ProxyTunnelState string

const (
	ProxyTunnelUnknown ProxyTunnelState = "unknown"
	ProxyTunnelOffline ProxyTunnelState = "offline"
	ProxyTunnelOnline  ProxyTunnelState = "online"
)

// ProxyTunnelResolution is the outcome of locating the proxy tunnel. Source is
// "configured" when the operator named the interface and "inferred" when the
// adapter type plus fake-IP addressing identified it.
type ProxyTunnelResolution struct {
	State   ProxyTunnelState
	Adapter network.Adapter
	Source  string
	Reason  string
}

func (r ProxyTunnelResolution) Online() bool { return r.State == ProxyTunnelOnline }

// ResolveProxyTunnel locates the proxy tunnel without relying on any vendor
// name. A configured interface wins; otherwise a tunnel-type adapter whose
// addresses overlap the effective fake-IP ranges is treated as the managed
// tunnel. When several adapters share that identity the first online one wins.
func ResolveProxyTunnel(snapshot network.Snapshot, settings AppSettings) ProxyTunnelResolution {
	if configured := strings.TrimSpace(settings.ProxyTunnelInterface); configured != "" {
		return resolveConfiguredProxyTunnel(snapshot, configured)
	}
	return inferProxyTunnel(snapshot, settings.FakeIPRanges)
}

// IsManagedProxyTunnelAdapter reports whether adapter is the tunnel this
// program manages, so callers can describe or exempt it without matching names.
func IsManagedProxyTunnelAdapter(snapshot network.Snapshot, settings AppSettings, adapter network.Adapter) bool {
	resolved := ResolveProxyTunnel(snapshot, settings)
	if !resolved.Online() {
		return false
	}
	if resolved.Adapter.ID != "" && strings.EqualFold(resolved.Adapter.ID, adapter.ID) {
		return true
	}
	return resolved.Adapter.LUID != 0 && resolved.Adapter.LUID == adapter.LUID
}

func resolveConfiguredProxyTunnel(snapshot network.Snapshot, configured string) ProxyTunnelResolution {
	var offline *network.Adapter
	for _, adapter := range snapshot.Adapters {
		if !adapterMatchesInterface(adapter, configured) {
			continue
		}
		if !adapter.Up {
			if offline == nil {
				copy := adapter
				offline = &copy
			}
			continue
		}
		return ProxyTunnelResolution{State: ProxyTunnelOnline, Adapter: adapter, Source: "configured"}
	}
	if offline != nil {
		return ProxyTunnelResolution{State: ProxyTunnelOffline, Adapter: *offline, Source: "configured", Reason: "已配置的代理隧道接口当前离线"}
	}
	return ProxyTunnelResolution{
		State: ProxyTunnelOffline, Source: "configured",
		Reason: "已配置的代理隧道接口 " + configured + " 未找到",
	}
}

// adapterMatchesInterface accepts a connection name, an interface GUID (the
// Adapter.ID form), or a decimal LUID, so the setting does not depend on how a
// particular Windows build exposes the adapter.
func adapterMatchesInterface(adapter network.Adapter, value string) bool {
	if strings.EqualFold(strings.TrimSpace(adapter.ID), value) {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(adapter.Name), value) {
		return true
	}
	return adapter.LUID != 0 && strconv.FormatUint(adapter.LUID, 10) == value
}

func inferProxyTunnel(snapshot network.Snapshot, configuredRanges []string) ProxyTunnelResolution {
	ranges, _ := effectiveFakeIPRanges(configuredRanges)
	var first network.Adapter
	found := false
	for _, adapter := range snapshot.Adapters {
		if !adapterIsTunnel(adapter) || !adapterUsesFakeIP(adapter, ranges) {
			continue
		}
		if !found {
			first, found = adapter, true
		}
		if adapter.Up {
			return ProxyTunnelResolution{
				State: ProxyTunnelOnline, Adapter: adapter, Source: "inferred",
				Reason: "已按隧道类型与 fake-IP 地址识别代理隧道 " + adapter.Name,
			}
		}
	}
	if found {
		return ProxyTunnelResolution{
			State: ProxyTunnelOffline, Adapter: first, Source: "inferred",
			Reason: "代理隧道 " + first.Name + " 当前离线",
		}
	}
	return ProxyTunnelResolution{
		State:  ProxyTunnelUnknown,
		Reason: "未配置代理隧道接口，且未识别到持有 fake-IP 地址的隧道网卡",
	}
}

// adapterIsTunnel relies on the adapter type advertised by Windows; names are
// never consulted because vendors and users rename connections freely.
func adapterIsTunnel(adapter network.Adapter) bool {
	return network.IsTunnel(adapter)
}

func adapterUsesFakeIP(adapter network.Adapter, ranges []netip.Prefix) bool {
	for _, value := range adapter.Addresses {
		if prefix, err := netip.ParsePrefix(strings.TrimSpace(value)); err == nil {
			prefix = prefix.Masked()
			if !prefix.Addr().Unmap().Is4() {
				continue
			}
			for _, fakeIPRange := range ranges {
				if prefix.Overlaps(fakeIPRange) {
					return true
				}
			}
			continue
		}
		if address, err := netip.ParseAddr(strings.TrimSpace(value)); err == nil && isFakeIPAddress(address, ranges) {
			return true
		}
	}
	return false
}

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
	tunnel := ResolveProxyTunnel(snapshot, settings)
	switch tunnel.State {
	case ProxyTunnelOffline:
		return "wired", "代理隧道不可用"
	case ProxyTunnelUnknown:
		// An unrecognised tunnel is not proof of an outage. Switching to the
		// direct line here would silently bypass the proxy policy, so keep the
		// persisted mode and let the operator configure the interface.
		return scheme.Mode, "未识别到代理隧道，保持当前模式"
	}
	if err := checkFlClashController(dataRoot); err != nil {
		return "wired", "FlClash 控制服务不可用"
	}
	return scheme.Mode, ""
}
