package app

import (
	"errors"
	"fmt"
	"net-router/internal/network"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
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
// tunnel. The ranges include the ones declared by the generated runtime files,
// so a subscription that moves them is still recognised; pass an empty dataRoot
// when no runtime is available. When several adapters share that identity the
// first online one wins.
func ResolveProxyTunnel(dataRoot string, snapshot network.Snapshot, settings AppSettings) ProxyTunnelResolution {
	if configured := strings.TrimSpace(settings.ProxyTunnelInterface); configured != "" {
		return resolveConfiguredProxyTunnel(snapshot, configured)
	}
	ranges := append([]string(nil), settings.FakeIPRanges...)
	if strings.TrimSpace(dataRoot) != "" {
		ranges = append(ranges, runtimeFakeIPRanges(dataRoot)...)
	}
	return inferProxyTunnel(snapshot, ranges)
}

var (
	runtimeFakeIPMu       sync.Mutex
	runtimeFakeIPKey      string
	runtimeFakeIPValue    []string
	runtimeFakeIPComplete bool
	runtimeFakeIPAt       time.Time
)

// runtimeFakeIPIncompleteTTL bounds how long a partial read is reused: a file
// locked by another process is retried soon, while repeated status renders in
// between do not re-parse every profile.
const runtimeFakeIPIncompleteTTL = 30 * time.Second

// maxRuntimeProfileSize stops a corrupted or replaced runtime from being parsed
// again on every render. Generated runtimes are slightly larger than the 16 MB
// subscription limit, so the cap leaves room for rules and exclusions.
const maxRuntimeProfileSize = 32 << 20

// runtimeFakeIPRanges caches the fake-ip-range of the active runtime files.
// Status text asks for it on every render, and parsing full profiles each time
// would be wasteful; the cache is keyed by path, size and mtime. Only the
// runtime the program last loaded is read: a leftover file from another mode
// must not widen the identity of the managed tunnel.
func runtimeFakeIPRanges(dataRoot string) []string {
	names := activeFlClashRuntimeNames(dataRoot)
	key := dataRoot
	for _, name := range names {
		key += "|" + name
		if info, err := os.Stat(filepath.Join(dataRoot, name)); err == nil {
			key += fmt.Sprintf(":%d:%d", info.Size(), info.ModTime().UnixNano())
		} else {
			key += ":-"
		}
	}
	runtimeFakeIPMu.Lock()
	defer runtimeFakeIPMu.Unlock()
	if key == runtimeFakeIPKey && (runtimeFakeIPComplete || time.Since(runtimeFakeIPAt) < runtimeFakeIPIncompleteTTL) {
		return append([]string(nil), runtimeFakeIPValue...)
	}
	values := []string{}
	complete := true
	for _, name := range names {
		path := filepath.Join(dataRoot, name)
		info, statErr := os.Stat(path)
		if statErr != nil {
			if !errors.Is(statErr, os.ErrNotExist) {
				complete = false
			}
			continue
		}
		if info.Size() <= 0 || info.Size() > maxRuntimeProfileSize {
			complete = false
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			complete = false
			continue
		}
		expected, err := parseFlClashExpectedRuntime(raw)
		if err != nil {
			complete = false
			continue
		}
		values = flClashFakeIPRangeValues(expected, values)
	}
	runtimeFakeIPKey, runtimeFakeIPValue = key, values
	runtimeFakeIPComplete, runtimeFakeIPAt = complete, time.Now()
	return append([]string(nil), values...)
}

// IsManagedProxyTunnelAdapter reports whether adapter is the tunnel this
// program manages, so callers can describe or exempt it without matching names.
func IsManagedProxyTunnelAdapter(dataRoot string, snapshot network.Snapshot, settings AppSettings, adapter network.Adapter) bool {
	resolved := ResolveProxyTunnel(dataRoot, snapshot, settings)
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

// wifiReconnectDue is independent of the fallback switch: an unavailable
// configured Wi-Fi line should be retried even when automatic mode fallback
// was disabled. The caller throttles attempts to avoid repeatedly joining.
func wifiReconnectDue(scheme DesktopScheme, snapshot network.Snapshot, settings AppSettings, now, nextAttempt time.Time) bool {
	return scheme.Mode == "split" && settings.AutoConnectWifi &&
		strings.TrimSpace(settings.WifiAutoConnectSSID) != "" && !now.Before(nextAttempt) &&
		!adapterCarriesTraffic(snapshot, scheme.WifiID)
}

// proxyRestartDue limits restart attempts after an active split scheme has
// fallen back to wired because its proxy tunnel or controller is unavailable.
// Wi-Fi outages are handled separately by wifiReconnectDue.
func proxyRestartDue(scheme DesktopScheme, snapshot network.Snapshot, settings AppSettings, desiredMode string, now, nextAttempt time.Time) bool {
	return scheme.Mode == "split" && desiredMode == "wired" && settings.AutoStartFlClash &&
		adapterCarriesTraffic(snapshot, scheme.WiredID) && adapterCarriesTraffic(snapshot, scheme.WifiID) &&
		!now.Before(nextAttempt)
}

func resolveEffectiveMode(dataRoot string, scheme DesktopScheme, snapshot network.Snapshot, settings AppSettings) (string, string) {
	return resolveEffectiveModeWithGateways(dataRoot, scheme, snapshot, settings, false, false)
}

func resolveEffectiveModeWithGateways(dataRoot string, scheme DesktopScheme, snapshot network.Snapshot, settings AppSettings, wiredDown, wifiDown bool) (string, string) {
	wiredUsable := !wiredDown && adapterCarriesTraffic(snapshot, scheme.WiredID)
	wifiUsable := !wifiDown && adapterCarriesTraffic(snapshot, scheme.WifiID)
	// The wireless line takes over whenever the wired line cannot carry
	// traffic, even before the failover option is consulted: without it the
	// machine would keep a dead primary configuration.
	if !wiredUsable && wifiUsable {
		if wiredDown {
			return "wifi", "有线默认网关连续探测无应答，使用无线线路"
		}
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
	tunnel := ResolveProxyTunnel(dataRoot, snapshot, settings)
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
