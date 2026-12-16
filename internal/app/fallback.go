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
		var ok bool
		values, ok = flClashRuntimeFakeIPRangeValuesChecked(dataRoot, name, values)
		if !ok {
			complete = false
		}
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
		if isAnyNetRouterGatewayAdapter(adapter) {
			continue
		}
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

func adapterHoldsDefaultIPv4Route(snapshot network.Snapshot, adapterID string) bool {
	if strings.TrimSpace(adapterID) == "" {
		return false
	}
	var hasZero, hasLowHalf, hasHighHalf bool
	for _, route := range snapshot.Routes {
		if !strings.EqualFold(route.InterfaceID, adapterID) {
			continue
		}
		switch strings.TrimSpace(route.Prefix) {
		case "0.0.0.0/0":
			hasZero = true
		case "0.0.0.0/1":
			hasLowHalf = true
		case "128.0.0.0/1":
			hasHighHalf = true
		}
	}
	return hasZero || (hasLowHalf && hasHighHalf)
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

// defaultPhysicalEgressAdapter returns the highest-priority physical (non-tunnel,
// non-virtual) adapter that is currently connected with an IPv4 default route.
func defaultPhysicalEgressAdapter(snapshot network.Snapshot) (network.Adapter, bool) {
	var best network.Adapter
	var bestCost uint64
	found := false
	for _, route := range snapshot.Routes {
		if route.Prefix != "0.0.0.0/0" {
			continue
		}
		nh, err := netip.ParseAddr(route.NextHop)
		if err != nil || !nh.Is4() || nh.IsUnspecified() {
			continue
		}
		adapter, err := snapshot.Adapter(route.InterfaceID)
		if err != nil || !adapter.Up || adapter.Kind == "Virtual" || adapterIsTunnel(adapter) {
			continue
		}
		cost := uint64(route.Metric) + uint64(adapter.Metric)
		if !found || cost < bestCost {
			best, bestCost, found = adapter, cost, true
		}
	}
	return best, found
}

// resolveSchemeAdapters aligns saved scheme adapter IDs/names with the current
// snapshot. When the user saved an explicit DefaultEgress priority order, that
// order is strictly authoritative: #1 physical adapter is Primary and the
// highest-priority active physical adapter after #1 is Secondary (or #2 if
// none are active). Otherwise legacy WiredID/WifiID matching applies.
func resolveSchemeAdapters(scheme DesktopScheme, snapshot network.Snapshot) DesktopScheme {
	if len(scheme.DefaultEgress) > 0 {
		return resolveSchemeFromEgressOrder(scheme, snapshot)
	}
	matchLine := func(id, name, excludeID string) (network.Adapter, bool) {
		if strings.TrimSpace(id) != "" {
			if a, err := snapshot.Adapter(id); err == nil && a.ID != excludeID {
				return a, true
			}
		}
		if strings.TrimSpace(name) != "" {
			var fallback network.Adapter
			foundFallback := false
			for _, a := range snapshot.Adapters {
				if a.ID == excludeID || adapterIsTunnel(a) {
					continue
				}
				if strings.EqualFold(strings.TrimSpace(a.Name), strings.TrimSpace(name)) {
					if a.Up {
						return a, true
					}
					if !foundFallback {
						fallback, foundFallback = a, true
					}
				}
			}
			if foundFallback {
				return fallback, true
			}
		}
		return network.Adapter{}, false
	}

	if wired, ok := matchLine(scheme.WiredID, scheme.WiredName, ""); ok {
		scheme.WiredID, scheme.WiredName = wired.ID, wired.Name
	}
	if wifi, ok := matchLine(scheme.WifiID, scheme.WifiName, scheme.WiredID); ok {
		scheme.WifiID, scheme.WifiName = wifi.ID, wifi.Name
	}
	// If neither saved line carries traffic (e.g. single-NIC PC with renamed
	// adapter, driver reinstall, or stale GUID), adopt the active physical
	// adapter into whichever configured slot is absent from the snapshot.
	if !adapterCarriesTraffic(snapshot, scheme.WiredID) && !adapterCarriesTraffic(snapshot, scheme.WifiID) {
		_, wiredExists := snapshot.Adapter(scheme.WiredID)
		_, wifiExists := snapshot.Adapter(scheme.WifiID)
		if active, ok := defaultPhysicalEgressAdapter(snapshot); ok {
			switch {
			case wiredExists != nil && wifiExists != nil:
				if active.Kind == "Wi-Fi" && scheme.WiredID == "" {
					scheme.WifiID, scheme.WifiName = active.ID, active.Name
				} else {
					scheme.WiredID, scheme.WiredName = active.ID, active.Name
				}
			case wiredExists != nil && active.ID != scheme.WifiID:
				scheme.WiredID, scheme.WiredName = active.ID, active.Name
			case wifiExists != nil && scheme.WifiID != "" && active.ID != scheme.WiredID:
				scheme.WifiID, scheme.WifiName = active.ID, active.Name
			}
		}
	}
	if scheme.AutoAdaptNICs {
		scheme = adaptSchemeToTopology(scheme, snapshot)
	}
	// If a saved secondary NIC (e.g. WLAN from a laptop) does not exist at all
	// on a single-NIC desktop while the primary line carries traffic, clear the
	// ghost secondary binding automatically so no manual cleanup is needed.
	if scheme.WifiID != "" && adapterCarriesTraffic(snapshot, scheme.WiredID) {
		if _, err := snapshot.Adapter(scheme.WifiID); err != nil {
			if DetectNetworkTopology(snapshot).Kind == EnvTopologySingleNIC {
				scheme.WifiID, scheme.WifiName = "", ""
			}
		}
	}
	return scheme
}

// resolveSchemeFromEgressOrder derives the primary (WiredID) and active
// secondary/fallback (WifiID) slots directly from the user's explicit
// DefaultEgress priority list, supporting 1, 2, or N physical NICs (wired and
// wireless in any combination) without ever inverting the user's chosen order.
func resolveSchemeFromEgressOrder(scheme DesktopScheme, snapshot network.Snapshot) DesktopScheme {
	effective := EffectiveEgressOrder(snapshot, scheme.DefaultEgress)
	// Check whether any explicitly persisted adapter in DefaultEgress (or
	// WiredID/WifiID) still exists on this machine. If none exist (e.g. config
	// migrated to another PC or driver reinstall regenerated all GUIDs), fall
	// back to live recommended physical order so the machine is never locked
	// behind a ghost offline #1 slot.
	anyPersistedFound := false
	for _, pref := range scheme.DefaultEgress {
		if _, err := snapshot.Adapter(pref.ID); err == nil {
			anyPersistedFound = true
			break
		}
	}
	if !anyPersistedFound {
		if scheme.WiredID != "" {
			if _, err := snapshot.Adapter(scheme.WiredID); err == nil {
				anyPersistedFound = true
			}
		}
		if !anyPersistedFound && scheme.WifiID != "" {
			if _, err := snapshot.Adapter(scheme.WifiID); err == nil {
				anyPersistedFound = true
			}
		}
	}

	type resolvedSlot struct {
		id     string
		name   string
		found  bool
		active bool
	}
	physicals := make([]resolvedSlot, 0, len(effective))
	if !anyPersistedFound {
		for _, ad := range RecommendedPhysicalAdapters(snapshot) {
			physicals = append(physicals, resolvedSlot{
				id:     ad.ID,
				name:   ad.Name,
				found:  true,
				active: adapterCarriesTraffic(snapshot, ad.ID),
			})
		}
	} else {
		for _, pref := range effective {
			if ad, err := snapshot.Adapter(pref.ID); err == nil {
				if !isPhysicalAdapter(ad) {
					continue
				}
				physicals = append(physicals, resolvedSlot{
					id:     ad.ID,
					name:   ad.Name,
					found:  true,
					active: adapterCarriesTraffic(snapshot, ad.ID),
				})
			} else if pref.ID != "" && (pref.ID == scheme.WiredID || pref.ID == scheme.WifiID) {
				// Retain an absent primary/secondary physical adapter identity
				// (e.g., unplugged USB dock) while other saved adapters exist on
				// this machine, so re-docking restores its exact priority slot.
				physicals = append(physicals, resolvedSlot{
					id:     pref.ID,
					name:   pref.Name,
					found:  false,
					active: false,
				})
			}
		}
	}
	if len(physicals) == 0 {
		return scheme
	}
	primary := physicals[0]
	scheme.WiredID = primary.id
	if primary.name != "" {
		scheme.WiredName = primary.name
	}
	scheme.WifiID, scheme.WifiName = "", ""
	if len(physicals) > 1 {
		// Pick the highest-priority online physical fallback after #1; if none
		// are currently carrying traffic, keep #2 as the designated secondary.
		secondary := physicals[1]
		for _, candidate := range physicals[1:] {
			if candidate.active {
				secondary = candidate
				break
			}
		}
		if secondary.id != primary.id {
			scheme.WifiID = secondary.id
			scheme.WifiName = secondary.name
		}
	}
	return scheme
}

// effectiveSplitSchemeForGateways redirects split-mode proxy egress to the
// healthy primary line when the secondary wireless line is up at the OS level
// but confirmed unreachable by gateway/upstream probes (fake-online Wi-Fi).
// AutoAdaptNICs is cleared on this in-memory copy so downstream
// resolveSchemeAdapters calls inside SyncConfiguration do not re-attach the
// unreachable wireless NIC; the persisted scheme on disk is never modified.
func effectiveSplitSchemeForGateways(scheme DesktopScheme, snapshot network.Snapshot, wiredDown, wifiDown bool) DesktopScheme {
	resolved := resolveSchemeAdapters(scheme, snapshot)
	if resolved.Mode != "split" || !wifiDown || wiredDown {
		return resolved
	}
	if !adapterCarriesTraffic(snapshot, resolved.WiredID) || resolved.WifiID == "" || resolved.WifiID == resolved.WiredID {
		return resolved
	}
	resolved.WifiID = ""
	resolved.WifiName = ""
	resolved.DefaultEgress = nil
	resolved.AutoAdaptNICs = false
	return resolved
}

// splitProxyAdapter returns the physical adapter that carries proxy node traffic
// in split mode. When both physical lines carry traffic, proxy nodes use the
// secondary wireless line; on a single-NIC machine (or when only one line is
// connected), split mode runs natively on that sole active adapter.
func splitProxyAdapter(scheme DesktopScheme, snapshot network.Snapshot) (id, name string, dualNIC bool) {
	resolved := resolveSchemeAdapters(scheme, snapshot)
	wiredUsable := adapterCarriesTraffic(snapshot, resolved.WiredID)
	wifiUsable := resolved.WifiID != "" && resolved.WifiID != resolved.WiredID && adapterCarriesTraffic(snapshot, resolved.WifiID)
	if wiredUsable && wifiUsable {
		return resolved.WifiID, resolved.WifiName, true
	}
	if wiredUsable {
		return resolved.WiredID, resolved.WiredName, false
	}
	if wifiUsable {
		return resolved.WifiID, resolved.WifiName, false
	}
	if resolved.WifiName != "" && resolved.WifiID != resolved.WiredID {
		return resolved.WifiID, resolved.WifiName, false
	}
	return resolved.WiredID, resolved.WiredName, false
}

// hasUsableLine reports whether any configured (or resolved) physical line can
// currently carry traffic.
func hasUsableLine(snapshot network.Snapshot, scheme DesktopScheme) bool {
	resolved := resolveSchemeAdapters(scheme, snapshot)
	if adapterCarriesTraffic(snapshot, resolved.WiredID) || adapterCarriesTraffic(snapshot, resolved.WifiID) {
		return true
	}
	if len(resolved.DefaultEgress) > 0 {
		for _, pref := range EffectiveEgressOrder(snapshot, resolved.DefaultEgress) {
			if ad, err := snapshot.Adapter(pref.ID); err == nil && isPhysicalAdapter(ad) && adapterCarriesTraffic(snapshot, ad.ID) {
				return true
			}
		}
	}
	return false
}

// hasPhysicalWifiAdapter reports whether the machine currently exposes a Wi-Fi
// adapter (distinct from the wired adapter) so background Wi-Fi reconnects do
// not spam single-NIC desktops that have no wireless hardware.
func hasPhysicalWifiAdapter(snapshot network.Snapshot, scheme DesktopScheme) bool {
	resolved := resolveSchemeAdapters(scheme, snapshot)
	if resolved.WifiID != "" && resolved.WifiID != resolved.WiredID {
		if _, err := snapshot.Adapter(resolved.WifiID); err == nil {
			return true
		}
	}
	for _, a := range snapshot.Adapters {
		if a.Kind == "Wi-Fi" && a.ID != resolved.WiredID {
			return true
		}
	}
	return false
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
// was disabled, provided the machine actually has a wireless adapter.
func wifiReconnectDue(scheme DesktopScheme, snapshot network.Snapshot, settings AppSettings, now, nextAttempt time.Time) bool {
	resolved := resolveSchemeAdapters(scheme, snapshot)
	return resolved.Mode == "split" && resolved.WifiID != "" && settings.AutoConnectWifi &&
		strings.TrimSpace(settings.WifiAutoConnectSSID) != "" && !now.Before(nextAttempt) &&
		hasPhysicalWifiAdapter(snapshot, resolved) &&
		!adapterCarriesTraffic(snapshot, resolved.WifiID)
}

// proxyRestartDue limits restart attempts after an active split scheme has
// fallen back to wired because its proxy tunnel or controller is unavailable.
// Works identically on both dual-NIC and single-NIC machines.
func proxyRestartDue(scheme DesktopScheme, snapshot network.Snapshot, settings AppSettings, desiredMode string, now, nextAttempt time.Time) bool {
	return !settings.ProxyCoreDisabled && scheme.Mode == "split" && desiredMode == "wired" && settings.AutoStartFlClash &&
		hasUsableLine(snapshot, scheme) &&
		!now.Before(nextAttempt)
}

func resolveEffectiveMode(dataRoot string, scheme DesktopScheme, snapshot network.Snapshot, settings AppSettings) (string, string) {
	return resolveEffectiveModeWithGateways(dataRoot, scheme, snapshot, settings, false, false)
}

func resolveEffectiveModeWithGateways(dataRoot string, scheme DesktopScheme, snapshot network.Snapshot, settings AppSettings, wiredDown, wifiDown bool) (string, string) {
	resolved := resolveSchemeAdapters(scheme, snapshot)
	tunnel := ProxyTunnelResolution{}
	controllerOK := true
	if resolved.Mode == "split" && settings.AutoFallback && !settings.GatewayEnabled && proxyCoreActive(settings, resolved) {
		tunnel = ResolveProxyTunnel(dataRoot, snapshot, settings)
		if tunnel.State != ProxyTunnelOffline && tunnel.State != ProxyTunnelUnknown {
			controllerOK = checkFlClashController(dataRoot) == nil
		}
	}
	return resolveEffectiveModeInMemory(resolved, snapshot, settings, tunnel, controllerOK, wiredDown, wifiDown)
}

// primaryFailoverReason formats an accurate user-facing reason when the
// primary line is unavailable and traffic fails over to the secondary line.
func primaryFailoverReason(snapshot network.Snapshot, resolved DesktopScheme, wiredDown, upstreamOnly bool) string {
	primaryAdapter, primaryErr := snapshot.Adapter(resolved.WiredID)
	secondaryAdapter, secondaryErr := snapshot.Adapter(resolved.WifiID)
	classicWiredToWifi := (primaryErr != nil || primaryAdapter.Kind == "Ethernet") && (secondaryErr != nil || secondaryAdapter.Kind == "Wi-Fi")
	if classicWiredToWifi {
		if wiredDown {
			if upstreamOnly {
				return "有线线路无法连通外网，使用无线线路"
			}
			return "有线默认网关连续探测无应答，使用无线线路"
		}
		return "有线线路不可用，使用无线线路"
	}
	pName := fallbackText(resolved.WiredName, "主线路")
	sName := fallbackText(resolved.WifiName, "备用线路")
	if wiredDown {
		if upstreamOnly {
			return fmt.Sprintf("主线路（%s）无法连通外网，已切换至备用线路（%s）", pName, sName)
		}
		return fmt.Sprintf("主线路（%s）网关无应答，已切换至备用线路（%s）", pName, sName)
	}
	return fmt.Sprintf("主线路（%s）不可用，已切换至备用线路（%s）", pName, sName)
}

// secondaryFailoverReason formats the notice when a secondary line fails while
// the primary line remains healthy. In pure-routing mode it never mentions proxy.
func secondaryFailoverReason(snapshot network.Snapshot, resolved DesktopScheme, settings AppSettings, upstreamOnly bool) string {
	if settings.ProxyCoreDisabled {
		return ""
	}
	secondaryAdapter, secondaryErr := snapshot.Adapter(resolved.WifiID)
	isWifi := secondaryErr != nil || secondaryAdapter.Kind == "Wi-Fi"
	if isWifi {
		if upstreamOnly {
			return "备用无线线路无法连通外网，代理临时改走主线路"
		}
		return "备用无线网关连续探测无应答，代理临时改走主线路"
	}
	sName := fallbackText(resolved.WifiName, "备用线路")
	if upstreamOnly {
		return fmt.Sprintf("备用线路（%s）无法连通外网，代理临时改走主线路", sName)
	}
	return fmt.Sprintf("备用线路（%s）网关无应答，代理临时改走主线路", sName)
}

// resolveEffectiveModeInMemory computes the effective operating mode using
// already-resolved in-memory state (zero disk I/O, zero HTTP calls) so UI
// rendering never blocks on the FlClash controller or filesystem.
func resolveEffectiveModeInMemory(resolved DesktopScheme, snapshot network.Snapshot, settings AppSettings, tunnel ProxyTunnelResolution, controllerOK, wiredDown, wifiDown bool) (string, string) {
	wiredUsable := !wiredDown && adapterCarriesTraffic(snapshot, resolved.WiredID)
	wifiUsable := !wifiDown && resolved.WifiID != "" && resolved.WifiID != resolved.WiredID && adapterCarriesTraffic(snapshot, resolved.WifiID)
	// When only the secondary/fallback line can carry traffic, run directly on it
	// (split stays split over fallback; direct stays direct over fallback).
	if !wiredUsable && wifiUsable {
		if strings.TrimSpace(resolved.WiredID) == "" && strings.TrimSpace(resolved.WiredName) == "" {
			return "wifi", ""
		}
		return "wifi", primaryFailoverReason(snapshot, resolved, wiredDown, false)
	}
	// When 3+ physical NICs are configured and both #1 and #2 are fake-online
	// dead gateways, cascade failover to the next healthy physical NIC (#3+).
	if !wiredUsable && !wifiUsable && wiredDown && wifiDown && len(resolved.DefaultEgress) > 2 {
		for _, pref := range EffectiveEgressOrder(snapshot, resolved.DefaultEgress) {
			if pref.ID == "" || pref.ID == resolved.WiredID || pref.ID == resolved.WifiID {
				continue
			}
			if ad, err := snapshot.Adapter(pref.ID); err == nil && isPhysicalAdapter(ad) && adapterCarriesTraffic(snapshot, ad.ID) {
				return "wifi", fmt.Sprintf("主备线路不可用，已切换至备用线路（%s）", fallbackText(ad.Name, pref.Name))
			}
		}
	}
	wifiSplitFailoverReason := ""
	if resolved.Mode == "split" && wiredUsable && wifiDown && resolved.WifiID != "" && resolved.WifiID != resolved.WiredID {
		wifiSplitFailoverReason = secondaryFailoverReason(snapshot, resolved, settings, false)
	}
	if resolved.Mode != "split" || !settings.AutoFallback {
		return resolved.Mode, wifiSplitFailoverReason
	}
	// Single-NIC wired split is a first-class operating mode, not a fallback:
	// when Wi-Fi is absent or disconnected, stay in "split" over the sole
	// active wired adapter as long as the proxy core/tunnel itself is healthy.
	if settings.GatewayEnabled || !proxyCoreActive(settings, resolved) {
		return resolved.Mode, wifiSplitFailoverReason
	}
	switch tunnel.State {
	case ProxyTunnelOffline:
		return "wired", "代理隧道不可用"
	case ProxyTunnelUnknown:
		// An unrecognised tunnel is not proof of an outage. Switching to the
		// direct line here would silently bypass the proxy policy, so keep the
		// persisted mode and let the operator configure the interface.
		if wifiSplitFailoverReason != "" {
			return resolved.Mode, wifiSplitFailoverReason
		}
		return resolved.Mode, "未识别到代理隧道，保持当前模式"
	}
	if !controllerOK {
		return "wired", "代理内核控制服务不可用"
	}
	return resolved.Mode, wifiSplitFailoverReason
}
