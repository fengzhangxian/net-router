package app

import (
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"net-router/internal/network"
)

// EnvironmentTopology classifies the machine's physical NIC layout purely by
// Windows adapter types and routing state (never by vendor or adapter names).
type EnvironmentTopology string

const (
	EnvTopologyOffline   EnvironmentTopology = "offline"
	EnvTopologySingleNIC EnvironmentTopology = "single"
	EnvTopologyDualNIC   EnvironmentTopology = "dual"
)

// EnvironmentProxyState classifies local proxy core availability without
// coupling to any specific vendor as mandatory.
type EnvironmentProxyState string

const (
	EnvProxyDisabled        EnvironmentProxyState = "disabled"
	EnvProxyTunnelOnline    EnvironmentProxyState = "tunnel_online"
	EnvProxyControllerReady EnvironmentProxyState = "controller_ready"
	EnvProxyInstalled       EnvironmentProxyState = "installed"
	EnvProxyNotInstalled    EnvironmentProxyState = "not_installed"
)

// NetworkTopology holds the auto-detected physical NIC roles and active VPN count.
type NetworkTopology struct {
	Kind             EnvironmentTopology
	Primary          network.Adapter
	HasPrimary       bool
	PrimaryActive    bool
	Secondary        network.Adapter
	HasSecondary     bool
	SecondaryActive  bool
	PhysicalAdapters []network.Adapter
	PhysicalCount    int
	EthernetCount    int
	WiFiCount        int
	VPNCount         int
}

// ProxyEnvironmentProbe captures cached out-of-band discovery results (executable
// installation and controller reachability) collected on background goroutines so
// 60fps UI rendering performs zero disk, registry, or network I/O.
type ProxyEnvironmentProbe struct {
	ExecutablePath    string
	ControllerOK      bool
	RuntimeChecked    bool
	RuntimeSynced     bool
	RuntimeMismatch   string
	RuntimePath       string
	LiveInterfaceName string
	LiveRuleCount     int
	ExpectedRuleCount int
	ProbedAt          time.Time
}

// NetworkEnvironment combines hardware topology, proxy core availability, and the
// automatically selected routing strategy for the current environment.
type NetworkEnvironment struct {
	Topology          EnvironmentTopology
	PrimaryAdapter    network.Adapter
	HasPrimary        bool
	PrimaryActive     bool
	SecondaryAdapter  network.Adapter
	HasSecondary      bool
	SecondaryActive   bool
	PhysicalAdapters  []network.Adapter
	PhysicalCount     int
	EthernetCount     int
	WiFiCount         int
	VPNCount          int
	ProxyState        EnvironmentProxyState
	ProxyTunnel       ProxyTunnelResolution
	ProxyExePath      string
	ProxyControllerOK bool

	StrategyCode        string
	StrategyTitle       string
	TopologyLabel       string
	ProxyLabel          string
	ProxyDetail         string
	ProxyRuntimeChecked bool
	ProxyRuntimeSynced  bool
	ProxySyncWarning    string
	ProxyRuntimePath    string
	ProxyLiveInterface  string
	ProxyLiveRules      int
	ProxyExpectedRules  int
	RecommendedMode     string
	UseProxyCore        bool
}

func isPhysicalAdapter(adapter network.Adapter) bool {
	return !adapterIsTunnel(adapter) && !adapter.Loopback && adapter.Kind != "Virtual"
}

func adapterDefaultRouteCost(snapshot network.Snapshot, id string) (uint64, bool) {
	if strings.TrimSpace(id) == "" {
		return 0, false
	}
	adapter, err := snapshot.Adapter(id)
	if err != nil || !adapter.Up {
		return 0, false
	}
	var best uint64
	found := false
	for _, route := range snapshot.Routes {
		if route.InterfaceID != adapter.ID || route.Prefix != "0.0.0.0/0" {
			continue
		}
		nh, parseErr := netip.ParseAddr(route.NextHop)
		if parseErr != nil || !nh.Is4() || nh.IsUnspecified() {
			continue
		}
		cost := uint64(route.Metric) + uint64(adapter.Metric)
		if !found || cost < best {
			best, found = cost, true
		}
	}
	return best, found
}

// RecommendedPhysicalAdapters returns every physical adapter ordered by live
// usability so initial recommendations naturally handle all 4 physical layouts:
//  1. Ethernet-only
//  2. Wi-Fi-only
//  3. Ethernet + Wi-Fi (currently online line first; never forces an unplugged
//     Ethernet port ahead of an active Wi-Fi connection)
//  4. Multiple Ethernet and/or multiple Wi-Fi adapters
func RecommendedPhysicalAdapters(snapshot network.Snapshot) []network.Adapter {
	type rankedAdapter struct {
		adapter network.Adapter
		active  bool
		cost    uint64
		tier    int // 0: active with default route, 1: up without default route, 2: offline
		kind    int // 0: Ethernet, 1: Wi-Fi, 2: Other physical
	}
	items := make([]rankedAdapter, 0, len(snapshot.Adapters))
	for _, adapter := range snapshot.Adapters {
		if !isPhysicalAdapter(adapter) {
			continue
		}
		cost, active := adapterDefaultRouteCost(snapshot, adapter.ID)
		tier := 2
		if active {
			tier = 0
		} else if adapter.Up {
			tier = 1
		}
		items = append(items, rankedAdapter{
			adapter: adapter,
			active:  active,
			cost:    cost,
			tier:    tier,
			kind:    egressPhysicalRank(adapter),
		})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].tier != items[j].tier {
			return items[i].tier < items[j].tier
		}
		if items[i].kind != items[j].kind {
			return items[i].kind < items[j].kind
		}
		if items[i].active && items[j].active && items[i].cost != items[j].cost {
			return items[i].cost < items[j].cost
		}
		if items[i].adapter.Name != items[j].adapter.Name {
			return items[i].adapter.Name < items[j].adapter.Name
		}
		return items[i].adapter.ID < items[j].adapter.ID
	})
	out := make([]network.Adapter, len(items))
	for i, item := range items {
		out[i] = item.adapter
	}
	return out
}

// RecommendedPhysicalOrder converts RecommendedPhysicalAdapters into an ordered
// DefaultEgress preference list suitable for initial setup and UI defaults.
func RecommendedPhysicalOrder(snapshot network.Snapshot) []EgressPreference {
	adapters := RecommendedPhysicalAdapters(snapshot)
	if len(adapters) == 0 {
		return nil
	}
	out := make([]EgressPreference, len(adapters))
	for i, a := range adapters {
		out[i] = EgressPreference{ID: a.ID, Name: a.Name}
	}
	return out
}

// DetectNetworkTopology inspects the OS snapshot and classifies the machine's
// physical NIC layout purely by adapter type and live routing state. When no
// user priority order is saved yet, currently active (default-route) adapters
// are recommended first so Wi-Fi-only laptops are treated as first-class
// primary lines rather than degraded fallbacks behind an unplugged Ethernet port.
func DetectNetworkTopology(snapshot network.Snapshot) NetworkTopology {
	ordered := RecommendedPhysicalAdapters(snapshot)
	topo := NetworkTopology{
		PhysicalAdapters: ordered,
		PhysicalCount:    len(ordered),
	}
	for _, adapter := range ordered {
		switch adapter.Kind {
		case "Ethernet":
			topo.EthernetCount++
		case "Wi-Fi":
			topo.WiFiCount++
		}
	}
	if len(ordered) >= 1 {
		_, active := adapterDefaultRouteCost(snapshot, ordered[0].ID)
		topo.Primary, topo.HasPrimary, topo.PrimaryActive = ordered[0], true, active
	}
	if len(ordered) >= 2 {
		_, active := adapterDefaultRouteCost(snapshot, ordered[1].ID)
		topo.Secondary, topo.HasSecondary, topo.SecondaryActive = ordered[1], true, active
	}

	anyActive := false
	for _, a := range ordered {
		if _, active := adapterDefaultRouteCost(snapshot, a.ID); active {
			anyActive = true
			break
		}
	}

	switch {
	case !topo.HasPrimary || !anyActive:
		topo.Kind = EnvTopologyOffline
	case topo.HasSecondary:
		topo.Kind = EnvTopologyDualNIC
	default:
		topo.Kind = EnvTopologySingleNIC
	}
	return topo
}

// EvaluateNetworkEnvironment combines the current snapshot and cached background
// proxy probe into a complete environment assessment and automatic strategy.
// Pure in-memory calculation — safe for 60fps UI frames and unit tests.
func EvaluateNetworkEnvironment(dataRoot string, snapshot network.Snapshot, settings AppSettings, probe ProxyEnvironmentProbe) NetworkEnvironment {
	var tunnel ProxyTunnelResolution
	if !settings.ProxyCoreDisabled {
		tunnel = ResolveProxyTunnel(dataRoot, snapshot, settings)
	}
	return EvaluateNetworkEnvironmentWithTunnel(snapshot, settings, tunnel, probe)
}

// EvaluateNetworkEnvironmentWithTunnel evaluates the environment using a
// pre-resolved ProxyTunnelResolution so 60fps UI frames reuse cached tunnel state.
func EvaluateNetworkEnvironmentWithTunnel(snapshot network.Snapshot, settings AppSettings, tunnel ProxyTunnelResolution, probe ProxyEnvironmentProbe) NetworkEnvironment {
	topo := DetectNetworkTopology(snapshot)
	if settings.ProxyCoreDisabled {
		tunnel = ProxyTunnelResolution{State: ProxyTunnelUnknown}
	}

	// Count active non-proxy VPN tunnels (e.g. corporate VPN / WireGuard / OpenVPN).
	vpnCount := 0
	for _, a := range snapshot.Adapters {
		if !adapterIsTunnel(a) || !a.Up || isAnyNetRouterGatewayAdapter(a) {
			continue
		}
		if tunnel.Online() && ((tunnel.Adapter.ID != "" && strings.EqualFold(tunnel.Adapter.ID, a.ID)) ||
			(tunnel.Adapter.LUID != 0 && tunnel.Adapter.LUID == a.LUID)) {
			continue
		}
		vpnCount++
	}

	env := NetworkEnvironment{
		Topology:            topo.Kind,
		PrimaryAdapter:      topo.Primary,
		HasPrimary:          topo.HasPrimary,
		PrimaryActive:       topo.PrimaryActive,
		SecondaryAdapter:    topo.Secondary,
		HasSecondary:        topo.HasSecondary,
		SecondaryActive:     topo.SecondaryActive,
		PhysicalAdapters:    topo.PhysicalAdapters,
		PhysicalCount:       topo.PhysicalCount,
		EthernetCount:       topo.EthernetCount,
		WiFiCount:           topo.WiFiCount,
		VPNCount:            vpnCount,
		ProxyTunnel:         tunnel,
		ProxyExePath:        strings.TrimSpace(probe.ExecutablePath),
		ProxyControllerOK:   probe.ControllerOK,
		ProxyRuntimeChecked: probe.RuntimeChecked,
		ProxyRuntimeSynced:  probe.RuntimeSynced,
		ProxyRuntimePath:    strings.TrimSpace(probe.RuntimePath),
		ProxyLiveInterface:  strings.TrimSpace(probe.LiveInterfaceName),
		ProxyLiveRules:      probe.LiveRuleCount,
		ProxyExpectedRules:  probe.ExpectedRuleCount,
		RecommendedMode:     "split",
	}

	switch {
	case settings.ProxyCoreDisabled:
		env.ProxyState = EnvProxyDisabled
		env.ProxyLabel = "已关闭"
		env.ProxyDetail = "纯系统路由"
	case tunnel.Online():
		env.ProxyState = EnvProxyTunnelOnline
		if probe.RuntimeChecked && !probe.RuntimeSynced {
			env.ProxyLabel = "配置未同步"
			env.ProxySyncWarning = fallbackText(strings.TrimSpace(probe.RuntimeMismatch), "代理内核当前运行的不是 Net Router 生成的配置，分流规则未生效")
			env.ProxyDetail = env.ProxySyncWarning
		} else {
			env.ProxyLabel = "隧道在线"
			env.ProxyDetail = fallbackText(tunnel.Adapter.Name, "代理隧道")
		}
		env.UseProxyCore = true
	case probe.ControllerOK:
		env.ProxyState = EnvProxyControllerReady
		env.ProxyLabel = "未开 TUN"
		if env.ProxyExePath != "" {
			env.ProxyDetail = filepath.Base(env.ProxyExePath)
		} else {
			env.ProxyDetail = "内核运行中"
		}
	case env.ProxyExePath != "":
		env.ProxyState = EnvProxyInstalled
		env.ProxyLabel = "未运行"
		env.ProxyDetail = filepath.Base(env.ProxyExePath)
	default:
		env.ProxyState = EnvProxyNotInstalled
		env.ProxyLabel = "未安装"
		env.ProxyDetail = "纯系统路由"
	}

	switch env.Topology {
	case EnvTopologyDualNIC:
		if env.PhysicalCount >= 3 {
			env.TopologyLabel = fmt.Sprintf("多网卡 (%d)", env.PhysicalCount)
		} else {
			env.TopologyLabel = "双网卡"
		}
		if env.UseProxyCore {
			if env.PrimaryActive && env.SecondaryActive {
				env.StrategyCode = "dual_split_proxy"
				if env.PhysicalCount >= 3 {
					env.StrategyTitle = "多网卡智能分流"
				} else {
					env.StrategyTitle = "双网卡智能分流"
				}
			} else {
				env.StrategyCode = "dual_single_active_proxy"
				env.StrategyTitle = "单线承载 · 代理联动"
			}
		} else {
			env.StrategyCode = "dual_system_route"
			if env.PhysicalCount >= 3 {
				env.StrategyTitle = "多网卡系统路由"
			} else {
				env.StrategyTitle = "双网卡系统路由"
			}
		}
	case EnvTopologySingleNIC:
		env.TopologyLabel = "单网卡"
		if env.UseProxyCore {
			env.StrategyCode = "single_split_proxy"
			env.StrategyTitle = "单网卡代理分流"
		} else {
			env.StrategyCode = "single_system_route"
			env.StrategyTitle = "单网卡系统路由"
		}
	default:
		env.TopologyLabel = "离线"
		env.StrategyCode = "offline"
		env.StrategyTitle = "等待网络连接"
	}

	return env
}

const (
	proxyExeProbeTTL        = 30 * time.Second
	proxyControllerProbeTTL = 5 * time.Second
)

var proxyEnvProbeCache = struct {
	mu      sync.Mutex
	exeKey  string
	exePath string
	exeAt   time.Time
	ctrlKey string
	ctrlOK  bool
	inspect liveProxyInspection
	ctrlAt  time.Time
}{}

func invalidateProxyEnvProbeCache() {
	proxyEnvProbeCache.mu.Lock()
	proxyEnvProbeCache.ctrlAt = time.Time{}
	proxyEnvProbeCache.mu.Unlock()
}

// ProbeProxyEnvironment performs fast, cached background detection of whether a
// local proxy core executable is installed and whether a compatible local
// controller endpoint is listening. Must be called off the UI thread.
func ProbeProxyEnvironment(dataRoot string, settings AppSettings) ProxyEnvironmentProbe {
	now := time.Now()
	exeKey := strings.TrimSpace(settings.ProxyClientID) + "|" +
		strings.TrimSpace(settings.ProxyExecutablePath) + "|" +
		strings.TrimSpace(settings.FlClashExePath) + "|" +
		strings.TrimSpace(settings.ProxyExecutableName)

	var exePath string
	needExe := false
	proxyEnvProbeCache.mu.Lock()
	if proxyEnvProbeCache.exeKey == exeKey && now.Sub(proxyEnvProbeCache.exeAt) < proxyExeProbeTTL {
		exePath = proxyEnvProbeCache.exePath
	} else {
		needExe = true
	}
	proxyEnvProbeCache.mu.Unlock()
	if needExe {
		exePath = detectFlClashExecutable(settings)
		proxyEnvProbeCache.mu.Lock()
		proxyEnvProbeCache.exeKey = exeKey
		proxyEnvProbeCache.exePath = exePath
		proxyEnvProbeCache.exeAt = time.Now()
		proxyEnvProbeCache.mu.Unlock()
	}

	// When proxy core linkage is disabled or transparent gateway mode is active,
	// skip vendor-specific Clash 9090 /version HTTP probes completely.
	if settings.ProxyCoreDisabled || settings.GatewayEnabled {
		return ProxyEnvironmentProbe{
			ExecutablePath: exePath,
			ControllerOK:   false,
			ProbedAt:       now,
		}
	}

	ctrlKey := strings.TrimSpace(dataRoot) + "|" + strings.TrimSpace(settings.ControllerURL) + "|" + strings.TrimSpace(settings.ProxyDataDirectory)
	var ctrlOK bool
	needCtrl := false
	proxyEnvProbeCache.mu.Lock()
	if proxyEnvProbeCache.ctrlKey == ctrlKey && now.Sub(proxyEnvProbeCache.ctrlAt) < proxyControllerProbeTTL {
		ctrlOK = proxyEnvProbeCache.ctrlOK
	} else {
		needCtrl = true
	}
	proxyEnvProbeCache.mu.Unlock()
	if needCtrl {
		ctrlOK = probeLocalProxyControllerFast(dataRoot)
		proxyEnvProbeCache.mu.Lock()
		proxyEnvProbeCache.ctrlKey = ctrlKey
		proxyEnvProbeCache.ctrlOK = ctrlOK
		proxyEnvProbeCache.ctrlAt = time.Now()
		proxyEnvProbeCache.mu.Unlock()
	}

	return ProxyEnvironmentProbe{
		ExecutablePath: exePath,
		ControllerOK:   ctrlOK,
		ProbedAt:       now,
	}
}

// probeLocalProxyControllerFast checks whether a local Clash/Mihomo-compatible
// controller is listening and responds to the Clash REST API within ~500ms,
// avoiding multi-second stalls and false positives from unrelated local ports.
func probeLocalProxyControllerFast(dataRoot string) bool {
	controller, err := configuredFlClashController(dataRoot)
	if err != nil {
		// Fallback to the standard local Clash/Mihomo controller address so
		// standalone Mihomo / Clash Verge installations without FlClash
		// preferences are also discovered automatically.
		controller = flClashController{baseURL: defaultFlClashController}
	}
	parsed, err := url.Parse(strings.TrimSpace(controller.baseURL))
	if err != nil || parsed.Hostname() == "" {
		return false
	}

	// Verify it actually speaks the Clash/Mihomo controller API (/version) so an
	// unrelated process on port 9090 is not misclassified as a proxy core.
	req, reqErr := http.NewRequest(http.MethodGet, strings.TrimRight(controller.baseURL, "/")+"/version", nil)
	if reqErr != nil {
		return false
	}
	if controller.secret != "" {
		req.Header.Set("Authorization", "Bearer "+controller.secret)
	}
	client := newFlClashHTTPClient(350 * time.Millisecond)
	resp, httpErr := client.Do(req)
	if httpErr != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return true
	}
	if resp.StatusCode != http.StatusOK {
		return false
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	return strings.Contains(strings.ToLower(string(body)), `"version"`)
}

// adaptSchemeToTopology refreshes an auto-adaptive scheme's NIC bindings to
// match the currently detected physical hardware without breaking dual-NIC
// failover when a USB dock/cable is unplugged.
func adaptSchemeToTopology(scheme DesktopScheme, snapshot network.Snapshot) DesktopScheme {
	// Never overwrite an explicit user-defined DefaultEgress priority order.
	if len(scheme.DefaultEgress) > 0 {
		return scheme
	}
	topo := DetectNetworkTopology(snapshot)
	// Case 1: Previously Wi-Fi-only scheme now has an active Ethernet adapter
	// plugged in alongside Wi-Fi -> promote cleanly to dual-NIC (Ethernet + Wi-Fi).
	if topo.HasPrimary && topo.HasSecondary && topo.PrimaryActive && topo.SecondaryActive &&
		scheme.WifiID == "" && topo.Secondary.ID == scheme.WiredID {
		scheme.WiredID, scheme.WiredName = topo.Primary.ID, topo.Primary.Name
		scheme.WifiID, scheme.WifiName = topo.Secondary.ID, topo.Secondary.Name
		return scheme
	}
	// Case 2: Primary adaptation — never overwrite WiredID with the saved WifiID
	// (e.g. when a USB-C dock is unplugged), and never replace a present Ethernet
	// primary with a Wi-Fi adapter (keep the active Wi-Fi as secondary fallback
	// so plugging the cable back restores Ethernet).
	if topo.HasPrimary && topo.Primary.ID != scheme.WifiID && (scheme.WiredID == "" || !adapterCarriesTraffic(snapshot, scheme.WiredID)) {
		wiredAdapter, wiredPresent := snapshot.Adapter(scheme.WiredID)
		sameKindUpgrade := wiredPresent == nil && topo.PrimaryActive && topo.Primary.ID != scheme.WiredID && topo.Primary.Kind == wiredAdapter.Kind
		if scheme.WiredID == "" || wiredPresent != nil || sameKindUpgrade {
			scheme.WiredID, scheme.WiredName = topo.Primary.ID, topo.Primary.Name
		}
	}
	// Case 3: Secondary adaptation — adopt the highest-priority active physical
	// adapter distinct from WiredID when no secondary is configured or the
	// previous secondary is absent/disconnected.
	if scheme.WifiID == "" || !adapterCarriesTraffic(snapshot, scheme.WifiID) {
		for _, candidate := range topo.PhysicalAdapters {
			if candidate.ID == scheme.WiredID {
				continue
			}
			if adapterCarriesTraffic(snapshot, candidate.ID) {
				scheme.WifiID, scheme.WifiName = candidate.ID, candidate.Name
				break
			}
		}
	}
	if scheme.WifiID != "" && scheme.WifiID == scheme.WiredID {
		scheme.WifiID, scheme.WifiName = "", ""
	}
	return scheme
}
