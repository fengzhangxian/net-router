package app

import (
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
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
	Kind            EnvironmentTopology
	Primary         network.Adapter
	HasPrimary      bool
	PrimaryActive   bool
	Secondary       network.Adapter
	HasSecondary    bool
	SecondaryActive bool
	VPNCount        int
}

// ProxyEnvironmentProbe captures cached out-of-band discovery results (executable
// installation and controller reachability) collected on background goroutines so
// 60fps UI rendering performs zero disk, registry, or network I/O.
type ProxyEnvironmentProbe struct {
	ExecutablePath string
	ControllerOK   bool
	ProbedAt       time.Time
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
	VPNCount          int
	ProxyState        EnvironmentProxyState
	ProxyTunnel       ProxyTunnelResolution
	ProxyExePath      string
	ProxyControllerOK bool

	StrategyCode    string
	StrategyTitle   string
	TopologyLabel   string
	ProxyLabel      string
	ProxyDetail     string
	RecommendedMode string
	UseProxyCore    bool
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

// DetectNetworkTopology inspects the Windows snapshot and automatically classifies
// whether this machine is in a laptop-style dual-NIC environment (e.g. Ethernet +
// Wi-Fi or two active physical uplinks), a desktop-style single-NIC environment
// (Ethernet-only or Wi-Fi-only), or offline.
func DetectNetworkTopology(snapshot network.Snapshot) NetworkTopology {
	var ethernets, wifis, others []network.Adapter
	for _, adapter := range snapshot.Adapters {
		if !isPhysicalAdapter(adapter) {
			continue
		}
		switch adapter.Kind {
		case "Ethernet":
			ethernets = append(ethernets, adapter)
		case "Wi-Fi":
			wifis = append(wifis, adapter)
		default:
			others = append(others, adapter)
		}
	}

	pickBest := func(candidates []network.Adapter, excludeID string) (network.Adapter, bool, bool) {
		var bestActive network.Adapter
		var bestCost uint64
		hasActive := false
		var firstUp, firstAny network.Adapter
		hasUp, hasAny := false, false
		for _, a := range candidates {
			if a.ID == excludeID {
				continue
			}
			if !hasAny {
				firstAny, hasAny = a, true
			}
			if a.Up && !hasUp {
				firstUp, hasUp = a, true
			}
			if cost, ok := adapterDefaultRouteCost(snapshot, a.ID); ok {
				if !hasActive || cost < bestCost {
					bestActive, bestCost, hasActive = a, cost, true
				}
			}
		}
		if hasActive {
			return bestActive, true, true
		}
		if hasUp {
			return firstUp, true, false
		}
		if hasAny {
			return firstAny, true, false
		}
		return network.Adapter{}, false, false
	}

	var topo NetworkTopology

	// Primary & Secondary selection:
	// - When a machine has BOTH Ethernet and Wi-Fi hardware (typical laptop),
	//   always keep Ethernet as Primary and Wi-Fi as Secondary even while the
	//   cable is unplugged, so roles never invert and temporary wireless fallback
	//   works cleanly once Ethernet is plugged back in.
	// - When only Wi-Fi exists (Wi-Fi-only desktop/ultrabook), Wi-Fi is Primary.
	// - When two active physical adapters of the same kind exist (e.g. dual
	//   Ethernet workstation), recognize the second active uplink as Secondary.
	if len(ethernets) > 0 && len(wifis) > 0 {
		if eth, ok, active := pickBest(ethernets, ""); ok {
			topo.Primary, topo.HasPrimary, topo.PrimaryActive = eth, true, active
		}
		if wifi, ok, active := pickBest(wifis, topo.Primary.ID); ok {
			topo.Secondary, topo.HasSecondary, topo.SecondaryActive = wifi, true, active
		}
	} else {
		if eth, ok, active := pickBest(ethernets, ""); ok && active {
			topo.Primary, topo.HasPrimary, topo.PrimaryActive = eth, true, true
		} else if activeNIC, ok := defaultPhysicalEgressAdapter(snapshot); ok {
			topo.Primary, topo.HasPrimary, topo.PrimaryActive = activeNIC, true, true
		} else if eth, ok, active := pickBest(ethernets, ""); ok {
			topo.Primary, topo.HasPrimary, topo.PrimaryActive = eth, true, active
		} else if wifi, ok, active := pickBest(wifis, ""); ok {
			topo.Primary, topo.HasPrimary, topo.PrimaryActive = wifi, true, active
		} else if other, ok, active := pickBest(others, ""); ok {
			topo.Primary, topo.HasPrimary, topo.PrimaryActive = other, true, active
		}
		if topo.HasPrimary {
			allPhysical := make([]network.Adapter, 0, len(ethernets)+len(wifis)+len(others))
			allPhysical = append(allPhysical, ethernets...)
			allPhysical = append(allPhysical, wifis...)
			allPhysical = append(allPhysical, others...)
			if second, ok, active := pickBest(allPhysical, topo.Primary.ID); ok && active {
				topo.Secondary, topo.HasSecondary, topo.SecondaryActive = second, true, true
			}
		}
	}

	switch {
	case !topo.HasPrimary || (!topo.PrimaryActive && !topo.SecondaryActive):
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
		if !adapterIsTunnel(a) || !a.Up {
			continue
		}
		if tunnel.Online() && ((tunnel.Adapter.ID != "" && strings.EqualFold(tunnel.Adapter.ID, a.ID)) ||
			(tunnel.Adapter.LUID != 0 && tunnel.Adapter.LUID == a.LUID)) {
			continue
		}
		vpnCount++
	}

	env := NetworkEnvironment{
		Topology:          topo.Kind,
		PrimaryAdapter:    topo.Primary,
		HasPrimary:        topo.HasPrimary,
		PrimaryActive:     topo.PrimaryActive,
		SecondaryAdapter:  topo.Secondary,
		HasSecondary:      topo.HasSecondary,
		SecondaryActive:   topo.SecondaryActive,
		VPNCount:          vpnCount,
		ProxyTunnel:       tunnel,
		ProxyExePath:      strings.TrimSpace(probe.ExecutablePath),
		ProxyControllerOK: probe.ControllerOK,
		RecommendedMode:   "split",
	}

	switch {
	case settings.ProxyCoreDisabled:
		env.ProxyState = EnvProxyDisabled
		env.ProxyLabel = "已关闭"
		env.ProxyDetail = "纯系统路由"
	case tunnel.Online():
		env.ProxyState = EnvProxyTunnelOnline
		env.ProxyLabel = "隧道在线"
		env.ProxyDetail = fallbackText(tunnel.Adapter.Name, "代理隧道")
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
		env.TopologyLabel = "双网卡"
		if env.UseProxyCore {
			if env.PrimaryActive && env.SecondaryActive {
				env.StrategyCode = "dual_split_proxy"
				env.StrategyTitle = "双网卡智能分流"
			} else {
				env.StrategyCode = "dual_single_active_proxy"
				env.StrategyTitle = "单线承载 · 代理联动"
			}
		} else {
			env.StrategyCode = "dual_system_route"
			env.StrategyTitle = "双网卡系统路由"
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
	mu             sync.Mutex
	exeKey         string
	exePath        string
	exeAt          time.Time
	ctrlKey        string
	ctrlOK         bool
	ctrlAt         time.Time
}{}

// ProbeProxyEnvironment performs fast, cached background detection of whether a
// local proxy core executable is installed and whether a compatible local
// controller endpoint is listening. Must be called off the UI thread.
func ProbeProxyEnvironment(dataRoot string, settings AppSettings) ProxyEnvironmentProbe {
	now := time.Now()
	if settings.ProxyCoreDisabled {
		return ProxyEnvironmentProbe{ProbedAt: now}
	}

	exeKey := strings.TrimSpace(settings.ProxyExecutablePath) + "|" +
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
	port := parsed.Port()
	if port == "" {
		if strings.EqualFold(parsed.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	hostPort := net.JoinHostPort(parsed.Hostname(), port)
	conn, dialErr := net.DialTimeout("tcp", hostPort, 250*time.Millisecond)
	if dialErr != nil {
		return false
	}
	_ = conn.Close()

	// Verify it actually speaks the Clash/Mihomo controller API (/version) so an
	// unrelated process on port 9090 is not misclassified as a proxy core.
	req, reqErr := http.NewRequest(http.MethodGet, strings.TrimRight(controller.baseURL, "/")+"/version", nil)
	if reqErr != nil {
		return false
	}
	if controller.secret != "" {
		req.Header.Set("Authorization", "Bearer "+controller.secret)
	}
	client := &http.Client{Timeout: 350 * time.Millisecond}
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
	// (e.g. when a USB-C dock is unplugged), so wireless temporary fallback works
	// and re-docking seamlessly restores dual-NIC.
	if topo.HasPrimary && topo.Primary.ID != scheme.WifiID && (scheme.WiredID == "" || !adapterCarriesTraffic(snapshot, scheme.WiredID)) {
		_, wiredPresent := snapshot.Adapter(scheme.WiredID)
		if scheme.WiredID == "" || wiredPresent != nil || (topo.PrimaryActive && topo.Primary.ID != scheme.WiredID) {
			scheme.WiredID, scheme.WiredName = topo.Primary.ID, topo.Primary.Name
		}
	}
	// Case 3: Secondary adaptation — adopt a newly connected active secondary
	// physical NIC when no secondary is configured or the previous one is absent
	// or disconnected (e.g. plugging in USB Wi-Fi while onboard Wi-Fi is down).
	if topo.HasSecondary && topo.SecondaryActive && topo.Secondary.ID != scheme.WiredID {
		if scheme.WifiID == "" || !adapterCarriesTraffic(snapshot, scheme.WifiID) {
			scheme.WifiID, scheme.WifiName = topo.Secondary.ID, topo.Secondary.Name
		}
	}
	if scheme.WifiID != "" && scheme.WifiID == scheme.WiredID {
		scheme.WifiID, scheme.WifiName = "", ""
	}
	return scheme
}
