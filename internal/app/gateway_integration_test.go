package app

import (
	"net/netip"
	"strings"
	"testing"

	"net-router/internal/gateway"
	"net-router/internal/network"
)

func TestNetRouterGatewayAdapterExcludedFromTunnelAndVPNDetection(t *testing.T) {
	gwAdapter := network.Adapter{
		ID:        "{NETROUTER-GW-0001}",
		Name:      gateway.DefaultAdapterName,
		Index:     99,
		LUID:      990001,
		Up:        true,
		Kind:      "Tunnel",
		Tunnel:    true,
		Addresses: []string{"198.19.254.1/30"},
	}
	flClashAdapter := network.Adapter{
		ID:        "{FLCLASH-TUN-0002}",
		Name:      "FlClash",
		Index:     88,
		LUID:      880002,
		Up:        true,
		Kind:      "Tunnel",
		Tunnel:    true,
		Addresses: []string{"198.18.0.1/30"},
	}
	vpnAdapter := network.Adapter{
		ID:        "{OPENVPN-TUN-0003}",
		Name:      "OpenVPN Data Channel Offload",
		Index:     77,
		LUID:      770003,
		Up:        true,
		Kind:      "Tunnel",
		Tunnel:    true,
		Addresses: []string{"10.8.0.11/24"},
	}
	wiredAdapter := network.Adapter{
		ID:        "{WIRED-0004}",
		Name:      "以太网",
		Index:     10,
		LUID:      100004,
		Up:        true,
		Kind:      "Ethernet",
		Addresses: []string{"192.168.30.133/24"},
	}

	// Only NetRouter WinTUN + OpenVPN + Wired present -> proxy tunnel must be Unknown, VPN count = 1.
	snapOnlyGW := network.Snapshot{
		Adapters: []network.Adapter{gwAdapter, vpnAdapter, wiredAdapter},
	}
	res := ResolveProxyTunnel("", snapOnlyGW, AppSettings{})
	if res.Online() {
		t.Fatalf("ResolveProxyTunnel misclassified NetRouter gateway adapter as proxy tunnel: %+v", res)
	}
	env := EvaluateNetworkEnvironmentWithTunnel(snapOnlyGW, AppSettings{}, res, ProxyEnvironmentProbe{})
	if env.VPNCount != 1 {
		t.Fatalf("VPNCount = %d, want 1 (NetRouter gateway adapter must not be counted as VPN)", env.VPNCount)
	}

	// NetRouter WinTUN listed BEFORE FlClash TUN -> ResolveProxyTunnel must skip NetRouter and find FlClash!
	snapBoth := network.Snapshot{
		Adapters: []network.Adapter{gwAdapter, flClashAdapter, vpnAdapter, wiredAdapter},
	}
	resBoth := ResolveProxyTunnel("", snapBoth, AppSettings{})
	if !resBoth.Online() || resBoth.Adapter.ID != flClashAdapter.ID {
		t.Fatalf("ResolveProxyTunnel = %+v, want FlClash adapter %s", resBoth, flClashAdapter.ID)
	}
	envBoth := EvaluateNetworkEnvironmentWithTunnel(snapBoth, AppSettings{}, resBoth, ProxyEnvironmentProbe{})
	if envBoth.VPNCount != 1 {
		t.Fatalf("VPNCount with both tunnels = %d, want 1", envBoth.VPNCount)
	}

	// Verify FlowGraph VPN list excludes NetRouter WinTUN.
	app := &App{
		engine:      Engine{Store: Store{Root: t.TempDir()}},
		snapshot:    snapBoth,
		appSettings: defaultAppSettings(),
	}
	app.appSettings.ProxyCoreDisabled = false
	graph := app.BuildFlowGraph()
	if len(graph.VPNs) != 1 || graph.VPNs[0].ID != vpnAdapter.ID {
		t.Fatalf("FlowGraph.VPNs = %+v, want only %s", graph.VPNs, vpnAdapter.ID)
	}
}

func TestNormalizeGatewayUpstreamProxy(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		port    uint16
		wantErr bool
	}{
		{"", "", 0, false},
		{"127.0.0.1:7890", "127.0.0.1:7890", 7890, false},
		{"socks5://127.0.0.1:7890", "socks5://127.0.0.1:7890", 7890, false},
		{"http://127.0.0.1:7891", "http://127.0.0.1:7891", 7891, false},
		{"127.0.0.1", "", 0, true},
		{"ftp://127.0.0.1:7890", "", 0, true},
		{"socks5://user:pass@127.0.0.1:7890", "", 0, true},
		{"127.0.0.1:99999", "", 0, true},
	}
	for _, tc := range cases {
		got, port, err := normalizeGatewayUpstreamProxy(tc.in)
		if (err != nil) != tc.wantErr {
			t.Fatalf("normalizeGatewayUpstreamProxy(%q) err=%v, wantErr=%v", tc.in, err, tc.wantErr)
		}
		if got != tc.want || port != tc.port {
			t.Fatalf("normalizeGatewayUpstreamProxy(%q) = (%q, %d), want (%q, %d)", tc.in, got, port, tc.want, tc.port)
		}
	}
}

func TestDiscoverGatewayUpstreamProxy(t *testing.T) {
	// Tier 1: Explicit SOCKS5 / HTTP / bare host:port setting wins immediately.
	addr, port := discoverGatewayUpstreamProxy(AppSettings{GatewayUpstreamProxy: "socks5://127.0.0.1:10808"})
	if addr != "socks5://127.0.0.1:10808" || port != 10808 {
		t.Fatalf("explicit socks5 = (%q, %d), want (socks5://127.0.0.1:10808, 10808)", addr, port)
	}
	addr, port = discoverGatewayUpstreamProxy(AppSettings{GatewayUpstreamProxy: "http://127.0.0.1:10809"})
	if addr != "http://127.0.0.1:10809" || port != 10809 {
		t.Fatalf("explicit http = (%q, %d), want (http://127.0.0.1:10809, 10809)", addr, port)
	}
	// Blank setting returns empty so Tier 2 (generic Proxy TUN adapter) handles forwarding without vendor API calls.
	addr, port = discoverGatewayUpstreamProxy(AppSettings{ControllerURL: "http://127.0.0.1:9090"})
	if addr != "" || port != 0 {
		t.Fatalf("blank upstream should stay empty for Tier 2 TUN forwarding, got (%q, %d)", addr, port)
	}
}

func TestBuildGatewayPolicySnapshotAndRoutingDecisions(t *testing.T) {
	wired := network.Adapter{
		ID: "{WIRED}", Name: "公司线路", Index: 10, LUID: 1001, Up: true, Kind: "Ethernet",
		Addresses: []string{"192.168.30.133/24"}, DNS: []string{"192.168.30.1"},
	}
	wifi := network.Adapter{
		ID: "{WIFI}", Name: "WLAN", Index: 12, LUID: 1002, Up: true, Kind: "Wi-Fi",
		Addresses: []string{"192.168.0.204/24"}, DNS: []string{"192.168.0.1"},
	}
	vpn := network.Adapter{
		ID: "{VPN}", Name: "OpenVPN Data Channel Offload", Index: 20, LUID: 2001, Up: true, Kind: "Tunnel", Tunnel: true,
		Addresses: []string{"10.8.0.11/24"},
	}
	snap := network.Snapshot{
		Adapters: []network.Adapter{wired, wifi, vpn},
		Routes: []network.Route{
			{InterfaceID: wired.ID, Prefix: "0.0.0.0/0", NextHop: "192.168.30.1", Metric: 25},
			{InterfaceID: wifi.ID, Prefix: "0.0.0.0/0", NextHop: "192.168.0.1", Metric: 35},
		},
	}
	scheme := DesktopScheme{
		Mode: "split", WiredID: wired.ID, WiredName: wired.Name, WifiID: wifi.ID, WifiName: wifi.Name,
	}
	settings := defaultAppSettings()
	settings.ProxyCoreDisabled = false
	settings.GatewayEnabled = true
	settings.GatewayUpstreamProxy = "127.0.0.1:7890"
	settings.ProxyExecutableName = "myproxy.exe"

	rules := []RouteRule{
		{ID: "r1", Enabled: true, Kind: "domain", Match: "db.internal.example.com", TargetID: vpn.ID, TargetName: vpn.Name, DNS: "192.168.30.1"},
		{ID: "r2", Enabled: true, Kind: "ip", Match: "10.80.0.0/16", TargetID: vpn.ID, TargetName: vpn.Name},
	}
	policy := NetworkPolicy{
		DomainRules: []DomainRule{
			// Even when a duplicate direct rule exists, the specific VPN RouteRule must win.
			{ID: "d1", Enabled: true, Kind: "domain", Target: "db.internal.example.com", Mode: "direct"},
		},
		Programs: []ProgramRule{
			{ID: "p1", Enabled: true, Process: "myapp.exe", Mode: "direct"},
		},
	}

	gwPolicy := buildGatewayPolicySnapshot(t.TempDir(), scheme, snap, settings, "split", rules, policy)
	if gwPolicy.DirectNIC.ID != wired.ID {
		t.Fatalf("DirectNIC = %s, want %s", gwPolicy.DirectNIC.ID, wired.ID)
	}
	if gwPolicy.ProxyUplinkNIC.ID != wifi.ID {
		t.Fatalf("ProxyUplinkNIC = %s, want %s", gwPolicy.ProxyUplinkNIC.ID, wifi.ID)
	}
	if gwPolicy.UpstreamProxyAddr != "127.0.0.1:7890" {
		t.Fatalf("UpstreamProxyAddr = %q, want 127.0.0.1:7890", gwPolicy.UpstreamProxyAddr)
	}

	// 1. Domain with VPN RouteRule beats duplicate direct DomainRule -> routes to VPN!
	decDB := gateway.Decide(gwPolicy, gateway.FlowRequest{
		Proto: "tcp", Domain: "db.internal.example.com", DstIP: netip.MustParseAddr("10.80.11.178"), DstPort: 3306,
	})
	if decDB.Action != gateway.ActionDirect || decDB.Adapter.ID != vpn.ID {
		t.Fatalf("db decision = %+v, want Direct via %s", decDB, vpn.ID)
	}

	// 2. User-configured proxy core process anti-loop -> direct via ProxyUplinkNIC (WLAN), never loops back to 127.0.0.1:7890!
	decCore := gateway.Decide(gwPolicy, gateway.FlowRequest{
		Proto: "tcp", ProcessName: "myproxy.exe", DstIP: netip.MustParseAddr("1.1.1.1"), DstPort: 443,
	})
	if decCore.Action != gateway.ActionDirect || decCore.Adapter.ID != wifi.ID {
		t.Fatalf("proxy core decision = %+v, want Direct via %s", decCore, wifi.ID)
	}
	// No built-in third-party proxy executable names should be hardcoded in ExemptProxyProcesses.
	if gwPolicy.ExemptProxyProcesses["flclashcore.exe"] || gwPolicy.ExemptProxyProcesses["mihomo.exe"] || gwPolicy.ExemptProxyProcesses["sing-box.exe"] {
		t.Fatalf("unexpected hardcoded proxy process names in ExemptProxyProcesses: %+v", gwPolicy.ExemptProxyProcesses)
	}

	// 3. Unmatched public domain -> upstream proxy 127.0.0.1:7890.
	decPub := gateway.Decide(gwPolicy, gateway.FlowRequest{
		Proto: "tcp", Domain: "www.google.com", DstIP: netip.MustParseAddr("142.250.190.4"), DstPort: 443,
	})
	if decPub.Action != gateway.ActionProxy || decPub.UpstreamProxy != "127.0.0.1:7890" {
		t.Fatalf("public domain decision = %+v, want Proxy 127.0.0.1:7890", decPub)
	}
}

func TestAppSettingsV13ToV15Migration(t *testing.T) {
	raw := []byte(`{"Version":13,"WiredDisplayName":"公司线路","AutoFallback":true,"ProxyCoreDisabled":false,"AutoUpdateSubscription":true}`)
	got, err := parseAppSettingsBytes(raw)
	if err != nil {
		t.Fatalf("parseAppSettingsBytes(v13) error = %v", err)
	}
	if got.Version != appSettingsVersion {
		t.Fatalf("Version = %d, want %d", got.Version, appSettingsVersion)
	}
	if !got.GatewayEnabled {
		t.Fatalf("GatewayEnabled = false, want true when ProxyCoreDisabled=false on v15 upgrade")
	}
	if got.AutoUpdateSubscription {
		t.Fatalf("AutoUpdateSubscription = true, want false (retired)")
	}
	if got.GatewayUpstreamProxy != "" {
		t.Fatalf("GatewayUpstreamProxy = %q, want empty", got.GatewayUpstreamProxy)
	}
	if got.WiredDisplayName != "公司线路" || got.ProxyCoreDisabled {
		t.Fatalf("existing settings mutated during migration: %+v", got)
	}
}

func TestTopologyTraceHighlightWithGatewayProxyAndRules(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.snapshot = fixture()
	a.wired, a.wifi = "Ethernet", "WLAN"
	a.proxyCoreDisabled = false
	a.gatewayEnabled = true
	a.appSettings.ProxyCoreDisabled = false
	a.appSettings.GatewayEnabled = true
	a.appSettings.WifiDisplayName = "无线线路"
	a.envProbe.ControllerOK = true
	scheme := DesktopScheme{Mode: "split", WiredName: "Ethernet", WifiName: "WLAN"}

	// Case 1: Live Gateway default proxy flow (www.google.com, real IP, not fake-IP).
	a.topo.TraceInput = "www.google.com"
	a.topo.TraceLastInput = "www.google.com"
	a.topo.TraceResult = &SimulationResult{
		Input:       "www.google.com",
		Kind:        "domain",
		Line:        "代理",
		ProxyGroup:  "127.0.0.1:7890",
		Adapter:     "WLAN",
		Matched:     "透明网关：DEFAULT-PROXY",
		LiveChecked: true,
		ProxyChecked: true,
		ProxySynced:  true,
		ResolvedIPs: []string{"142.251.154.119"},
	}
	g := a.BuildFlowGraph()
	if !g.TraceHighlightNode[topoNodeDefault] {
		t.Fatalf("expected %s highlighted for default proxy flow, got %+v", topoNodeDefault, g.TraceHighlightNode)
	}
	if g.TraceHighlightNode[topoNodeRules] {
		t.Fatalf("did not expect %s highlighted for default proxy flow, got %+v", topoNodeRules, g.TraceHighlightNode)
	}
	if !g.TraceHighlightNode[topoNodeProxy] {
		t.Fatalf("expected %s highlighted for gateway proxy flow, got %+v", topoNodeProxy, g.TraceHighlightNode)
	}
	if g.TraceHighlightNode[topoNodeDirect] {
		t.Fatalf("did not expect %s highlighted for gateway proxy flow, got %+v", topoNodeDirect, g.TraceHighlightNode)
	}
	if g.TraceSummary != "www.google.com → 代理 → WLAN" {
		t.Fatalf("TraceSummary = %q, want %q", g.TraceSummary, "www.google.com → 代理 → WLAN")
	}

	// Case 2: Live Gateway rule-matched direct domain (dingtalk.com).
	a.topo.TraceInput = "dingtalk.com"
	a.topo.TraceLastInput = "dingtalk.com"
	a.topo.TraceResult = &SimulationResult{
		Input:       "dingtalk.com",
		Kind:        "domain",
		Line:        "直连",
		Adapter:     "Ethernet",
		Matched:     "透明网关：DOMAIN-SUFFIX,dingtalk.com",
		LiveChecked: true,
		ProxyChecked: true,
		ProxySynced:  true,
	}
	a.topo.cachedGraphValid = false
	g2 := a.BuildFlowGraph()
	if !g2.TraceHighlightNode[topoNodeRules] || !g2.TraceHighlightNode[topoNodeDirect] {
		t.Fatalf("expected rules+direct highlighted, got %+v", g2.TraceHighlightNode)
	}
	if g2.TraceHighlightNode[topoNodeProxy] || g2.TraceHighlightNode[topoNodeDefault] {
		t.Fatalf("unexpected proxy/default highlight for direct rule: %+v", g2.TraceHighlightNode)
	}
	_ = scheme
}

func TestGatewayPortlessProxyTUNFallbackAndPublicProxyDNSFilter(t *testing.T) {
	wired := network.Adapter{
		ID: "{WIRED}", Name: "以太网", Index: 10, LUID: 1001, Up: true, Kind: "Ethernet",
		Addresses: []string{"192.168.30.133/24"}, DNS: []string{"192.168.30.1"},
	}
	wifi := network.Adapter{
		ID: "{WIFI}", Name: "WLAN", Index: 12, LUID: 1002, Up: true, Kind: "Wi-Fi",
		Addresses: []string{"192.168.0.204/24"}, DNS: []string{"192.168.0.1"},
	}
	proxyTUN := network.Adapter{
		ID: "{SINGBOX}", Name: "sing-tun", Index: 75, LUID: 7500, Up: true, Kind: "Tunnel", Tunnel: true,
		Addresses: []string{"172.19.0.1/30"}, DNS: []string{"172.19.0.2"},
	}
	snap := network.Snapshot{
		Adapters: []network.Adapter{wired, wifi, proxyTUN},
		Routes: []network.Route{
			{InterfaceID: wired.ID, Prefix: "0.0.0.0/0", NextHop: "192.168.30.1", Metric: 25},
			{InterfaceID: wifi.ID, Prefix: "0.0.0.0/0", NextHop: "192.168.0.1", Metric: 35},
			{InterfaceID: proxyTUN.ID, Prefix: "0.0.0.0/0", NextHop: "172.19.0.2", Metric: 0},
		},
	}
	scheme := DesktopScheme{Mode: "split", WiredID: wired.ID, WiredName: wired.Name, WifiID: wifi.ID, WifiName: wifi.Name}
	settings := defaultAppSettings()
	settings.ProxyCoreDisabled = false
	settings.GatewayEnabled = true
	settings.GatewayUpstreamProxy = "" // Blank Tier 1 -> automatic Tier 2 Proxy TUN
	settings.DNS = &DNSSettings{
		DirectServers: "https://dns.alidns.com/dns-query\nhttps://223.5.5.5/dns-query",
		NodeServers:   "192.168.0.1\n1.0.0.1", // 192.168.0.1 private LAN IP must be filtered out!
	}

	gwPolicy := buildGatewayPolicySnapshot("", scheme, snap, settings, "split", nil, NetworkPolicy{})
	if gwPolicy.UpstreamProxyAddr != "" {
		t.Fatalf("UpstreamProxyAddr = %q, want empty in Tier 2 TUN mode", gwPolicy.UpstreamProxyAddr)
	}
	if !gwPolicy.ProxyTUNAdapter.Valid() || gwPolicy.ProxyTUNAdapter.Name != "sing-tun" {
		t.Fatalf("ProxyTUNAdapter = %+v, want sing-tun (generic non-198.18 proxy TUN)", gwPolicy.ProxyTUNAdapter)
	}
	for _, srv := range gwPolicy.ProxyDNSServers {
		if strings.HasPrefix(srv, "192.168.") {
			t.Fatalf("private LAN DNS %q leaked into ProxyDNSServers: %v", srv, gwPolicy.ProxyDNSServers)
		}
	}
	if len(gwPolicy.ProxyDNSServers) == 0 || gwPolicy.ProxyDNSServers[0] != "1.0.0.1:53" {
		t.Fatalf("ProxyDNSServers = %v, want 1.0.0.1:53 first", gwPolicy.ProxyDNSServers)
	}

	// Tier 2 portless proxy decision must still select ActionProxy carrying ProxyTUNAdapter!
	dec := gateway.Decide(gwPolicy, gateway.FlowRequest{
		Proto: "tcp", Domain: "www.google.com", DstIP: netip.MustParseAddr("142.251.154.119"), DstPort: 443,
	})
	if dec.Action != gateway.ActionProxy || !dec.ProxyTUNAdapter.Valid() || dec.ProxyTUNAdapter.Name != "sing-tun" {
		t.Fatalf("portless proxy decision = %+v, want ActionProxy via sing-tun TUN", dec)
	}
}

func TestMultiProxyTUNStrictSelectionAndProgramRouting(t *testing.T) {
	snap := network.Snapshot{
		Elevated: true,
		Adapters: []network.Adapter{
			{ID: "eth", Name: "Ethernet", Kind: "Ethernet", Up: true, Index: 10, Metric: 10, Addresses: []string{"192.168.1.10/24"}},
			{ID: "proxy-a", Name: "ProxyA-TUN", Kind: "Virtual", Tunnel: true, IfType: 53, Up: true, Index: 41, Metric: 5, Addresses: []string{"198.18.0.1/30"}},
			{ID: "proxy-b", Name: "ProxyB-TUN", Kind: "Virtual", Tunnel: true, IfType: 53, Up: true, Index: 42, Metric: 6, Addresses: []string{"172.19.0.1/30"}},
		},
		Routes: []network.Route{
			{InterfaceID: "eth", Prefix: "0.0.0.0/0", NextHop: "192.168.1.1", Metric: 0},
			{InterfaceID: "proxy-a", Prefix: "0.0.0.0/0", NextHop: "198.18.0.2", Metric: 0},
			{InterfaceID: "proxy-b", Prefix: "0.0.0.0/0", NextHop: "172.19.0.2", Metric: 0},
		},
	}
	scheme := DesktopScheme{Mode: "split", Enabled: true, WiredID: "eth", WiredName: "Ethernet"}
	settings := defaultAppSettings()
	settings.ProxyCoreDisabled = false
	settings.GatewayEnabled = true
	settings.ProxyTunnelInterface = "ProxyA-TUN"

	// 1. Both online: ProxyA is default proxy; program rule pinned to ProxyB routes through ProxyB!
	policy := NetworkPolicy{
		Programs: []ProgramRule{
			{ID: "p1", Process: "special.exe", Mode: "direct", TargetID: "proxy-b", TargetName: "ProxyB-TUN", Enabled: true},
		},
	}
	gwSnap := buildGatewayPolicySnapshot(t.TempDir(), scheme, snap, settings, "split", nil, policy)
	if gwSnap.ProxyTUNAdapter.Name != "ProxyA-TUN" || !gwSnap.ProxyTUNAdapter.IsProxyTUN {
		t.Fatalf("default ProxyTUNAdapter = %+v, want ProxyA-TUN (IsProxyTUN=true)", gwSnap.ProxyTUNAdapter)
	}
	decSpecial := gateway.Decide(gwSnap, gateway.FlowRequest{
		Proto: "tcp", ProcessName: "special.exe", Domain: "www.google.com", DstIP: netip.MustParseAddr("142.251.154.119"), DstPort: 443,
	})
	if decSpecial.Action != gateway.ActionDirect || decSpecial.Adapter.Name != "ProxyB-TUN" || !decSpecial.Adapter.IsProxyTUN {
		t.Fatalf("special.exe decision = %+v, want pinned ProxyB-TUN (IsProxyTUN=true)", decSpecial)
	}
	decDefault := gateway.Decide(gwSnap, gateway.FlowRequest{
		Proto: "tcp", ProcessName: "chrome.exe", Domain: "www.google.com", DstIP: netip.MustParseAddr("142.251.154.119"), DstPort: 443,
	})
	if decDefault.Action != gateway.ActionProxy || decDefault.ProxyTUNAdapter.Name != "ProxyA-TUN" {
		t.Fatalf("chrome.exe decision = %+v, want default ProxyA-TUN", decDefault)
	}

	// 2. Strict pinning: if ProxyA goes offline while ProxyB stays online, MUST NOT silently hop to ProxyB.
	snapOffline := snap
	snapOffline.Adapters = append([]network.Adapter(nil), snap.Adapters...)
	snapOffline.Adapters[1].Up = false
	if got := resolveGatewayProxyTUN(t.TempDir(), snapOffline, settings); got.Valid() {
		t.Fatalf("strict pinned ProxyA offline must not fall back to ProxyB, got %+v", got)
	}
}

func TestGatewayTopologyNoBuiltInProxyWhenNoneRunning(t *testing.T) {
	dataRoot := t.TempDir()
	settings := defaultAppSettings()
	settings.ProxyCoreDisabled = false
	settings.GatewayEnabled = true
	settings.ProxyClientID = "flclash"
	settings.FlClashExePath = `C:\Program Files\FlClash\FlClash.exe`

	probe := ProbeProxyEnvironment(dataRoot, settings)
	if probe.ExecutablePath != "" || probe.ControllerOK {
		t.Fatalf("ProbeProxyEnvironment in GatewayEnabled mode must not scan built-in proxy clients: %+v", probe)
	}

	prevHook := activeGatewayStatsTestHook
	activeGatewayStatsTestHook = func(string) (gateway.Stats, bool) {
		return gateway.Stats{Running: true, UpstreamProxy: ""}, true
	}
	defer func() { activeGatewayStatsTestHook = prevHook }()

	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: dataRoot}})
	a.snapshot = fixture()
	a.wired, a.wifi = "Ethernet", "WLAN"
	a.proxyCoreDisabled = false
	a.gatewayEnabled = true
	a.appSettings = settings
	a.flClashExePath = settings.FlClashExePath
	a.envProbe = probe
	a.topo.cachedGraphValid = false

	g := a.BuildFlowGraph()
	if g.ProxyNodeTitle != "代理内核" || strings.Contains(strings.ToLower(g.ProxyNodeTitle), "flclash") {
		t.Fatalf("ProxyNodeTitle = %q, want neutral 代理内核 without vendor name", g.ProxyNodeTitle)
	}
	if g.ProxyOnline {
		t.Fatalf("ProxyOnline = true when GatewayStats.UpstreamProxy is empty, want false")
	}
	if g.ProxyStatusLabel != "未检测到上游代理" {
		t.Fatalf("ProxyStatusLabel = %q, want 未检测到上游代理", g.ProxyStatusLabel)
	}
	defaultToDirect := false
	for _, e := range g.Edges {
		if e.FromID == topoNodeDefault {
			if e.ToID == topoNodeProxy {
				t.Fatalf("default traffic edge falsely points to %s when no upstream proxy is running", topoNodeProxy)
			}
			if e.ToID == topoNodeDirect {
				defaultToDirect = true
			}
		}
	}
	if !defaultToDirect {
		t.Fatalf("expected default traffic edge to point to %s when no upstream proxy is running, edges=%+v", topoNodeDirect, g.Edges)
	}
}

// TestPrivateSlash30ProxyTUNWithOnLinkRouteNotMisclassifiedAsVPN verifies P0 #1:
// Windows automatically inserts an on-link connected route (172.19.0.0/30, NextHop 0.0.0.0)
// on private-range proxy TUN adapters (sing-box / Mihomo / v2rayN). That connected subnet
// must NOT trigger adapterPushesPrivateSubnets, whereas a real corporate VPN pushing
// routed private subnets (e.g. 10.80.0.0/16 via 10.8.0.1) MUST still be classified as VPN.
func TestPrivateSlash30ProxyTUNWithOnLinkRouteNotMisclassifiedAsVPN(t *testing.T) {
	proxyTUN := network.Adapter{
		ID: "{PROXY-TUN}", Name: "MetaTUN", Kind: "Virtual", Tunnel: true, IfType: 53, Up: true,
		Index: 41, LUID: 4100, Addresses: []string{"172.19.0.1/30"},
	}
	corpVPN := network.Adapter{
		ID: "{CORP-VPN}", Name: "CorpVPN", Kind: "Virtual", Tunnel: true, IfType: 53, Up: true,
		Index: 42, LUID: 4200, Addresses: []string{"10.8.0.5/24"},
	}
	snap := network.Snapshot{
		Adapters: []network.Adapter{
			{ID: "{ETH}", Name: "Ethernet", Kind: "Ethernet", Up: true, Index: 10, Addresses: []string{"192.168.1.10/24"}},
			proxyTUN,
			corpVPN,
		},
		Routes: []network.Route{
			{InterfaceID: "{ETH}", Prefix: "0.0.0.0/0", NextHop: "192.168.1.1", Metric: 25},
			// Windows auto-generated on-link connected + host + broadcast routes on 172.19.0.1/30:
			{InterfaceID: proxyTUN.ID, Prefix: "0.0.0.0/0", NextHop: "172.19.0.2", Metric: 0},
			{InterfaceID: proxyTUN.ID, Prefix: "172.19.0.0/30", NextHop: "0.0.0.0", Metric: 0},
			{InterfaceID: proxyTUN.ID, Prefix: "172.19.0.1/32", NextHop: "0.0.0.0", Metric: 0},
			{InterfaceID: proxyTUN.ID, Prefix: "172.19.0.3/32", NextHop: "0.0.0.0", Metric: 0},
			// Corporate VPN pushed private subnet via gateway NextHop:
			{InterfaceID: corpVPN.ID, Prefix: "10.8.0.0/24", NextHop: "0.0.0.0", Metric: 0},
			{InterfaceID: corpVPN.ID, Prefix: "10.80.0.0/16", NextHop: "10.8.0.1", Metric: 5},
		},
	}
	settings := defaultAppSettings()
	settings.GatewayEnabled = true
	settings.ProxyCoreDisabled = false

	if adapterPushesPrivateSubnets(snap, proxyTUN) {
		t.Fatal("private /30 proxy TUN with Windows on-link routes was falsely flagged as corporate VPN")
	}
	if !isCandidateProxyTUN("", snap, settings, proxyTUN) {
		t.Fatal("private /30 proxy TUN was NOT recognized as a Tier-2 Proxy TUN candidate")
	}
	if !adapterPushesPrivateSubnets(snap, corpVPN) {
		t.Fatal("corporate VPN pushing 10.80.0.0/16 was NOT recognized as pushing private subnets")
	}
	if isCandidateProxyTUN("", snap, settings, corpVPN) {
		t.Fatal("corporate VPN was falsely recognized as a Tier-2 Proxy TUN candidate")
	}
}

// TestGatewayToggleAndUpstreamSavePreserveDirtySettings verifies UI P1 #6:
// toggling transparent gateway or saving upstream proxy must not clobber
// unsaved edits on other Settings tabs.
func TestGatewayToggleAndUpstreamSavePreserveDirtySettings(t *testing.T) {
	root := t.TempDir()
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: root}})
	a.snapshot = fixture()
	initial := defaultAppSettings()
	initial.GatewayEnabled = true
	initial.ProxyCoreDisabled = false
	if err := a.appSettingsStore.Save(initial); err != nil {
		t.Fatal(err)
	}
	a.applyAppSettings(initial)

	// Simulate unsaved user edits on General + Network tabs.
	a.wiredDisplayName = "未保存的办公网口"
	a.dnsSettings.DirectServers = "https://223.5.5.5/dns-query"

	a.saveGatewayUpstreamProxy("127.0.0.1:7890")
	if a.wiredDisplayName != "未保存的办公网口" {
		t.Fatalf("saveGatewayUpstreamProxy wiped unsaved wiredDisplayName: got %q", a.wiredDisplayName)
	}
	if a.dnsSettings.DirectServers != "https://223.5.5.5/dns-query" {
		t.Fatalf("saveGatewayUpstreamProxy wiped unsaved DNS settings: got %q", a.dnsSettings.DirectServers)
	}
	if a.gatewayUpstreamProxy != "127.0.0.1:7890" {
		t.Fatalf("gatewayUpstreamProxy = %q, want 127.0.0.1:7890", a.gatewayUpstreamProxy)
	}
}

// TestTopologyQuickAddProxyDomainWithEmptyDefaultProxyGroup verifies UI P0 #1:
// adding a proxy domain rule from the Topology drawer on a fresh install
// (defaultProxyGroup == "") must succeed without an obsolete "必须选择代理组" error.
func TestTopologyQuickAddProxyDomainWithEmptyDefaultProxyGroup(t *testing.T) {
	root := t.TempDir()
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: root}})
	a.snapshot = fixture()
	a.proxyCoreDisabled = false
	a.gatewayEnabled = true
	a.defaultProxyGroup = ""
	a.topo.QuickRuleInput = "github.com"
	a.topo.QuickRuleMode = "代理"

	g := a.BuildFlowGraph()
	a.addQuickTopologyRule(g)
	if a.ruleFormError != "" {
		t.Fatalf("addQuickTopologyRule failed on fresh config: %q", a.ruleFormError)
	}
	if a.topo.QuickRuleInput != "" {
		t.Fatalf("QuickRuleInput was not cleared after add: %q", a.topo.QuickRuleInput)
	}
	policy, err := a.routingPolicyStore.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(policy.DomainRules) != 1 || policy.DomainRules[0].Target != "github.com" || policy.DomainRules[0].Mode != "proxy" {
		t.Fatalf("persisted domain rules = %+v, want [github.com proxy]", policy.DomainRules)
	}
}

// TestGatewayModeSkipsOSDomainRouteResolution verifies Backend P0 #1:
// when transparent gateway is enabled on an elevated snapshot, loadConfigurationContext
// must NOT resolve domain RouteRules via OS DNS (avoiding startup Fake-IP warnings
// and stale /32 bypass routes), while preserving all domain rules in ctx.Rules.
func TestGatewayModeSkipsOSDomainRouteResolution(t *testing.T) {
	root := t.TempDir()
	settings := defaultAppSettings()
	settings.GatewayEnabled = true
	settings.ProxyCoreDisabled = false
	if err := (AppSettingsStore{Root: root}).Save(settings); err != nil {
		t.Fatal(err)
	}
	rules := []RouteRule{
		{ID: "dom-1", Match: "nonexistent.invalid.example", Kind: "domain", TargetID: "wired", TargetName: "Ethernet", Enabled: true},
		{ID: "ip-1", Match: "10.80.0.0/16", Kind: "ip", TargetID: "wired", TargetName: "Ethernet", Enabled: true},
	}
	if err := (RouteRuleStore{Root: root}).Save(rules); err != nil {
		t.Fatal(err)
	}
	snap := fixture()
	snap.Elevated = true
	scheme := DesktopScheme{Mode: "split", Enabled: true, WiredID: "wired", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN"}

	ctx, err := loadConfigurationContext(root, scheme, snap, "split", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(ctx.Warnings) != 0 {
		t.Fatalf("expected zero OS DNS warnings in gateway mode, got %v", ctx.Warnings)
	}
	for _, rr := range ctx.Resolved {
		if rr.Rule.Kind == "domain" {
			t.Fatalf("gateway mode unexpectedly resolved domain RouteRule into OS /32 routes: %+v", rr)
		}
	}
	foundDomainRule := false
	for _, r := range ctx.Rules {
		if r.ID == "dom-1" {
			foundDomainRule = true
		}
	}
	if !foundDomainRule {
		t.Fatal("ctx.Rules dropped domain RouteRule needed by transparent gateway DNS")
	}
}
