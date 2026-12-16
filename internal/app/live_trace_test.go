package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"net-router/internal/network"
)

func liveTraceTestFixture(t *testing.T) (string, DesktopScheme, network.Snapshot) {
	t.Helper()
	root := t.TempDir()
	snap := fixture()
	snap.Adapters = append(snap.Adapters,
		network.Adapter{
			ID: "tun-proxy", Name: "ProxyTUN", Kind: "Tunnel", Tunnel: true, Up: true, Metric: 0,
			Addresses: []string{"198.18.0.1/30"},
		},
		network.Adapter{
			ID: "vpn-1", Name: "VPN Tunnel", Kind: "Tunnel", Tunnel: true, Up: true, Metric: 25,
			Addresses: []string{"10.8.0.11/24"},
		},
	)
	snap.Routes = append(snap.Routes,
		network.Route{InterfaceID: "tun-proxy", InterfaceName: "ProxyTUN", Prefix: "0.0.0.0/0", NextHop: "198.18.0.2", Metric: 0},
		network.Route{InterfaceID: "vpn-1", InterfaceName: "VPN Tunnel", Prefix: "10.80.0.0/16", NextHop: "10.8.0.1", Metric: 200},
		network.Route{InterfaceID: "vpn-1", InterfaceName: "VPN Tunnel", Prefix: "10.80.11.178/32", NextHop: "10.8.0.1", Metric: 1},
	)

	policy := NetworkPolicy{
		DomainRules: []DomainRule{
			{ID: "d-dup", Target: "db.internal.example", Kind: "domain", Mode: "direct", Enabled: true},
			{ID: "d-lan10", Target: "10.0.0.0/8", Kind: "ip", Mode: "direct", Enabled: true},
		},
	}
	if err := (RoutingPolicyStore{Root: root}).Save(policy); err != nil {
		t.Fatal(err)
	}
	routeRules := []RouteRule{
		{ID: "r-vpn-cidr", Match: "10.80.0.0/16", Kind: "ip", TargetID: "vpn-1", TargetName: "VPN Tunnel", Enabled: true},
		{ID: "r-vpn-db", Match: "db.internal.example", Kind: "domain", TargetID: "vpn-1", TargetName: "VPN Tunnel", DNS: "223.5.5.5", Enabled: true},
	}
	if err := (RouteRuleStore{Root: root}).Save(routeRules); err != nil {
		t.Fatal(err)
	}
	if _, err := (AppSettingsStore{Root: root}).Update(func(s *AppSettings) error {
		s.ProxyCoreDisabled = false
		s.ManagedDNS.Enabled = true
		s.ManagedDNS.ListenAddress = "127.0.0.1:5359"
		s.ManagedDNS.QueryTimeoutMilliseconds = 3000
		s.ManagedDNS.MaxConcurrent = 64
		s.ManagedDNS.MaxPublishedAddresses = 1024
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	scheme := DesktopScheme{
		WiredID: "wired", WiredName: "Ethernet",
		WifiID: "wifi", WifiName: "WLAN",
		Mode: "split", Enabled: true,
	}
	return root, scheme, snap
}

func TestSimulateDomainRouteRuleBeatsDuplicateDirectRule(t *testing.T) {
	root, scheme, snap := liveTraceTestFixture(t)
	res := SimulateRouting(root, scheme, snap, "db.internal.example", "domain")
	if res.Line != "直连" || res.Adapter != "VPN Tunnel" {
		t.Fatalf("expected VPN Tunnel route rule to beat duplicate direct domain rule, got %+v", res)
	}
	if res.DuplicateRule == "" {
		t.Fatalf("expected DuplicateRule warning when same domain exists in both stores, got %+v", res)
	}
}

func TestSimulateIPLongestPrefixRouteRuleBeatsBroadDirect(t *testing.T) {
	root, scheme, snap := liveTraceTestFixture(t)
	res := SimulateRouting(root, scheme, snap, "10.80.11.178", "ip")
	if res.Line != "直连" || res.Adapter != "VPN Tunnel" {
		t.Fatalf("expected 10.80.0.0/16 VPN rule to beat 10.0.0.0/8 direct rule, got %+v", res)
	}
}

func TestTraceLiveDomainDetectsFakeIPAndUnsyncedProxy(t *testing.T) {
	root, scheme, snap := liveTraceTestFixture(t)
	probes := liveTraceProbes{
		lookupOSIPs: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.18.0.5")}, nil
		},
		lookupManagedIP: func(ctx context.Context, listenAddr, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("10.80.11.178")}, nil
		},
		inspectProxy: func(dataRoot string, settings AppSettings, mode string) liveProxyInspection {
			return liveProxyInspection{
				Reachable:         true,
				RuntimeChecked:    true,
				RuntimeSynced:     false,
				MismatchReason:    "代理内核拒绝热加载（HTTP 405），当前运行其他配置（2 条规则，预期 20 条）",
				LiveInterfaceName: "WLAN",
				LiveTunEnabled:    true,
				LiveRules: []flClashControllerRule{
					{Type: "RuleSet", Payload: "direct", Proxy: "DIRECT"},
					{Type: "Match", Payload: "", Proxy: "默认代理组"},
				},
				ExpectedRuleCount: 20,
			}
		},
	}

	res := traceLiveRoutingWithProbes(root, scheme, snap, "db.internal.example", "auto", probes)
	if !res.LiveChecked || !res.Diverged || !res.ResolvedFakeIP {
		t.Fatalf("expected live diverged fake-ip result, got %+v", res)
	}
	if res.Line != "默认代理组" || res.Adapter != "WLAN" {
		t.Fatalf("expected actual path 默认代理组 -> WLAN, got line=%q adapter=%q", res.Line, res.Adapter)
	}
	if res.ExpectedAdapter != "VPN Tunnel" {
		t.Fatalf("expected configured expectation VPN Tunnel, got %q", res.ExpectedAdapter)
	}
	if len(res.ManagedDNSIPs) != 1 || res.ManagedDNSIPs[0] != "10.80.11.178" {
		t.Fatalf("expected managed DNS IP 10.80.11.178, got %+v", res.ManagedDNSIPs)
	}
	if !strings.Contains(res.DivergeReason, "Fake-IP 198.18.0.5") || !strings.Contains(res.DivergeReason, "10.80.11.178") {
		t.Fatalf("expected actionable diverge reason, got %q", res.DivergeReason)
	}
}

func TestTraceLiveDomainConsistentWithRealIPAndVPNRoute(t *testing.T) {
	root, scheme, snap := liveTraceTestFixture(t)
	probes := liveTraceProbes{
		lookupOSIPs: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("10.80.11.178")}, nil
		},
		lookupManagedIP: func(ctx context.Context, listenAddr, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("10.80.11.178")}, nil
		},
		inspectProxy: func(dataRoot string, settings AppSettings, mode string) liveProxyInspection {
			return liveProxyInspection{
				Reachable:         true,
				RuntimeChecked:    true,
				RuntimeSynced:     true,
				LiveInterfaceName: "WLAN",
				LiveTunEnabled:    true,
				LiveRules: []flClashControllerRule{
					{Type: "DomainSuffix", Payload: "db.internal.example", Proxy: "DIRECT"},
					{Type: "Match", Payload: "", Proxy: "默认代理组"},
				},
				ExpectedRuleCount: 2,
			}
		},
	}

	res := traceLiveRoutingWithProbes(root, scheme, snap, "db.internal.example", "auto", probes)
	if !res.LiveChecked || res.Diverged || res.ResolvedFakeIP {
		t.Fatalf("expected consistent real-IP VPN trace, got %+v", res)
	}
	if res.Line != "直连" || res.Adapter != "VPN Tunnel" || res.OSRoutePrefix != "10.80.11.178/32" {
		t.Fatalf("expected real OS route 10.80.11.178/32 -> VPN Tunnel, got %+v", res)
	}
}

func TestTraceLiveDomainReportsDNSFailure(t *testing.T) {
	root, scheme, snap := liveTraceTestFixture(t)
	probes := liveTraceProbes{
		lookupOSIPs: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return nil, errors.New("lookup timeout")
		},
		inspectProxy: func(dataRoot string, settings AppSettings, mode string) liveProxyInspection {
			return liveProxyInspection{Reachable: true, RuntimeChecked: true, RuntimeSynced: true}
		},
	}

	res := traceLiveRoutingWithProbes(root, scheme, snap, "db.internal.example", "auto", probes)
	if !res.Diverged || res.DNSError == "" || res.Line != "DNS 解析失败" {
		t.Fatalf("expected DNS failure divergence, got %+v", res)
	}
}

func TestTraceLiveIPReflectsActualOSRouteOverProxyDefault(t *testing.T) {
	root, scheme, snap := liveTraceTestFixture(t)
	probes := liveTraceProbes{
		inspectProxy: func(dataRoot string, settings AppSettings, mode string) liveProxyInspection {
			return liveProxyInspection{
				Reachable:         true,
				RuntimeChecked:    true,
				RuntimeSynced:     false,
				LiveInterfaceName: "WLAN",
				LiveRules:         []flClashControllerRule{{Type: "Match", Proxy: "默认代理组"}},
			}
		},
	}
	res := traceLiveRoutingWithProbes(root, scheme, snap, "10.80.11.178", "ip", probes)
	if res.Diverged || res.Adapter != "VPN Tunnel" || res.OSRoutePrefix != "10.80.11.178/32" {
		t.Fatalf("expected /32 VPN OS route to win over 0.0.0.0/0 proxy TUN, got %+v", res)
	}
}

func TestInspectLiveProxyRuntimeDetectsMismatchAndSynced(t *testing.T) {
	root := t.TempDir()
	synced := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/configs":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"interface-name": "WLAN",
				"tun":            map[string]any{"enable": true},
			})
		case "/rules":
			if synced {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"rules": []map[string]any{
						{"type": "DomainSuffix", "payload": "db.internal.example", "proxy": "DIRECT"},
						{"type": "Match", "payload": "", "proxy": "默认代理组"},
					},
				})
			} else {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"rules": []map[string]any{
						{"type": "Match", "payload": "", "proxy": "默认代理组"},
					},
				})
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	runtimeYAML := `interface-name: WLAN
tun:
  enable: true
rules:
  - DOMAIN-SUFFIX,db.internal.example,DIRECT
  - MATCH,默认代理组
`
	if err := os.WriteFile(filepath.Join(root, "flclash-split-runtime.yaml"), []byte(runtimeYAML), 0600); err != nil {
		t.Fatal(err)
	}
	settings, err := (AppSettingsStore{Root: root}).Update(func(s *AppSettings) error {
		s.ControllerURL = server.URL
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	unsyncedRes := inspectLiveProxyRuntime(root, settings, "split")
	if !unsyncedRes.Reachable || !unsyncedRes.RuntimeChecked || unsyncedRes.RuntimeSynced {
		t.Fatalf("expected unsynced inspection, got %+v", unsyncedRes)
	}
	if unsyncedRes.MismatchReason == "" {
		t.Fatalf("expected non-empty mismatch reason, got %+v", unsyncedRes)
	}

	synced = true
	syncedRes := inspectLiveProxyRuntime(root, settings, "split")
	if !syncedRes.Reachable || !syncedRes.RuntimeChecked || !syncedRes.RuntimeSynced {
		t.Fatalf("expected synced inspection, got %+v", syncedRes)
	}
}

func TestBuildFlowGraphSurfacesUnsyncedProxyAndDivergedTrace(t *testing.T) {
	root, scheme, snap := liveTraceTestFixture(t)
	a := newApp(Engine{Net: &fakeNetwork{State: snap}, Store: Store{Root: root}})
	a.snapshot = snap
	a.scheme = &scheme
	a.wired, a.wifi = scheme.WiredName, scheme.WifiName
	a.domainRules = []DomainRule{{ID: "d-dup", Target: "db.internal.example", Kind: "domain", Mode: "direct", Enabled: true}}
	a.routeRules = []RouteRule{{ID: "r-vpn-db", Match: "db.internal.example", Kind: "domain", TargetID: "vpn-1", TargetName: "VPN Tunnel", Enabled: true}}
	a.envProbe = ProxyEnvironmentProbe{
		ExecutablePath:    `C:\FlClash.exe`,
		ControllerOK:      true,
		RuntimeChecked:    true,
		RuntimeSynced:     false,
		RuntimeMismatch:   "代理内核拒绝热加载（HTTP 405）",
		LiveInterfaceName: "WLAN",
		LiveRuleCount:     28,
		ExpectedRuleCount: 56,
		ProbedAt:          time.Now(),
	}
	a.topo.TraceInput = "db.internal.example"
	a.topo.TraceLastInput = "db.internal.example"
	a.topo.TraceResult = &SimulationResult{
		Input:            "db.internal.example",
		Kind:             "domain",
		Line:             "默认代理组",
		Adapter:          "WLAN",
		ExpectedLine:     "直连",
		ExpectedAdapter:  "VPN Tunnel",
		LiveChecked:      true,
		ResolvedIPs:      []string{"198.18.0.5"},
		ResolvedFakeIP:   true,
		ProxyChecked:     true,
		ProxySynced:      false,
		ProxyLiveMatched: "MATCH → 默认代理组",
		ProxyLiveLine:    "默认代理组",
		Diverged:         true,
		DivergeReason:    "代理内核未加载 Net Router 规则，DNS 返回 Fake-IP 198.18.0.5",
		DuplicateRule:    "「系统直连」存在重复规则",
	}

	g := a.BuildFlowGraph()
	if g.ProxyStatusLabel != "配置未同步" || g.ProxySyncWarning == "" {
		t.Fatalf("expected unsynced proxy status in FlowGraph, got label=%q warning=%q", g.ProxyStatusLabel, g.ProxySyncWarning)
	}
	if !g.TraceDiverged || !g.TraceHighlightNode[topoNodeProxy] || !g.TraceHighlightNode[topoNodeNICPref+"wifi"] {
		t.Fatalf("expected diverged trace to highlight actual proxy -> WLAN path, got diverged=%t nodes=%+v", g.TraceDiverged, g.TraceHighlightNode)
	}
	foundDuplicate := false
	for _, ch := range g.DomainAndRuleChips {
		if ch.ID == "d-dup" && ch.Duplicate {
			foundDuplicate = true
		}
	}
	if !foundDuplicate {
		t.Fatalf("expected duplicate domain rule chip to be flagged, got %+v", g.DomainAndRuleChips)
	}
	foundWarningEdge := false
	for _, e := range g.Edges {
		if e.Highlighted && e.Kind == "failover" {
			foundWarningEdge = true
		}
	}
	if !foundWarningEdge {
		t.Fatalf("expected diverged trace edges to be highlighted with warning/failover kind, got %+v", g.Edges)
	}
}

func TestLiveMachineReadOnlyProbe(t *testing.T) {
	target := strings.TrimSpace(os.Getenv("NET_ROUTER_LIVE_PROBE_TARGET"))
	if target == "" {
		t.Skip("set NET_ROUTER_LIVE_PROBE_TARGET to run read-only live probe")
	}
	root := strings.TrimSpace(os.Getenv("NET_ROUTER_LIVE_PROBE_ROOT"))
	if root == "" {
		cfgDir, err := os.UserConfigDir()
		if err != nil {
			t.Fatal(err)
		}
		root = filepath.Join(cfgDir, "Net Router")
	}
	settings, err := (AppSettingsStore{Root: root}).Load()
	if err != nil {
		t.Fatalf("load settings: %v", err)
	}
	scheme, err := (SchemeStore{Root: root}).Load()
	if err != nil || scheme == nil {
		t.Fatalf("load scheme: %v", err)
	}
	snap, err := network.DefaultNetwork().Snapshot()
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	invalidateProxyEnvProbeCache()
	probe := ProbeProxyEnvironment(root, settings)
	t.Logf("ProxyProbe: ctrlOK=%t runtimeChecked=%t runtimeSynced=%t liveRules=%d/%d liveIface=%q mismatch=%q",
		probe.ControllerOK, probe.RuntimeChecked, probe.RuntimeSynced, probe.LiveRuleCount, probe.ExpectedRuleCount, probe.LiveInterfaceName, probe.RuntimeMismatch)
	res := TraceLiveRouting(root, *scheme, snap, target, "auto")
	t.Logf("LiveTrace(%s): diverged=%t line=%q adapter=%q expected=(%q -> %q) dns=%v fakeIP=%t managedDNS=%v osRoute=(%s -> %s) proxyLive=%q reason=%q dup=%q",
		target, res.Diverged, res.Line, res.Adapter, res.ExpectedLine, res.ExpectedAdapter,
		res.ResolvedIPs, res.ResolvedFakeIP, res.ManagedDNSIPs, res.OSRoutePrefix, res.OSRouteAdapter,
		res.ProxyLiveMatched, res.DivergeReason, res.DuplicateRule)
}
