package app

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"net-router/internal/gateway"
	"net-router/internal/network"

	"github.com/egoist/mygo/ui"
)

func TestBuildFlowGraphAutoDetectsDualNICVPNAndProxy(t *testing.T) {
	a := newAcceptanceApp(t)
	a.snapshot.Adapters = append(a.snapshot.Adapters, network.Adapter{
		ID: "vpn-1", Name: "OpenVPN Tunnel", Kind: "Tunnel", Tunnel: true, Up: true,
		Addresses: []string{"10.8.0.5/24"},
	})
	a.snapshot.Routes = append(a.snapshot.Routes, network.Route{
		InterfaceID: "vpn-1", InterfaceName: "OpenVPN Tunnel", Prefix: "10.80.0.0/16", NextHop: "10.8.0.1", Metric: 5,
	})
	a.envProbe = ProxyEnvironmentProbe{ExecutablePath: `C:\FlClash.exe`, ControllerOK: true, ProbedAt: time.Now()}

	g := a.BuildFlowGraph()
	if len(g.NICs) < 2 {
		t.Fatalf("expected at least 2 physical NICs, got %d", len(g.NICs))
	}
	foundVPN := false
	for _, v := range g.VPNs {
		if v.Name == "OpenVPN Tunnel" && v.RouteCount > 0 {
			foundVPN = true
		}
	}
	if !foundVPN {
		t.Fatalf("expected OpenVPN Tunnel with routes in VPN list, got %+v", g.VPNs)
	}
	if !g.ProxyEnabled {
		t.Fatal("expected proxy core to be enabled in flow graph")
	}
	if g.TotalPrograms == 0 || g.TotalRules == 0 {
		t.Fatalf("expected populated source chips, got programs=%d rules=%d", g.TotalPrograms, g.TotalRules)
	}
	if len(g.Edges) == 0 {
		t.Fatal("expected non-empty flow edges")
	}
}

func TestBuildFlowGraphShowsFakeOnlineWifiFailover(t *testing.T) {
	now := time.Unix(5000, 0)
	snap := fixture()
	snap.Adapters[0].Index = 2
	snap.Adapters[0].Addresses = []string{"192.168.30.2/24"}
	snap.Adapters[1].Index = 18
	snap.Adapters[1].Addresses = []string{"192.168.0.41/24"}
	snap.Adapters = append(snap.Adapters, network.Adapter{
		ID: "tun-proxy", Name: "FlClash", Kind: "Tunnel", Tunnel: true, Up: true,
		Addresses: []string{"198.18.0.1/30"},
	})

	a := newApp(Engine{Net: &fakeNetwork{State: snap}, Store: Store{Root: t.TempDir()}})
	a.snapshot = snap
	a.wired, a.wifi = snap.Adapters[0].Name, snap.Adapters[1].Name
	a.scheme = &DesktopScheme{
		Mode: "split", Enabled: true,
		WiredID: snap.Adapters[0].ID, WiredName: snap.Adapters[0].Name,
		WifiID: snap.Adapters[1].ID, WifiName: snap.Adapters[1].Name,
		AutoAdaptNICs: true,
	}
	a.envProbe = ProxyEnvironmentProbe{ExecutablePath: `C:\FlClash.exe`, ControllerOK: true, ProbedAt: time.Now()}

	arpProbe := func(index int, _ netip.Addr) gatewayProbeResult {
		if index == 18 {
			return gatewayProbeUnreachable
		}
		return gatewayProbeReachable
	}
	upProbe := func(target gatewayTarget) gatewayProbeResult {
		if target.id == snap.Adapters[1].ID {
			return gatewayProbeUnreachable
		}
		return gatewayProbeReachable
	}
	a.lineGateways.observeWithProbes(now, snap, *a.scheme, arpProbe, upProbe)
	a.lineGateways.observeWithProbes(now.Add(10*time.Second), snap, *a.scheme, arpProbe, upProbe)

	g := a.BuildFlowGraph()
	if !g.WifiAutoFailover {
		t.Fatal("expected WifiAutoFailover=true when WLAN ARP is unreachable")
	}
	if g.ProxyUplinkNICID != snap.Adapters[0].ID {
		t.Fatalf("expected proxy uplink redirected to wired %q, got %q", snap.Adapters[0].ID, g.ProxyUplinkNICID)
	}
	foundDownWifi := false
	for _, nic := range g.NICs {
		if nic.ID == snap.Adapters[1].ID && nic.Health == nicHealthDown {
			foundDownWifi = true
		}
	}
	if !foundDownWifi {
		t.Fatalf("expected WLAN NIC to show nicHealthDown, got %+v", g.NICs)
	}
	foundFailoverEdge := false
	for _, e := range g.Edges {
		if e.FromID == topoNodeProxy && e.ToID == topoNodeNICPref+snap.Adapters[0].ID && e.Kind == "failover" && e.Dashed {
			foundFailoverEdge = true
		}
	}
	if !foundFailoverEdge {
		t.Fatalf("expected dashed failover edge from proxy to wired NIC, got %+v", g.Edges)
	}
}

func TestTopologyLivePathTracerHighlightsMatchingPath(t *testing.T) {
	a := newAcceptanceApp(t)
	a.envProbe = ProxyEnvironmentProbe{ExecutablePath: `C:\FlClash.exe`, ControllerOK: true, ProbedAt: time.Now()}
	a.topo.TraceInput = "uuyc.163.com"

	g := a.BuildFlowGraph()
	if !g.TraceActive || !strings.Contains(g.TraceSummary, "uuyc.163.com") {
		t.Fatalf("expected active trace summary for uuyc.163.com, got active=%t summary=%q", g.TraceActive, g.TraceSummary)
	}
	highlighted := 0
	for _, e := range g.Edges {
		if e.Highlighted {
			highlighted++
		}
	}
	if highlighted < 2 {
		t.Fatalf("expected at least 2 highlighted edges for 3-hop path, got %d", highlighted)
	}
}

func TestTopologyDraftStagingPreviewAndReset(t *testing.T) {
	a := newAcceptanceApp(t)
	a.envProbe = ProxyEnvironmentProbe{ExecutablePath: `C:\FlClash.exe`, ControllerOK: true, ProbedAt: time.Now()}

	if a.topo.Draft.Dirty() {
		t.Fatal("fresh topology draft must not be dirty")
	}
	a.topo.Draft.ModeOverride = "wired"
	a.topo.Draft.SetProgramMode(a.programs[0].ID, "proxy")
	a.topo.Draft.ProxyUplinkNICID = a.snapshot.Adapters[0].ID

	if got := a.topo.Draft.ChangeCount(); got != 3 {
		t.Fatalf("expected 3 staged changes, got %d", got)
	}
	g := a.BuildFlowGraph()
	if g.PersistedMode != "wired" {
		t.Fatalf("staged mode override not reflected in preview graph: %q", g.PersistedMode)
	}
	a.topo.Draft.Reset()
	if a.topo.Draft.Dirty() {
		t.Fatal("Reset did not clear staged topology draft")
	}
}

func TestTopologyWorkbenchRendersAndOpensInspectorDrawer(t *testing.T) {
	for _, size := range [][2]int{{800, 560}, {1180, 820}, {1440, 900}} {
		a := newAcceptanceApp(t)
		a.page = pageTopology
		tester := ui.NewTester(a.view, size[0], size[1])
		texts := strings.Join(tester.Texts(), "\n")
		for _, want := range []string{"网络拓扑", "默认全部流量", "系统直连", "物理出口网卡"} {
			if !strings.Contains(texts, want) {
				t.Fatalf("%dx%d missing %q on topology workbench", size[0], size[1], want)
			}
		}

		// Click "默认全部流量" card to open contextual inspector drawer
		a.selectTopoNode(topoNodeDefault)
		tester.Frame()
		drawerTexts := strings.Join(tester.Texts(), "\n")
		if !strings.Contains(drawerTexts, "当前自动识别") {
			t.Fatalf("%dx%d inspector drawer did not render default node details", size[0], size[1])
		}

		// Click "程序分流" card to switch drawer to program rules
		a.selectTopoNode(topoNodePrograms)
		tester.Frame()
		progTexts := strings.Join(tester.Texts(), "\n")
		if !strings.Contains(progTexts, "快速添加程序规则") {
			t.Fatalf("%dx%d inspector drawer did not render programs editor", size[0], size[1])
		}

		// Close drawer
		if err := tester.Click("关闭详情面板"); err != nil {
			t.Fatalf("%dx%d close drawer button failed: %v", size[0], size[1], err)
		}
		if a.topo.DrawerOpen {
			t.Fatalf("%dx%d drawer stayed open after clicking close", size[0], size[1])
		}
	}
}

func TestBuildFlowGraphShowsDirectFlowWhenProxyTUNOff(t *testing.T) {
	a := newAcceptanceApp(t)
	// Controller is running, but TUN adapter is NOT present in snapshot.
	a.envProbe = ProxyEnvironmentProbe{ExecutablePath: `C:\FlClash.exe`, ControllerOK: true, ProbedAt: time.Now()}

	g := a.BuildFlowGraph()
	if g.ProxyOnline {
		t.Fatal("expected ProxyOnline=false when TUN adapter is absent")
	}
	for _, e := range g.Edges {
		if e.FromID == topoNodeDefault && e.ToID == topoNodeProxy {
			t.Fatal("default traffic must not draw active flow into proxy when TUN is off")
		}
		if e.FromID == topoNodeProxy {
			t.Fatalf("proxy must not draw active egress edge when TUN is off: %+v", e)
		}
	}
	foundDirect := false
	for _, e := range g.Edges {
		if e.FromID == topoNodeDefault && e.ToID == topoNodeDirect {
			foundDirect = true
		}
	}
	if !foundDirect {
		t.Fatalf("expected default traffic to flow into direct when TUN is off, edges=%+v", g.Edges)
	}
}

func TestBuildFlowGraphGroupsRulesByDestinationWithoutFakeVPNEdges(t *testing.T) {
	a := newAcceptanceApp(t)
	a.snapshot.Adapters = append(a.snapshot.Adapters,
		network.Adapter{
			ID: "vpn-ovpn", Name: "OpenVPN Data Channel Offload", Kind: "Tunnel", Tunnel: true, Up: true,
			Addresses: []string{"10.8.0.11/24"},
		},
		network.Adapter{
			ID: "vpn-idle", Name: "NodeBabyLink", Kind: "Tunnel", Tunnel: true, Up: true,
			Addresses: []string{"10.222.222.1/24"},
		},
	)
	a.snapshot.Routes = append(a.snapshot.Routes,
		network.Route{InterfaceID: "vpn-ovpn", InterfaceName: "OpenVPN Data Channel Offload", Prefix: "10.80.0.0/16", NextHop: "10.8.0.1", Metric: 5},
		network.Route{InterfaceID: "vpn-idle", InterfaceName: "NodeBabyLink", Prefix: "10.222.222.0/24", NextHop: "10.222.222.1", Metric: 5},
		network.Route{InterfaceID: "vpn-idle", InterfaceName: "NodeBabyLink", Prefix: "10.222.222.255/32", NextHop: "10.222.222.1", Metric: 5},
	)
	a.routeRules = append(a.routeRules, RouteRule{
		ID: "rr-ovpn-1", Match: "10.80.0.18", TargetID: "vpn-ovpn", TargetName: "OpenVPN Data Channel Offload", Enabled: true,
	})

	g := a.BuildFlowGraph()
	for _, vpn := range g.VPNs {
		for _, cidr := range vpn.SampleCIDRs {
			if strings.HasSuffix(cidr, ".255/32") {
				t.Fatalf("broadcast /32 route leaked into VPN sample CIDRs: %+v", vpn.SampleCIDRs)
			}
		}
	}
	groupTotal := 0
	foundDirectGrp, foundOVPNGrp := false, false
	for _, grp := range g.RuleGroups {
		groupTotal += len(grp.Chips)
		if grp.TargetNode == topoNodeDirect {
			foundDirectGrp = true
		}
		if grp.TargetNode == topoNodeVPNPref+"vpn-ovpn" {
			foundOVPNGrp = true
		}
		if grp.TargetNode == topoNodeVPNPref+"vpn-idle" {
			t.Fatalf("unexpected rule group for VPN with zero user rules: %+v", grp)
		}
	}
	if !foundDirectGrp || !foundOVPNGrp {
		t.Fatalf("expected separate direct and OpenVPN rule groups, got %+v", g.RuleGroups)
	}
	if groupTotal != g.TotalRules {
		t.Fatalf("sum of rule group chips (%d) != TotalRules (%d)", groupTotal, g.TotalRules)
	}

	// Ensure NO fake edge connects any rule group to NodeBabyLink (0 user rules).
	ovpnEdgeFound := false
	for _, e := range g.Edges {
		if strings.HasPrefix(e.FromID, topoGrpRulePref) && e.ToID == topoNodeVPNPref+"vpn-idle" {
			t.Fatalf("must not draw fake rule edge to unrelated VPN: %+v", e)
		}
		if e.FromID == topoGrpRulePref+topoNodeVPNPref+"vpn-ovpn" && e.ToID == topoNodeVPNPref+"vpn-ovpn" && e.Kind == "vpn" {
			ovpnEdgeFound = true
		}
	}
	if !ovpnEdgeFound {
		t.Fatalf("expected dedicated edge from OpenVPN rule sub-group to OpenVPN node, edges=%+v", g.Edges)
	}

	// Selecting the OpenVPN rule sub-group highlights its 2-hop path and renders filtered drawer.
	var ovpnGrp FlowRuleGroup
	for _, grp := range g.RuleGroups {
		if grp.TargetNode == topoNodeVPNPref+"vpn-ovpn" {
			ovpnGrp = grp
		}
	}
	a.selectTopoRuleGroup(topoNodeRules, ovpnGrp)
	gFocused := a.BuildFlowGraph()
	highlighted, dimmed := 0, 0
	for _, e := range gFocused.Edges {
		if e.Highlighted {
			highlighted++
		}
		if e.Dimmed {
			dimmed++
		}
	}
	if highlighted < 2 || dimmed == 0 {
		t.Fatalf("expected selected rule group to highlight its 2-hop path and dim others: highlighted=%d dimmed=%d", highlighted, dimmed)
	}

	a.page = pageTopology
	tester := ui.NewTester(a.view, 1280, 820)
	texts := strings.Join(tester.Texts(), "\n")
	for _, want := range []string{"→ OpenVPN Data Channel Offload", "→ 系统直连", "10.80.0.18", "仅看去向：OpenVPN Data Channel Offload"} {
		if !strings.Contains(texts, want) {
			t.Fatalf("topology workbench missing %q in:\n%s", want, texts)
		}
	}
}

func TestInterfaceTrafficTrackerAndEdgeFlowAttribution(t *testing.T) {
	a := newAcceptanceApp(t)
	a.snapshot.Adapters = append(a.snapshot.Adapters,
		network.Adapter{
			ID: "tun-proxy", Name: "ProxyTUN", Kind: "Tunnel", Tunnel: true, Up: true,
			Addresses: []string{"198.18.0.1/30"},
		},
		network.Adapter{
			ID: "vpn-ovpn", Name: "OpenVPN Data Channel Offload", Kind: "Tunnel", Tunnel: true, Up: true,
			Addresses: []string{"10.8.0.11/24"},
		},
	)
	a.snapshot.Routes = append(a.snapshot.Routes,
		network.Route{InterfaceID: "vpn-ovpn", InterfaceName: "OpenVPN Data Channel Offload", Prefix: "10.80.0.0/16", NextHop: "10.8.0.1", Metric: 5},
	)
	a.routeRules = append(a.routeRules, RouteRule{
		ID: "rr-ovpn-live", Match: "10.80.0.18", TargetID: "vpn-ovpn", TargetName: "OpenVPN Data Channel Offload", Enabled: true,
	})
	prevHook := activeGatewayStatsTestHook
	activeGatewayStatsTestHook = func(string) (gateway.Stats, bool) {
		return gateway.Stats{Running: true, UpstreamProxy: "TUN:ProxyTUN"}, true
	}
	defer func() { activeGatewayStatsTestHook = prevHook }()

	now := time.Now()
	wiredID := a.snapshot.Adapters[0].ID
	wifiID := a.snapshot.Adapters[1].ID

	// Seed initial counters: first observation must report zero traffic.
	a.traffic.Observe(now.Add(-2*time.Second), map[string]uint64{
		wiredID:    1_000_000,
		wifiID:     2_000_000,
		"tun-proxy": 500_000,
		"vpn-ovpn":  300_000,
	})
	if a.traffic.HasActiveFlow(now) {
		t.Fatal("first traffic observation must not fabricate active flow")
	}

	// Simulate 1s of real OpenVPN traffic (100 KB/s) carried over wired NIC (108 KB/s)
	// plus 50 KB/s FlClash proxy traffic over Wi-Fi, with zero extra direct traffic.
	a.traffic.Observe(now.Add(-1*time.Second), map[string]uint64{
		wiredID:     1_000_000 + 108*1024,
		wifiID:      2_000_000 + 54*1024,
		"tun-proxy": 500_000 + 50*1024,
		"vpn-ovpn":  300_000 + 100*1024,
	})
	if !a.traffic.HasActiveFlow(now) {
		t.Fatal("expected HasActiveFlow=true after real byte delta")
	}

	g := a.BuildFlowGraph()
	var proxyEdgeBPS, vpnRuleEdgeBPS, vpnNICEdgeBPS, directEdgeBPS float64
	for _, e := range g.Edges {
		switch {
		case e.FromID == topoNodeDefault && e.ToID == topoNodeProxy:
			proxyEdgeBPS = e.TrafficBPS
		case e.FromID == topoGrpRulePref+topoNodeVPNPref+"vpn-ovpn" && e.ToID == topoNodeVPNPref+"vpn-ovpn":
			vpnRuleEdgeBPS = e.TrafficBPS
		case e.FromID == topoNodeVPNPref+"vpn-ovpn" && e.ToID == topoNodeNICPref+wiredID:
			vpnNICEdgeBPS = e.TrafficBPS
		case e.FromID == topoNodeDirect && e.ToID == topoNodeNICPref+wiredID:
			directEdgeBPS = e.TrafficBPS
		}
	}
	if proxyEdgeBPS <= 0 {
		t.Fatalf("expected active proxy traffic on default->proxy edge, got %v", proxyEdgeBPS)
	}
	if vpnRuleEdgeBPS <= 0 || vpnNICEdgeBPS <= 0 {
		t.Fatalf("expected active VPN traffic on both VPN rule & NIC edges, got rule=%v nic=%v", vpnRuleEdgeBPS, vpnNICEdgeBPS)
	}
	if directEdgeBPS != 0 {
		t.Fatalf("VPN-only traffic on wired NIC should not falsely animate direct edge, got %v", directEdgeBPS)
	}

	// Verify cubicBezierPoint endpoints and midpoint.
	x0, y0 := cubicBezierPoint(10, 20, 50, 20, 70, 80, 110, 80, 0)
	x1, y1 := cubicBezierPoint(10, 20, 50, 20, 70, 80, 110, 80, 1)
	xm, ym := cubicBezierPoint(10, 20, 50, 20, 70, 80, 110, 80, 0.5)
	if x0 != 10 || y0 != 20 || x1 != 110 || y1 != 80 || xm != 60 || ym != 50 {
		t.Fatalf("unexpected bezier evaluation: start=(%v,%v) mid=(%v,%v) end=(%v,%v)", x0, y0, xm, ym, x1, y1)
	}

	// Verify active hold expires cleanly back to idle when traffic stops.
	if a.traffic.HasActiveFlow(now.Add(trafficActiveHold + 2*time.Second)) {
		t.Fatal("traffic flow should return to idle after hold window expires")
	}
}

func TestAutoRoutedVPNHasDefaultInflowEdgeAndLiveTrafficTransition(t *testing.T) {
	a := newAcceptanceApp(t)
	a.snapshot.Adapters = append(a.snapshot.Adapters, network.Adapter{
		ID: "vpn-mesh", Name: "MeshVPN", Kind: "Tunnel", Tunnel: true, Up: true,
		Addresses: []string{"10.222.222.1/24"},
	})
	a.snapshot.Routes = append(a.snapshot.Routes, network.Route{
		InterfaceID: "vpn-mesh", InterfaceName: "MeshVPN", Prefix: "10.222.222.0/24", NextHop: "10.222.222.1", Metric: 5,
	})

	// Idle state: auto-routed VPN with 0 manual rules gets a smooth solid inflow edge from Default Traffic.
	gIdle := a.BuildFlowGraph()
	var idleInflow *FlowEdge
	for i := range gIdle.Edges {
		e := &gIdle.Edges[i]
		if e.FromID == topoNodeDefault && e.ToID == topoNodeVPNPref+"vpn-mesh" {
			idleInflow = e
			break
		}
	}
	if idleInflow == nil || idleInflow.Dashed || idleInflow.TrafficBPS != 0 {
		t.Fatalf("expected solid idle inflow edge for auto-routed VPN, got %+v", idleInflow)
	}

	// Live traffic state (cached fast-path refreshFlowGraphTraffic): turns solid with live TrafficBPS.
	now := time.Now()
	wiredID := a.snapshot.Adapters[0].ID
	a.traffic.Observe(now.Add(-2*time.Second), map[string]uint64{wiredID: 100_000, "vpn-mesh": 50_000})
	a.traffic.Observe(now.Add(-1*time.Second), map[string]uint64{wiredID: 100_000 + 20*1024, "vpn-mesh": 50_000 + 12*1024})

	gLive := a.BuildFlowGraph()
	var liveInflow, liveOutflow *FlowEdge
	for i := range gLive.Edges {
		e := &gLive.Edges[i]
		if e.FromID == topoNodeDefault && e.ToID == topoNodeVPNPref+"vpn-mesh" {
			liveInflow = e
		}
		if e.FromID == topoNodeVPNPref+"vpn-mesh" && e.ToID == topoNodeNICPref+wiredID {
			liveOutflow = e
		}
	}
	if liveInflow == nil || liveInflow.Dashed || liveInflow.TrafficBPS <= 0 {
		t.Fatalf("expected solid live inflow edge for active auto-routed VPN, got %+v", liveInflow)
	}
	if liveOutflow == nil || liveOutflow.TrafficBPS <= 0 {
		t.Fatalf("expected live outflow edge for active auto-routed VPN, got %+v", liveOutflow)
	}
	if gLive.DirectTrafficBPS <= 0 {
		t.Fatalf("expected positive DirectTrafficBPS when wired NIC carries direct + VPN traffic, got %v", gLive.DirectTrafficBPS)
	}
}
