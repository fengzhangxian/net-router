package app

import (
	"net/netip"
	"strings"
	"testing"
	"time"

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
