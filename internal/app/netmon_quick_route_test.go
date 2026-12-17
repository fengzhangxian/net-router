package app

import (
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	"net-router/internal/netmon"
	"net-router/internal/network"
)

func newQuickRouteTestApp(t *testing.T) *App {
	t.Helper()
	a := acceptanceLayoutApp(t)
	a.page = pageMonitor
	a.scheme = nil
	a.defaultProxyGroup = "PROXY"
	a.gatewayEnabled = true
	a.appSettings.GatewayEnabled = true
	a.programs = nil
	a.domainRules = nil
	a.routeRules = nil
	if err := a.routingPolicyStore.Save(NetworkPolicy{}); err != nil {
		t.Fatalf("reset policy store: %v", err)
	}
	if err := a.ruleStore.Save(nil); err != nil {
		t.Fatalf("reset rule store: %v", err)
	}
	// Ensure a live VPN adapter exists in snapshot for VPN/Proxy-TUN drop tests.
	hasVPN := false
	for _, ad := range a.snapshot.Adapters {
		if ad.ID == "vpn-openvpn" {
			hasVPN = true
			break
		}
	}
	if !hasVPN {
		a.snapshot.Adapters = append(a.snapshot.Adapters, network.Adapter{
			ID:        "vpn-openvpn",
			Name:      "OpenVPN Data Channel Offload",
			Kind:      "vpn",
			Tunnel:    true,
			Up:        true,
			Addresses: []string{"10.8.0.11/24"},
		})
		a.snapshot.Routes = append(a.snapshot.Routes, network.Route{
			InterfaceID: "vpn-openvpn",
			Prefix:      "10.80.0.0/16",
			NextHop:     "0.0.0.0",
			Metric:      5,
		})
	}
	return a
}

func TestNormalizeNetMonDraggableIP(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"140.82.114.4", "140.82.114.4", true},
		{"140.82.114.4:443", "140.82.114.4", true},
		{"::ffff:8.8.8.8", "8.8.8.8", true},
		{"127.0.0.1", "", false},
		{"0.0.0.0", "", false},
		{"224.0.0.251", "", false},
		{"2001:4860:4860::8888", "", false},
		{"not-an-ip", "", false},
	}
	for _, tc := range cases {
		got, ok := normalizeNetMonDraggableIP(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("normalizeNetMonDraggableIP(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestQuickRouteApplyAndUndoProgramDomainIP(t *testing.T) {
	a := newQuickRouteTestApp(t)
	graph := a.BuildFlowGraph()

	// 1. Program -> Proxy, then Undo removes newly added program cleanly.
	ok := a.applyQuickRouteFromNetMon(topoDragPayload{
		Kind:        topoDragNetMonProgram,
		Label:       "chrome.exe",
		ProcessPath: filepath.Join(t.TempDir(), "chrome.exe"),
	}, quickRouteTarget{Kind: quickTargetProxy, DisplayName: "代理内核"}, graph)
	if !ok {
		t.Fatalf("expected program->proxy apply to succeed, status=%q", a.status)
	}
	if len(a.programs) != 1 || a.programs[0].Process != "chrome.exe" || a.programs[0].Mode != "proxy" {
		t.Fatalf("unexpected programs after apply: %+v", a.programs)
	}
	snap, rem := a.currentQuickRouteUndo()
	if snap == nil || rem <= 0 || rem > quickRouteUndoDuration+time.Second {
		t.Fatalf("expected active ~10s undo toast, got snap=%v rem=%v", snap, rem)
	}
	if !a.undoQuickRoute() {
		t.Fatalf("expected undoQuickRoute to succeed")
	}
	if len(a.programs) != 0 {
		t.Fatalf("expected undo to restore empty programs, got %+v", a.programs)
	}
	if got, _ := a.currentQuickRouteUndo(); got != nil {
		t.Fatalf("expected undo toast to clear after undo")
	}

	// 2. Program -> VPN / Proxy B TUN, then update existing program -> Direct, then Undo restores VPN target.
	if !a.applyQuickRouteFromNetMon(topoDragPayload{
		Kind:  topoDragNetMonProgram,
		Label: "cursor.exe",
	}, quickRouteTarget{
		Kind:        quickTargetVPN,
		AdapterID:   "vpn-openvpn",
		AdapterName: "OpenVPN Data Channel Offload",
		DisplayName: "OpenVPN",
	}, graph) {
		t.Fatalf("expected program->vpn apply to succeed")
	}
	if len(a.programs) != 1 || a.programs[0].TargetID != "vpn-openvpn" || a.programs[0].Mode != "direct" {
		t.Fatalf("unexpected program rule for VPN: %+v", a.programs)
	}
	if !a.applyQuickRouteFromNetMon(topoDragPayload{
		Kind:  topoDragNetMonProgram,
		Label: "cursor.exe",
	}, quickRouteTarget{Kind: quickTargetDirect, DisplayName: "系统直连"}, graph) {
		t.Fatalf("expected program->direct update to succeed")
	}
	if a.programs[0].TargetID != "" || a.programs[0].Mode != "direct" {
		t.Fatalf("expected direct program rule, got %+v", a.programs[0])
	}
	if !a.undoQuickRoute() {
		t.Fatalf("expected undo to succeed")
	}
	if len(a.programs) != 1 || a.programs[0].TargetID != "vpn-openvpn" {
		t.Fatalf("expected undo to restore VPN target, got %+v", a.programs)
	}

	// 3. Domain -> VPN creates RouteRule, then Domain -> Proxy replaces conflicting RouteRule with DomainRule,
	//    and Undo restores BOTH the RouteRule and clears the DomainRule atomically.
	if !a.applyQuickRouteFromNetMon(topoDragPayload{
		Kind:  topoDragNetMonDomain,
		Label: "api.github.com",
	}, quickRouteTarget{
		Kind:        quickTargetVPN,
		AdapterID:   "vpn-openvpn",
		AdapterName: "OpenVPN Data Channel Offload",
		DisplayName: "OpenVPN",
	}, graph) {
		t.Fatalf("expected domain->vpn apply to succeed")
	}
	if len(a.routeRules) != 1 || !strings.EqualFold(a.routeRules[0].Match, "api.github.com") {
		t.Fatalf("expected routeRule for api.github.com, got %+v", a.routeRules)
	}
	if !a.applyQuickRouteFromNetMon(topoDragPayload{
		Kind:  topoDragNetMonDomain,
		Label: "api.github.com",
	}, quickRouteTarget{Kind: quickTargetProxy, DisplayName: "代理内核"}, graph) {
		t.Fatalf("expected domain->proxy apply to succeed")
	}
	if len(a.domainRules) != 1 || a.domainRules[0].Mode != "proxy" || len(a.routeRules) != 0 {
		t.Fatalf("expected conflicting RouteRule removed and DomainRule added: domains=%+v routes=%+v", a.domainRules, a.routeRules)
	}
	if !a.undoQuickRoute() {
		t.Fatalf("expected atomic undo to succeed")
	}
	if len(a.domainRules) != 0 || len(a.routeRules) != 1 || a.routeRules[0].TargetID != "vpn-openvpn" {
		t.Fatalf("expected undo to restore RouteRule and remove DomainRule: domains=%+v routes=%+v", a.domainRules, a.routeRules)
	}

	// 4. IP -> VPN normalizes to /32 RouteRule, and IP -> Proxy creates /32 ip DomainRule cleanly.
	if !a.applyQuickRouteFromNetMon(topoDragPayload{
		Kind:  topoDragNetMonIP,
		Label: "140.82.114.4",
	}, quickRouteTarget{
		Kind:        quickTargetVPN,
		AdapterID:   "vpn-openvpn",
		AdapterName: "OpenVPN Data Channel Offload",
		DisplayName: "OpenVPN",
	}, graph) {
		t.Fatalf("expected ip->vpn apply to succeed")
	}
	foundIPRoute := false
	for _, rr := range a.routeRules {
		if rr.Match == "140.82.114.4/32" && rr.TargetID == "vpn-openvpn" {
			foundIPRoute = true
		}
	}
	if !foundIPRoute {
		t.Fatalf("expected 140.82.114.4/32 route rule, got %+v", a.routeRules)
	}
	if !a.applyQuickRouteFromNetMon(topoDragPayload{
		Kind:  topoDragNetMonIP,
		Label: "140.82.114.4",
	}, quickRouteTarget{Kind: quickTargetProxy, DisplayName: "代理内核"}, graph) {
		t.Fatalf("expected ip->proxy apply to succeed")
	}
	if len(a.domainRules) != 1 || a.domainRules[0].Kind != "ip" || a.domainRules[0].Target != "140.82.114.4/32" || a.domainRules[0].Mode != "proxy" {
		t.Fatalf("expected ip proxy domainRule, got %+v", a.domainRules)
	}
}

func TestQuickRouteUndoExpiry(t *testing.T) {
	a := newQuickRouteTestApp(t)
	graph := a.BuildFlowGraph()
	if !a.applyQuickRouteFromNetMon(topoDragPayload{
		Kind:  topoDragNetMonDomain,
		Label: "example.com",
	}, quickRouteTarget{Kind: quickTargetDirect, DisplayName: "系统直连"}, graph) {
		t.Fatalf("apply failed")
	}
	a.quickRoute.undoMu.Lock()
	a.quickRoute.undo.ExpiresAt = time.Now().Add(-100 * time.Millisecond)
	a.quickRoute.undoMu.Unlock()
	if snap, rem := a.currentQuickRouteUndo(); snap != nil || rem != 0 {
		t.Fatalf("expected expired undo toast to auto-clear, got snap=%v rem=%v", snap, rem)
	}
}

func TestQuickRouteRealPointerDragAcrossPagesAndUndo(t *testing.T) {
	a := newQuickRouteTestApp(t)
	mon := a.ensureNetMonitor()
	if !mon.Supported() {
		t.Skip("netmon unsupported on this OS")
	}
	now := time.Now()
	mon.ObserveProcess(9001, "demo-client.exe", `C:\Apps\demo-client.exe`, now)
	mon.ObserveDNS(9001, "api.example.invalid", []netip.Addr{netip.MustParseAddr("203.0.113.10")}, netmon.SourceDNSETW, now)
	mon.ObserveConnection(9001, "TCP", netip.MustParseAddr("192.0.2.2"), 52001, netip.MustParseAddr("203.0.113.10"), 443, now)
	mon.ObservePacketHost("TCP", netip.MustParseAddr("192.0.2.2"), 52001, netip.MustParseAddr("203.0.113.10"), 443, "api.example.invalid", netmon.SourceSNI, now)

	a.page = pageMonitor
	a.netMonUI.Tab = netMonTabLive
	a.netMonUI.ViewMode = netMonViewByProgram

	tt := ui.NewTester(a.view, 1280, 860)

	// 1. Locate draggable domain cell on Network Monitor and start real pointer drag.
	domRect, ok := tt.Find("api.example.invalid")
	if !ok {
		t.Fatalf("expected api.example.invalid on monitor page, texts=%v", tt.Texts())
	}
	startX := domRect.X + domRect.W/2
	startY := domRect.Y + domRect.H/2
	tt.Press(startX, startY)
	tt.Move(startX+18, startY-12)
	tt.Frame()

	// 2. Top floating portal card must appear while dragging on Network Monitor.
	portalRect, ok := tt.Find("调整网络分流入口")
	if !ok {
		t.Fatalf("expected floating top portal card while dragging domain, activeDrag=%+v texts=%v", a.quickRoute.activeDrag, tt.Texts())
	}

	// 3. Drag pointer over the top portal card WITHOUT releasing -> after 220ms dwell, auto-switches to Network Topology!
	tt.Move(portalRect.X+portalRect.W/2, portalRect.Y+portalRect.H/2)
	tt.Frame()
	tt.Advance(250 * time.Millisecond)
	tt.Frame()
	tt.Frame()
	if a.page != pageTopology {
		t.Fatalf("expected DragOver dwell on top portal to switch to pageTopology, got page=%d", a.page)
	}
	if _, ok := tt.Find("快捷分流引导条"); !ok {
		t.Fatalf("expected top guidance strip on Network Topology while still dragging")
	}

	// 4. Drag pointer onto Column 2 "系统直连" card ("经 公司线路 直接出站") and release -> rule applies immediately + 10s Undo toast appears!
	directRect, ok := tt.Find("经 公司线路 直接出站")
	if !ok {
		t.Fatalf("expected 系统直连 card on topology page, texts=%v", tt.Texts())
	}
	dropX := directRect.X + directRect.W/2
	dropY := directRect.Y + directRect.H/2
	tt.Move(dropX, dropY)
	tt.Frame()
	if !tt.HasText("松手将 api.example.invalid 改为系统直连") {
		t.Fatalf("expected top guidance strip drop hint on DragOver, texts=%v", tt.Texts())
	}
	tt.Release(dropX, dropY)
	tt.Frame()

	if len(a.domainRules) != 1 || a.domainRules[0].Target != "api.example.invalid" || a.domainRules[0].Mode != "direct" {
		t.Fatalf("expected drop on 系统直连 to create direct domainRule, got %+v", a.domainRules)
	}
	if _, ok := tt.Find("分流撤销提示"); !ok {
		t.Fatalf("expected bottom-right 10s undo toast after drop, texts=%v", tt.Texts())
	}

	// 5. Click Undo button in bottom-right toast -> reverts rule and hides toast cleanly.
	if err := tt.Click("撤销分流"); err != nil {
		t.Fatalf("click undo button failed: %v", err)
	}
	tt.Frame()
	if len(a.domainRules) != 0 {
		t.Fatalf("expected Undo click to revert domainRules, got %+v", a.domainRules)
	}
	if _, ok := tt.Find("分流撤销提示"); ok {
		t.Fatalf("expected undo toast to disappear after Undo")
	}
}

func TestQuickRouteHistoryProgramToVPNAndReturnToMonitor(t *testing.T) {
	a := newQuickRouteTestApp(t)
	mon := a.ensureNetMonitor()
	if !mon.Supported() {
		t.Skip("netmon unsupported on this OS")
	}
	now := time.Now()
	mon.ObserveProcess(9002, "studio-app.exe", `C:\Apps\studio-app.exe`, now)
	mon.ObserveDNS(9002, "git.internal.test", []netip.Addr{netip.MustParseAddr("198.51.100.42")}, netmon.SourceDNSETW, now)
	mon.ObserveConnection(9002, "TCP", netip.MustParseAddr("192.0.2.2"), 52002, netip.MustParseAddr("198.51.100.42"), 443, now)
	if err := mon.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	histSnap, err := mon.HistorySnapshot(7, netmon.Filter{})
	if err != nil {
		t.Fatalf("HistorySnapshot: %v", err)
	}
	a.netMonUI.HistorySnap = histSnap
	a.netMonUI.HistoryLoaded = true
	a.netMonUI.HistoryLoadedAt = time.Now()
	a.netMonUI.LastHistoryKey = "7|||false"
	a.page = pageMonitor
	a.netMonUI.Tab = netMonTabHistory
	a.netMonUI.ViewMode = netMonViewDetails

	tt := ui.NewTester(a.view, 1280, 860)

	// 1. Drag Program cell from History Detail list -> Top portal -> OpenVPN card
	progRect, ok := tt.Find("studio-app.exe")
	if !ok {
		t.Fatalf("expected studio-app.exe in history detail list, texts=%v", tt.Texts())
	}
	tt.Press(progRect.X+progRect.W/2, progRect.Y+progRect.H/2)
	tt.Move(progRect.X+progRect.W/2+15, progRect.Y+progRect.H/2-15)
	tt.Frame()

	portalRect, ok := tt.Find("调整网络分流入口")
	if !ok {
		t.Fatalf("expected top portal card when dragging program from history")
	}
	tt.Move(portalRect.X+portalRect.W/2, portalRect.Y+portalRect.H/2)
	tt.Frame()
	tt.Advance(250 * time.Millisecond)
	tt.Frame()
	tt.Frame()
	if a.page != pageTopology {
		t.Fatalf("expected auto-switch to pageTopology after portal dwell, got %d", a.page)
	}

	vpnRect, ok := tt.Find("OpenVPN Data Channel Offload")
	if !ok {
		t.Fatalf("expected OpenVPN card on topology page")
	}
	tt.Move(vpnRect.X+vpnRect.W/2, vpnRect.Y+vpnRect.H/2)
	tt.Frame()
	tt.Release(vpnRect.X+vpnRect.W/2, vpnRect.Y+vpnRect.H/2)
	tt.Frame()

	if len(a.programs) != 1 || a.programs[0].Process != "studio-app.exe" || a.programs[0].TargetID != "vpn-openvpn" {
		t.Fatalf("expected program routed to OpenVPN, got %+v", a.programs)
	}
	if _, ok := tt.Find("返回监控"); !ok {
		t.Fatalf("expected 返回监控 button inside toast")
	}
	// Click 返回监控 -> returns to Network Monitor while keeping Undo toast active!
	if err := tt.Click("返回监控"); err != nil {
		t.Fatalf("click 返回监控 failed: %v", err)
	}
	tt.Frame()
	if a.page != pageMonitor {
		t.Fatalf("expected pageMonitor after clicking 返回监控, got %d", a.page)
	}
	if _, ok := tt.Find("撤销分流"); !ok {
		t.Fatalf("expected Undo toast to remain active after returning to monitor")
	}
	if err := tt.Click("撤销分流"); err != nil {
		t.Fatalf("click Undo from monitor page failed: %v", err)
	}
	tt.Frame()
	if len(a.programs) != 0 {
		t.Fatalf("expected undo from monitor page to revert program rule, got %+v", a.programs)
	}
}

func TestQuickRouteEarlyDropStickyPickAndIPToProxy(t *testing.T) {
	a := newQuickRouteTestApp(t)
	mon := a.ensureNetMonitor()
	if !mon.Supported() {
		t.Skip("netmon unsupported on this OS")
	}
	now := time.Now()
	mon.ObserveProcess(9003, "curl.exe", `C:\Windows\System32\curl.exe`, now)
	mon.ObserveConnection(9003, "TCP", netip.MustParseAddr("192.0.2.2"), 52003, netip.MustParseAddr("140.82.114.4"), 443, now)

	a.page = pageMonitor
	a.netMonUI.Tab = netMonTabLive
	a.netMonUI.ViewMode = netMonViewDetails

	tt := ui.NewTester(a.view, 1280, 860)

	// Drag IP cell ("140.82.114.4:443") -> drop directly onto Top Portal (early-drop fallback!)
	ipRect, ok := tt.Find("140.82.114.4:443")
	if !ok {
		t.Fatalf("expected IP cell 140.82.114.4:443 in live detail list, texts=%v", tt.Texts())
	}
	tt.Press(ipRect.X+ipRect.W/2, ipRect.Y+ipRect.H/2)
	tt.Move(ipRect.X+ipRect.W/2+12, ipRect.Y+ipRect.H/2-12)
	tt.Frame()

	portalRect, ok := tt.Find("调整网络分流入口")
	if !ok {
		t.Fatalf("expected top portal card when dragging IP")
	}
	// Release immediately on portal -> enters 1-click sticky-pick mode on Topology!
	tt.Release(portalRect.X+portalRect.W/2, portalRect.Y+portalRect.H/2)
	tt.Frame()

	if a.page != pageTopology {
		t.Fatalf("expected pageTopology after early-drop on portal, got %d", a.page)
	}
	if a.quickRoute.pendingPick == nil || a.quickRoute.pendingPick.Label != "140.82.114.4" {
		t.Fatalf("expected sticky pendingPick for 140.82.114.4, got %+v", a.quickRoute.pendingPick)
	}
	if !tt.HasText("点击下方出口卡片立即生效") {
		t.Fatalf("expected sticky-pick guidance prompt, texts=%v", tt.Texts())
	}

	// Click 代理内核 card -> finishes assignment in 1 click!
	proxyRect, ok := tt.Find("代理内核")
	if !ok {
		t.Fatalf("expected 代理内核 card on topology page")
	}
	tt.ClickAt(proxyRect.X+proxyRect.W/2, proxyRect.Y+proxyRect.H/2)
	tt.Frame()

	if len(a.domainRules) != 1 || a.domainRules[0].Kind != "ip" || a.domainRules[0].Target != "140.82.114.4/32" || a.domainRules[0].Mode != "proxy" {
		t.Fatalf("expected 140.82.114.4/32 proxy domainRule after sticky-pick click, got %+v", a.domainRules)
	}
	if a.quickRoute.pendingPick != nil {
		t.Fatalf("expected pendingPick cleared after click")
	}
	if _, ok := tt.Find("分流撤销提示"); !ok {
		t.Fatalf("expected 10s undo toast after sticky-pick click")
	}
}

func TestQuickRouteRerouteExistingRouteRuleAndGuards(t *testing.T) {
	a := newQuickRouteTestApp(t)
	graph := a.BuildFlowGraph()

	// 1. Route domain to OpenVPN, then re-route same domain to physical NIC (must update in-place, never fail duplicate!).
	if !a.applyQuickRouteFromNetMon(topoDragPayload{
		Kind:  topoDragNetMonDomain,
		Label: "intra.example.com",
	}, quickRouteTarget{
		Kind:        quickTargetVPN,
		AdapterID:   "vpn-openvpn",
		AdapterName: "OpenVPN Data Channel Offload",
		DisplayName: "OpenVPN",
		Online:      true,
	}, graph) {
		t.Fatalf("initial domain->vpn failed: %s", a.status)
	}
	if len(graph.NICs) == 0 {
		t.Fatalf("expected at least one physical NIC")
	}
	nic := graph.NICs[0]
	if !a.applyQuickRouteFromNetMon(topoDragPayload{
		Kind:  topoDragNetMonDomain,
		Label: "intra.example.com",
	}, quickRouteTarget{
		Kind:        quickTargetNIC,
		AdapterID:   nic.ID,
		AdapterName: nic.Name,
		DisplayName: nic.DisplayName,
		Online:      true,
	}, graph) {
		t.Fatalf("re-routing existing domain RouteRule failed: %s", a.status)
	}
	if len(a.routeRules) != 1 || a.routeRules[0].TargetID != nic.ID {
		t.Fatalf("expected updated single RouteRule targeting %s, got %+v", nic.ID, a.routeRules)
	}
	// No-op re-drop on same target short-circuits cleanly.
	if a.applyQuickRouteFromNetMon(topoDragPayload{
		Kind:  topoDragNetMonDomain,
		Label: "intra.example.com",
	}, quickRouteTarget{
		Kind:        quickTargetNIC,
		AdapterID:   nic.ID,
		AdapterName: nic.Name,
		DisplayName: nic.DisplayName,
		Online:      true,
	}, graph) {
		t.Fatalf("expected no-op drop on same target to short-circuit")
	}
	// Undo restores previous VPN RouteRule.
	if !a.undoQuickRoute() {
		t.Fatalf("expected undo to restore VPN RouteRule")
	}
	if len(a.routeRules) != 1 || a.routeRules[0].TargetID != "vpn-openvpn" {
		t.Fatalf("expected VPN RouteRule restored, got %+v", a.routeRules)
	}

	// 2. Offline physical NIC must be rejected.
	if a.applyQuickRouteFromNetMon(topoDragPayload{
		Kind:  topoDragNetMonIP,
		Label: "8.8.8.8",
	}, quickRouteTarget{
		Kind:        quickTargetNIC,
		AdapterID:   "offline-nic",
		AdapterName: "Offline",
		DisplayName: "Offline",
		Online:      false,
	}, graph) {
		t.Fatalf("expected offline NIC drop to be rejected")
	}

	// 3. Pure-routing mode rejects Program drops cleanly.
	pureGraph := graph
	pureGraph.ProxyFeatureEnabled = false
	if a.applyQuickRouteFromNetMon(topoDragPayload{
		Kind:  topoDragNetMonProgram,
		Label: "chrome.exe",
	}, quickRouteTarget{Kind: quickTargetDirect, DisplayName: "系统直连", Online: true}, pureGraph) {
		t.Fatalf("expected Program drop in pure-routing mode to be rejected")
	}

	// 4. Queued Undo while applyMode is still running (a.busy == true) rolls back on completion!
	if !a.applyQuickRouteFromNetMon(topoDragPayload{
		Kind:  topoDragNetMonDomain,
		Label: "queued-undo.example.com",
	}, quickRouteTarget{Kind: quickTargetDirect, DisplayName: "系统直连", Online: true}, graph) {
		t.Fatalf("apply failed")
	}
	a.busy = true
	a.quickRoute.undoMu.Lock()
	a.quickRoute.undo.Applying = true
	a.quickRoute.undoMu.Unlock()
	if !a.undoQuickRoute() {
		t.Fatalf("expected Undo while Applying to queue cleanly")
	}
	a.busy = false
	a.onQuickRouteOperationFinished(nil)
	if len(a.domainRules) != 0 {
		t.Fatalf("expected queued Undo to execute immediately on apply finish, got %+v", a.domainRules)
	}
}
