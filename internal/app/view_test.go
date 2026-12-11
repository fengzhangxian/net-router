package app

import (
	"github.com/egoist/mygo/ui"
	"strings"
	"testing"
)

func TestNativeViewNavigationAndOfflineGuard(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.snapshot = fixture()
	a.snapshot.Elevated = false
	a.snapshot.Adapters[1].Up = false
	a.wired = "Ethernet"
	a.wifi = "WLAN"
	a.routeNIC = a.wired
	a.status = "只读测试"
	a.topologyRows = []TopologyRow{{Process: "browser.exe", Destination: "example.com", Network: "tcp", Route: "代理组 → 节点", Rule: "DOMAIN-SUFFIX example.com"}}
	tester := ui.NewTester(a.view, 1180, 820)
	checks := []struct{ tab, text string }{
		{"双线路", "应用智能分流"},
		{"程序分流", "运行中的程序"},
		{"域名分流", "添加到草稿"},
		{"访问规则", "网卡看板"},
		{"路由分析", "分流拓扑"},
		{"DNS 设置", "DNS 接管"},
		{"设置", "启动与网卡"},
		{"概览", "一键切换"},
	}
	for _, check := range checks {
		if err := tester.Click(check.tab); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(tester.Texts(), "\n"), check.text) {
			t.Fatalf("missing content for %s", check.tab)
		}
	}
	if err := tester.Click("双线路"); err != nil {
		t.Fatal(err)
	}
	tester.Scroll(800, 650, 0, 600)
	if err := tester.Click("应用智能分流"); err != nil {
		t.Fatal(err)
	}
	if a.priority != nil || !strings.Contains(a.status, "备用线路") {
		t.Fatal("offline wifi guard missing")
	}
	fake := a.engine.Net.(*fakeNetwork)
	if fake.Sets != 0 || a.busy {
		t.Fatal("disabled apply button triggered a mutation")
	}
}

func TestWifiTemporaryModeShowsWifiOnly(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.snapshot = fixture()
	a.wired = "Ethernet"
	a.wifi = "WLAN"
	a.scheme = &DesktopScheme{Mode: "split", Enabled: true, WiredName: "Ethernet", WifiName: "WLAN"}
	a.effectiveMode = "wifi"
	mode, _ := a.modeStatus()
	if mode != "仅无线" {
		t.Fatalf("mode status = %q", mode)
	}
	if label := a.effectiveModeLabel(); label != "仅无线" {
		t.Fatalf("effective mode label = %q", label)
	}
	if summary := a.usageSummary(); !strings.Contains(summary, "仅无线") || !strings.Contains(summary, "WLAN") {
		t.Fatalf("usage summary = %q", summary)
	}
}

func TestApplyPlanPreviewShowsWifiRuntimeAndRouteCleanup(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.snapshot = fixture()
	a.wired = "Ethernet"
	a.wifi = "WLAN"
	a.scheme = &DesktopScheme{Mode: "split", Enabled: true, WiredName: "Ethernet", WifiName: "WLAN"}
	a.applyPreview = applyPreviewState{ready: true, plan: ApplyPlan{
		GeneratedAt: "2026-01-01T00:00:00Z", EffectiveMode: "wifi", ModeLabel: "仅无线",
		Wired: "Ethernet", Wifi: "WLAN", CanApply: true,
		Routes:  []PlannedRouteAction{{Action: "delete", Scope: "proxy", Prefix: "203.0.113.8/32", NextHop: "192.168.30.1", InterfaceName: "Ethernet"}},
		Guards:  []PlannedGuardAction{{Name: "IPv6 出口保护", Enabled: true, Action: "移除 IPv6 默认路由", Detail: "1 条"}},
		Profile: PlannedProfile{Available: true, Runtime: "flclash-wifi-runtime.yaml", Nodes: 1, SHA256: "abc"},
	}}
	a.page = pageDualNetwork
	tester := ui.NewTester(a.view, 1180, 820)
	tester.Frame()
	joined := strings.Join(tester.Texts(), "\n")
	for _, want := range []string{"仅无线", "flclash-wifi-runtime.yaml", "清除旧专用路由", "IPv6 出口保护"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("wifi-only preview missing %q:\n%s", want, joined)
		}
	}
}

func TestModeStatusShowsConfiguredSplitDuringTemporaryFallback(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.scheme = &DesktopScheme{Mode: "split", Enabled: true}
	a.effectiveMode = "wired"
	mode, _ := a.modeStatus()
	if mode != "智能分流" {
		t.Fatalf("mode status changed to temporary fallback: %s", mode)
	}
	if label := a.effectiveModeLabel(); label != "智能分流" {
		t.Fatalf("effective mode label changed configured mode: %s", label)
	}
}

func TestSidebarScrollsToVersionAtMinimumSize(t *testing.T) {
	a := newAcceptanceApp(t)
	a.page = pageSettings
	tester := ui.NewTester(a.view, 800, 560)
	version := "Net Router " + Version
	nodes := readLayoutNodes(t, tester)
	if node, ok := findText(nodes, version); ok && node.bottom() <= 561 {
		t.Fatalf("minimum window should exercise the sidebar scroller, version already visible at %.1f", node.Y)
	}
	sidebarWidth := layoutSidebarWidth(800)
	scrollers := 0
	for _, n := range nodes {
		if n.visible() && n.Flags&layoutFlagScrollY != 0 && n.X+n.W <= sidebarWidth+1 && n.ContentH > float64(n.H) {
			scrollers++
		}
	}
	if scrollers != 1 {
		t.Fatalf("expected exactly one overflowing sidebar scroller, found %d", scrollers)
	}
	layoutEnsureReachable(t, tester, 800, 560, "sidebar version", func(n layoutNode) bool {
		return n.Text == version && n.X < sidebarWidth
	})
	for _, label := range []string{"当前模式", "设置"} {
		layoutEnsureReachable(t, tester, 800, 560, "sidebar "+label, func(n layoutNode) bool {
			return n.Text == label && n.X < sidebarWidth
		})
	}
}

func TestSidebarKeepsBottomInfoAlignedOnTallWindows(t *testing.T) {
	a := newAcceptanceApp(t)
	for _, height := range []int{800, 900} {
		tester := ui.NewTester(a.view, 1440, height)
		nodes := readLayoutNodes(t, tester)
		version, ok := findText(nodes, "Net Router "+Version)
		if !ok {
			t.Fatal("missing sidebar version")
		}
		if version.bottom() > float32(height) || version.Y < float32(height)-80 {
			t.Fatalf("height %d: sidebar footer not pinned near viewport bottom: %.1f", height, version.Y)
		}
		for _, n := range nodes {
			if n.Flags&layoutFlagScrollY != 0 && n.X+n.W <= layoutSidebarWidth(1440)+1 && n.ContentH > float64(n.H) {
				t.Fatalf("height %d: tall sidebar should not need scrolling", height)
			}
		}
	}
}

func TestTopologyLegendNarrowLayout(t *testing.T) {
	for _, width := range []int{800, 899, 900, 1179, 1180, 1440} {
		a := newAcceptanceApp(t)
		a.page = pageDiagnostics
		tester := ui.NewTester(a.view, width, 820)
		labels := []string{"拓扑图例：程序", "拓扑图例：规则", "拓扑图例：出口", "拓扑图例：目标", "拓扑条目统计"}
		var boxes []ui.Rect
		for _, label := range labels {
			box, ok := tester.Find(label)
			if !ok || box.W < 40 || box.X < 0 || box.X+box.W > float32(width) {
				t.Fatalf("width %d: unreadable %s: %v", width, label, box)
			}
			for i, other := range boxes {
				if box.X < other.X+other.W && box.X+box.W > other.X && box.Y < other.Y+other.H && box.Y+box.H > other.Y {
					t.Fatalf("width %d: %s overlaps %s", width, label, labels[i])
				}
			}
			boxes = append(boxes, box)
		}
		if width < 900 && boxes[2].Y <= boxes[0].Y {
			t.Fatalf("width %d: legend must use two rows", width)
		}
		if width >= 900 && boxes[2].Y != boxes[0].Y {
			t.Fatalf("width %d: legend should fit one row", width)
		}
		if width < 1180 && boxes[4].Y <= boxes[3].Y {
			t.Fatalf("width %d: count must follow legend", width)
		}
		title, _ := tester.Find("分流拓扑")
		query, _ := tester.Find("查询实际线路")
		refresh, _ := tester.Find("刷新拓扑")
		if query.X < title.X+title.W || refresh.X < query.X+query.W || refresh.X+refresh.W > float32(width) || query.Y != refresh.Y {
			t.Fatalf("width %d: title actions overlap: %v / %v / %v", width, title, query, refresh)
		}
	}
}

func TestDiagnosticsQueryColumns(t *testing.T) {
	for _, width := range []int{800, 1179, 1180, 1440} {
		a := newAcceptanceApp(t)
		a.queryResults = []RouteDecision{{Target: "example.com", Adapter: "Ethernet", MatchedRule: "example.com", Reason: "最长前缀匹配"}}
		tester := ui.NewTester(a.networkDiagnostics, width, 1800)
		left, ok := tester.Find("一键网络诊断")
		if !ok {
			t.Fatal("missing diagnostics")
		}
		right, ok := tester.Find("查询实际线路")
		if !ok {
			t.Fatal("missing query")
		}
		if width >= 1180 && (right.X <= left.X || right.Y != left.Y) {
			t.Fatalf("width %d: query must be in right column: %v / %v", width, left, right)
		}
		if width < 1180 && (right.X != left.X || right.Y <= left.Y) {
			t.Fatalf("width %d: query must stack below tools: %v / %v", width, left, right)
		}
		rule, ok := tester.Find("规则 / 目标")
		if !ok {
			t.Fatalf("width %d: missing rule label", width)
		}
		if !strings.Contains(strings.Join(tester.Texts(), "\n"), "当前出口 / 命中说明") {
			t.Fatalf("width %d: missing exit explanation", width)
		}
		if rule.X < 0 || rule.X+rule.W > float32(width) {
			t.Fatalf("width %d: rule label outside window: %v", width, rule)
		}
	}
}

func TestCompactChromeAndSettingsCardBounds(t *testing.T) {
	for _, width := range []int{800, 1179, 1180, 1440} {
		a := newAcceptanceApp(t)
		a.status = strings.Repeat("较长的网络状态提示", 30)
		for _, page := range []int{pageOverview, pageDualNetwork, pageNetworkDiagnostics, pageSettings} {
			a.page = page
			tester := ui.NewTester(a.view, width, 820)
			for _, label := range []string{"关闭状态提示", "刷新 · F5", "更新 " + a.lastRefresh} {
				box, ok := tester.Find(label)
				if !ok || box.X < 0 || box.X+box.W > float32(width) || box.Y+box.H > 820 {
					t.Fatalf("width %d page %d: %s outside chrome: %v", width, page, label, box)
				}
			}
		}
		tester := ui.NewTester(a.settings, width, 1800)
		if _, ok := tester.Find("启动与网卡"); !ok {
			t.Fatal("missing startup card on general tab")
		}
		a.settingsTab = settingsTabProxy
		tester.Frame()
		if _, ok := tester.Find("代理内核控制接口"); !ok {
			t.Fatal("missing controller card on proxy tab")
		}
		a.settingsTab = settingsTabNetwork
		tester.Frame()
		if _, ok := tester.Find("目标断线保护（实验性）"); !ok {
			t.Fatal("missing guard on network tab")
		}
		a.settingsTab = settingsTabAdvanced
		tester.Frame()
		if _, ok := tester.Find("配置备份与恢复"); !ok {
			t.Fatal("missing backup card on advanced tab")
		}
	}
}

func TestTargetGuardCheckboxPersistsDraft(t *testing.T) {
	a := newAcceptanceApp(t)
	a.applyAppSettings(testSettingsBaseline())
	tester := ui.NewTester(a.settingsNetworkCard, 520, 700)
	for _, enabled := range []bool{true, false} {
		if err := tester.Click("目标断线保护（实验性）"); err != nil {
			t.Fatal(err)
		}
		if a.targetGuard != enabled || !a.settingsDirty() {
			t.Fatal("checkbox did not change settings draft")
		}
		// Exercise the same draft and store used by saveAppSettings, without
		// starting the native window or applying a real network scheme.
		if err := a.appSettingsStore.Save(a.settingsDraft()); err != nil {
			t.Fatal(err)
		}
		saved, err := a.appSettingsStore.Load()
		if err != nil {
			t.Fatal(err)
		}
		if saved.TargetGuardEnabled != enabled {
			t.Fatalf("persisted guard = %v", saved.TargetGuardEnabled)
		}
		a.applyAppSettings(saved)
		tester.Frame()
	}
}

func TestSubscriptionSourceShowsURLEditing(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.snapshot = fixture()
	a.snapshot.Adapters[1].DNS = []string{"192.168.43.1"}
	a.wired, a.wifi = "Ethernet", "WLAN"
	a.subscriptions = normalizeSubscriptionSources([]SubscriptionSource{{Name: "主订阅", URL: "https://sub.example/config", Enabled: true, Priority: 1}})
	tester := ui.NewTester(a.view, 1180, 820)
	if err := tester.Click("双线路"); err != nil {
		t.Fatal(err)
	}
	texts := strings.Join(tester.Texts(), "\n")
	if !strings.Contains(texts, "https://sub.example/config") {
		t.Fatal("subscription URL is not shown")
	}
	if err := tester.Click("编辑订阅"); err != nil {
		t.Fatal(err)
	}
	if a.subscriptionEditingID == "" || a.subscriptionFormURL != "https://sub.example/config" {
		t.Fatalf("edit action did not load the source: %q %q", a.subscriptionEditingID, a.subscriptionFormURL)
	}
	if _, ok := tester.Find("保存修改"); !ok {
		t.Fatal("save-edit button missing")
	}
}
