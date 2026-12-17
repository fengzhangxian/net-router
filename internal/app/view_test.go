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
		{"网络拓扑", "默认全部流量"},
		{"诊断与日志", "运行诊断"},
		{"设置", "启动与无线"},
		{"关于", "软件更新"},
	}
	for _, check := range checks {
		if err := tester.Click(check.tab); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(tester.Texts(), "\n"), check.text) {
			t.Fatalf("missing content for %s", check.tab)
		}
	}
	dualTester := ui.NewTester(a.dualNetwork, 1180, 820)
	dualTester.Scroll(800, 650, 0, 600)
	if err := dualTester.Click("应用智能分流"); err != nil {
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
	tester := ui.NewTester(a.dualNetwork, 1180, 820)
	tester.Frame()
	joined := strings.Join(tester.Texts(), "\n")
	for _, want := range []string{"仅无线", "清除旧专用路由", "IPv6 出口保护"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("wifi-only preview missing %q:\n%s", want, joined)
		}
	}
	if strings.Contains(strings.ToLower(joined), "flclash") {
		t.Fatalf("wifi-only preview still renders obsolete flclash string:\n%s", joined)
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
	sidebarWidth := layoutSidebarWidth(800)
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

func TestDiagnosticsPageRemovesLiveTabAndFillsTimelineHeight(t *testing.T) {
	for _, size := range [][2]int{{800, 560}, {1180, 820}, {1440, 900}} {
		a := newAcceptanceApp(t)
		a.page = pageDiagnostics
		a.diagTab = diagTabTimeline
		tester := ui.NewTester(a.view, size[0], size[1])
		texts := strings.Join(tester.Texts(), "\n")
		if strings.Contains(texts, "实时连接") {
			t.Fatalf("%dx%d diagnostics page must not show removed 实时连接 tab", size[0], size[1])
		}
		for _, want := range []string{"网络诊断", "恢复时间线", "网络恢复时间线"} {
			if !strings.Contains(texts, want) {
				t.Fatalf("%dx%d diagnostics timeline missing %q", size[0], size[1], want)
			}
		}
		panelBox, ok := tester.Find("网络恢复时间线面板")
		if !ok {
			t.Fatalf("%dx%d missing full-height timeline panel", size[0], size[1])
		}
		// Full-height timeline panel should stretch cleanly to the bottom padding area.
		if panelBox.H < float32(size[1])-240 {
			t.Fatalf("%dx%d timeline panel did not fill viewport height: H=%.1f", size[0], size[1], panelBox.H)
		}
	}
}

func TestTopologyLegendNarrowLayout(t *testing.T) {
	for _, width := range []int{800, 899, 900, 1179, 1180, 1440} {
		tester := ui.NewTester(func(c *ui.Context) {
			c.SetTheme(appTheme())
			ui.Column(c).Fill().Padding(16).Children(func() {
				topologyLegend(c, 12, 1, 2)
			})
		}, width, 240)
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
		hero, ok := tester.Find("一键网络诊断")
		if !ok {
			t.Fatal("missing diagnostics hero card")
		}
		left, ok := tester.Find("查询实际线路")
		if !ok {
			t.Fatal("missing query card")
		}
		right, ok := tester.Find("路径测速")
		if !ok {
			t.Fatal("missing speed probe card")
		}
		if left.Y <= hero.Y {
			t.Fatalf("width %d: tools grid must appear below hero card: hero=%v left=%v", width, hero, left)
		}
		if width >= 1180 && (right.X <= left.X || right.Y != left.Y) {
			t.Fatalf("width %d: speed probe must sit symmetrically in right column: %v / %v", width, left, right)
		}
		if width < 1180 && (right.X != left.X || right.Y <= left.Y) {
			t.Fatalf("width %d: right column must stack below left on narrow screens: %v / %v", width, left, right)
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
		for _, page := range []int{pageTopology, pageMonitor, pageDiagnostics, pageSettings, pageAbout} {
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
		if _, ok := tester.Find("启动与无线"); !ok {
			t.Fatal("missing startup card on general tab")
		}
		a.settingsTab = settingsTabProxy
		tester.Frame()
		if _, ok := tester.Find("透明网关与代理转发"); !ok {
			t.Fatal("missing transparent gateway card on proxy tab")
		}
		a.settingsTab = settingsTabNetwork
		tester.Frame()
		if _, ok := tester.Find("网络保护"); !ok {
			t.Fatal("missing network protection card on network tab")
		}
		if _, ok := tester.Find("配置备份与恢复"); !ok {
			t.Fatal("missing backup card on network & backup tab")
		}
	}
}

func TestAutoFallbackCheckboxPersistsDraft(t *testing.T) {
	a := newAcceptanceApp(t)
	a.applyAppSettings(testSettingsBaseline())
	tester := ui.NewTester(a.settingsNetworkCard, 520, 700)
	for _, enabled := range []bool{true, false} {
		if err := tester.Click("线路故障自动切换"); err != nil {
			t.Fatal(err)
		}
		if a.autoFallback != enabled || !a.settingsDirty() {
			t.Fatal("checkbox did not change settings draft")
		}
		if err := a.appSettingsStore.Save(a.settingsDraft()); err != nil {
			t.Fatal(err)
		}
		saved, err := a.appSettingsStore.Load()
		if err != nil {
			t.Fatal(err)
		}
		if saved.AutoFallback != enabled {
			t.Fatalf("persisted autoFallback = %v", saved.AutoFallback)
		}
		a.applyAppSettings(saved)
		tester.Frame()
	}
}

func TestProxyTabHidesRetiredSubscriptionAndYAMLEditing(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.snapshot = fixture()
	a.wired, a.wifi = "Ethernet", "WLAN"
	a.proxyCoreDisabled = false
	a.gatewayEnabled = true
	tester := ui.NewTester(a.view, 1180, 820)
	if err := tester.Click("设置"); err != nil {
		t.Fatal(err)
	}
	if err := tester.Click("透明网关"); err != nil {
		t.Fatal(err)
	}
	texts := strings.Join(tester.Texts(), "\n")
	if !strings.Contains(texts, "透明网关与代理转发") || !strings.Contains(texts, "默认上游代理") || !strings.Contains(texts, "默认代理 TUN 网卡") || !strings.Contains(texts, "透明网关 DNS") {
		t.Fatalf("proxy tab missing transparent gateway controls:\n%s", texts)
	}
	for _, retired := range []string{
		"默认代理组", "YAML 配置覆盖", "定时自动更新订阅", "远程订阅",
		"应用方案时若代理程序未运行则自动启动", "高级只读检测参数", "只读控制器地址", "访问密钥", "代理程序路径",
		"开源代理软件管理", "支持分流联动", "回退 DNS 设置",
	} {
		if strings.Contains(texts, retired) {
			t.Fatalf("retired control %q should not appear on proxy tab", retired)
		}
	}
}

func TestTopologyToolbarShowsQuickGatewayToggle(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.snapshot = fixture()
	a.wired, a.wifi = "Ethernet", "WLAN"
	a.proxyCoreDisabled = false
	a.gatewayEnabled = true
	a.appSettings.ProxyCoreDisabled = false
	a.appSettings.GatewayEnabled = true
	tester := ui.NewTester(a.view, 1180, 820)
	tester.Frame()
	if texts := strings.Join(tester.Texts(), "\n"); !strings.Contains(texts, "透明网关 · 开") {
		t.Fatalf("expected toolbar to show active gateway toggle, got:\n%s", texts)
	}

	a.proxyCoreDisabled = true
	a.gatewayEnabled = false
	a.appSettings.ProxyCoreDisabled = true
	a.appSettings.GatewayEnabled = false
	a.topo.cachedGraphValid = false
	tester.Frame()
	if texts := strings.Join(tester.Texts(), "\n"); !strings.Contains(texts, "透明网关 · 关") {
		t.Fatalf("expected toolbar to show disabled gateway toggle, got:\n%s", texts)
	}
}
