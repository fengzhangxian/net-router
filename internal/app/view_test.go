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
		{"双线路", "实验性：自动探测并回退到主线路"},
		{"程序分流", "应用程序分流"},
		{"域名分流", "添加并应用"},
		{"访问规则", "新增访问目标"},
		{"路由分析", "活动流向"},
		{"DNS 设置", "DNS 解析方案"},
		{"设置", "启动与网卡名称"},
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
	if a.priority != nil || !strings.Contains(a.status, "备用无线") {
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
	if err := tester.Click("编辑"); err != nil {
		t.Fatal(err)
	}
	if a.subscriptionEditing != 0 || a.subscriptionFormURL != "https://sub.example/config" {
		t.Fatalf("edit action did not load the source: %d %q", a.subscriptionEditing, a.subscriptionFormURL)
	}
	if !strings.Contains(strings.Join(tester.Texts(), "\n"), "保存修改") {
		t.Fatal("save-edit button missing")
	}
}
