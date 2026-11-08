package main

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
