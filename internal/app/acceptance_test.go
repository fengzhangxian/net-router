package app

import (
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"
)

// newAcceptanceApp builds an application bound to a real configuration
// directory so the rendered pages are the same ones a user sees.
func newAcceptanceApp(t *testing.T) *App {
	t.Helper()
	root := t.TempDir()
	settings := AppSettings{
		Version: 1, WiredDisplayName: "公司线路", WifiDisplayName: "无线线路",
		ControllerURL: "http://127.0.0.1:9090", DefaultProxyGroup: "默认代理组",
		AutoFallback: true, AutoUpdateSubscription: true, ForceReloadUnchanged: true,
		ProtectProxyEgress: true, SubscriptionIntervalMinutes: 30,
		DNS: &DNSSettings{
			Enabled: true, DirectAuto: true, NodeAuto: true,
			DirectServers: "192.168.30.1", NodeServers: "192.168.0.1",
		},
	}
	if err := (AppSettingsStore{Root: root}).Save(settings); err != nil {
		t.Fatal(err)
	}
	policy := NetworkPolicy{
		Programs: []ProgramRule{
			{ID: "p1", Process: "GameViewerServer.exe", Mode: "direct", Enabled: true},
		},
		DomainRules: []DomainRule{
			{ID: "d1", Target: "uuyc.163.com", Kind: "domain", Mode: "direct", Enabled: true},
		},
	}
	if err := (RoutingPolicyStore{Root: root}).Save(policy); err != nil {
		t.Fatal(err)
	}
	if _, err := (RouteRuleStore{Root: root}).Upsert(RouteRule{
		Match: "172.30.0.0/16", Kind: "cidr", TargetID: "wired", TargetName: "Ethernet",
		DNS: "192.168.30.1", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: root}})
	a.snapshot = fixture()
	a.wired = "Ethernet"
	a.wifi = "WLAN"
	a.routeNIC = a.wired
	a.scheme = &DesktopScheme{
		ID: "default", Name: "智能分流", Mode: "split", Enabled: true,
		WiredID: "wired", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN",
		CompanyDNS: "192.168.30.1", FailoverToWired: true, StartOnLogin: true,
	}
	a.companyDNS = "192.168.30.1"
	loadedSettings, err := (AppSettingsStore{Root: root}).Load()
	if err != nil {
		t.Fatal(err)
	}
	a.applyAppSettings(loadedSettings)
	loadedPolicy, err := (RoutingPolicyStore{Root: root}).Load()
	if err != nil {
		t.Fatal(err)
	}
	a.programs = loadedPolicy.Programs
	a.domainRules = loadedPolicy.DomainRules
	rules, err := (RouteRuleStore{Root: root}).Load()
	if err != nil {
		t.Fatal(err)
	}
	a.routeRules = bindBuiltInRules(rules, a.snapshot, *a.scheme)
	a.proxyGroups = []string{"默认代理组"}
	a.programMode = "direct"
	a.programProxyGroup = "默认代理组"
	a.domainMode = "direct"
	a.domainProxyGroup = "默认代理组"
	a.topologyRows = []TopologyRow{{
		Process: "GameViewerServer.exe", Destination: "uuyc.163.com",
		Network: "tcp", Route: "DIRECT", Rule: "IP-CIDR",
	}}
	a.lastSync = "2026-11-08T20:30:54+08:00"
	a.lastRefresh = "20:30:54"
	a.status = "网络状态已刷新"
	return a
}

// TestAcceptanceEveryPageRendersOwnContent renders every navigation page and
// asserts each one exposes its own content, so a blank or half-drawn page can
// never pass silently.
func TestAcceptanceEveryPageRendersOwnContent(t *testing.T) {
	a := newAcceptanceApp(t)
	tester := ui.NewTester(a.view, 1180, 820)
	cases := []struct {
		page   int
		marker string
	}{
		{pageOverview, "Windows IPv4"},
		{pageDualNetwork, "订阅源"},
		{pagePrograms, "GameViewerServer.exe"},
		{pageDomainRouting, "uuyc.163.com"},
		{pageRules, "172.30.0.0/16"},
		{pageDiagnostics, "代理内核 / Windows"},
		{pageDNS, "DNS 接管"},
		{pageSettings, "启动与网卡"},
	}
	rendered := make([]string, 0, len(cases))
	for _, item := range cases {
		a.page = item.page
		if item.page == pageRules {
			// Group cards default to collapsed; the acceptance check wants the
			// board's route rows on screen.
			a.adapterBoard.Expanded = map[string]bool{}
			for _, group := range buildAdapterBoard(a.snapshot, a.routeRules) {
				a.adapterBoard.Expanded[group.Key] = true
			}
		}
		tester.Frame()
		texts := tester.Texts()
		joined := strings.Join(texts, "\n")
		if len(texts) == 0 {
			t.Fatalf("page %d rendered no content", item.page)
		}
		if !strings.Contains(joined, item.marker) {
			t.Fatalf("page %d missing marker %q", item.page, item.marker)
		}
		for other := range rendered {
			if rendered[other] == joined {
				t.Fatalf("page %d renders the same content as an earlier page", item.page)
			}
		}
		rendered = append(rendered, joined)
	}
}

// TestAcceptanceSettingsPageShowsPersistedValues proves the settings page
// reflects what was persisted, including the force reload switch.
func TestAcceptanceSettingsPageShowsPersistedValues(t *testing.T) {
	a := newAcceptanceApp(t)
	a.autoConnectWifi = true
	tester := ui.NewTester(a.view, 1180, 820)
	a.page = pageSettings
	var allTexts []string
	for tab := 0; tab < len(settingsTabTitles); tab++ {
		a.settingsTab = tab
		tester.Frame()
		allTexts = append(allTexts, tester.Texts()...)
	}
	joined := strings.Join(allTexts, "\n")
	for _, want := range []string{
		"配置备份与恢复", Version, "MyGo",
		"代理程序路径", "自动应用时若代理程序未运行则自动启动",
		"自动连接指定的无线网络", "开机自动连接的无线网络",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("settings page missing %q", want)
		}
	}
	if !a.forceReloadUnchanged {
		t.Fatal("force reload switch was not restored from the settings store")
	}
	if a.controllerURL != "http://127.0.0.1:9090" {
		t.Fatalf("controller url was not restored: %q", a.controllerURL)
	}
	if a.displayWiredName() != "公司线路" || a.displayWifiName() != "无线线路" {
		t.Fatal("adapter display names were not restored")
	}
}

// TestAcceptanceModeIsSingleSplitChoice proves the interface only offers the
// split scheme and never falls back to a separate "wired keep-alive" label.
func TestAcceptanceModeIsSingleSplitChoice(t *testing.T) {
	a := newAcceptanceApp(t)
	mode, _ := a.modeStatus()
	if mode != "智能分流" {
		t.Fatalf("unexpected mode label: %s", mode)
	}
	if label := a.effectiveModeLabel(); label != "智能分流" {
		t.Fatalf("unexpected effective mode label: %s", label)
	}
	tester := ui.NewTester(a.view, 1180, 820)
	a.page = pageOverview
	tester.Frame()
	joined := strings.Join(tester.Texts(), "\n")
	if strings.Contains(joined, "有线保底运行中") {
		t.Fatal("overview still exposes the legacy wired keep-alive mode label")
	}
}
