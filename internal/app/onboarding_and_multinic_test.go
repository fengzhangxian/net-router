package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	"net-router/internal/network"
)

func fourNICSnapshot() network.Snapshot {
	return network.Snapshot{
		Elevated: true,
		Adapters: []network.Adapter{
			{ID: "eth-1", Name: "板载有线", Kind: "Ethernet", Up: true, Metric: 25, Automatic: true, Addresses: []string{"192.168.10.10/24"}, DNS: []string{"192.168.10.1"}},
			{ID: "eth-2", Name: "扩展坞有线", Kind: "Ethernet", Up: true, Metric: 20, Automatic: true, Addresses: []string{"10.0.1.10/24"}, DNS: []string{"10.0.1.1"}},
			{ID: "wifi-1", Name: "内置 Wi-Fi", Kind: "Wi-Fi", Up: true, Metric: 35, Automatic: true, Addresses: []string{"192.168.50.10/24"}, DNS: []string{"192.168.50.1"}},
			{ID: "wifi-2", Name: "USB Wi-Fi", Kind: "Wi-Fi", Up: true, Metric: 30, Automatic: true, Addresses: []string{"172.16.8.10/24"}, DNS: []string{"172.16.8.1"}},
		},
		Routes: []network.Route{
			{InterfaceID: "eth-1", Prefix: "0.0.0.0/0", NextHop: "192.168.10.1", Metric: 0},
			{InterfaceID: "eth-2", Prefix: "0.0.0.0/0", NextHop: "10.0.1.1", Metric: 0},
			{InterfaceID: "wifi-1", Prefix: "0.0.0.0/0", NextHop: "192.168.50.1", Metric: 0},
			{InterfaceID: "wifi-2", Prefix: "0.0.0.0/0", NextHop: "172.16.8.1", Metric: 0},
		},
	}
}

func TestAllFourPhysicalNICScenarios(t *testing.T) {
	root := t.TempDir()

	// Scenario 1: Ethernet-only.
	ethOnly := network.Snapshot{
		Elevated: true,
		Adapters: []network.Adapter{
			{ID: "eth0", Name: "以太网", Kind: "Ethernet", Up: true, Metric: 25, Addresses: []string{"192.168.1.5/24"}},
		},
		Routes: []network.Route{{InterfaceID: "eth0", Prefix: "0.0.0.0/0", NextHop: "192.168.1.1"}},
	}
	env1 := EvaluateNetworkEnvironment(root, ethOnly, AppSettings{ProxyCoreDisabled: true}, ProxyEnvironmentProbe{})
	if env1.Topology != EnvTopologySingleNIC || env1.PrimaryAdapter.ID != "eth0" || env1.HasSecondary || env1.StrategyTitle != "单网卡系统路由" {
		t.Fatalf("scenario 1 (Ethernet-only) mismatch: %+v", env1)
	}

	// Scenario 2: Wi-Fi-only -> Wi-Fi is first-class primary with zero fallback warning.
	wifiOnly := network.Snapshot{
		Elevated: true,
		Adapters: []network.Adapter{
			{ID: "wlan0", Name: "WLAN", Kind: "Wi-Fi", Up: true, Metric: 35, Addresses: []string{"192.168.50.8/24"}},
		},
		Routes: []network.Route{{InterfaceID: "wlan0", Prefix: "0.0.0.0/0", NextHop: "192.168.50.1"}},
	}
	env2 := EvaluateNetworkEnvironment(root, wifiOnly, AppSettings{ProxyCoreDisabled: true}, ProxyEnvironmentProbe{})
	if env2.Topology != EnvTopologySingleNIC || env2.PrimaryAdapter.ID != "wlan0" || !env2.PrimaryActive || env2.HasSecondary {
		t.Fatalf("scenario 2 (Wi-Fi-only) mismatch: %+v", env2)
	}
	wifiScheme := DesktopScheme{
		ID: "default", Mode: "split", Enabled: true,
		WiredID: "wlan0", WiredName: "WLAN",
		DefaultEgress: []EgressPreference{{ID: "wlan0", Name: "WLAN"}},
	}
	mode2, reason2 := resolveEffectiveMode(root, wifiScheme, wifiOnly, AppSettings{ProxyCoreDisabled: true, AutoFallback: true})
	if mode2 != "split" || reason2 != "" {
		t.Fatalf("Wi-Fi-only primary should not report fallback warning: mode=%q reason=%q", mode2, reason2)
	}

	// Scenario 3a: Ethernet (unplugged) + Wi-Fi (connected) -> Wi-Fi recommended as #1.
	laptopWifiOnly := network.Snapshot{
		Elevated: true,
		Adapters: []network.Adapter{
			{ID: "eth0", Name: "以太网", Kind: "Ethernet", Up: false, Metric: 25},
			{ID: "wlan0", Name: "WLAN", Kind: "Wi-Fi", Up: true, Metric: 35, Addresses: []string{"192.168.50.8/24"}},
		},
		Routes: []network.Route{{InterfaceID: "wlan0", Prefix: "0.0.0.0/0", NextHop: "192.168.50.1"}},
	}
	rec3a := RecommendedPhysicalOrder(laptopWifiOnly)
	if len(rec3a) != 2 || rec3a[0].ID != "wlan0" || rec3a[1].ID != "eth0" {
		t.Fatalf("scenario 3a (unplugged eth + online wifi) expected [wlan0, eth0], got %+v", rec3a)
	}

	// Scenario 3b: Ethernet + Wi-Fi both online; user explicitly pins Wi-Fi #1 > Ethernet #2.
	laptopBothUp := network.Snapshot{
		Elevated: true,
		Adapters: []network.Adapter{
			{ID: "eth0", Name: "以太网", Kind: "Ethernet", Up: true, Metric: 25, Addresses: []string{"192.168.1.5/24"}},
			{ID: "wlan0", Name: "WLAN", Kind: "Wi-Fi", Up: true, Metric: 35, Addresses: []string{"192.168.50.8/24"}},
		},
		Routes: []network.Route{
			{InterfaceID: "eth0", Prefix: "0.0.0.0/0", NextHop: "192.168.1.1"},
			{InterfaceID: "wlan0", Prefix: "0.0.0.0/0", NextHop: "192.168.50.1"},
		},
	}
	userWifiFirst := DesktopScheme{
		ID: "default", Mode: "split", Enabled: true, AutoAdaptNICs: true,
		WiredID: "wlan0", WiredName: "WLAN",
		WifiID: "eth0", WifiName: "以太网",
		DefaultEgress: []EgressPreference{{ID: "wlan0", Name: "WLAN"}, {ID: "eth0", Name: "以太网"}},
	}
	resolved3b := resolveSchemeAdapters(userWifiFirst, laptopBothUp)
	if resolved3b.WiredID != "wlan0" || resolved3b.WifiID != "eth0" {
		t.Fatalf("user Wi-Fi #1 > Ethernet #2 must stay Wi-Fi primary when Ethernet plugs in: %+v", resolved3b)
	}
	// If Wi-Fi drops, seamlessly falls over to Ethernet #2 with accurate non-hardcoded reason.
	laptopWifiDown := laptopBothUp
	laptopWifiDown.Adapters = append([]network.Adapter(nil), laptopBothUp.Adapters...)
	laptopWifiDown.Adapters[1].Up = false
	mode3bDown, reason3bDown := resolveEffectiveMode(root, userWifiFirst, laptopWifiDown, AppSettings{ProxyCoreDisabled: true, AutoFallback: true})
	if mode3bDown != "wifi" || !strings.Contains(reason3bDown, "WLAN") || !strings.Contains(reason3bDown, "以太网") {
		t.Fatalf("expected neutral failover reason from WLAN to 以太网, got mode=%q reason=%q", mode3bDown, reason3bDown)
	}

	// Scenario 4: Multiple wired (2) + multiple wireless (2) = 4 physical NICs.
	snap4 := fourNICSnapshot()
	env4 := EvaluateNetworkEnvironment(root, snap4, AppSettings{ProxyCoreDisabled: true}, ProxyEnvironmentProbe{})
	if env4.PhysicalCount != 4 || env4.EthernetCount != 2 || env4.WiFiCount != 2 {
		t.Fatalf("scenario 4 counts mismatch: %+v", env4)
	}
	if env4.TopologyLabel != "多网卡 (4)" || env4.StrategyTitle != "多网卡系统路由" {
		t.Fatalf("scenario 4 labels mismatch: topo=%q strategy=%q", env4.TopologyLabel, env4.StrategyTitle)
	}
	// User chooses custom order: wifi-2 (#1) -> eth-2 (#2) -> eth-1 (#3) -> wifi-1 (#4).
	customOrder := []EgressPreference{
		{ID: "wifi-2", Name: "USB Wi-Fi"},
		{ID: "eth-2", Name: "扩展坞有线"},
		{ID: "eth-1", Name: "板载有线"},
		{ID: "wifi-1", Name: "内置 Wi-Fi"},
	}
	scheme4 := DesktopScheme{
		ID: "default", Mode: "split", Enabled: true, DefaultEgress: customOrder,
	}
	// All 4 online -> #1 is wifi-2, #2 is eth-2, metrics assigned 1..4 in exact order.
	res4All := resolveSchemeAdapters(scheme4, snap4)
	if res4All.WiredID != "wifi-2" || res4All.WifiID != "eth-2" {
		t.Fatalf("4-NIC resolve all online mismatch: %+v", res4All)
	}
	metricLog := &egressMetricLog{}
	if _, err := ApplyDefaultEgress(snap4, customOrder, metricLog.set); err != nil {
		t.Fatal(err)
	}
	if len(metricLog.Calls) != 4 || metricLog.Calls[0].ID != "wifi-2" || metricLog.Calls[0].Metric != 1 ||
		metricLog.Calls[1].ID != "eth-2" || metricLog.Calls[1].Metric != 2 ||
		metricLog.Calls[2].ID != "eth-1" || metricLog.Calls[2].Metric != 3 ||
		metricLog.Calls[3].ID != "wifi-1" || metricLog.Calls[3].Metric != 4 {
		t.Fatalf("4-NIC metrics mismatch: %+v", metricLog.Calls)
	}

	// #1 (wifi-2) and #2 (eth-2) go offline -> #3 (eth-1) becomes active fallback!
	snap4TwoDown := fourNICSnapshot()
	snap4TwoDown.Adapters[3].Up = false // wifi-2 down
	snap4TwoDown.Adapters[1].Up = false // eth-2 down
	res4Fall := resolveSchemeAdapters(scheme4, snap4TwoDown)
	if res4Fall.WiredID != "wifi-2" || res4Fall.WifiID != "eth-1" {
		t.Fatalf("4-NIC cascade fallback to #3 failed: %+v", res4Fall)
	}
	if !hasUsableLine(snap4TwoDown, scheme4) {
		t.Fatal("hasUsableLine must be true when #3 is online")
	}
	metricLog2 := &egressMetricLog{}
	if _, err := ApplyDefaultEgress(snap4TwoDown, customOrder, metricLog2.set); err != nil {
		t.Fatal(err)
	}
	if len(metricLog2.Calls) != 2 || metricLog2.Calls[0].ID != "eth-1" || metricLog2.Calls[0].Metric != 3 ||
		metricLog2.Calls[1].ID != "wifi-1" || metricLog2.Calls[1].Metric != 4 {
		t.Fatalf("4-NIC cascade metrics mismatch: %+v", metricLog2.Calls)
	}
}

func TestFreshInstallPureRoutingDefaultsAndLegacyMigration(t *testing.T) {
	// Fresh install: pure universal routing by default, onboarding pending.
	freshStore := AppSettingsStore{Root: t.TempDir()}
	fresh, err := freshStore.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !fresh.ProxyCoreDisabled || fresh.AutoStartFlClash || !fresh.AutoFallback || fresh.SetupCompleted {
		t.Fatalf("fresh install defaults mismatch: %+v", fresh)
	}

	// Legacy v10 user with proxy linkage enabled: preserves proxy settings & skips fresh wizard.
	legacyRoot := t.TempDir()
	legacyJSON := `{"Version":10,"WiredDisplayName":"公司线路","WifiDisplayName":"无线线路","ProxyCoreDisabled":false,"AutoStartFlClash":true,"AutoApplyOnStart":true}`
	if err := os.WriteFile(filepath.Join(legacyRoot, appSettingsFileName), []byte(legacyJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	migrated, err := (AppSettingsStore{Root: legacyRoot}).Load()
	if err != nil {
		t.Fatal(err)
	}
	if migrated.ProxyCoreDisabled || !migrated.AutoStartFlClash || !migrated.SetupCompleted {
		t.Fatalf("legacy v10 migration broke prior settings: %+v", migrated)
	}
}

func TestPureRoutingUIHidesProxyClutterAndAllowsOptIn(t *testing.T) {
	root := t.TempDir()
	snap := fourNICSnapshot()
	a := newApp(Engine{Net: &fakeNetwork{State: snap}, Store: Store{Root: root}})
	defer a.stopBackground()
	freshSettings, err := a.appSettingsStore.Load()
	if err != nil {
		t.Fatal(err)
	}
	a.applyAppSettings(freshSettings)
	a.snapshot = snap
	a.envProbe = ProxyEnvironmentProbe{ExecutablePath: `C:\Apps\Proxy.exe`, ProbedAt: time.Now()}
	a.page = pageTopology

	tester := ui.NewTester(a.view, 1180, 820)
	topoTexts := strings.Join(tester.Texts(), "\n")
	if !strings.Contains(topoTexts, "仅系统路由") || !strings.Contains(topoTexts, "透明网关 · 关") {
		t.Fatalf("pure routing mode missing 仅系统路由 / 透明网关 · 关 badge:\n%s", topoTexts)
	}
	if strings.Contains(topoTexts, "代理内核 (FlClash)") || strings.Contains(topoTexts, "FlClash 代理") {
		t.Fatalf("pure routing mode must hide proxy core card:\n%s", topoTexts)
	}
	if strings.Contains(topoTexts, "智能分流") {
		t.Fatalf("pure routing mode must hide proxy-centric 智能分流 toggle:\n%s", topoTexts)
	}
	// Verify topology NIC order reflects all 4 NICs and cache invalidates on reorder.
	g1 := a.BuildFlowGraph()
	if len(g1.NICs) != 4 {
		t.Fatalf("expected 4 physical NICs in topology, got %d", len(g1.NICs))
	}
	scheme := a.baselineSchemeFromSnapshot(snap)
	scheme.DefaultEgress = []EgressPreference{
		{ID: "wifi-2", Name: "USB Wi-Fi"},
		{ID: "wifi-1", Name: "内置 Wi-Fi"},
		{ID: "eth-2", Name: "扩展坞有线"},
		{ID: "eth-1", Name: "板载有线"},
	}
	a.scheme = &scheme
	g2 := a.BuildFlowGraph()
	if len(g2.NICs) != 4 || g2.NICs[0].ID != "wifi-2" || g2.NICs[1].ID != "wifi-1" || g2.NICs[2].ID != "eth-2" || g2.NICs[3].ID != "eth-1" {
		t.Fatalf("topology NIC order did not follow DefaultEgress: %+v", g2.NICs)
	}

	// Settings -> 透明网关 shows clean opt-in toggle while disabled (no vendor bloat).
	a.page = pageSettings
	a.settingsTab = settingsTabProxy
	tester.Frame()
	proxyTabTexts := strings.Join(tester.Texts(), "\n")
	if !strings.Contains(proxyTabTexts, "启用透明网关") {
		t.Fatalf("expected gateway opt-in toggle on Settings proxy tab:\n%s", proxyTabTexts)
	}
}

func TestOnboardingWizardFullFlowAndResponsiveLayout(t *testing.T) {
	root := t.TempDir()
	snap := fourNICSnapshot()
	fakeNet := &fakeNetwork{State: snap}
	a := newApp(Engine{Net: fakeNet, Store: Store{Root: root}})
	defer a.stopBackground()
	startup := &fakeStartup{}
	a.startup = startup
	freshSettings, err := a.appSettingsStore.Load()
	if err != nil {
		t.Fatal(err)
	}
	a.applyAppSettings(freshSettings)
	a.snapshot = snap
	a.openOnboardingWizard(false)
	if !a.onboarding.Open || a.onboarding.Step != onboardingStepNICs || a.onboarding.UseProxy {
		t.Fatalf("wizard initial state invalid: %+v", a.onboarding)
	}

	// Render all 3 steps across compact, standard, and wide viewports to catch layout issues.
	for _, size := range acceptanceLayoutSizes {
		for step := 0; step < onboardingStepCount; step++ {
			a.onboarding.Step = step
			tester := ui.NewTester(a.view, size.Width, size.Height)
			if len(tester.Texts()) == 0 {
				t.Fatalf("empty render at %s step %d", size.Name, step)
			}
		}
	}

	// Walk through the full 3-step interactive flow:
	// Step 1: Promote wifi-1 ("内置 Wi-Fi") to #1 Primary.
	a.onboarding.Step = onboardingStepNICs
	a.onboardingSetPrimary("wifi-1")
	if a.onboarding.Order[0].ID != "wifi-1" {
		t.Fatalf("onboardingSetPrimary failed: %+v", a.onboarding.Order)
	}
	tester := ui.NewTester(a.view, 1180, 820)
	if err := tester.Click("下一步"); err != nil {
		t.Fatalf("step 1 next failed: %v", err)
	}
	if a.onboarding.Step != onboardingStepMode {
		t.Fatalf("expected step 2, got %d", a.onboarding.Step)
	}

	// Step 2: Keep pure routing (default), click Next.
	if err := tester.Click("下一步"); err != nil {
		t.Fatalf("step 2 next failed: %v", err)
	}
	if a.onboarding.Step != onboardingStepStartup {
		t.Fatalf("expected step 3, got %d", a.onboarding.Step)
	}

	// Step 3: Enable autostart and click 完成并启用.
	if err := tester.Click("开机自启（登录系统后自动启动）"); err != nil {
		t.Fatalf("step 3 autostart checkbox failed: %v", err)
	}
	if !a.onboarding.StartOnLogin {
		t.Fatal("autostart checkbox did not toggle onboarding state")
	}
	if err := tester.Click("完成并启用"); err != nil {
		t.Fatalf("step 3 complete failed: %v", err)
	}
	if a.onboarding.Open {
		t.Fatal("wizard remained open after completion")
	}
	if !startup.enabled {
		t.Fatalf("autostart not enabled by wizard completion (status=%q)", a.status)
	}
	persistedSettings, err := a.appSettingsStore.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !persistedSettings.SetupCompleted || !persistedSettings.ProxyCoreDisabled {
		t.Fatalf("persisted settings mismatch after wizard: %+v", persistedSettings)
	}
	persistedScheme, err := a.schemeStore.Load()
	if err != nil || persistedScheme == nil || !persistedScheme.Enabled {
		t.Fatalf("persisted scheme missing after wizard: %+v err=%v", persistedScheme, err)
	}
	if persistedScheme.WiredID != "wifi-1" || len(persistedScheme.DefaultEgress) != 4 || persistedScheme.DefaultEgress[0].ID != "wifi-1" {
		t.Fatalf("persisted scheme did not preserve chosen Wi-Fi primary: %+v", persistedScheme)
	}

	// Wait for the background apply triggered by wizard completion to settle
	// so the Settings header button is no longer busy-disabled.
	deadline := time.Now().Add(5 * time.Second)
	for a.busy && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}

	// Verify Settings -> 常规 can re-open the wizard anytime.
	a.page = pageSettings
	a.settingsTab = settingsTabGeneral
	tester.Frame()
	if err := tester.Click("重新运行配置向导"); err != nil {
		t.Fatalf("could not re-open wizard from Settings: %v", err)
	}
	if !a.onboarding.Open {
		t.Fatal("重新运行配置向导 did not open wizard")
	}
	if err := tester.Click("跳过引导"); err != nil {
		t.Fatalf("skip wizard failed: %v", err)
	}
	if a.onboarding.Open {
		t.Fatal("skip did not close wizard")
	}
}

func TestAutostartWithoutSavedSchemeAutoSavesBaseline(t *testing.T) {
	root := t.TempDir()
	// Laptop connected ONLY to Wi-Fi (Ethernet unplugged), fresh install (scheme == nil).
	snap := network.Snapshot{
		Elevated: true,
		Adapters: []network.Adapter{
			{ID: "eth0", Name: "以太网", Kind: "Ethernet", Up: false, Metric: 25},
			{ID: "wlan0", Name: "WLAN", Kind: "Wi-Fi", Up: true, Metric: 35, Addresses: []string{"192.168.50.8/24"}},
		},
		Routes: []network.Route{{InterfaceID: "wlan0", Prefix: "0.0.0.0/0", NextHop: "192.168.50.1"}},
	}
	a := newApp(Engine{Net: &fakeNetwork{State: snap}, Store: Store{Root: root}})
	defer a.stopBackground()
	startup := &fakeStartup{}
	a.startup = startup
	freshSettings, _ := a.appSettingsStore.Load()
	a.applyAppSettings(freshSettings)
	a.snapshot = snap
	a.scheme = nil // Fresh install, user skipped wizard.

	a.page = pageSettings
	a.settingsTab = settingsTabGeneral
	tester := ui.NewTester(a.view, 1180, 900)
	if err := tester.Click("开机自启"); err != nil {
		t.Fatalf("click autostart failed: %v", err)
	}
	if !startup.enabled || !a.startupEnabled {
		t.Fatalf("autostart failed on fresh install without pre-saved scheme: status=%q", a.status)
	}
	if strings.Contains(a.status, "请先保存") {
		t.Fatalf("legacy dead-end prompt appeared: %q", a.status)
	}
	saved, err := a.schemeStore.Load()
	if err != nil || saved == nil || !saved.Enabled || saved.WiredID != "wlan0" {
		t.Fatalf("baseline scheme not auto-saved with online Wi-Fi primary: %+v err=%v", saved, err)
	}

	// Verify Tray autostart toggle also auto-saves baseline when scheme == nil.
	root2 := t.TempDir()
	a2 := newApp(Engine{Net: &fakeNetwork{State: snap}, Store: Store{Root: root2}})
	defer a2.stopBackground()
	startup2 := &fakeStartup{}
	a2.startup = startup2
	a2.snapshot = snap
	a2.scheme = nil
	a2.newTrayMenu()
	a2.startupItem.Click(a2.startupItem, nil)
	if !startup2.enabled || a2.scheme == nil || a2.scheme.WiredID != "wlan0" {
		t.Fatalf("tray autostart failed without pre-saved scheme: status=%q scheme=%+v", a2.status, a2.scheme)
	}

	// Verify zero-NIC machine fails cleanly with clear guidance.
	root3 := t.TempDir()
	a3 := newApp(Engine{Net: &fakeNetwork{State: network.Snapshot{Elevated: true}}, Store: Store{Root: root3}})
	defer a3.stopBackground()
	startup3 := &fakeStartup{}
	a3.startup = startup3
	a3.setStartup(true)
	if startup3.enabled || a3.startupEnabled || !strings.Contains(a3.status, "未检测到可用物理网卡") {
		t.Fatalf("zero-NIC autostart should fail gracefully: enabled=%t status=%q", startup3.enabled, a3.status)
	}
}

func TestSettingsPrimaryLineCardReordersAndApplies(t *testing.T) {
	root := t.TempDir()
	snap := fourNICSnapshot()
	a := newApp(Engine{Net: &fakeNetwork{State: snap}, Store: Store{Root: root}})
	defer a.stopBackground()
	freshSettings, _ := a.appSettingsStore.Load()
	a.applyAppSettings(freshSettings)
	a.snapshot = snap
	a.page = pageSettings
	a.settingsTab = settingsTabGeneral

	tester := ui.NewTester(a.view, 1280, 960)
	texts := strings.Join(tester.Texts(), "\n")
	if !strings.Contains(texts, "主线路与多网卡优先级") || !strings.Contains(texts, "USB Wi-Fi") {
		t.Fatalf("Settings primary line card missing 4-NIC entries:\n%s", texts)
	}
	ed := a.ensureEgressEditor()
	if err := ed.SetPrimary(snap, "wifi-2", "USB Wi-Fi"); err != nil {
		t.Fatal(err)
	}
	if !ed.Dirty || ed.Working[0].ID != "wifi-2" {
		t.Fatalf("SetPrimary did not stage draft: %+v", ed)
	}
	tester.Frame()
	if err := tester.Click("应用主线路顺序"); err != nil {
		t.Fatalf("click 应用主线路顺序 failed: %v", err)
	}
	// Apply runs synchronously when a.win == nil via operation -> wait briefly if async.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		saved, _ := a.schemeStore.Load()
		if saved != nil && len(saved.DefaultEgress) == 4 && saved.DefaultEgress[0].ID == "wifi-2" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	saved, _ := a.schemeStore.Load()
	t.Fatalf("Settings primary line apply did not persist wifi-2 as #1: %+v status=%q", saved, a.status)
}

func BenchmarkRecommendedPhysicalAdapters4NICs(b *testing.B) {
	snap := fourNICSnapshot()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out := RecommendedPhysicalAdapters(snap)
		if len(out) != 4 {
			b.Fatal("unexpected count")
		}
	}
}

func BenchmarkBuildFlowGraphPureRouting4NICs(b *testing.B) {
	root := b.TempDir()
	snap := fourNICSnapshot()
	a := newApp(Engine{Net: &fakeNetwork{State: snap}, Store: Store{Root: root}})
	defer a.stopBackground()
	freshSettings, _ := a.appSettingsStore.Load()
	a.applyAppSettings(freshSettings)
	a.snapshot = snap
	scheme := a.baselineSchemeFromSnapshot(snap)
	a.scheme = &scheme
	_ = a.BuildFlowGraph() // warm cache
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		g := a.BuildFlowGraph()
		if len(g.NICs) != 4 || g.ProxyFeatureEnabled {
			b.Fatalf("unexpected graph: nics=%d proxy=%t", len(g.NICs), g.ProxyFeatureEnabled)
		}
	}
}

func TestPhysicalPriorityOperationsPreserveVPNsAndNewlyPluggedNICs(t *testing.T) {
	root := t.TempDir()
	snap := network.Snapshot{
		Elevated: true,
		Adapters: []network.Adapter{
			{ID: "eth-1", Name: "板载有线", Kind: "Ethernet", Up: true, Metric: 25},
			{ID: "eth-2", Name: "新插扩展坞", Kind: "Ethernet", Up: true, Metric: 20},
			{ID: "wifi-1", Name: "WLAN", Kind: "Wi-Fi", Up: true, Metric: 35},
			{ID: "vpn-1", Name: "WorkTunnel", IfType: 53, Tunnel: true, Kind: "Virtual", Up: true, Metric: 5},
		},
		Routes: []network.Route{
			{InterfaceID: "eth-1", Prefix: "0.0.0.0/0", NextHop: "192.168.1.1"},
			{InterfaceID: "eth-2", Prefix: "0.0.0.0/0", NextHop: "10.0.1.1"},
			{InterfaceID: "wifi-1", Prefix: "0.0.0.0/0", NextHop: "192.168.50.1"},
			{InterfaceID: "vpn-1", Prefix: "0.0.0.0/0", NextHop: "10.80.0.1"},
		},
	}
	// Working order has vpn-1 at slot 0 and only eth-1 (eth-2 and wifi-1 are newly plugged).
	ed, err := OpenDefaultEgressEditor(root, []EgressPreference{
		{ID: "vpn-1", Name: "WorkTunnel"},
		{ID: "eth-1", Name: "板载有线"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Moving newly plugged eth-2 must succeed and keep vpn-1 untouched at slot 0.
	if err := ed.SetPhysicalPrimary(snap, "eth-2", "新插扩展坞"); err != nil {
		t.Fatalf("SetPhysicalPrimary failed on newly plugged NIC: %v", err)
	}
	if ed.Working[0].ID != "vpn-1" || ed.Working[1].ID != "eth-2" {
		t.Fatalf("VPN slot displaced or eth-2 not promoted: %+v", ed.Working)
	}
	// MovePhysicalTo wifi-1 to physical slot 0 keeps vpn-1 at index 0.
	if err := ed.MovePhysicalTo(snap, "wifi-1", 0); err != nil {
		t.Fatalf("MovePhysicalTo failed: %v", err)
	}
	if ed.Working[0].ID != "vpn-1" || ed.Working[1].ID != "wifi-1" {
		t.Fatalf("MovePhysicalTo displaced VPN or misordered wifi-1: %+v", ed.Working)
	}
	// ResetPhysicalOrder preserves vpn-1.
	if err := ed.ResetPhysicalOrder(snap, RecommendedPhysicalOrder(snap)); err != nil {
		t.Fatalf("ResetPhysicalOrder failed: %v", err)
	}
	foundVPN := false
	for _, pref := range ed.Working {
		if pref.ID == "vpn-1" {
			foundVPN = true
		}
	}
	if !foundVPN {
		t.Fatalf("ResetPhysicalOrder wiped VPN slot: %+v", ed.Working)
	}
}

func TestCodeReviewRegressions(t *testing.T) {
	// 1. ProbeProxyEnvironment still discovers installed proxy exe when ProxyCoreDisabled=true
	// so onboarding & Settings optional opt-in hints work in production.
	dir := t.TempDir()
	fakeExe := filepath.Join(dir, "ProxyCore.exe")
	if err := os.WriteFile(fakeExe, []byte("stub"), 0o755); err != nil {
		t.Fatal(err)
	}
	probe := ProbeProxyEnvironment(dir, AppSettings{
		ProxyCoreDisabled:   true,
		ProxyExecutablePath: fakeExe,
	})
	if probe.ExecutablePath != fakeExe || probe.ControllerOK {
		t.Fatalf("pure-routing proxy exe detection failed: %+v", probe)
	}

	// 2. Migrated PC: saved DefaultEgress GUIDs absent from snapshot -> adopts live online NIC.
	newPCSnap := network.Snapshot{
		Elevated: true,
		Adapters: []network.Adapter{
			{ID: "new-wifi", Name: "NewPC WLAN", Kind: "Wi-Fi", Up: true, Metric: 30, Addresses: []string{"192.168.8.5/24"}},
		},
		Routes: []network.Route{{InterfaceID: "new-wifi", Prefix: "0.0.0.0/0", NextHop: "192.168.8.1"}},
	}
	migratedScheme := DesktopScheme{
		Mode: "split", Enabled: true,
		WiredID: "old-pc-eth", WiredName: "Old Ethernet",
		DefaultEgress: []EgressPreference{{ID: "old-pc-eth", Name: "Old Ethernet"}},
	}
	resolvedMigrated := resolveSchemeAdapters(migratedScheme, newPCSnap)
	if resolvedMigrated.WiredID != "new-wifi" || resolvedMigrated.WifiID != "" {
		t.Fatalf("migrated PC kept ghost old NIC as primary: %+v", resolvedMigrated)
	}

	// 3. Failed setStartup(true) without saved scheme must NOT leave StartOnLogin=true persisted.
	root3 := t.TempDir()
	snap3 := fourNICSnapshot()
	a3 := newApp(Engine{Net: &fakeNetwork{State: snap3}, Store: Store{Root: root3}})
	defer a3.stopBackground()
	a3.snapshot = snap3
	a3.startup = &fakeStartup{fail: true}
	a3.setStartup(true)
	if a3.startupEnabled || a3.scheme != nil {
		t.Fatalf("failed autostart mutated state: enabled=%t scheme=%+v", a3.startupEnabled, a3.scheme)
	}
	if persisted, err := a3.schemeStore.Load(); err != nil || persisted != nil {
		t.Fatalf("failed autostart prematurely saved scheme.json: %+v err=%v", persisted, err)
	}

	// 4. Tray menu rebuilds dynamically when ProxyCoreDisabled changes.
	a4 := newApp(Engine{Net: &fakeNetwork{State: snap3}, Store: Store{Root: t.TempDir()}})
	defer a4.stopBackground()
	a4.proxyCoreDisabled = true
	a4.newTrayMenu()
	if !a4.trayMenuProxyDisabled {
		t.Fatal("trayMenuProxyDisabled did not track pure routing state")
	}
	a4.proxyCoreDisabled = false
	a4.newTrayMenu()
	if a4.trayMenuProxyDisabled {
		t.Fatal("trayMenuProxyDisabled did not track proxy-enabled state")
	}
}

func TestRealMachineLiveSnapshotAcceptance(t *testing.T) {
	snapPath := os.Getenv("NET_ROUTER_REAL_SNAPSHOT")
	if snapPath == "" {
		t.Skip("set NET_ROUTER_REAL_SNAPSHOT to run real-machine snapshot UI & perf verification")
	}
	raw, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	var snap network.Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	root := t.TempDir()
	a := newApp(Engine{Net: &fakeNetwork{State: snap}, Store: Store{Root: root}})
	defer a.stopBackground()
	settings, err := a.appSettingsStore.Load()
	if err != nil {
		t.Fatal(err)
	}
	a.applyAppSettings(settings)
	a.snapshot = snap

	topo := DetectNetworkTopology(snap)
	if !topo.HasPrimary || !topo.PrimaryActive || topo.PhysicalCount == 0 {
		t.Fatalf("real snapshot topology detection failed: %+v", topo)
	}
	t.Logf("REAL_MACHINE_TOPO: kind=%s physical=%d (eth=%d wifi=%d) primary=%s(%s) active=%t",
		topo.Kind, topo.PhysicalCount, topo.EthernetCount, topo.WiFiCount, topo.Primary.Name, topo.Primary.Kind, topo.PrimaryActive)

	// Measure cold and warm BuildFlowGraph on real 68-adapter snapshot.
	t0 := time.Now()
	gCold := a.BuildFlowGraph()
	coldDur := time.Since(t0)
	t1 := time.Now()
	for i := 0; i < 100; i++ {
		_ = a.BuildFlowGraph()
	}
	warmAvg := time.Since(t1) / 100
	t.Logf("REAL_MACHINE_GRAPH: cold=%v warmAvg=%v nics=%d vpns=%d proxyFeature=%t",
		coldDur, warmAvg, len(gCold.NICs), len(gCold.VPNs), gCold.ProxyFeatureEnabled)
	if gCold.ProxyFeatureEnabled {
		t.Fatal("fresh install real snapshot should start in pure routing mode")
	}

	// Verify Onboarding 3 steps + Main Topology + Settings General across 3 real window sizes.
	for _, size := range []struct {
		name string
		w, h int
	}{{"800x560", 800, 560}, {"1120x820", 1120, 820}, {"1180x820", 1180, 820}, {"1440x900", 1440, 900}} {
		a.openOnboardingWizard(true)
		for step := 0; step < onboardingStepCount; step++ {
			a.onboarding.Step = step
			tester := ui.NewTester(a.view, size.w, size.h)
			if len(tester.Texts()) == 0 {
				t.Fatalf("empty wizard frame at %s step %d", size.name, step)
			}
		}
		a.onboarding.Open = false
		a.page = pageTopology
		tester := ui.NewTester(a.view, size.w, size.h)
		if !strings.Contains(strings.Join(tester.Texts(), "\n"), "通用网络路由") {
			t.Fatalf("missing 通用网络路由 on topology at %s", size.name)
		}
		a.page = pageSettings
		a.settingsTab = settingsTabGeneral
		tester.Frame()
		settingsTexts := strings.Join(tester.Texts(), "\n")
		if !strings.Contains(settingsTexts, "主线路与多网卡优先级") || !strings.Contains(settingsTexts, topo.Primary.Name) {
			t.Fatalf("settings general missing primary NIC card at %s", size.name)
		}
		if strings.Contains(settingsTexts, "主线路名称") || strings.Contains(settingsTexts, "备用线路名称") {
			t.Fatalf("legacy two-slot display name inputs still present in Settings at %s", size.name)
		}
		if !strings.Contains(settingsTexts, "主 · "+topo.Primary.Name) {
			t.Fatalf("top bar missing actual primary adapter pill at %s:\n%s", size.name, settingsTexts)
		}
		if box, ok := tester.Find(topo.Primary.Name); !ok || box.W < 100 || box.X < 0 || box.X+box.W > float32(size.w) {
			t.Fatalf("primary NIC label truncated or out-of-bounds at %s: ok=%t box=%+v", size.name, ok, box)
		}
		if wizBox, ok := tester.Find("重新运行配置向导"); !ok || wizBox.Y+wizBox.H > float32(size.h) || wizBox.X+wizBox.W > float32(size.w) {
			t.Fatalf("re-run wizard button clipped at %s: ok=%t box=%+v", size.name, ok, wizBox)
		}
		a.page = pageDiagnostics
		a.diagTab = diagTabCheck
		tester.Frame()
		diagTexts := strings.Join(tester.Texts(), "\n")
		if strings.Contains(diagTexts, "无线线路 断开") || !strings.Contains(diagTexts, "主 · "+topo.Primary.Name+" 在线") {
			t.Fatalf("diagnostics overview pills not adapted to multi-NIC model at %s:\n%s", size.name, diagTexts)
		}
	}
}

func TestPureRoutingAuditSweepRegressions(t *testing.T) {
	root := t.TempDir()
	settings, err := (AppSettingsStore{Root: root}).Load()
	if err != nil {
		t.Fatalf("load default settings: %v", err)
	}
	settings.ProxyCoreDisabled = true
	if err := (AppSettingsStore{Root: root}).Save(settings); err != nil {
		t.Fatalf("save settings: %v", err)
	}
	// Seed a stale Clash proxy domain rule and a real Windows RouteRule.
	policy, _ := (RoutingPolicyStore{Root: root}).Load()
	policy.DomainRules = []DomainRule{
		{ID: "d1", Kind: "domain", Target: "example.com", Mode: "proxy", ProxyGroup: "Proxy", Enabled: true},
	}
	if err := (RoutingPolicyStore{Root: root}).Save(policy); err != nil {
		t.Fatalf("save policy: %v", err)
	}
	snap := network.Snapshot{
		Elevated: true,
		Adapters: []network.Adapter{
			{ID: "eth1", Name: "以太网", Kind: "Ethernet", Up: true, Metric: 15, Addresses: []string{"192.168.1.10/24"}},
			{ID: "wifi1", Name: "WLAN", Kind: "Wi-Fi", Up: true, Metric: 25, Addresses: []string{"192.168.1.11/24"}},
			{ID: "eth2", Name: "以太网 2", Kind: "Ethernet", Up: false, Metric: 35},
		},
		Routes: []network.Route{
			{Prefix: "0.0.0.0/0", NextHop: "192.168.1.1", InterfaceID: "eth1", Metric: 15},
			{Prefix: "0.0.0.0/0", NextHop: "192.168.1.1", InterfaceID: "wifi1", Metric: 25},
		},
		IPv6Routes: []network.Route{
			{Prefix: "::/0", NextHop: "fe80::1", InterfaceID: "eth1", InterfaceName: "以太网"},
		},
	}
	scheme := DesktopScheme{
		ID: "default", Name: "通用网络路由", Mode: "split", Enabled: true,
		WiredID: "eth1", WiredName: "以太网", WifiID: "wifi1", WifiName: "WLAN",
		DefaultEgress: []EgressPreference{
			{ID: "eth1", Name: "以太网"},
			{ID: "wifi1", Name: "WLAN"},
			{ID: "eth2", Name: "以太网 2"},
		},
	}

	// 1. Simulator in pure-routing mode must ignore Clash-only proxy rules.
	sim := SimulateRouting(root, scheme, snap, "example.com", "auto")
	if strings.Contains(sim.Line, "代理") || strings.Contains(sim.Line, "FlClash") {
		t.Fatalf("pure-routing simulator leaked proxy line: %+v", sim)
	}
	if sim.Line != "直连" || sim.Adapter != "以太网" {
		t.Fatalf("expected direct via 以太网, got %+v", sim)
	}

	// 2. Diagnostics in pure-routing mode: clean scheme label, extra NICs summary, non-alarming IPv6, clean speed item.
	report := RunNetworkDiagnostics(root, &scheme, settings, snap)
	byName := map[string]DiagnosticItem{}
	for _, it := range report.Items {
		byName[it.Name] = it
	}
	if strings.Contains(byName["网络方案"].Detail, "split") {
		t.Fatalf("pure-routing diagnostic scheme detail leaked raw mode: %+v", byName["网络方案"])
	}
	if _, ok := byName["扩展备用网卡"]; !ok {
		t.Fatalf("expected 扩展备用网卡 summary for 3+ physical NICs, got %+v", report.Items)
	}
	if byName["IPv6 出口"].Status != "info" || !strings.Contains(byName["IPv6 出口"].Detail, "纯路由模式直连正常") {
		t.Fatalf("pure-routing IPv6 check should be info, got %+v", byName["IPv6 出口"])
	}
	spItem := speedProbeItem("系统路由测速", SpeedProbe{Bytes: 1024 * 1024, BytesPerS: 1024 * 1024, Elapsed: "1s"}, true)
	if strings.Contains(spItem.Detail, "TUN") || !strings.Contains(spItem.Detail, "系统路由直连") {
		t.Fatalf("pure-routing speed item leaked TUN wording: %+v", spItem)
	}

	// 3. Recovery / failover notices respect pure-routing and multi-NIC names.
	if got := modeNameForSettings("split", settings); got != "通用网络路由" {
		t.Fatalf("expected 通用网络路由, got %q", got)
	}
	wifiPrimary := DesktopScheme{WiredID: "wifi1", WiredName: "WLAN", WifiID: "eth1", WifiName: "以太网", Mode: "split"}
	notice := formatFallbackNotice(snap, wifiPrimary, settings, "split", "wifi", "")
	if strings.Contains(notice, "仅无线") || !strings.Contains(notice, "WLAN") || !strings.Contains(notice, "以太网") {
		t.Fatalf("unexpected multi-NIC failover notice: %q", notice)
	}

	// 4. Tray, Settings Network tab, and Topology Drawer hide proxy-only clutter in pure-routing mode.
	appRoot := t.TempDir()
	a := newApp(Engine{Net: &fakeNetwork{State: snap}, Store: Store{Root: appRoot}})
	defer a.stopBackground()
	a.applyAppSettings(settings)
	a.snapshot = snap
	a.scheme = &scheme
	a.wired = "以太网"
	a.wifi = "WLAN"
	a.onboarding.Open = false
	a.page = pageSettings
	a.settingsTab = settingsTabNetwork
	a.showNetworkDNSAdvanced = true
	tester := ui.NewTester(a.view, 1200, 820)
	netTexts := strings.Join(tester.Texts(), "\n")
	if strings.Contains(netTexts, "额外直连排除") || strings.Contains(netTexts, "DNS 接管与自定义直连排除") {
		t.Fatalf("pure-routing network settings leaked proxy-only DNS/exclusion fields:\n%s", netTexts)
	}
	if !strings.Contains(netTexts, "网络保护") || !strings.Contains(netTexts, "网络诊断目标") {
		t.Fatalf("expected 网络保护 & 网络诊断目标 in pure-routing network settings:\n%s", netTexts)
	}
	if strings.Contains(netTexts, "回退 DNS 设置") {
		t.Fatalf("retired 回退 DNS 设置 should not appear in network settings:\n%s", netTexts)
	}

	// Topology drawer: Direct node hides proxy-only IPv6/ManagedDNS; NIC node shows priority rank.
	a.page = pageTopology
	a.topo.DrawerOpen = true
	a.topo.SelectedNodeID = topoNodeDirect
	tester.Frame()
	directTexts := strings.Join(tester.Texts(), "\n")
	if strings.Contains(directTexts, "受管 DNS") || strings.Contains(directTexts, "IPv6 保护") {
		t.Fatalf("pure-routing direct drawer leaked proxy-only fields:\n%s", directTexts)
	}
	a.topo.SelectedNodeID = topoNodeNICPref + "eth1"
	tester.Frame()
	nicTexts := strings.Join(tester.Texts(), "\n")
	if !strings.Contains(nicTexts, "出口顺位") || !strings.Contains(nicTexts, "#1 主线路") {
		t.Fatalf("NIC drawer missing priority rank:\n%s", nicTexts)
	}

	// Quick topology rule for domain in pure-routing mode creates RouteRule, not Clash DomainRule.
	graph := a.BuildFlowGraph()
	a.topo.QuickRuleInput = "intra.example.org"
	a.topo.QuickRuleMode = "直连"
	a.addQuickTopologyRule(graph)
	deadline := time.Now().Add(3 * time.Second)
	for a.busy && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(a.domainRules) != 0 {
		t.Fatalf("pure-routing quick domain rule should not create Clash DomainRule, got %+v", a.domainRules)
	}
	if len(a.routeRules) == 0 || a.routeRules[len(a.routeRules)-1].Match != "intra.example.org" {
		t.Fatalf("expected Windows RouteRule for intra.example.org, got %+v", a.routeRules)
	}
}

func TestPerAdapterCustomDisplayNames(t *testing.T) {
	snap := fourNICSnapshot()
	root := t.TempDir()
	a := newApp(Engine{Net: &fakeNetwork{State: snap}, Store: Store{Root: root}})
	defer a.stopBackground()
	settings, err := a.appSettingsStore.Load()
	if err != nil {
		t.Fatal(err)
	}
	a.applyAppSettings(settings)
	a.snapshot = snap
	a.onboarding.Open = false
	a.scheme = &DesktopScheme{
		ID: "default", Name: "通用网络路由", Mode: "split", Enabled: true,
		WiredID: "eth-1", WiredName: "板载有线", WifiID: "wifi-1", WifiName: "内置 Wi-Fi",
		DefaultEgress: []EgressPreference{
			{ID: "eth-1", Name: "板载有线"},
			{ID: "eth-2", Name: "扩展坞有线"},
			{ID: "wifi-1", Name: "内置 Wi-Fi"},
			{ID: "wifi-2", Name: "USB Wi-Fi"},
		},
	}

	// Rename all 4 NICs independently (including #3 and #4!).
	a.setAdapterCustomName("eth-1", "公司千兆口")
	a.setAdapterCustomName("eth-2", "扩展坞专线")
	a.setAdapterCustomName("wifi-1", "办公 5G Wi-Fi")
	a.setAdapterCustomName("wifi-2", "手机热点")

	// 1. Persistence round-trip via AppSettingsStore.
	reloaded, err := a.appSettingsStore.Load()
	if err != nil {
		t.Fatalf("reload settings: %v", err)
	}
	if reloaded.AdapterLabel("eth-1", "板载有线") != "公司千兆口" ||
		reloaded.AdapterLabel("eth-2", "扩展坞有线") != "扩展坞专线" ||
		reloaded.AdapterLabel("wifi-1", "内置 Wi-Fi") != "办公 5G Wi-Fi" ||
		reloaded.AdapterLabel("wifi-2", "USB Wi-Fi") != "手机热点" {
		t.Fatalf("persisted AdapterDisplayNames mismatch: %+v", reloaded.AdapterDisplayNames)
	}
	// Inline rename must not mark settings form dirty.
	if a.settingsDirty() {
		t.Fatal("inline per-NIC custom name should not leave settings form dirty")
	}

	// 2. Topology FlowGraph updates immediately via adapterNamesRev cache key.
	graph := a.BuildFlowGraph()
	if graph.DirectNICName != "公司千兆口" {
		t.Fatalf("expected DirectNICName=公司千兆口, got %q", graph.DirectNICName)
	}
	gotByID := map[string]string{}
	for _, n := range graph.NICs {
		gotByID[n.ID] = n.DisplayName
	}
	if gotByID["eth-1"] != "公司千兆口" || gotByID["eth-2"] != "扩展坞专线" || gotByID["wifi-1"] != "办公 5G Wi-Fi" || gotByID["wifi-2"] != "手机热点" {
		t.Fatalf("FlowGraph NIC custom names mismatch: %+v", gotByID)
	}

	// 3. UI verification across Settings, TopBar, Diagnostics, Topology Drawer, and Onboarding Step 1.
	a.page = pageSettings
	a.settingsTab = settingsTabGeneral
	a.renamingAdapterID = "wifi-2"
	a.renamingAdapterText = "手机热点"
	tester := ui.NewTester(a.view, 1280, 840)
	settingsText := strings.Join(tester.Texts(), "\n")
	for _, want := range []string{"主 · 公司千兆口", "公司千兆口", "(板载有线)", "扩展坞专线", "办公 5G Wi-Fi", "手机热点", "还原默认"} {
		if !strings.Contains(settingsText, want) {
			t.Fatalf("settings/topBar missing %q:\n%s", want, settingsText)
		}
	}

	a.page = pageDiagnostics
	a.diagTab = diagTabCheck
	tester.Frame()
	diagText := strings.Join(tester.Texts(), "\n")
	if !strings.Contains(diagText, "主 · 公司千兆口 在线") {
		t.Fatalf("diagnostics overview missing custom primary name:\n%s", diagText)
	}
	report := RunNetworkDiagnostics(root, a.scheme, reloaded, snap)
	foundDiagCustom := false
	for _, it := range report.Items {
		if it.Name == "主线路" && strings.Contains(it.Detail, "公司千兆口（板载有线）") {
			foundDiagCustom = true
		}
	}
	if !foundDiagCustom {
		t.Fatalf("diagnostic report missing custom adapter name: %+v", report.Items)
	}

	a.page = pageTopology
	a.topo.DrawerOpen = true
	a.topo.SelectedNodeID = topoNodeNICPref + "wifi-2"
	tester.Frame()
	drawerText := strings.Join(tester.Texts(), "\n")
	if !strings.Contains(drawerText, "手机热点") || !strings.Contains(drawerText, "自定义名称") || !strings.Contains(drawerText, "保存名称") {
		t.Fatalf("topology NIC drawer missing rename controls:\n%s", drawerText)
	}

	// 4. Clearing custom name restores original OS adapter name.
	a.setAdapterCustomName("eth-1", "")
	if got := a.adapterDisplayNameByID("eth-1", "板载有线"); got != "板载有线" {
		t.Fatalf("clearing custom name should restore OS name, got %q", got)
	}
	graph2 := a.BuildFlowGraph()
	if graph2.DirectNICName != "板载有线" {
		t.Fatalf("FlowGraph did not invalidate cache after clearing custom name: %q", graph2.DirectNICName)
	}
}

func TestLaptopWifiOnlyUnpluggedEthernetHidesFallbackBanner(t *testing.T) {
	snap := network.Snapshot{
		Elevated: true,
		Adapters: []network.Adapter{
			{ID: "eth1", Name: "公司线路", Kind: "Ethernet", Up: false, Metric: 25},
			{ID: "wifi1", Name: "WLAN", Kind: "Wi-Fi", Up: true, Metric: 35, Addresses: []string{"192.168.31.50/24"}},
			{ID: "eth2", Name: "以太网 2", Kind: "Ethernet", Up: false, Metric: 25},
		},
		Routes: []network.Route{
			{InterfaceID: "wifi1", Prefix: "0.0.0.0/0", NextHop: "192.168.31.1", Metric: 0},
		},
	}
	root := t.TempDir()
	a := newApp(Engine{Net: &fakeNetwork{State: snap}, Store: Store{Root: root}})
	defer a.stopBackground()
	settings, err := a.appSettingsStore.Load()
	if err != nil {
		t.Fatal(err)
	}
	a.applyAppSettings(settings)
	a.snapshot = snap
	a.onboarding.Open = false
	// Legacy migrated scheme where WiredID was Ethernet and DefaultEgress was not yet saved.
	a.scheme = &DesktopScheme{
		ID: "default", Name: "通用网络路由", Mode: "split", Enabled: true,
		WiredID: "eth1", WiredName: "公司线路", WifiID: "wifi1", WifiName: "WLAN",
	}

	g := a.BuildFlowGraph()
	if g.FallbackReason != "" {
		t.Fatalf("unplugged Ethernet on Wi-Fi laptop must not show persistent fallback banner, got %q", g.FallbackReason)
	}
	if len(g.NICs) < 3 || g.NICs[0].ID != "wifi1" {
		t.Fatalf("expected online WLAN ranked #1 to match top bar when no custom DefaultEgress is pinned, got %+v", g.NICs)
	}
	a.page = pageTopology
	tester := ui.NewTester(a.view, 1280, 820)
	texts := strings.Join(tester.Texts(), "\n")
	if strings.Contains(texts, "有线线路不可用") {
		t.Fatalf("topology page still rendered unplugged-wired warning banner:\n%s", texts)
	}
}
