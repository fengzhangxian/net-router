package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	"net-router/internal/network"
)

func TestDetectNetworkEnvironmentScenarios(t *testing.T) {
	root := t.TempDir()

	// 1. Desktop single-NIC (Ethernet only) + no proxy installed -> single_system_route.
	desktopSnap := network.Snapshot{
		Adapters: []network.Adapter{
			{ID: "eth0", Name: "以太网", Kind: "Ethernet", Up: true, Metric: 25, Addresses: []string{"192.168.1.10/24"}},
			{ID: "veth", Name: "vEthernet", Kind: "Virtual", Up: true, Metric: 15, Addresses: []string{"172.20.0.1/20"}},
		},
		Routes: []network.Route{
			{InterfaceID: "eth0", Prefix: "0.0.0.0/0", NextHop: "192.168.1.1", Metric: 0},
		},
	}
	env := EvaluateNetworkEnvironment(root, desktopSnap, AppSettings{}, ProxyEnvironmentProbe{})
	if env.Topology != EnvTopologySingleNIC || env.PrimaryAdapter.ID != "eth0" || env.HasSecondary {
		t.Fatalf("desktop single-NIC topology mismatch: %+v", env)
	}
	if env.ProxyState != EnvProxyNotInstalled || env.UseProxyCore || env.StrategyCode != "single_system_route" {
		t.Fatalf("desktop no-proxy strategy mismatch: %+v", env)
	}

	// 2. Wi-Fi-only single-NIC + proxy installed but not running.
	wifiOnlySnap := network.Snapshot{
		Adapters: []network.Adapter{
			{ID: "wlan0", Name: "WLAN", Kind: "Wi-Fi", Up: true, Metric: 35, Addresses: []string{"192.168.50.8/24"}},
		},
		Routes: []network.Route{
			{InterfaceID: "wlan0", Prefix: "0.0.0.0/0", NextHop: "192.168.50.1", Metric: 0},
		},
	}
	envWifi := EvaluateNetworkEnvironment(root, wifiOnlySnap, AppSettings{}, ProxyEnvironmentProbe{ExecutablePath: `C:\Apps\Proxy.exe`})
	if envWifi.Topology != EnvTopologySingleNIC || envWifi.PrimaryAdapter.ID != "wlan0" || envWifi.HasSecondary {
		t.Fatalf("Wi-Fi-only topology mismatch: %+v", envWifi)
	}
	if envWifi.ProxyState != EnvProxyInstalled || envWifi.UseProxyCore || envWifi.StrategyCode != "single_system_route" {
		t.Fatalf("Wi-Fi-only installed proxy strategy mismatch: %+v", envWifi)
	}

	// 3. Laptop dual-NIC (Ethernet + Wi-Fi) + controller running with TUN off -> dual_system_route.
	laptopSnap := fixture()
	envLaptopCtrl := EvaluateNetworkEnvironment(root, laptopSnap, AppSettings{}, ProxyEnvironmentProbe{
		ExecutablePath: `C:\Apps\Proxy.exe`,
		ControllerOK:   true,
	})
	if envLaptopCtrl.Topology != EnvTopologyDualNIC || envLaptopCtrl.PrimaryAdapter.ID != "wired" || envLaptopCtrl.SecondaryAdapter.ID != "wifi" {
		t.Fatalf("laptop dual-NIC topology mismatch: %+v", envLaptopCtrl)
	}
	if envLaptopCtrl.ProxyState != EnvProxyControllerReady || envLaptopCtrl.UseProxyCore || envLaptopCtrl.StrategyCode != "dual_system_route" {
		t.Fatalf("laptop controller-only strategy mismatch: %+v", envLaptopCtrl)
	}

	// 4. Laptop dual-NIC + proxy TUN online + corporate VPN active -> dual_split_proxy & excludes proxy TUN from VPNCount.
	laptopTunSnap := network.Snapshot{
		Adapters: []network.Adapter{
			{ID: "wired", Name: "Ethernet", Kind: "Ethernet", Up: true, Metric: 25, Addresses: []string{"10.0.0.10/24"}},
			{ID: "wifi", Name: "WLAN", Kind: "Wi-Fi", Up: true, Metric: 35, Addresses: []string{"192.168.1.10/24"}},
			{ID: "tun-proxy", Name: "ProxyTUN", Kind: "Tunnel", Tunnel: true, Up: true, Addresses: []string{"198.18.0.1/16"}},
			{ID: "vpn-corp", Name: "CorpVPN", Kind: "Tunnel", Tunnel: true, Up: true, Addresses: []string{"10.80.0.2/24"}},
		},
		Routes: []network.Route{
			{InterfaceID: "wired", Prefix: "0.0.0.0/0", NextHop: "10.0.0.1", Metric: 0},
			{InterfaceID: "wifi", Prefix: "0.0.0.0/0", NextHop: "192.168.1.1", Metric: 0},
		},
	}
	envLaptopTun := EvaluateNetworkEnvironment(root, laptopTunSnap, AppSettings{}, ProxyEnvironmentProbe{ControllerOK: true})
	if envLaptopTun.Topology != EnvTopologyDualNIC || envLaptopTun.ProxyState != EnvProxyTunnelOnline || !envLaptopTun.UseProxyCore || envLaptopTun.StrategyCode != "dual_split_proxy" {
		t.Fatalf("laptop TUN-online strategy mismatch: %+v", envLaptopTun)
	}
	if envLaptopTun.VPNCount != 1 {
		t.Fatalf("expected VPNCount=1 (excluding managed proxy TUN), got %d", envLaptopTun.VPNCount)
	}

	// 5. Single-NIC + proxy TUN online -> single_split_proxy.
	desktopTunSnap := desktopSnap
	desktopTunSnap.Adapters = append(append([]network.Adapter(nil), desktopSnap.Adapters...),
		network.Adapter{ID: "tun0", Name: "AnyTunnel", Kind: "Tunnel", Tunnel: true, Up: true, Addresses: []string{"198.18.0.1/16"}},
	)
	envDesktopTun := EvaluateNetworkEnvironment(root, desktopTunSnap, AppSettings{}, ProxyEnvironmentProbe{})
	if envDesktopTun.Topology != EnvTopologySingleNIC || envDesktopTun.ProxyState != EnvProxyTunnelOnline || !envDesktopTun.UseProxyCore || envDesktopTun.StrategyCode != "single_split_proxy" {
		t.Fatalf("single-NIC TUN-online strategy mismatch: %+v", envDesktopTun)
	}

	// 6. Offline environment -> EnvTopologyOffline.
	offlineSnap := network.Snapshot{
		Adapters: []network.Adapter{
			{ID: "eth0", Name: "以太网", Kind: "Ethernet", Up: false},
		},
	}
	envOffline := EvaluateNetworkEnvironment(root, offlineSnap, AppSettings{}, ProxyEnvironmentProbe{})
	if envOffline.Topology != EnvTopologyOffline || envOffline.StrategyCode != "offline" {
		t.Fatalf("offline detection mismatch: %+v", envOffline)
	}
}

func TestAutoAdaptNICsPromotesSingleNICToDualNIC(t *testing.T) {
	dualSnap := fixture()

	// With AutoAdaptNICs enabled, plugging in an active Wi-Fi adapter automatically
	// upgrades a previously single-NIC scheme to dual-NIC.
	autoScheme := DesktopScheme{
		Mode: "split", Enabled: true, AutoAdaptNICs: true,
		WiredID: "wired", WiredName: "Ethernet",
	}
	adapted := resolveSchemeAdapters(autoScheme, dualSnap)
	if adapted.WiredID != "wired" || adapted.WifiID != "wifi" || adapted.WifiName != "WLAN" {
		t.Fatalf("AutoAdaptNICs did not adopt newly connected Wi-Fi: %+v", adapted)
	}

	// When the user explicitly pinned single-NIC (AutoAdaptNICs == false), respect it.
	pinnedScheme := DesktopScheme{
		Mode: "split", Enabled: true, AutoAdaptNICs: false,
		WiredID: "wired", WiredName: "Ethernet",
	}
	pinned := resolveSchemeAdapters(pinnedScheme, dualSnap)
	if pinned.WifiID != "" {
		t.Fatalf("explicitly pinned single-NIC scheme should not auto-adopt Wi-Fi: %+v", pinned)
	}
}

func TestAdaptiveUIEnvBadgesAndAutoDetectAction(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.snapshot = network.Snapshot{
		Adapters: []network.Adapter{
			{ID: "eth0", Name: "以太网", Kind: "Ethernet", Up: true, Metric: 25, Addresses: []string{"192.168.1.10/24"}},
		},
		Routes: []network.Route{
			{InterfaceID: "eth0", Prefix: "0.0.0.0/0", NextHop: "192.168.1.1", Metric: 0},
		},
	}
	a.wired = "以太网"
	a.envProbe = ProxyEnvironmentProbe{ProbedAt: time.Now()}
	a.page = pageTopology

	tester := ui.NewTester(a.view, 1180, 820)
	topoTexts := strings.Join(tester.Texts(), "\n")
	if !strings.Contains(topoTexts, "单网卡系统路由") || !strings.Contains(topoTexts, "以太网") {
		t.Fatalf("topology missing auto-detected single-NIC no-proxy status:\n%s", topoTexts)
	}

	// Switch to Settings -> Proxy tab: subscription card should start cleanly
	// collapsed when no proxy core is installed and no subscriptions exist, and expand on click.
	a.page = pageSettings
	a.settingsTab = settingsTabProxy
	tester.Frame()
	subTexts := strings.Join(tester.Texts(), "\n")
	if !strings.Contains(subTexts, "未检测到代理内核") {
		t.Fatalf("expected collapsed no-proxy subscription header, got:\n%s", subTexts)
	}
	if err := tester.Click("展开"); err != nil {
		t.Fatal(err)
	}
	if !a.subscriptionCardExpanded {
		t.Fatal("clicking 展开 did not expand subscription card")
	}

	// Simulate plugging in a Wi-Fi adapter and re-evaluating dual-NIC topology.
	a.snapshot = fixture()
	a.manualSingleNIC = false
	graph := a.BuildFlowGraph()
	if graph.Environment.Topology != EnvTopologyDualNIC || len(graph.NICs) < 2 {
		t.Fatalf("expected dual-NIC auto-detection after plugging in Wi-Fi, got %q nics=%d", graph.Environment.Topology, len(graph.NICs))
	}
	if err := tester.Click("网络拓扑"); err != nil {
		t.Fatal(err)
	}
}

func TestDetectNetworkTopologyPrefersOnlineWifiOverUnpluggedEthernetAndHonorsSavedOrder(t *testing.T) {
	snap := network.Snapshot{
		Adapters: []network.Adapter{
			{ID: "eth-1", Name: "Ethernet", Kind: "Ethernet", Up: false, Metric: 25},
			{ID: "wifi-1", Name: "WLAN", Kind: "Wi-Fi", Up: true, Metric: 35, Addresses: []string{"192.168.1.20/24"}},
		},
		Routes: []network.Route{
			{InterfaceID: "wifi-1", Prefix: "0.0.0.0/0", NextHop: "192.168.1.1", Metric: 0},
		},
	}
	// Fresh detection (no saved user priority): online Wi-Fi is recommended as Primary
	// rather than forcing an unplugged Ethernet port ahead of it.
	topo := DetectNetworkTopology(snap)
	if topo.Kind != EnvTopologyDualNIC {
		t.Fatalf("expected EnvTopologyDualNIC, got %s", topo.Kind)
	}
	if topo.Primary.ID != "wifi-1" || !topo.PrimaryActive {
		t.Fatalf("connected Wi-Fi should be recommended Primary when Ethernet is unplugged, got %+v", topo)
	}
	if topo.Secondary.ID != "eth-1" || topo.SecondaryActive {
		t.Fatalf("unplugged Ethernet should be Secondary (inactive), got %+v", topo)
	}
	// When the user explicitly saved Ethernet #1 > Wi-Fi #2, unplugging Ethernet
	// keeps Ethernet as #1 (inactive) and falls back to Wi-Fi #2 without inverting.
	savedOrder := DesktopScheme{
		Mode: "split", Enabled: true,
		WiredID: "eth-1", WiredName: "Ethernet",
		WifiID: "wifi-1", WifiName: "WLAN",
		DefaultEgress: []EgressPreference{{ID: "eth-1", Name: "Ethernet"}, {ID: "wifi-1", Name: "WLAN"}},
	}
	resolved := resolveSchemeAdapters(savedOrder, snap)
	if resolved.WiredID != "eth-1" || resolved.WifiID != "wifi-1" {
		t.Fatalf("explicit user priority order was inverted when Ethernet unplugged: %+v", resolved)
	}
}

func TestAutoAdaptNICsEdgeCases(t *testing.T) {
	// A. USB-C dock unplugged: WiredID vanishes, WifiID stays active -> must NOT
	// overwrite WiredID with WifiID, so resolveEffectiveMode enters "wifi" mode.
	undockedSnap := network.Snapshot{
		Adapters: []network.Adapter{
			{ID: "wifi-1", Name: "WLAN", Kind: "Wi-Fi", Up: true, Metric: 35, Addresses: []string{"192.168.1.20/24"}},
		},
		Routes: []network.Route{
			{InterfaceID: "wifi-1", Prefix: "0.0.0.0/0", NextHop: "192.168.1.1", Metric: 0},
		},
	}
	dockScheme := DesktopScheme{
		Mode: "split", Enabled: true, AutoAdaptNICs: true,
		WiredID: "usb-eth", WiredName: "USB Ethernet",
		WifiID: "wifi-1", WifiName: "WLAN",
	}
	adaptedDock := resolveSchemeAdapters(dockScheme, undockedSnap)
	if adaptedDock.WiredID != "usb-eth" || adaptedDock.WifiID != "wifi-1" {
		t.Fatalf("dock unplug corrupted WiredID/WifiID: %+v", adaptedDock)
	}
	if mode, _ := resolveEffectiveMode(t.TempDir(), dockScheme, undockedSnap, AppSettings{AutoFallback: true}); mode != "wifi" {
		t.Fatalf("dock unplug should enter wifi fallback mode, got %q", mode)
	}

	// B. Wi-Fi-only scheme + Ethernet plugged in -> promotes to dual-NIC (Ethernet + Wi-Fi).
	dualSnap := network.Snapshot{
		Adapters: []network.Adapter{
			{ID: "eth-1", Name: "Ethernet", Kind: "Ethernet", Up: true, Metric: 25, Addresses: []string{"10.0.0.10/24"}},
			{ID: "wifi-1", Name: "WLAN", Kind: "Wi-Fi", Up: true, Metric: 35, Addresses: []string{"192.168.1.20/24"}},
		},
		Routes: []network.Route{
			{InterfaceID: "eth-1", Prefix: "0.0.0.0/0", NextHop: "10.0.0.1", Metric: 0},
			{InterfaceID: "wifi-1", Prefix: "0.0.0.0/0", NextHop: "192.168.1.1", Metric: 0},
		},
	}
	wifiOnlyScheme := DesktopScheme{
		Mode: "split", Enabled: true, AutoAdaptNICs: true,
		WiredID: "wifi-1", WiredName: "WLAN",
	}
	promoted := resolveSchemeAdapters(wifiOnlyScheme, dualSnap)
	if promoted.WiredID != "eth-1" || promoted.WifiID != "wifi-1" {
		t.Fatalf("Wi-Fi-only scheme failed to promote when Ethernet plugged in: %+v", promoted)
	}

	// C. Disconnected eth-1 present + new active USB Wi-Fi plugged in -> adopts Wi-Fi and stays usable.
	usbWifiSnap := network.Snapshot{
		Adapters: []network.Adapter{
			{ID: "eth-1", Name: "Ethernet", Kind: "Ethernet", Up: false, Metric: 25},
			{ID: "wifi-1", Name: "USB WLAN", Kind: "Wi-Fi", Up: true, Metric: 35, Addresses: []string{"192.168.1.20/24"}},
		},
		Routes: []network.Route{
			{InterfaceID: "wifi-1", Prefix: "0.0.0.0/0", NextHop: "192.168.1.1", Metric: 0},
		},
	}
	disconnectedScheme := DesktopScheme{
		Mode: "split", Enabled: true, AutoAdaptNICs: true,
		WiredID: "eth-1", WiredName: "Ethernet",
	}
	recovered := resolveSchemeAdapters(disconnectedScheme, usbWifiSnap)
	if recovered.WifiID != "wifi-1" || !hasUsableLine(usbWifiSnap, disconnectedScheme) {
		t.Fatalf("failed to adopt newly connected USB Wi-Fi while Ethernet disconnected: %+v", recovered)
	}

	// D. Disconnected eth-1 present + new active USB Ethernet eth-2 plugged in -> adopts eth-2.
	usbEthSnap := network.Snapshot{
		Adapters: []network.Adapter{
			{ID: "eth-1", Name: "Onboard LAN", Kind: "Ethernet", Up: false, Metric: 25},
			{ID: "eth-2", Name: "USB LAN", Kind: "Ethernet", Up: true, Metric: 20, Addresses: []string{"10.0.0.55/24"}},
		},
		Routes: []network.Route{
			{InterfaceID: "eth-2", Prefix: "0.0.0.0/0", NextHop: "10.0.0.1", Metric: 0},
		},
	}
	recoveredEth := resolveSchemeAdapters(disconnectedScheme, usbEthSnap)
	if recoveredEth.WiredID != "eth-2" || !hasUsableLine(usbEthSnap, disconnectedScheme) {
		t.Fatalf("failed to adopt newly connected USB Ethernet while onboard LAN disconnected: %+v", recoveredEth)
	}
}

func TestProbeLocalProxyControllerFastDistinguishesClashAPI(t *testing.T) {
	// Non-Clash service returning 200 HTML/plain text must NOT be misclassified.
	unrelated := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html>unrelated app</html>"))
	}))
	defer unrelated.Close()

	root1 := t.TempDir()
	if _, err := (AppSettingsStore{Root: root1}).Update(func(s *AppSettings) error {
		s.ControllerURL = unrelated.URL
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if probeLocalProxyControllerFast(root1) {
		t.Fatal("unrelated HTTP service on controller port was falsely identified as proxy core")
	}

	// Authentic Clash/Mihomo /version response (200 JSON).
	clashOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"meta":true,"version":"v1.18.0"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer clashOK.Close()

	root2 := t.TempDir()
	if _, err := (AppSettingsStore{Root: root2}).Update(func(s *AppSettings) error {
		s.ControllerURL = clashOK.URL
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !probeLocalProxyControllerFast(root2) {
		t.Fatal("valid Clash/Mihomo /version controller was not recognized")
	}

	// Secret-protected controller returning 401 on /version must still be recognized.
	clashAuth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer clashAuth.Close()

	root3 := t.TempDir()
	if _, err := (AppSettingsStore{Root: root3}).Update(func(s *AppSettings) error {
		s.ControllerURL = clashAuth.URL
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !probeLocalProxyControllerFast(root3) {
		t.Fatal("secret-protected Clash controller returning 401 was not recognized")
	}
}

func TestAutoAdaptNICsAdoptsUSBWifiWhenOnboardWifiDisconnected(t *testing.T) {
	snap := network.Snapshot{
		Adapters: []network.Adapter{
			{ID: "eth-1", Name: "Ethernet", Kind: "Ethernet", Up: false, Metric: 25},
			{ID: "wifi-1", Name: "Onboard WLAN", Kind: "Wi-Fi", Up: false, Metric: 35},
			{ID: "wifi-2", Name: "USB WLAN", Kind: "Wi-Fi", Up: true, Metric: 30, Addresses: []string{"192.168.1.30/24"}},
		},
		Routes: []network.Route{
			{InterfaceID: "wifi-2", Prefix: "0.0.0.0/0", NextHop: "192.168.1.1", Metric: 0},
		},
	}
	scheme := DesktopScheme{
		Mode: "split", Enabled: true, AutoAdaptNICs: true,
		WiredID: "eth-1", WiredName: "Ethernet",
		WifiID: "wifi-1", WifiName: "Onboard WLAN",
	}
	adapted := resolveSchemeAdapters(scheme, snap)
	if adapted.WifiID != "wifi-2" || !hasUsableLine(snap, scheme) {
		t.Fatalf("failed to adopt active USB Wi-Fi when onboard Wi-Fi is down: %+v", adapted)
	}
}

type blockingStartup struct {
	entered chan struct{}
	release chan struct{}
	enabled bool
}

func (s *blockingStartup) Enabled() (bool, error) { return s.enabled, nil }
func (s *blockingStartup) SetEnabled(v bool) error {
	close(s.entered)
	<-s.release
	s.enabled = v
	return nil
}

func TestStartupToggleDoesNotDeadlockWithNetworkRunner(t *testing.T) {
	root := t.TempDir()
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: root}})
	scheme := DesktopScheme{
		ID: "default", Name: "智能分流", Mode: "split", Enabled: true,
		WiredID: "wired", WiredName: "Ethernet",
	}
	if err := a.schemeStore.Save(scheme); err != nil {
		t.Fatal(err)
	}
	a.scheme = &scheme
	st := &blockingStartup{entered: make(chan struct{}), release: make(chan struct{})}
	a.startup = st

	// 1. Start setStartup in a goroutine (acquires startupMu, pauses in SetEnabled).
	startupDone := make(chan struct{})
	go func() {
		a.setStartup(true)
		close(startupDone)
	}()
	<-st.entered

	// 2. While startupMu is held, enqueue a networkRunner task that acquires startupMu
	// (mirrors syncConfigurationLocked running inside startRouteWatch).
	runnerDone := make(chan struct{})
	go func() {
		_ = a.networkRunner.Do("concurrent-sync", func() error {
			a.startupMu.Lock()
			a.startupMu.Unlock()
			return nil
		})
		close(runnerDone)
	}()
	time.Sleep(20 * time.Millisecond)

	// 3. Release SetEnabled: applyStartupLocked MUST release startupMu before
	// calling networkRunner.Do, so both goroutines finish promptly without deadlock.
	close(st.release)

	deadline := time.After(3 * time.Second)
	for i := 0; i < 2; i++ {
		select {
		case <-startupDone:
			startupDone = nil
		case <-runnerDone:
			runnerDone = nil
		case <-deadline:
			t.Fatal("AB-BA deadlock detected between startupMu and networkRunner")
		}
	}
}
