package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	"net-router/internal/network"
)

func TestSchemeStoreSingleNICSplitRoundTripAndHistory(t *testing.T) {
	for _, tc := range []struct {
		name   string
		scheme DesktopScheme
	}{
		{
			name: "wired-only split",
			scheme: DesktopScheme{
				Enabled: true, Mode: "split", WiredID: "wired", WiredName: "Ethernet",
			},
		},
		{
			name: "wifi-only split",
			scheme: DesktopScheme{
				Enabled: true, Mode: "split", WifiID: "wifi", WifiName: "WLAN",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			store := SchemeStore{Root: root}
			if err := store.Save(tc.scheme); err != nil {
				t.Fatalf("Save failed: %v", err)
			}
			loaded, err := store.Load()
			if err != nil {
				t.Fatalf("Load failed: %v", err)
			}
			if loaded == nil || loaded.Mode != "split" || loaded.WiredID != tc.scheme.WiredID || loaded.WifiID != tc.scheme.WifiID {
				t.Fatalf("unexpected loaded scheme: %+v", loaded)
			}
			history, err := NewConfigurationHistory(root, newSerialRunner(), 10)
			if err != nil {
				t.Fatalf("NewConfigurationHistory failed: %v", err)
			}
			if _, err := history.SaveBeforeApplyLocked(); err != nil {
				t.Fatalf("SaveBeforeApplyLocked failed on single-NIC split scheme: %v", err)
			}
		})
	}

	// Empty both adapters must still be rejected.
	emptyRoot := t.TempDir()
	if err := (SchemeStore{Root: emptyRoot}).Save(DesktopScheme{Mode: "split"}); err != nil {
		t.Fatal(err)
	}
	if _, err := (SchemeStore{Root: emptyRoot}).Load(); err == nil {
		t.Fatal("expected empty scheme to fail validation")
	}
}

func TestProxyCoreDisabledCleansStaleProxyRoutesAndShowsApplyPlanDiff(t *testing.T) {
	root := t.TempDir()
	if err := (AppSettingsStore{Root: root}).Save(AppSettings{
		Version:           appSettingsVersion,
		ProxyCoreDisabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := saveProxyRouteState(filepath.Join(root, proxyRoutesFileName), []ManagedNetworkRoute{
		{
			InterfaceID:   "wired",
			InterfaceName: "Ethernet",
			Prefix:        "198.51.100.10/32",
			NextHop:       "192.168.10.1",
			Scope:         "proxy",
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := (RouteRuleStore{Root: root}).Save([]RouteRule{
		{
			ID:         "rule-ip",
			Kind:       "ip",
			Match:      "10.80.0.0/16",
			TargetID:   "wired",
			TargetName: "Ethernet",
			Enabled:    true,
		},
	}); err != nil {
		t.Fatal(err)
	}
	snap := network.Snapshot{
		Elevated: true,
		Adapters: []network.Adapter{
			{ID: "wired", Name: "Ethernet", Kind: "Ethernet", Up: true, Metric: 10, DNS: []string{"192.168.10.1"}},
		},
		Routes: []network.Route{
			{InterfaceID: "wired", Prefix: "0.0.0.0/0", NextHop: "192.168.10.1", Metric: 10},
		},
	}
	scheme := DesktopScheme{Enabled: true, Mode: "split", WiredID: "wired", WiredName: "Ethernet"}
	plan, err := BuildApplyPlan(root, scheme, snap, "split")
	if err != nil {
		t.Fatalf("BuildApplyPlan failed: %v", err)
	}
	sawDeleteProxy := false
	sawAddRule := false
	for _, action := range plan.Routes {
		if action.Action == "delete" && action.Scope == "proxy" && action.Prefix == "198.51.100.10/32" {
			sawDeleteProxy = true
		}
		if action.Action == "add" && action.Prefix == "10.80.0.0/16" {
			sawAddRule = true
		}
	}
	if !sawDeleteProxy {
		t.Fatalf("expected stale proxy route deletion in plan, got %+v", plan.Routes)
	}
	if !sawAddRule {
		t.Fatalf("expected access rule addition in plan, got %+v", plan.Routes)
	}
}

func TestSaveSchemeSyncMetadataPreservesSavedAdaptersAndDefaultEgress(t *testing.T) {
	root := t.TempDir()
	store := SchemeStore{Root: root}
	initial := DesktopScheme{
		Enabled:   true,
		Mode:      "split",
		WiredID:   "saved-wired",
		WiredName: "Ethernet",
		WifiID:    "saved-wifi",
		WifiName:  "WLAN",
		DefaultEgress: []EgressPreference{
			{ID: "saved-wired", Name: "Ethernet"},
			{ID: "saved-wifi", Name: "WLAN"},
		},
	}
	if err := store.Save(initial); err != nil {
		t.Fatal(err)
	}
	transient := DesktopScheme{
		Enabled:   true,
		Mode:      "wired",
		WiredID:   "temp-adopted-nic",
		WiredName: "USB-NIC",
	}
	if err := saveSchemeSyncMetadata(store, transient, "wired", "2026-12-11T15:00:00Z"); err != nil {
		t.Fatalf("saveSchemeSyncMetadata failed: %v", err)
	}
	got, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.WiredID != "saved-wired" || got.WifiID != "saved-wifi" {
		t.Fatalf("transient adapter clobbered saved IDs: %+v", got)
	}
	if len(got.DefaultEgress) != 2 || got.DefaultEgress[0].ID != "saved-wired" {
		t.Fatalf("DefaultEgress was dropped: %+v", got.DefaultEgress)
	}
	if got.Mode != "wired" || got.LastProfileSync != "2026-12-11T15:00:00Z" {
		t.Fatalf("mode/sync metadata not updated: %+v", got)
	}
}

func TestSingleNICManualDNSPreserved(t *testing.T) {
	snap := network.Snapshot{
		Adapters: []network.Adapter{
			{ID: "wired", Name: "Ethernet", Kind: "Ethernet", Up: true, Metric: 10},
		},
		Routes: []network.Route{
			{InterfaceID: "wired", Prefix: "0.0.0.0/0", NextHop: "192.168.10.1", Metric: 10},
		},
	}
	scheme := DesktopScheme{Mode: "split", WiredID: "wired", WiredName: "Ethernet"}
	settings := AppSettings{
		DNS: &DNSSettings{
			Enabled:       true,
			DirectAuto:    false,
			DirectServers: "223.5.5.5",
			NodeAuto:      false,
			NodeServers:   "1.1.1.1",
		},
	}
	yamlOut, err := settingsProfileOverrides(settings, scheme, snap)
	if err != nil {
		t.Fatalf("settingsProfileOverrides failed on single-NIC manual DNS: %v", err)
	}
	if !strings.Contains(yamlOut, "223.5.5.5#DIRECT") || !strings.Contains(yamlOut, "1.1.1.1#DIRECT") {
		t.Fatalf("manual DNS servers were not preserved:\n%s", yamlOut)
	}
}

func TestSimulateRoutingPureRoutingMode(t *testing.T) {
	root := t.TempDir()
	if err := (AppSettingsStore{Root: root}).Save(AppSettings{
		Version:           appSettingsVersion,
		ProxyCoreDisabled: true,
		DefaultProxyGroup: "PROXY",
	}); err != nil {
		t.Fatal(err)
	}
	// Even with a leftover runtime YAML on disk, pure-routing mode must never
	// claim traffic enters a proxy group.
	_ = os.WriteFile(filepath.Join(root, flClashRuntimeName("split")), []byte("rules:\n  - MATCH,PROXY\n"), 0600)

	snap := network.Snapshot{
		Adapters: []network.Adapter{
			{ID: "wired", Name: "Ethernet", Kind: "Ethernet", Up: true, Metric: 10},
		},
		Routes: []network.Route{
			{InterfaceID: "wired", Prefix: "0.0.0.0/0", NextHop: "192.168.10.1", Metric: 10},
		},
	}
	scheme := DesktopScheme{Mode: "split", WiredID: "wired", WiredName: "Ethernet"}

	dom := SimulateRouting(root, scheme, snap, "example.com", "domain")
	if dom.Line != "直连" || dom.ProxyGroup != "" {
		t.Fatalf("pure routing domain simulation leaked proxy: %+v", dom)
	}
	proc := SimulateRouting(root, scheme, snap, "chrome.exe", "process")
	if proc.Line != "直连" || proc.ProxyGroup != "" {
		t.Fatalf("pure routing process simulation leaked proxy: %+v", proc)
	}
}

func TestResolveSchemeAdaptersPartialStaleAdoption(t *testing.T) {
	snap := network.Snapshot{
		Adapters: []network.Adapter{
			{ID: "eth-new", Name: "Ethernet 2", Kind: "Ethernet", Up: true, Metric: 10},
			{ID: "wifi", Name: "WLAN", Kind: "Wi-Fi", Up: false, Metric: 35},
		},
		Routes: []network.Route{
			{InterfaceID: "eth-new", Prefix: "0.0.0.0/0", NextHop: "192.168.1.1", Metric: 10},
		},
	}
	scheme := DesktopScheme{Mode: "split", WiredID: "stale-eth", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN"}
	resolved := resolveSchemeAdapters(scheme, snap)
	if resolved.WiredID != "eth-new" || resolved.WiredName != "Ethernet 2" {
		t.Fatalf("failed to adopt active NIC when primary GUID was stale and secondary was down: %+v", resolved)
	}
}

func TestWifiReconnectDueSkipsExplicitSingleNIC(t *testing.T) {
	snap := fixture()
	snap.Adapters[1].Up = false
	scheme := DesktopScheme{Mode: "split", WiredID: "wired", WiredName: "Ethernet", WifiID: "", WifiName: ""}
	settings := AppSettings{AutoConnectWifi: true, WifiAutoConnectSSID: "OfficeWiFi"}
	if wifiReconnectDue(scheme, snap, settings, time.Now(), time.Time{}) {
		t.Fatal("wifiReconnectDue must stay false when user explicitly chose single-NIC (empty WifiID)")
	}
}

func TestMakePriorityPlanAllowsTwoPhysicalEthernetAdapters(t *testing.T) {
	snap := network.Snapshot{
		Adapters: []network.Adapter{
			{ID: "eth1", Name: "LAN 1", Kind: "Ethernet", Up: true, Metric: 50, Addresses: []string{"192.168.10.2/24"}},
			{ID: "eth2", Name: "LAN 2", Kind: "Ethernet", Up: true, Metric: 20, Addresses: []string{"10.20.0.2/24"}},
			{ID: "tun1", Name: "TUN", Kind: "Tunnel", IfType: 53, Up: true, Metric: 1},
		},
		Routes: []network.Route{
			{InterfaceID: "eth1", Prefix: "0.0.0.0/0", NextHop: "192.168.10.1", Metric: 10},
			{InterfaceID: "eth2", Prefix: "0.0.0.0/0", NextHop: "10.20.0.1", Metric: 20},
		},
	}
	plan, err := network.MakePriorityPlan(snap, "eth1", "eth2")
	if err != nil {
		t.Fatalf("MakePriorityPlan should support two physical Ethernet adapters: %v", err)
	}
	if plan.Wired.ID != "eth1" || plan.Wifi.ID != "eth2" || plan.Desired < 1 {
		t.Fatalf("unexpected priority plan: %+v", plan)
	}
	if _, err := network.MakePriorityPlan(snap, "eth1", "tun1"); err == nil {
		t.Fatal("MakePriorityPlan must reject tunnel adapters")
	}
}

func TestTryFastRenewManagedDNSPublicationsRequiresExactDomain(t *testing.T) {
	root, s, rules, settings, routes, guards := publicationFixture(t)
	if err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "a.example.test", publicationAddresses("203.0.113.7"), settings, routes, guards); err != nil {
		t.Fatal(err)
	}
	renewed, err := tryFastRenewManagedDNSPublications(context.Background(), root, rules, []managedDNSAnswer{
		{domain: "b.example.test", addresses: publicationAddresses("203.0.113.7"), ttl: 120},
	}, routes, guards)
	if err != nil {
		t.Fatal(err)
	}
	if renewed {
		t.Fatal("fast renew must not match a different domain entry that happens to share the same IP")
	}
	renewedSame, err := tryFastRenewManagedDNSPublications(context.Background(), root, rules, []managedDNSAnswer{
		{domain: "a.example.test", addresses: publicationAddresses("203.0.113.7"), ttl: 120},
	}, routes, guards)
	if err != nil {
		t.Fatal(err)
	}
	if !renewedSame {
		t.Fatal("fast renew should succeed for the exact same domain and IP")
	}
}

func TestManagedDNSDomainRulesUnchangedDetectsDNSEdit(t *testing.T) {
	prev := []RouteRule{
		{ID: "r1", Kind: "domain", Match: "corp.example", DNS: "10.0.0.53", TargetID: "wired", Enabled: true},
	}
	same := []RouteRule{
		{ID: "r1", Kind: "domain", Match: "CORP.EXAMPLE.", DNS: "10.0.0.53", TargetID: "wired", Enabled: true},
	}
	edited := []RouteRule{
		{ID: "r1", Kind: "domain", Match: "corp.example", DNS: "10.0.0.54", TargetID: "wired", Enabled: true},
	}
	if !managedDNSDomainRulesUnchanged(prev, same) {
		t.Fatal("equivalent domain rules should be treated as unchanged")
	}
	if managedDNSDomainRulesUnchanged(prev, edited) {
		t.Fatal("editing rule.DNS must invalidate the warm fast path")
	}
}

func TestSettingsDraftPreservesBaselineProxyFieldsWhenDisabled(t *testing.T) {
	a := newApp(Engine{Store: Store{Root: t.TempDir()}})
	base, _ := normalizeAppSettings(AppSettings{})
	base.ControllerURL = "http://127.0.0.1:9090"
	base.TunMTU = 1452
	a.applyAppSettings(base)

	// User edits hidden proxy fields to invalid values, then disables proxy core linkage.
	a.controllerURL = "not-a-valid-url"
	a.tunMTU = "999999"
	a.subscriptionInterval = "bad"
	a.proxyCoreDisabled = true

	if issues := a.settingsValidation(); len(issues) != 0 {
		t.Fatalf("expected no validation issues when proxy core is disabled, got %+v", issues)
	}
	draft := a.settingsDraft()
	if _, err := normalizeAppSettings(draft); err != nil {
		t.Fatalf("normalizeAppSettings rejected draft with proxy core disabled: %v", err)
	}
}

func TestApplyFlClashRuntimeDirectOnlyAcceptsTunDisabled(t *testing.T) {
	raw := []byte(`interface-name: 以太网
find-process-mode: always
proxies:
  - {name: node1, type: direct}
rules:
  - MATCH,DIRECT
tun:
  enable: true
  route-exclude-address:
    - 0.0.0.0/0
    - 192.168.30.0/24
`)
	patchCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/configs":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPatch && r.URL.Path == "/configs":
			patchCalls++
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && r.URL.Path == "/connections":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/rules":
			_, _ = w.Write([]byte(`{"rules":[{"type":"Match","payload":"","proxy":"DIRECT"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/configs":
			_, _ = w.Write([]byte(`{"interface-name":"以太网","find-process-mode":"always","tun":{"enable":false,"route-exclude-address":["0.0.0.0/0","192.168.30.0/24"]}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/proxies":
			_, _ = w.Write([]byte(`{"proxies":{"node1":{}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	start := time.Now()
	err := applyFlClashRuntimeWith(server.Client(), flClashController{baseURL: server.URL}, raw)
	if err != nil {
		t.Fatalf("direct-only profile should accept tun.enable=false without failing: %v", err)
	}
	if patchCalls != 0 {
		t.Fatalf("direct-only profile should not issue redundant TUN PATCH calls, got %d", patchCalls)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("direct-only apply took too long: %v", elapsed)
	}
}

func TestApplyFlClashRuntimeSplitReportsExactTunDisabledReason(t *testing.T) {
	prevTimeout, prevPoll := flClashRuntimeVerifyTimeout, flClashRuntimeVerifyPoll
	flClashRuntimeVerifyTimeout = 40 * time.Millisecond
	flClashRuntimeVerifyPoll = 10 * time.Millisecond
	t.Cleanup(func() {
		flClashRuntimeVerifyTimeout = prevTimeout
		flClashRuntimeVerifyPoll = prevPoll
	})
	raw := []byte(`interface-name: 以太网
find-process-mode: always
proxies:
  - {name: node1, type: direct}
rules:
  - MATCH,DIRECT
tun:
  enable: true
  route-exclude-address:
    - 192.168.30.0/24
`)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/configs":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPatch && r.URL.Path == "/configs":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/rules":
			_, _ = w.Write([]byte(`{"rules":[{"type":"Match","payload":"","proxy":"DIRECT"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/configs":
			_, _ = w.Write([]byte(`{"interface-name":"以太网","find-process-mode":"always","tun":{"enable":false,"route-exclude-address":["192.168.30.0/24"]}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/proxies":
			_, _ = w.Write([]byte(`{"proxies":{"node1":{}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	err := applyFlClashRuntimeWith(server.Client(), flClashController{baseURL: server.URL}, raw)
	if err == nil {
		t.Fatal("expected split mode with tun.enable=false to report mismatch")
	}
	if strings.Contains(err.Error(), "FlClash") {
		t.Fatalf("error message leaked hardcoded vendor name: %v", err)
	}
	if !strings.Contains(err.Error(), "TUN 未实际生效") || !strings.Contains(err.Error(), "关闭代理内核联动") {
		t.Fatalf("unexpected error message: %v", err)
	}
}

func TestAutoDetectAdaptsBetweenSystemRoutingAndProxyTunnel(t *testing.T) {
	// 1. Auto-skipped proxy sync must never fail configurationApplyError.
	if err := configurationApplyError(ConfigurationSyncResult{ProxyCoreAutoSkipped: true}, nil, true); err != nil {
		t.Fatalf("auto-skipped proxy sync must not return an apply error: %v", err)
	}

	// 2. UI summary automatically reflects system routing vs active proxy tunnel
	// without requiring the user to toggle ProxyCoreDisabled manually.
	a := newApp(Engine{Store: Store{Root: t.TempDir()}})
	a.wired = "以太网"
	a.scheme = &DesktopScheme{Enabled: true, Mode: "split", WiredID: "eth", WiredName: "以太网"}
	a.snapshot = network.Snapshot{
		Adapters: []network.Adapter{
			{ID: "eth", Name: "以太网", Kind: "Ethernet", Up: true},
		},
	}
	if got := a.usageSummary(); !strings.Contains(got, "系统路由") || strings.Contains(got, "等待代理隧道") {
		t.Fatalf("without TUN online, expected clean system-routing summary, got %q", got)
	}

	// Now a generic TUN adapter with fake-IP comes online -> auto-upgrades!
	a.snapshot.Adapters = append(a.snapshot.Adapters, network.Adapter{
		ID: "tun0", Name: "AnyTunnel", Kind: "Tunnel", Tunnel: true, Up: true, Addresses: []string{"198.18.0.1/16"},
	})
	a.proxyTunnelCacheKey = ""
	if got := a.usageSummary(); !strings.Contains(got, "代理隧道联动") {
		t.Fatalf("with TUN online, expected automatic proxy tunnel linkage summary, got %q", got)
	}
}

func TestModeSwitchDoesNotShiftTopLayout(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.snapshot = fixture()
	a.wired = "Ethernet"
	a.scheme = &DesktopScheme{Enabled: true, Mode: "split", WiredID: "wired", WiredName: "Ethernet"}
	a.page = pageTopology

	tester := ui.NewTester(a.view, 1180, 820)
	idleBox, ok := tester.Find("智能分流")
	if !ok {
		t.Fatal("missing topology mode switch before apply")
	}
	idleY := idleBox.Y

	// Simulate an in-flight mode switch: top layout must remain rock-steady
	// (no transient banner shifting cards down and snapping back up).
	scope := a.BeginApplyStatus(operationScheme, "应用智能分流")
	a.busy = true
	tester.Frame()
	busyBox, ok := tester.Find("智能分流")
	if !ok {
		t.Fatal("missing topology mode switch during apply")
	}
	if busyBox.Y != idleY {
		t.Fatalf("top layout shifted during mode switch: idleY=%.1f busyY=%.1f", idleY, busyBox.Y)
	}
	scope.Done(nil)
	a.busy = false
}

func TestGatewayHealthResetDiscardsInFlightProbe(t *testing.T) {
	var h lineGatewayHealth
	snap := fixture()
	scheme := DesktopScheme{Enabled: true, Mode: "split", WiredID: "wired", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN"}
	now := time.Now()
	changed := h.observeWithProbes(now, snap, scheme,
		func(_ int, _ netip.Addr) gatewayProbeResult {
			// Simulate manual Apply calling reset() while probe is in-flight.
			h.reset()
			return gatewayProbeUnreachable
		},
		func(_ gatewayTarget) gatewayProbeResult { return gatewayProbeUnknown },
	)
	if changed {
		t.Fatal("stale probe after reset() should not report a state change")
	}
	wiredDown, wifiDown := h.unavailable(snap, scheme)
	if wiredDown || wifiDown {
		t.Fatalf("stale probe after reset() polluted gateway health: wiredDown=%t wifiDown=%t", wiredDown, wifiDown)
	}
}

func TestDNSLineSelectorSingleNICDoesNotMutateSettings(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.snapshot = network.Snapshot{
		Adapters: []network.Adapter{
			{ID: "wired", Name: "Ethernet", Kind: "Ethernet", Up: true, Addresses: []string{"10.0.0.10/24"}},
		},
	}
	a.wired = "Ethernet"
	a.wifi = ""
	a.dnsSettings.Enabled = true
	a.dnsSettings.DirectViaWifi = true
	a.dnsSettings.NodeViaWired = false
	a.page = pageSettings
	a.settingsTab = settingsTabNetwork

	tester := ui.NewTester(a.view, 1180, 820)
	tester.Frame()

	if !a.dnsSettings.DirectViaWifi {
		t.Fatal("rendering dnsPage in single-NIC mode must not mutate DirectViaWifi")
	}
	if a.dnsSettings.NodeViaWired {
		t.Fatal("rendering dnsPage in single-NIC mode must not mutate NodeViaWired")
	}
}

func TestSubscriptionEditingTracksByIDAcrossReorder(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.snapshot = fixture()
	a.wired, a.wifi = "Ethernet", "WLAN"
	a.subscriptions = normalizeSubscriptionSources([]SubscriptionSource{
		{Name: "订阅A", URL: "https://a.example/sub", Enabled: true, Priority: 1},
		{Name: "订阅B", URL: "https://b.example/sub", Enabled: true, Priority: 2},
	})
	subAID, subBID := a.subscriptions[0].ID, a.subscriptions[1].ID
	a.editSubscriptionSource(0)
	if a.subscriptionEditingID != subAID {
		t.Fatalf("expected editing ID %q, got %q", subAID, a.subscriptionEditingID)
	}
	a.moveSubscriptionSource(0, 1)
	if a.subscriptions[1].ID != subAID {
		t.Fatalf("expected sub-a moved to index 1, got %+v", a.subscriptions)
	}
	a.subscriptionFormURL = "https://a-updated.example/sub"
	a.addSubscriptionSource()
	if a.subscriptions[0].ID != subBID || a.subscriptions[0].URL != "https://b.example/sub" {
		t.Fatalf("reorder caused edit to overwrite wrong subscription: %+v", a.subscriptions)
	}
	if a.subscriptions[1].URL != "https://a-updated.example/sub" {
		t.Fatalf("expected sub-a updated at index 1, got %+v", a.subscriptions)
	}
	// Verify DiscardRuleDraft clears active edit cleanly.
	a.editSubscriptionSource(1)
	if err := a.DiscardRuleDraft(); err != nil {
		t.Fatal(err)
	}
	if a.subscriptionEditingID != "" || a.subscriptionFormOpen {
		t.Fatalf("DiscardRuleDraft did not cancel subscription edit: id=%q open=%t", a.subscriptionEditingID, a.subscriptionFormOpen)
	}
}

func TestFlClashRuntimeFakeIPCacheInvalidatesOnUpdate(t *testing.T) {
	root := t.TempDir()
	runtimeName := flClashRuntimeName("split")
	path := filepath.Join(root, runtimeName)
	if err := os.WriteFile(path, []byte("dns:\n  fake-ip-range: 198.18.0.1/16\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	first := flClashRuntimeFakeIPRangeValues(root, runtimeName, nil)
	if len(first) != 1 || first[0] != "198.18.0.1/16" {
		t.Fatalf("unexpected initial fake-ip range: %v", first)
	}
	// Update content + advance modTime to guarantee invalidation.
	if err := os.WriteFile(path, []byte("dns:\n  fake-ip-range: 198.19.0.1/16\n# changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(path, future, future)
	second := flClashRuntimeFakeIPRangeValues(root, runtimeName, nil)
	if len(second) != 1 || second[0] != "198.19.0.1/16" {
		t.Fatalf("fake-ip cache did not invalidate on file update: %v", second)
	}
}

func TestCommitMergedSubscriptionHandlesMissingSourceHash(t *testing.T) {
	root := t.TempDir()
	oldYAML := []byte("proxies:\n  - {name: Old, type: ss, server: 1.1.1.1, port: 443, cipher: aes-128-gcm, password: x}\nproxy-groups:\n  - {name: PROXY, type: select, proxies: [Old]}\nrules:\n  - MATCH,PROXY\n")
	newYAML := []byte("proxies:\n  - {name: New, type: ss, server: 2.2.2.2, port: 443, cipher: aes-128-gcm, password: x}\nproxy-groups:\n  - {name: PROXY, type: select, proxies: [New]}\nrules:\n  - MATCH,PROXY\n")
	// Pre-populate cache WITHOUT subscription-source.sha256.
	if err := os.WriteFile(filepath.Join(root, subscriptionCacheFileName), oldYAML, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := commitMergedSubscription(root, newYAML, "id-1", true); err != nil {
		t.Fatalf("commitMergedSubscription failed when source hash file was missing: %v", err)
	}
}

func TestTransformProfileDeduplicatesDirectDomainRules(t *testing.T) {
	raw := []byte("proxies:\n  - {name: Node1, type: ss, server: 203.0.113.5, port: 443, cipher: aes-128-gcm, password: x}\nproxy-groups:\n  - {name: PROXY, type: select, proxies: [Node1]}\nrules:\n  - MATCH,PROXY\n")
	out, _, err := TransformProfile(raw, ProfileOptions{
		Mode:          "split",
		Wired:         "Ethernet",
		Wifi:          "WLAN",
		CompanyDNS:    "10.0.0.53",
		DirectDomains: []string{"example.org"},
		DomainRules: []DomainRule{
			{ID: "d1", Target: "example.org", Kind: "domain", Mode: "direct", Enabled: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if count := strings.Count(string(out), "DOMAIN-SUFFIX,example.org,DIRECT"); count != 1 {
		t.Fatalf("expected exactly 1 DOMAIN-SUFFIX,example.org,DIRECT rule, got %d", count)
	}
}

func TestBuildApplyPlanWiredModePreservesCustomAccessRules(t *testing.T) {
	root := t.TempDir()
	snap := fixture()
	ruleStore := RouteRuleStore{Root: root}
	if err := ruleStore.Save([]RouteRule{
		{ID: "custom-1", Match: "10.80.0.18/32", Kind: "cidr", TargetID: "wired", TargetName: "Ethernet", Enabled: true},
	}); err != nil {
		t.Fatal(err)
	}
	scheme := DesktopScheme{
		Enabled: true, Mode: "wired",
		WiredID: "wired", WiredName: "Ethernet",
		WifiID: "wifi", WifiName: "WLAN",
	}
	plan, err := BuildApplyPlan(root, scheme, snap, "wired")
	if err != nil {
		t.Fatal(err)
	}
	foundAdd := false
	for _, r := range plan.Routes {
		if r.Prefix == "10.80.0.18/32" {
			if r.Action == "delete" {
				t.Fatalf("wired mode preview falsely marked custom access rule as delete: %+v", r)
			}
			foundAdd = true
		}
	}
	if !foundAdd {
		t.Fatalf("wired mode preview dropped custom access rule from planned routes: %+v", plan.Routes)
	}
}

func TestSettingsDirtyIgnoresDiagnosticsOnlyFields(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.applyAppSettings(testSettingsBaseline())
	a.speedURL = "https://speed.example/test.bin"
	a.mtuHost = "mtu.example"
	if a.settingsDirty() {
		t.Fatal("editing Diagnostics-only speedURL/mtuHost should not mark Settings dirty")
	}
}
