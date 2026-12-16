package app

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"net-router/internal/network"
)

func TestProxyTunnelResolution(t *testing.T) {
	for _, tc := range []struct {
		name     string
		adapter  network.Adapter
		settings AppSettings
		want     ProxyTunnelState
	}{
		{"unbranded", network.Adapter{ID: "tun", Name: "private tunnel", Tunnel: true, Up: true, Addresses: []string{"198.18.0.1/30"}}, AppSettings{}, ProxyTunnelOnline},
		{"legacy named tunnel", network.Adapter{ID: "tun", Name: "FlClash", Tunnel: true, Up: true, Addresses: []string{"198.18.0.1/30"}}, AppSettings{}, ProxyTunnelOnline},
		{"brand ethernet", network.Adapter{ID: "eth", Name: "FlClash", IfType: 6, Up: true, Addresses: []string{"198.18.0.1/30"}}, AppSettings{}, ProxyTunnelUnknown},
		{"no overlap", network.Adapter{ID: "tun", Tunnel: true, Up: true, Addresses: []string{"172.16.0.1/24"}}, AppSettings{}, ProxyTunnelUnknown},
		{"configured offline", network.Adapter{ID: "tun", Name: "private", Tunnel: true}, AppSettings{ProxyTunnelInterface: "tun"}, ProxyTunnelOffline},
		{"custom prefix", network.Adapter{ID: "tun", IfType: 53, Up: true, Addresses: []string{"100.64.0.1/24"}}, AppSettings{FakeIPRanges: []string{"100.64.0.128/25"}}, ProxyTunnelOnline},
		{"configured missing", network.Adapter{ID: "tun", Tunnel: true, Up: true, Addresses: []string{"198.18.0.1/30"}}, AppSettings{ProxyTunnelInterface: "missing"}, ProxyTunnelOffline},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ResolveProxyTunnel("", network.Snapshot{Adapters: []network.Adapter{tc.adapter}}, tc.settings)
			if got.State != tc.want {
				t.Fatalf("got=%+v want=%s", got, tc.want)
			}
		})
	}
}

func TestProxyTunnelConfiguredDuplicateNamePrefersOnline(t *testing.T) {
	snapshot := network.Snapshot{Adapters: []network.Adapter{{ID: "first", Name: "tunnel"}, {ID: "second", Name: "tunnel", Up: true, LUID: 42}}}
	for _, value := range []string{"tunnel", "SECOND", "42"} {
		got := ResolveProxyTunnel("", snapshot, AppSettings{ProxyTunnelInterface: value})
		if !got.Online() || got.Adapter.ID != "second" {
			t.Fatalf("%s: %+v", value, got)
		}
	}
}

func TestFallbackConfiguredOfflineTunnelUsesWired(t *testing.T) {
	scheme := DesktopScheme{Mode: "split", WiredID: "wired", WifiID: "wifi", ProfileSource: "profile.yaml"}
	mode, reason := resolveEffectiveMode(t.TempDir(), scheme, fixture(), AppSettings{AutoFallback: true, ProxyTunnelInterface: "missing"})
	if mode != "wired" || reason != "代理隧道不可用" {
		t.Fatalf("mode=%s reason=%s", mode, reason)
	}
}

func TestFallbackUnknownTunnelKeepsSplit(t *testing.T) {
	scheme := DesktopScheme{Mode: "split", WiredID: "wired", WifiID: "wifi", ProfileSource: "profile.yaml"}
	mode, reason := resolveEffectiveMode(t.TempDir(), scheme, fixture(), AppSettings{AutoFallback: true})
	if mode != "split" || reason == "" {
		t.Fatalf("mode=%s reason=%s", mode, reason)
	}
}

func TestResolveEffectiveModeStaysSplitWhenWifiIsDown(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters[1].Up = false
	scheme := DesktopScheme{Mode: "split", WifiID: "wifi", WiredID: "wired"}
	mode, reason := resolveEffectiveMode(t.TempDir(), scheme, snapshot, AppSettings{AutoFallback: true})
	if mode != "split" || reason != "" {
		t.Fatalf("single-NIC wired split should stay split without fallback: mode=%s reason=%q", mode, reason)
	}
}

func TestResolveEffectiveModeCanBeDisabled(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters[1].Up = false
	scheme := DesktopScheme{Mode: "split", WifiID: "wifi", WiredID: "wired"}
	mode, reason := resolveEffectiveMode(t.TempDir(), scheme, snapshot, AppSettings{AutoFallback: false})
	if mode != "split" || reason != "" {
		t.Fatalf("mode=%s reason=%s", mode, reason)
	}
}

func TestResolveEffectiveModeStaysSplitWhenFallbackInputsRecover(t *testing.T) {
	scheme := DesktopScheme{Mode: "split", WifiID: "wifi", WiredID: "wired"}
	mode, reason := resolveEffectiveMode(t.TempDir(), scheme, fixture(), AppSettings{AutoFallback: true})
	if mode != "split" || reason != "" {
		t.Fatalf("mode=%s reason=%s", mode, reason)
	}
}

func TestResolveEffectiveModeUsesWifiWhenWiredIsDown(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters[0].Up = false
	scheme := DesktopScheme{Mode: "split", WifiID: "wifi", WiredID: "wired"}
	mode, reason := resolveEffectiveMode(t.TempDir(), scheme, snapshot, AppSettings{AutoFallback: true})
	if mode != "wifi" || reason == "" {
		t.Fatalf("mode=%s reason=%s", mode, reason)
	}
}

func TestResolveEffectiveModeUsesWifiWithoutAutoFallback(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters[0].Up = false
	scheme := DesktopScheme{Mode: "split", WifiID: "wifi", WiredID: "wired"}
	mode, reason := resolveEffectiveMode(t.TempDir(), scheme, snapshot, AppSettings{AutoFallback: false})
	if mode != "wifi" || reason == "" {
		t.Fatalf("mode=%s reason=%s", mode, reason)
	}
}

func TestResolveEffectiveModeUsesWifiWhenWiredAdapterIsMissing(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters = snapshot.Adapters[1:]
	scheme := DesktopScheme{Mode: "split", WifiID: "wifi", WiredID: "wired"}
	mode, reason := resolveEffectiveMode(t.TempDir(), scheme, snapshot, AppSettings{AutoFallback: true})
	if mode != "wifi" || reason == "" {
		t.Fatalf("mode=%s reason=%s", mode, reason)
	}
}

func TestResolveEffectiveModeReturnsToPersistedModeAfterWiredRecovers(t *testing.T) {
	scheme := DesktopScheme{Mode: "wired", WifiID: "wifi", WiredID: "wired"}
	snapshot := fixture()
	snapshot.Adapters[0].Up = false
	mode, _ := resolveEffectiveMode(t.TempDir(), scheme, snapshot, AppSettings{AutoFallback: true})
	if mode != "wifi" {
		t.Fatalf("temporary mode=%s", mode)
	}
	snapshot.Adapters[0].Up = true
	mode, reason := resolveEffectiveMode(t.TempDir(), scheme, snapshot, AppSettings{AutoFallback: true})
	if mode != "wired" || reason != "" {
		t.Fatalf("recovered mode=%s reason=%s", mode, reason)
	}
}

func TestSplitPriorityAllowsWiredFallbackWhileWifiDown(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters[1].Up = false
	if shouldValidateSplitPriority(snapshot, "wired", "wifi", true) {
		t.Fatal("offline Wi-Fi should not reject a wired fallback")
	}
	if !shouldValidateSplitPriority(snapshot, "wired", "wifi", false) {
		t.Fatal("disabled fallback still requires a full split plan")
	}
	snapshot.Adapters[1].Up = true
	if !shouldValidateSplitPriority(snapshot, "wired", "wifi", true) {
		t.Fatal("both lines available should validate the priority plan")
	}
}

func TestProxyRestartOnlyWhenSplitFallsBack(t *testing.T) {
	now := time.Now()
	scheme := DesktopScheme{Mode: "split", WiredID: "wired", WifiID: "wifi"}
	snapshot := fixture()
	settings := AppSettings{AutoStartFlClash: true}
	if !proxyRestartDue(scheme, snapshot, settings, "wired", now, time.Time{}) {
		t.Fatal("proxy outage must be retried")
	}
	if proxyRestartDue(scheme, snapshot, settings, "wired", now, now.Add(5*time.Minute)) {
		t.Fatal("restart retry was not throttled")
	}
	if proxyRestartDue(scheme, snapshot, settings, "split", now, time.Time{}) {
		t.Fatal("healthy split mode should not restart the proxy")
	}
	snapshot.Adapters[1].Up = false
	if !proxyRestartDue(scheme, snapshot, settings, "wired", now, time.Time{}) {
		t.Fatal("single-NIC wired proxy outage must still be retried")
	}
	snapshot.Adapters[0].Up = false
	if proxyRestartDue(scheme, snapshot, settings, "wired", now, time.Time{}) {
		t.Fatal("when no physical line is usable, proxy restart should wait")
	}
}

func TestWifiReconnectDoesNotDependOnFallback(t *testing.T) {
	now := time.Now()
	snapshot := fixture()
	snapshot.Adapters[1].Up = false
	scheme := DesktopScheme{Mode: "split", WiredID: "wired", WifiID: "wifi"}
	settings := AppSettings{AutoConnectWifi: true, WifiAutoConnectSSID: "test-network"}
	if !wifiReconnectDue(scheme, snapshot, settings, now, time.Time{}) {
		t.Fatal("disconnected Wi-Fi must be retried while wired is available")
	}
	if wifiReconnectDue(scheme, snapshot, settings, now, now.Add(time.Minute)) {
		t.Fatal("reconnection ignored the retry interval")
	}
	settings.AutoConnectWifi = false
	if wifiReconnectDue(scheme, snapshot, settings, now, time.Time{}) {
		t.Fatal("automatic wireless connection was disabled")
	}
	scheme.Mode = "wired"
	settings.AutoConnectWifi = true
	if wifiReconnectDue(scheme, snapshot, settings, now, time.Time{}) {
		t.Fatal("wired mode does not need the wireless line")
	}
}

func TestLaunchReconcilesEnabledScheme(t *testing.T) {
	for _, tc := range []struct {
		name       string
		forceApply bool
		settings   AppSettings
		scheme     *DesktopScheme
		want       bool
	}{
		{"manual launch with auto-apply enabled", false, AppSettings{AutoApplyOnStart: true}, &DesktopScheme{Enabled: true}, true},
		{"manual launch with auto-apply disabled", false, AppSettings{AutoApplyOnStart: false}, &DesktopScheme{Enabled: true}, false},
		{"force apply overrides disabled auto-apply", true, AppSettings{AutoApplyOnStart: false}, &DesktopScheme{Enabled: true}, true},
		{"disabled scheme stays idle", false, AppSettings{AutoApplyOnStart: true}, &DesktopScheme{}, false},
		{"no saved scheme stays idle", false, AppSettings{AutoApplyOnStart: true}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldReconcileOnLaunch(tc.forceApply, tc.settings, tc.scheme); got != tc.want {
				t.Fatalf("shouldReconcileOnLaunch=%t, want %t", got, tc.want)
			}
		})
	}
}

func TestStartupApplyModeUsesWifiTemporarily(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters[0].Up = false
	scheme := DesktopScheme{Mode: "split", WifiID: "wifi", WiredID: "wired", FailoverToWired: true}
	mode, err := startupApplyMode(t.TempDir(), scheme, snapshot)
	if err != nil || mode != "wifi" {
		t.Fatalf("mode=%s err=%v", mode, err)
	}
}

func TestStartupApplyModeKeepsPersistedModeWhenLinesAreUp(t *testing.T) {
	for _, tc := range []struct {
		persisted string
		want      string
	}{
		{persisted: "split", want: "split"},
		{persisted: "wired", want: "wired"},
	} {
		scheme := DesktopScheme{Mode: tc.persisted, WifiID: "wifi", WiredID: "wired", FailoverToWired: true}
		mode, err := startupApplyMode(t.TempDir(), scheme, fixture())
		if err != nil || mode != tc.want {
			t.Fatalf("persisted=%s mode=%s err=%v", tc.persisted, mode, err)
		}
	}
}

func TestStartupApplyModeStaysSplitOnSingleWiredNIC(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters[1].Up = false
	scheme := DesktopScheme{Mode: "split", WifiID: "wifi", WiredID: "wired", FailoverToWired: true}
	root := t.TempDir()
	for _, autoFallback := range []bool{true, false} {
		if err := (AppSettingsStore{Root: root}).Save(AppSettings{AutoFallback: autoFallback}); err != nil {
			t.Fatal(err)
		}
		mode, err := startupApplyMode(root, scheme, snapshot)
		if err != nil || mode != "split" {
			t.Fatalf("autoFallback=%t: mode=%s err=%v, want split", autoFallback, mode, err)
		}
	}
	snapshot.Adapters[0].Up = false
	if _, err := startupApplyMode(root, scheme, snapshot); err == nil {
		t.Fatal("expected error when neither line is usable")
	}
}

func TestStartupNeedsWifiForOfflineWiredScheme(t *testing.T) {
	scheme := DesktopScheme{Mode: "wired", WiredID: "wired", WifiID: "wifi"}
	if startupNeedsWifi(scheme, fixture()) {
		t.Fatal("online wired scheme requested wireless startup")
	}
	snapshot := fixture()
	snapshot.Adapters[0].Up = false
	if !startupNeedsWifi(scheme, snapshot) {
		t.Fatal("offline wired scheme did not request the wireless startup")
	}
}

func TestResolveEffectiveModeTreatsWiredWithoutGatewayAsUnavailable(t *testing.T) {
	snapshot := fixture()
	routes := make([]network.Route, 0, len(snapshot.Routes))
	for _, route := range snapshot.Routes {
		if route.InterfaceID == "wired" && route.Prefix == "0.0.0.0/0" {
			continue
		}
		routes = append(routes, route)
	}
	snapshot.Routes = routes
	scheme := DesktopScheme{Mode: "split", WifiID: "wifi", WiredID: "wired"}
	mode, reason := resolveEffectiveMode(t.TempDir(), scheme, snapshot, AppSettings{AutoFallback: true})
	if mode != "wifi" || reason == "" {
		t.Fatalf("mode=%s reason=%s", mode, reason)
	}
}

func TestHasUsableLineRequiresDefaultGateway(t *testing.T) {
	scheme := DesktopScheme{WiredID: "wired", WifiID: "wifi"}
	if !hasUsableLine(fixture(), scheme) {
		t.Fatal("connected lines with gateways not recognized")
	}
	snapshot := fixture()
	snapshot.Adapters[0].Up = false
	snapshot.Adapters[1].Up = false
	if hasUsableLine(snapshot, scheme) {
		t.Fatal("offline lines still reported usable")
	}
}

func TestWifiFallbackMessageReflectsPersistedDirectPolicy(t *testing.T) {
	if got := wifiFallbackMessage("split"); got != "有线网卡不可用，当前使用仅无线临时模式" {
		t.Fatalf("split message=%s", got)
	}
	if got := wifiFallbackMessage("wired"); got != "有线网卡不可用，当前使用仅无线直连临时模式" {
		t.Fatalf("wired message=%s", got)
	}
	if !effectiveModeDirect("wired", "wifi") || effectiveModeDirect("split", "wifi") || !effectiveModeDirect("split", "wired") {
		t.Fatal("direct policy detection is wrong")
	}
}

func TestWifiTemporaryModeIsNotPersisted(t *testing.T) {
	store := SchemeStore{Root: t.TempDir()}
	effective := DesktopScheme{
		ID: "default", Name: "仅无线", Mode: "wifi",
		WiredID: "wired", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN",
	}
	if err := saveSchemeSyncMetadata(store, effective, "split", "2026-11-09T12:00:00+08:00"); err != nil {
		t.Fatal(err)
	}
	saved, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if saved == nil || saved.Mode != "split" {
		t.Fatalf("temporary wifi mode was persisted: %+v", saved)
	}
}

func TestModeDisplayNamesWifiTemporaryMode(t *testing.T) {
	if got := modeName("wifi"); got != "仅无线" {
		t.Fatalf("mode name=%s", got)
	}
	if got := fallbackStatusMessage("wifi", "ignored"); got == "" || got == "ignored" {
		t.Fatalf("fallback message=%s", got)
	}
}

func TestForwardingGuardSettingsSkipsMissingWifiInWifiMode(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters = snapshot.Adapters[:1]
	scheme := DesktopScheme{WiredID: "wired", WifiID: "wifi"}
	got, skip := forwardingGuardSettings(AppSettings{ProtectProxyEgress: true}, scheme, snapshot, "wifi")
	if !skip || !got.ProtectProxyEgress {
		t.Fatalf("missing wifi adapter should preserve guard state: skip=%t protect=%t", skip, got.ProtectProxyEgress)
	}
}

func TestForwardingGuardSettingsKeepsProtectionForPresentWifi(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters[0].Up = false
	scheme := DesktopScheme{WiredID: "wired", WifiID: "wifi"}
	got, skip := forwardingGuardSettings(AppSettings{ProtectProxyEgress: true}, scheme, snapshot, "wifi")
	if skip || !got.ProtectProxyEgress {
		t.Fatalf("wifi mode should keep egress guard enabled for WLAN: skip=%t protect=%t", skip, got.ProtectProxyEgress)
	}
}

func TestForwardingGuardSettingsLeavesOtherModesAlone(t *testing.T) {
	scheme := DesktopScheme{WiredID: "wired", WifiID: "wifi"}
	got, skip := forwardingGuardSettings(AppSettings{ProtectProxyEgress: true}, scheme, fixture(), "split")
	if skip || !got.ProtectProxyEgress {
		t.Fatalf("split mode changed guard settings: skip=%t protect=%t", skip, got.ProtectProxyEgress)
	}
}

func TestWiredAdapterForApplyUsesSavedIdentity(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters = snapshot.Adapters[1:]
	a := newApp(Engine{Net: &fakeNetwork{State: snapshot}, Store: Store{Root: t.TempDir()}})
	a.snapshot = snapshot
	a.wired = "wired"
	a.scheme = &DesktopScheme{WiredID: "wired", WiredName: "Ethernet"}
	wired, err := a.wiredAdapterForApply()
	if err != nil || wired.ID != "wired" || wired.Name != "Ethernet" {
		t.Fatalf("saved wired identity unavailable: %+v err=%v", wired, err)
	}
}

func TestWiredAdapterForApplyWithoutSavedSchemeFails(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.wired = "missing"
	if _, err := a.wiredAdapterForApply(); err == nil {
		t.Fatal("missing wired adapter without a saved scheme was accepted")
	}
}

func TestApplyModeMetricsSkipsTemporaryWifi(t *testing.T) {
	fake := &fakeNetwork{State: fixture()}
	a := newApp(Engine{Net: fake, Store: Store{Root: t.TempDir()}})
	scheme := DesktopScheme{WiredID: "wired", WifiID: "wifi"}
	synced := false
	if err := a.applyModeMetrics(scheme, fake.State, "wifi", func() error {
		synced = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !synced || fake.Sets != 0 {
		t.Fatalf("temporary wifi touched metrics: synced=%t sets=%d", synced, fake.Sets)
	}
}

func TestApplyModeMetricsRestoresSplitPriority(t *testing.T) {
	fake := &fakeNetwork{State: fixture()}
	a := newApp(Engine{Net: fake, Store: Store{Root: t.TempDir()}})
	scheme := DesktopScheme{WiredID: "wired", WifiID: "wifi"}
	synced := false
	if err := a.applyModeMetrics(scheme, fake.State, "split", func() error {
		synced = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	wired := fake.State.Adapters[0]
	if !synced || wired.Automatic || wired.Metric != 5 {
		t.Fatalf("split priority not restored: synced=%t metric=%d automatic=%t", synced, wired.Metric, wired.Automatic)
	}
}

func TestApplyModeMetricsRestoresWiredPriority(t *testing.T) {
	fake := &fakeNetwork{State: fixture()}
	a := newApp(Engine{Net: fake, Store: Store{Root: t.TempDir()}})
	scheme := DesktopScheme{WiredID: "wired", WifiID: "wifi"}
	if err := a.applyModeMetrics(scheme, fake.State, "wired", func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	wired := fake.State.Adapters[0]
	if wired.Automatic || wired.Metric != 1 {
		t.Fatalf("wired priority not restored: metric=%d automatic=%t", wired.Metric, wired.Automatic)
	}
}

func TestApplyModeMetricsRollsBackWhenSyncFails(t *testing.T) {
	for _, mode := range []string{"split", "wired"} {
		fake := &fakeNetwork{State: fixture()}
		a := newApp(Engine{Net: fake, Store: Store{Root: t.TempDir()}})
		scheme := DesktopScheme{WiredID: "wired", WifiID: "wifi"}
		if err := a.applyModeMetrics(scheme, fake.State, mode, func() error {
			return errors.New("sync failed")
		}); err == nil {
			t.Fatalf("%s: sync failure was ignored", mode)
		}
		wired := fake.State.Adapters[0]
		if !wired.Automatic || wired.Metric != 25 {
			t.Fatalf("%s: metric not rolled back: metric=%d automatic=%t", mode, wired.Metric, wired.Automatic)
		}
	}
}

func TestApplyModeMetricsRequiresWiredAdapter(t *testing.T) {
	fake := &fakeNetwork{State: fixture()}
	a := newApp(Engine{Net: fake, Store: Store{Root: t.TempDir()}})
	scheme := DesktopScheme{WiredID: "missing", WifiID: "wifi"}
	if err := a.applyModeMetrics(scheme, fake.State, "split", func() error { return nil }); err == nil {
		t.Fatal("missing wired adapter was accepted")
	}
	if fake.Sets != 0 {
		t.Fatalf("missing wired adapter still changed metrics: %d", fake.Sets)
	}
}

func TestSingleNICWiredSplitProfilePlanAndDNS(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source.yaml")
	raw := []byte("proxies:\n  - name: node\n    type: ss\n    server: 203.0.113.8\n    port: 8388\n    cipher: aes-128-gcm\n    password: secret\n")
	if err := os.WriteFile(source, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	snapshot := network.Snapshot{
		Elevated: true,
		Adapters: []network.Adapter{
			{ID: "wired-new", Name: "以太网", Kind: "Ethernet", Up: true, Metric: 25, DNS: []string{"192.168.30.1"}, Addresses: []string{"192.168.30.133/24"}},
		},
		Routes: []network.Route{
			{InterfaceID: "wired-new", InterfaceName: "以太网", Prefix: "0.0.0.0/0", NextHop: "192.168.30.1", Metric: 0},
		},
	}
	// Saved scheme has stale WiredID GUID and no Wi-Fi adapter on this machine.
	scheme := DesktopScheme{
		ID: "default", Name: "智能分流", Mode: "split", Enabled: true,
		WiredID: "{stale-old-guid}", WiredName: "以太网",
		WifiID: "{missing-wifi-guid}", WifiName: "WLAN",
		CompanyDNS:    "192.168.30.1",
		Subscriptions: []SubscriptionSource{{Name: "本地", ProfileSource: source, Enabled: true}},
	}
	if !hasUsableLine(snapshot, scheme) {
		t.Fatal("stale WiredID GUID matching live WiredName must be recognized as usable")
	}
	resolved := resolveSchemeAdapters(scheme, snapshot)
	if resolved.WiredID != "wired-new" {
		t.Fatalf("resolved WiredID = %q, want wired-new", resolved.WiredID)
	}
	mode, reason := resolveEffectiveMode(root, scheme, snapshot, AppSettings{AutoFallback: true})
	if mode != "split" {
		t.Fatalf("single-NIC split resolved to mode=%q reason=%q, want split", mode, reason)
	}
	noSub := scheme
	noSub.Subscriptions = nil
	if m2, r2 := resolveEffectiveMode(root, noSub, snapshot, AppSettings{AutoFallback: true}); m2 != "split" || r2 != "" {
		t.Fatalf("single-NIC split without fallback trigger resolved to mode=%q reason=%q", m2, r2)
	}
	if wifiReconnectDue(scheme, snapshot, AppSettings{AutoConnectWifi: true, WifiAutoConnectSSID: "office-5g"}, time.Now(), time.Time{}) {
		t.Fatal("desktop without any Wi-Fi hardware must not trigger Wi-Fi reconnect spam")
	}
	// Managed DNS overrides should transparently use the sole wired adapter.
	dnsCfg := defaultDNSSettings()
	dnsCfg.Enabled = true
	overrides, err := settingsProfileOverrides(AppSettings{DNS: &dnsCfg}, scheme, snapshot)
	if err != nil {
		t.Fatalf("single-NIC DNS overrides failed: %v", err)
	}
	if overrides == "" {
		t.Fatal("expected non-empty single-NIC DNS overrides")
	}
	if err := (AppSettingsStore{Root: root}).Save(AppSettings{ProxyCoreDisabled: false}); err != nil {
		t.Fatal(err)
	}
	plan, err := BuildApplyPlan(root, scheme, snapshot, "split")
	if err != nil {
		t.Fatal(err)
	}
	if !plan.CanApply {
		t.Fatalf("single-NIC split plan should be applicable: warnings=%v", plan.Warnings)
	}
	if !plan.Profile.Available || plan.Profile.Runtime != "flclash-split-runtime.yaml" {
		t.Fatalf("single-NIC split profile=%+v", plan.Profile)
	}
	if plan.MetricChanged {
		t.Fatalf("single-NIC split should not alter metrics: desired=%d", plan.DesiredMetric)
	}
	// Verify TransformProfile binds both root and proxy node to the sole NIC.
	out, summary, err := TransformProfile(raw, ProfileOptions{
		Mode: "split", Wired: "以太网", Wifi: "", CompanyDNS: "192.168.30.1",
	})
	if err != nil {
		t.Fatalf("single-NIC TransformProfile failed: %v", err)
	}
	if summary.Bound != 1 {
		t.Fatalf("expected 1 bound proxy node, got %d", summary.Bound)
	}
	text := string(out)
	if !strings.Contains(text, "interface-name: 以太网") || !strings.Contains(text, "enable: true") || strings.Contains(text, "0.0.0.0/0") {
		t.Fatalf("unexpected single-NIC profile:\n%s", text)
	}
}

func TestProxyCoreDisabledRunsPureRoutingWithoutFlClash(t *testing.T) {
	root := t.TempDir()
	snapshot := network.Snapshot{
		Elevated: true,
		Adapters: []network.Adapter{
			{ID: "wired-1", Name: "以太网", Kind: "Ethernet", Up: true, Metric: 25, DNS: []string{"192.168.30.1"}, Addresses: []string{"192.168.30.133/24"}},
		},
		Routes: []network.Route{
			{InterfaceID: "wired-1", InterfaceName: "以太网", Prefix: "0.0.0.0/0", NextHop: "192.168.30.1", Metric: 0},
		},
	}
	scheme := DesktopScheme{
		ID: "default", Name: "智能分流", Mode: "split", Enabled: true,
		WiredID: "wired-1", WiredName: "以太网",
		Subscriptions: []SubscriptionSource{{Name: "主订阅", URL: "https://sub.example/config", Enabled: true}},
	}
	settings := AppSettings{
		Version:                   appSettingsVersion,
		ConfigurationHistoryLimit: 50,
		ProxyCoreDisabled:         true,
		AutoFallback:         true,
		AutoStartFlClash:     true,
		BlockIPv6Egress:      true,
		ProtectProxyEgress:   true,
		ProxyTunnelInterface: "missing-tunnel",
	}
	if err := (AppSettingsStore{Root: root}).Save(settings); err != nil {
		t.Fatal(err)
	}
	if proxyCoreActive(settings, scheme) {
		t.Fatal("proxy core must be inactive when ProxyCoreDisabled is true")
	}
	if mode, reason := resolveEffectiveMode(root, scheme, snapshot, settings); mode != "split" || reason != "" {
		t.Fatalf("pure routing mode fell back: mode=%q reason=%q", mode, reason)
	}
	if proxyRestartDue(scheme, snapshot, settings, "wired", time.Now(), time.Time{}) {
		t.Fatal("proxyRestartDue must stay false when proxy core is disabled")
	}
	if ipv6GuardRequired(settings, "split", "split", scheme) {
		t.Fatal("IPv6 guard must not block IPv6 when no local proxy TUN is active")
	}
	if adapters, err := forwardingGuardTargetAdapters(settings, scheme, snapshot, "split"); err != nil || len(adapters) != 0 {
		t.Fatalf("forwarding guard should be inactive when proxy core is disabled: %+v %v", adapters, err)
	}
	plan, err := BuildApplyPlan(root, scheme, snapshot, "split")
	if err != nil {
		t.Fatal(err)
	}
	if !plan.CanApply || plan.Profile.Warning != "" {
		t.Fatalf("pure routing plan failed or warned: canApply=%t warning=%q warnings=%v", plan.CanApply, plan.Profile.Warning, plan.Warnings)
	}
	report := RunNetworkDiagnostics(root, &scheme, settings, snapshot)
	sawPureProxy := false
	for _, item := range report.Items {
		if item.Name == "备用无线" {
			t.Fatalf("single-NIC diagnostics reported missing secondary Wi-Fi: %+v", item)
		}
		if (item.Name == "代理内核" || item.Name == "透明网关") && item.Status == "ok" {
			sawPureProxy = true
		}
	}
	if !sawPureProxy {
		t.Fatalf("diagnostics missing pure-routing proxy status: %+v", report.Items)
	}
	// Disabled proxy core must not block saving settings over invalid proxy fields.
	a := newApp(Engine{Net: &fakeNetwork{State: snapshot}, Store: Store{Root: root}})
	a.applyAppSettings(settings)
	a.controllerURL = "ftp://invalid"
	a.subscriptionInterval = "bad"
	if issues := a.settingsValidation(); len(issues) != 0 {
		t.Fatalf("disabled proxy core still reported proxy validation issues: %+v", issues)
	}
}
