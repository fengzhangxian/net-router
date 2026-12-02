package app

import (
	"errors"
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

func TestResolveEffectiveModeFallsBackWhenWifiIsDown(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters[1].Up = false
	scheme := DesktopScheme{Mode: "split", WifiID: "wifi", WiredID: "wired"}
	mode, reason := resolveEffectiveMode(t.TempDir(), scheme, snapshot, AppSettings{AutoFallback: true})
	if mode != "wired" || reason == "" {
		t.Fatalf("mode=%s reason=%s", mode, reason)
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
	if proxyRestartDue(scheme, snapshot, settings, "wired", now, time.Time{}) {
		t.Fatal("a Wi-Fi outage is not a proxy process outage")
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
		name      string
		autoApply bool
		scheme    *DesktopScheme
		want      bool
	}{
		{"manual launch with enabled scheme", false, &DesktopScheme{Enabled: true}, true},
		{"login task with enabled scheme", true, &DesktopScheme{Enabled: true}, true},
		{"disabled scheme", false, &DesktopScheme{}, false},
		{"no saved scheme", false, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldReconcileOnLaunch(tc.autoApply, tc.scheme); got != tc.want {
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

func TestStartupApplyModeFallsBackToWiredWhenWifiIsDown(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters[1].Up = false
	scheme := DesktopScheme{Mode: "split", WifiID: "wifi", WiredID: "wired", FailoverToWired: true}
	root := t.TempDir()
	if err := (AppSettingsStore{Root: root}).Save(AppSettings{AutoFallback: true}); err != nil {
		t.Fatal(err)
	}
	mode, err := startupApplyMode(root, scheme, snapshot)
	if err != nil || mode != "wired" {
		t.Fatalf("mode=%s err=%v", mode, err)
	}
	// 用户在界面关闭自动回退后，登录任务不能仍然切到主线路。
	if err = (AppSettingsStore{Root: root}).Save(AppSettings{AutoFallback: false}); err != nil {
		t.Fatal(err)
	}
	if _, err = startupApplyMode(root, scheme, snapshot); err == nil {
		t.Fatal("自动回退已关闭时仍然切到了主线路")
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
