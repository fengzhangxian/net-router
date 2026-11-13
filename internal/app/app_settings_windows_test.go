package app

import (
	"os"
	"testing"
	"time"
)

func TestAppSettingsRoundTripAndLabels(t *testing.T) {
	store := AppSettingsStore{Root: t.TempDir()}
	input := AppSettings{
		WiredDisplayName:            "主线路",
		WifiDisplayName:             "备用线路",
		ControllerURL:               "http://127.0.0.1:9090/",
		DefaultProxyGroup:           "代理组",
		AutoFallback:                true,
		AutoUpdateSubscription:      true,
		ForceReloadUnchanged:        true,
		SubscriptionIntervalMinutes: 15,
		ProfileOverrides:            "dns:\n  ipv6: false",
	}
	if err := store.Save(input); err != nil {
		t.Fatal(err)
	}
	got, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.ControllerURL != "http://127.0.0.1:9090" || !got.AutoFallback || !got.ForceReloadUnchanged ||
		got.SubscriptionIntervalMinutes != 15 || got.WiredLabel("Ethernet") != "主线路" ||
		got.WifiLabel("WLAN") != "备用线路" {
		t.Fatalf("settings round trip failed: %+v", got)
	}
}

func TestAppSettingsDefaultsIPv6EgressGuard(t *testing.T) {
	store := AppSettingsStore{Root: t.TempDir()}
	got, err := store.Load()
	if err != nil || !got.BlockIPv6Egress {
		t.Fatalf("new settings did not enable the IPv6 guard: %+v err=%v", got, err)
	}
	if err = os.WriteFile(store.Path(), []byte(`{"Version":3,"SubscriptionIntervalMinutes":30}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = store.Load()
	if err != nil || !got.BlockIPv6Egress {
		t.Fatalf("legacy settings did not migrate the IPv6 guard: %+v err=%v", got, err)
	}
	got.BlockIPv6Egress = false
	if err = store.Save(got); err != nil {
		t.Fatal(err)
	}
	reloaded, err := store.Load()
	if err != nil || reloaded.BlockIPv6Egress {
		t.Fatalf("explicitly disabled IPv6 guard was not preserved: %+v err=%v", reloaded, err)
	}
}

func TestAppSettingsOverlayOpacityMigratesAndPersists(t *testing.T) {
	store := AppSettingsStore{Root: t.TempDir()}
	if err := os.WriteFile(store.Path(), []byte(`{"Version":4,"SubscriptionIntervalMinutes":30}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := store.Load()
	if err != nil || got.UIOverlayOpacity != defaultOverlayOpacity || got.UITheme != defaultSkinID {
		t.Fatalf("legacy settings did not get the default appearance: %+v err=%v", got, err)
	}
	got.UIOverlayOpacity = 0
	got.UITheme = "nebula"
	if err = store.Save(got); err != nil {
		t.Fatal(err)
	}
	reloaded, err := store.Load()
	if err != nil || reloaded.UIOverlayOpacity != 0 || reloaded.UITheme != "nebula" {
		t.Fatalf("appearance was not preserved: %+v err=%v", reloaded, err)
	}
}

func TestSubscriptionUpdateDue(t *testing.T) {
	settings := AppSettings{SubscriptionIntervalMinutes: 30}
	scheme := DesktopScheme{
		SubscriptionURL: "https://subscription.invalid/config",
		LastProfileSync: time.Now().Add(-31 * time.Minute).Format(time.RFC3339),
	}
	if !subscriptionUpdateDue(scheme, settings) {
		t.Fatal("expired subscription was not due")
	}
	scheme.LastProfileSync = time.Now().Add(-5 * time.Minute).Format(time.RFC3339)
	if subscriptionUpdateDue(scheme, settings) {
		t.Fatal("fresh subscription was due")
	}
}

func TestAppSettingsRejectUnsafeControllerURL(t *testing.T) {
	for _, value := range []string{"ftp://host:9090", "not-a-url", "https://host/?query=1"} {
		if _, err := validateControllerURL(value); err == nil {
			t.Fatalf("unsafe controller URL accepted: %s", value)
		}
	}
}

func TestAppSettingsPreservesUserChosenAdapterLabels(t *testing.T) {
	got, err := normalizeAppSettings(AppSettings{
		WiredDisplayName: "公司有线",
		WifiDisplayName:  "个人热点",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.WiredLabel("Ethernet") != "公司有线" || got.WifiLabel("WLAN") != "个人热点" {
		t.Fatalf("user chosen labels were modified: %+v", got)
	}
}

func TestAdapterLabelsUpdateAllVisibleStateImmediately(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.snapshot = fixture()
	a.wired = "Ethernet"
	a.wifi = "WLAN"
	a.wiredDisplayName = "公司线路"
	a.wifiDisplayName = "移动线路"
	a.appSettings = AppSettings{WiredDisplayName: "主线路", WifiDisplayName: "无线线路"}
	a.ruleTarget = "主线路"
	a.routeNIC = "主线路"
	a.topologyRows = []TopologyRow{
		{Egress: "主线路"},
		{Egress: "无线线路"},
	}

	a.onAdapterLabelsChanged()

	if got := a.displayWiredName(); got != "公司线路" {
		t.Fatalf("wired label = %q", got)
	}
	if got := a.displayWifiName(); got != "移动线路" {
		t.Fatalf("wifi label = %q", got)
	}
	if a.ruleTarget != "公司线路" || a.routeNIC != "公司线路" {
		t.Fatalf("selectors were not updated: rule=%q route=%q", a.ruleTarget, a.routeNIC)
	}
	if a.topologyRows[0].Egress != "公司线路" || a.topologyRows[1].Egress != "移动线路" {
		t.Fatalf("topology labels were not updated: %+v", a.topologyRows)
	}
	if adapter, err := a.named("移动线路"); err != nil || adapter.Name != "WLAN" {
		t.Fatalf("display-name lookup failed: adapter=%+v err=%v", adapter, err)
	}
}

func TestTargetGuardIsOptInByDefault(t *testing.T) {
	settings, err := normalizeAppSettings(AppSettings{})
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if settings.TargetGuardEnabled {
		t.Fatal("persistent WFP target guards must stay opt-in")
	}
}
