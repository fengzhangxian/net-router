package app

import (
	"net-router/internal/network"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestApplyPlanConflictsExemptOnlyManagedTunnel(t *testing.T) {
	snapshot := network.Snapshot{
		Adapters: []network.Adapter{
			{ID: "managed", Name: "private tunnel", Kind: "Virtual", Tunnel: true, Up: true, Addresses: []string{"198.18.0.1/30"}},
			{ID: "other", Name: "FlClash unrelated", Kind: "Virtual", IfType: 6, Up: true},
		},
		Routes: []network.Route{{InterfaceID: "managed", Prefix: "0.0.0.0/0"}, {InterfaceID: "other", Prefix: "0.0.0.0/0"}},
	}
	got := DetectNetworkConflictsWithSettings("", snapshot, DesktopScheme{}, AppSettings{})
	if len(got) != 1 || got[0].Adapter != "FlClash unrelated" {
		t.Fatalf("conflicts=%+v", got)
	}
	got = DetectNetworkConflictsWithSettings("", snapshot, DesktopScheme{}, AppSettings{ProxyTunnelInterface: "other"})
	if len(got) != 1 || got[0].Adapter != "private tunnel" {
		t.Fatalf("configured conflicts=%+v", got)
	}
}

func TestCachedProviderServersReadsExistingCacheWithoutFetching(t *testing.T) {
	root := t.TempDir()
	link := "http://127.0.0.1:1/provider.yaml"
	path := providerCachePath(root, link)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("proxies:\n  - name: cached\n    server: 203.0.113.8\n"), 0600); err != nil {
		t.Fatal(err)
	}
	raw := []byte("proxy-providers:\n  remote:\n    type: http\n    url: " + link + "\n")
	if got := cachedProviderServers(raw, root, ""); !reflect.DeepEqual(got, []string{"203.0.113.8"}) {
		t.Fatalf("cached provider servers = %v", got)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("preview changed cache: %v", err)
	}
}

// TestBuildApplyPlanWifiTemporaryModePreviewsWifiOnly proves that when the wired
// line is unavailable the preview switches to the Wi-Fi runtime, plans removal of
// the old managed routes and keeps the IPv6 egress protection enabled.
func TestBuildApplyPlanWifiTemporaryModePreviewsWifiOnly(t *testing.T) {
	root := t.TempDir()
	if err := (AppSettingsStore{Root: root}).Save(AppSettings{ProxyCoreDisabled: false, BlockIPv6Egress: true}); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(root, "source.yaml")
	raw := []byte("proxies:\n  - name: node\n    type: ss\n    server: 203.0.113.8\n    port: 8388\n    cipher: aes-128-gcm\n    password: secret\n")
	if err := os.WriteFile(source, raw, 0600); err != nil {
		t.Fatal(err)
	}
	previous := []ManagedNetworkRoute{{
		Scope: "proxy", Prefix: "203.0.113.8/32", NextHop: "192.168.30.1", InterfaceID: "wired",
	}}
	if err := saveProxyRouteState(filepath.Join(root, proxyRoutesFileName), previous); err != nil {
		t.Fatal(err)
	}
	snapshot := network.Snapshot{
		Elevated: true,
		Adapters: []network.Adapter{
			{ID: "wired", Name: "Ethernet", Kind: "Ethernet", Up: false, Metric: 25},
			{ID: "wifi", Name: "WLAN", Kind: "Wi-Fi", Up: true, Metric: 10, DNS: []string{"192.168.43.1"}, Addresses: []string{"192.168.43.2/24"}},
		},
		IPv6Routes: []network.Route{{InterfaceID: "wifi", Prefix: "::/0", NextHop: "fe80::1"}},
		Routes:     []network.Route{{InterfaceID: "wifi", Prefix: "0.0.0.0/0", NextHop: "192.168.43.1"}},
	}
	scheme := DesktopScheme{
		ID: "default", Name: "智能分流", Mode: "split", Enabled: true,
		WiredID: "wired", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN",
		CompanyDNS:    "192.168.43.1",
		Subscriptions: []SubscriptionSource{{Name: "本地", ProfileSource: source, Enabled: true}},
	}
	plan, err := BuildApplyPlan(root, scheme, snapshot, "wifi")
	if err != nil {
		t.Fatal(err)
	}
	if plan.ModeLabel != "仅无线" || plan.EffectiveMode != "wifi" {
		t.Fatalf("mode label = %q effective = %q", plan.ModeLabel, plan.EffectiveMode)
	}
	if !plan.CanApply {
		t.Fatalf("wifi-only plan should be applicable: %v", plan.Warnings)
	}
	if plan.MetricChanged || plan.DesiredMetric != 0 {
		t.Fatalf("wifi-only plan changed the wired metric: %d %t", plan.DesiredMetric, plan.MetricChanged)
	}
	if !plan.Profile.Available || plan.Profile.Runtime != "flclash-wifi-runtime.yaml" {
		t.Fatalf("profile = %+v warning = %q", plan.Profile, plan.Profile.Warning)
	}
	moved := false
	for _, route := range plan.Routes {
		if route.Action == "add" && route.Scope == "proxy" && route.Prefix == "203.0.113.8/32" && route.NextHop == "192.168.43.1" {
			moved = true
		}
	}
	if !moved {
		t.Fatalf("proxy route was not moved to the wireless gateway: %+v", plan.Routes)
	}
	ipv6Guarded := false
	for _, guard := range plan.Guards {
		if guard.Name == "IPv6 出口保护" && guard.Enabled && guard.Action == "关闭 IPv6 路由发现" {
			ipv6Guarded = true
		}
	}
	if !ipv6Guarded {
		t.Fatalf("IPv6 egress guard missing from wifi-only plan: %+v", plan.Guards)
	}
}

func TestBuildApplyPlanWifiDirectKeepsPersistedPolicy(t *testing.T) {
	root := t.TempDir()
	if err := (AppSettingsStore{Root: root}).Save(AppSettings{ProxyCoreDisabled: false, BlockIPv6Egress: true}); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(root, "source.yaml")
	raw := []byte("proxies:\n  - name: node\n    type: ss\n    server: 203.0.113.8\n    port: 8388\n    cipher: aes-128-gcm\n    password: secret\n")
	if err := os.WriteFile(source, raw, 0600); err != nil {
		t.Fatal(err)
	}
	previous := []ManagedNetworkRoute{{
		Scope: "proxy", Prefix: "203.0.113.8/32", NextHop: "192.168.30.1", InterfaceID: "wired",
	}}
	if err := saveProxyRouteState(filepath.Join(root, proxyRoutesFileName), previous); err != nil {
		t.Fatal(err)
	}
	snapshot := network.Snapshot{
		Elevated: true,
		Adapters: []network.Adapter{
			{ID: "wired", Name: "Ethernet", Kind: "Ethernet", Up: false, Metric: 25},
			{ID: "wifi", Name: "WLAN", Kind: "Wi-Fi", Up: true, Metric: 10, DNS: []string{"192.168.43.1"}},
		},
		Routes: []network.Route{{InterfaceID: "wifi", Prefix: "0.0.0.0/0", NextHop: "192.168.43.1"}},
	}
	scheme := DesktopScheme{
		ID: "default", Name: "主线路优先", Mode: "wired", Enabled: true,
		WiredID: "wired", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN",
		CompanyDNS:    "192.168.43.1",
		Subscriptions: []SubscriptionSource{{Name: "本地", ProfileSource: source, Enabled: true}},
	}
	plan, err := BuildApplyPlan(root, scheme, snapshot, "wifi")
	if err != nil {
		t.Fatal(err)
	}
	if plan.ModeLabel != "仅无线（直连）" {
		t.Fatalf("mode label = %q", plan.ModeLabel)
	}
	for _, route := range plan.Routes {
		if route.Action == "add" && route.Scope == "proxy" {
			t.Fatalf("direct wifi plan added proxy routes: %+v", route)
		}
	}
	for _, guard := range plan.Guards {
		if guard.Name == "IPv6 出口保护" && guard.Enabled {
			t.Fatalf("direct wifi plan must not block IPv6: %+v", guard)
		}
	}
	if !plan.Profile.Available || plan.Profile.Runtime != "flclash-wifi-runtime.yaml" {
		t.Fatalf("direct wifi profile = %+v warning = %q", plan.Profile, plan.Profile.Warning)
	}
}
