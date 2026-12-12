package app

import (
	"context"
	"errors"
	"gopkg.in/yaml.v3"
	"net-router/internal/network"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestDesiredProxyRoutesUseWifiGateway(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters[1].Index = 16
	routes, err := desiredProxyRoutes(snapshot, "WLAN", []string{
		"203.0.113.80/32",
		"198.51.100.64/32",
		"203.0.113.80/32",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 2 {
		t.Fatalf("routes=%+v", routes)
	}
	for _, route := range routes {
		if route.Scope != "proxy" || route.NextHop != "192.168.43.1" || route.InterfaceIndex != 16 {
			t.Fatalf("route not bound to WLAN: %+v", route)
		}
	}
}

func TestRoutePrefixAndMask(t *testing.T) {
	address, mask, err := routePrefixAndMask("198.51.100.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if address != "198.51.100.0" || mask != "255.255.255.0" {
		t.Fatalf("address=%s mask=%s", address, mask)
	}
}

func TestCompanyPublicRoutesIncludeAllRanges(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters[0].Index = 5
	rules := []RouteRule{
		{ID: "company-a", Match: "192.0.2.0/24", Kind: "ip", TargetID: "wired", TargetName: "Ethernet", Enabled: true},
		{ID: "company-b", Match: "198.51.100.0/24", Kind: "ip", TargetID: "wired", TargetName: "Ethernet", Enabled: true},
		{ID: "company-c", Match: "203.0.113.0/24", Kind: "ip", TargetID: "wired", TargetName: "Ethernet", Enabled: true},
	}
	resolved, warnings := ResolveRouteRules(snapshot, rules, nil)
	if len(warnings) != 0 {
		t.Fatal(warnings)
	}
	routes, warnings := desiredRuleRoutes(snapshot, resolved)
	if len(warnings) != 0 {
		t.Fatal(warnings)
	}
	if len(routes) != 3 {
		t.Fatalf("company routes=%v", routes)
	}
}

func TestRouteInSnapshotFindsManagedRoute(t *testing.T) {
	snapshot := fixture()
	route := ManagedNetworkRoute{Prefix: "203.0.113.80/32", NextHop: "192.168.0.1", InterfaceIndex: 15}
	snapshot.Routes = append(snapshot.Routes, network.Route{Prefix: route.Prefix, NextHop: route.NextHop})
	if !routeInSnapshot(snapshot, route) {
		t.Fatal("managed route not recognized")
	}
	if routeInSnapshot(snapshot, ManagedNetworkRoute{Prefix: route.Prefix, NextHop: "192.168.0.254", InterfaceIndex: 15}) {
		t.Fatal("wrong gateway accepted")
	}
}

func TestDiscoverDirectExclusionsFromSnapshotWithoutVendorFiles(t *testing.T) {
	t.Setenv("USERPROFILE", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	snapshot := network.Snapshot{
		Adapters: []network.Adapter{
			{ID: "physical", Kind: "Ethernet", Up: true},
			{ID: "vpn", Kind: "Virtual", Up: true, Addresses: []string{"10.24.7.2/24"}},
			{ID: "down", Kind: "Ethernet"},
			{ID: "tun", Kind: "TUN", Up: true, Addresses: []string{"198.18.0.1/30"}},
		},
		Routes: []network.Route{
			{InterfaceID: "physical", Prefix: "0.0.0.0/0", NextHop: "192.0.2.1"},
			{InterfaceID: "physical", Prefix: "203.0.113.0/24", NextHop: "192.0.2.254"},
			{InterfaceID: "physical", Prefix: "192.0.2.0/24", NextHop: "0.0.0.0"},
			{InterfaceID: "vpn", Prefix: "0.0.0.0/1", NextHop: "10.24.7.1"},
			{InterfaceID: "vpn", Prefix: "128.0.0.0/1", NextHop: "10.24.7.1"},
			{InterfaceID: "down", Prefix: "0.0.0.0/0", NextHop: "192.0.2.99"},
			{InterfaceID: "tun", Prefix: "0.0.0.0/1", NextHop: "198.18.0.1"},
		},
		IPv6Routes: []network.Route{{InterfaceID: "physical", Prefix: "::/0", NextHop: "fe80::1"}},
	}
	got := discoverDirectExclusionPrefixes(snapshot)
	want := []string{"10.24.7.0/24", "10.24.7.1/32", "192.0.2.1/32", "192.0.2.254/32", "fe80::1/128"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range snapshot.Adapters {
		snapshot.Adapters[i].Name = "arbitrary renamed adapter"
	}
	if renamed := discoverDirectExclusionPrefixes(snapshot); !reflect.DeepEqual(renamed, want) {
		t.Fatalf("name changed discovery: %v", renamed)
	}
}

func TestDiscoverDirectExclusionsMergeAndDNSFailure(t *testing.T) {
	lookup := func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "broken.example" {
			return nil, errors.New("offline")
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("2001:db8::7")}, nil
	}
	got, warnings := resolveDirectExclusions(network.Snapshot{}, "203.0.113.7\n203.0.113.0/24\nservice.example\nbroken.example", lookup)
	want := []string{"2001:db8::7/128", "203.0.113.0/24", "203.0.113.7/32"}
	if !reflect.DeepEqual(got, want) || len(warnings) != 1 || !strings.Contains(warnings[0], "broken.example") {
		t.Fatalf("got=%v warnings=%v", got, warnings)
	}
}

func TestTransformProfileCarriesSnapshotIPv6Exclusions(t *testing.T) {
	options := profileOptions()
	options.Exclusions = "192.0.2.1/32\nfe80::1/128"
	out, _, err := TransformProfile([]byte(sampleProfile), options)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err = yaml.Unmarshal(out, &document); err != nil {
		t.Fatal(err)
	}
	exclusions := strings.Join(stringSlice(document["tun"].(map[string]any)["route-exclude-address"]), "\n")
	if !strings.Contains(exclusions, "192.0.2.1/32") || !strings.Contains(exclusions, "fe80::1/128") {
		t.Fatalf("exclusions=%s", exclusions)
	}
}

func TestSettingsAdditionalDirectExclusionsValidation(t *testing.T) {
	for _, invalid := range []string{"https://example.com", "999.1.1.1", "*.example.com", "0.0.0.0/0", "128.0.0.0/1", "::/0", "2001:db8::/1", "bad name"} {
		if _, err := normalizeAdditionalDirectExclusions("\n192.0.2.1\n" + invalid); err == nil || !strings.Contains(err.Error(), "第 3 行") {
			t.Errorf("%q: %v", invalid, err)
		}
	}
	store := AppSettingsStore{Root: t.TempDir()}
	settings, err := store.Load()
	if err != nil || settings.AdditionalDirectExclusions != "" {
		t.Fatalf("default: %+v %v", settings, err)
	}
	settings.AdditionalDirectExclusions = "192.0.2.1\nExample.COM\n2001:db8::1"
	if err := store.Save(settings); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Load()
	if err != nil || loaded.AdditionalDirectExclusions != "192.0.2.1/32\nexample.com\n2001:db8::1/128" {
		t.Fatalf("roundtrip: %q %v", loaded.AdditionalDirectExclusions, err)
	}
	a := &App{appSettings: loaded, additionalDirectExclusions: "\ninvalid value", settingsBaselineSet: true}
	if message := settingsIssueFor(a.settingsValidation(), "additionalDirectExclusions"); !strings.Contains(message, "第 2 行") {
		t.Fatalf("UI validation: %q", message)
	}
}

type failingManagedRouteOperator struct {
	routes           map[string]ManagedNetworkRoute
	failAddCall      int
	deleteCalls      int
	forceDeleteCalls int
	addCalls         int
}

func (f *failingManagedRouteOperator) Add(_ network.Snapshot, route ManagedNetworkRoute) error {
	f.addCalls++
	if f.failAddCall > 0 && f.addCalls == f.failAddCall {
		return os.ErrPermission
	}
	f.routes[route.Prefix+"|"+route.NextHop] = route
	return nil
}

func (f *failingManagedRouteOperator) Delete(_ network.Snapshot, route ManagedNetworkRoute) error {
	f.deleteCalls++
	delete(f.routes, route.Prefix+"|"+route.NextHop)
	return nil
}

func (f *failingManagedRouteOperator) ForceDelete(_ network.Snapshot, route ManagedNetworkRoute) error {
	f.forceDeleteCalls++
	delete(f.routes, route.Prefix+"|"+route.NextHop)
	return nil
}

func TestWifiModeRemovesManagedRoutes(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	snapshot := fixture()
	old := ManagedNetworkRoute{Scope: "proxy", Prefix: "198.51.100.1/32", NextHop: "192.168.43.1", InterfaceID: "wifi"}
	snapshot.Routes = append(snapshot.Routes, network.Route{InterfaceID: old.InterfaceID, Prefix: old.Prefix, NextHop: old.NextHop})
	if err := saveProxyRouteState(filepath.Join(root, proxyRoutesFileName), []ManagedNetworkRoute{old}); err != nil {
		t.Fatal(err)
	}
	operator := &failingManagedRouteOperator{routes: map[string]ManagedNetworkRoute{old.Prefix + "|" + old.NextHop: old}}
	if _, err := reconcileManagedRoutesWithOperator(root, snapshot, "wifi", "WLAN", "Ethernet", nil, nil, false, operator); err != nil {
		t.Fatal(err)
	}
	if len(operator.routes) != 0 || len(loadProxyRouteState(filepath.Join(root, proxyRoutesFileName)).Routes) != 0 {
		t.Fatal("仅无线模式未清除原托管路由")
	}
}

func TestWifiModeRoutesThroughWifiAndKeepsVpnRules(t *testing.T) {
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	snapshot := fixture()
	// VPN adapters own their default route; rule routes use it as next hop.
	snapshot.Routes = append(snapshot.Routes, network.Route{
		InterfaceID: "vpn", Prefix: "0.0.0.0/0", NextHop: "10.7.0.1", Metric: 5,
	})
	resolved := []ResolvedRouteRule{
		{Rule: RouteRule{ID: "vpn-rule", Kind: "ip", TargetID: "vpn", TargetName: "OpenVPN", Enabled: true}, Prefixes: []string{"10.31.0.0/16"}},
		{Rule: RouteRule{ID: "lan-rule", Kind: "ip", TargetID: "wired", TargetName: "Ethernet", Enabled: true}, Prefixes: []string{"192.168.30.0/24"}},
	}
	desired, warnings, err := desiredManagedRoutes(snapshot, "wifi", "WLAN", "Ethernet", []string{"203.0.113.9/32"}, resolved)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("wifi routes reported warnings: %v", warnings)
	}
	want := map[string]string{"10.31.0.0/16": "10.7.0.1", "203.0.113.9/32": "192.168.43.1"}
	for _, route := range desired {
		if route.Prefix == "192.168.30.0/24" {
			t.Fatal("rule bound to the missing wired adapter was kept")
		}
		if next, ok := want[route.Prefix]; ok {
			if route.NextHop != next {
				t.Fatalf("%s next hop=%s want %s", route.Prefix, route.NextHop, next)
			}
			delete(want, route.Prefix)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing routes %v, got %+v", want, desired)
	}
}

func TestRouteReconcileRollsBackPartialApply(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	snapshot := fixture()
	old := ManagedNetworkRoute{
		Scope: "rule:test-rule", Prefix: "198.51.100.0/24",
		NextHop: "192.168.30.1", InterfaceID: "wired",
	}
	snapshot.Routes = append(snapshot.Routes, network.Route{
		InterfaceID: "wired", Prefix: old.Prefix, NextHop: old.NextHop,
	})
	if err := saveProxyRouteState(filepath.Join(root, proxyRoutesFileName), []ManagedNetworkRoute{old}); err != nil {
		t.Fatal(err)
	}
	operator := &failingManagedRouteOperator{
		routes:      map[string]ManagedNetworkRoute{old.Prefix + "|" + old.NextHop: old},
		failAddCall: 2,
	}
	resolved := []ResolvedRouteRule{{
		Rule:     RouteRule{ID: "test-rule", Match: "203.0.113.0/24", Kind: "ip", TargetID: "wired", TargetName: "Ethernet", Enabled: true},
		Prefixes: []string{"203.0.113.0/24", "203.0.114.0/24"},
	}}
	_, err := reconcileManagedRoutesWithOperator(root, snapshot, "split", "WLAN", "Ethernet", nil, resolved, true, operator)
	if err == nil || !strings.Contains(err.Error(), "已回滚") {
		t.Fatalf("partial route apply did not roll back: %v", err)
	}
	if operator.deleteCalls < 1 || operator.addCalls < 2 || operator.forceDeleteCalls < 1 {
		t.Fatalf("rollback calls: deletes=%d adds=%d forceDeletes=%d", operator.deleteCalls, operator.addCalls, operator.forceDeleteCalls)
	}
	if _, ok := operator.routes[old.Prefix+"|"+old.NextHop]; !ok {
		t.Fatal("previous route was not restored")
	}
}
