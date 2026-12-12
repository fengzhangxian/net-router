package app

import (
	"context"
	"net-router/internal/network"
	"net/netip"
	"strings"
	"testing"
)

func TestRouteRuleStoreDefaultsAndCRUD(t *testing.T) {
	store := RouteRuleStore{Root: t.TempDir()}
	rules, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 0 {
		t.Fatalf("default rules=%d", len(rules))
	}
	rules, err = store.Upsert(RouteRule{
		Match: "https://APIs.Example.com/path", TargetID: "wired", TargetName: "Ethernet",
		DNS: "192.168.30.1", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	custom := rules[len(rules)-1]
	if custom.Match != "apis.example.com" || custom.Kind != "domain" || custom.ID == "" {
		t.Fatalf("normalized rule=%+v", custom)
	}
	if _, err = store.Upsert(RouteRule{Match: "apis.example.com", TargetID: "wifi", TargetName: "WLAN", Enabled: true}); err == nil {
		t.Fatal("duplicate route rule accepted")
	}
	rules, err = store.SetEnabled(custom.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range rules {
		if rule.ID == custom.ID && rule.Enabled {
			t.Fatal("custom rule not disabled")
		}
	}
	if _, err = store.Delete(custom.ID); err != nil {
		t.Fatal(err)
	}
}

func TestResolveRouteRulesSupportsIPAndDomain(t *testing.T) {
	rules := []RouteRule{
		{ID: "ip", Match: "10.50.0.0/16", Kind: "ip", TargetID: "wired", TargetName: "Ethernet", Enabled: true},
		{ID: "domain", Match: "internal.example.com", Kind: "domain", TargetID: "wifi", TargetName: "WLAN", DNS: "1.1.1.1", Enabled: true},
	}
	lookup := func(_ context.Context, domain, dns string) ([]netip.Addr, error) {
		if domain != "internal.example.com" || dns != "1.1.1.1" {
			t.Fatalf("lookup domain=%s dns=%s", domain, dns)
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.8"), netip.MustParseAddr("203.0.113.8")}, nil
	}
	resolved, warnings := ResolveRouteRules(fixture(), rules, lookup)
	if len(warnings) != 0 || len(resolved) != 2 {
		t.Fatalf("resolved=%+v warnings=%v", resolved, warnings)
	}
	if resolved[0].Prefixes[0] != "10.50.0.0/16" {
		t.Fatalf("ip prefixes=%v", resolved[0].Prefixes)
	}
	if len(resolved[1].Prefixes) != 1 || resolved[1].Prefixes[0] != "203.0.113.8/32" {
		t.Fatalf("domain prefixes=%v", resolved[1].Prefixes)
	}
}

func TestDecideRoutePrefersLongestRuleAndShowsAdapter(t *testing.T) {
	snapshot := fixture()
	snapshot.Routes = append(snapshot.Routes,
		network.Route{InterfaceID: "wired", InterfaceName: "Ethernet", Prefix: "203.0.113.188/32", NextHop: "192.168.30.1", Metric: 1},
	)
	rules := []RouteRule{{Match: "203.0.113.0/24", Kind: "ip", TargetID: "wired", TargetName: "Ethernet", Enabled: true}}
	decisions, err := DecideRoute(snapshot, "203.0.113.188", rules, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(decisions) != 1 {
		t.Fatalf("decisions=%+v", decisions)
	}
	decision := decisions[0]
	if decision.Adapter != "Ethernet" || decision.Line == "" || decision.Prefix != "203.0.113.188/32" {
		t.Fatalf("decision=%+v", decision)
	}
	if !strings.Contains(decision.Reason, "访问规则") {
		t.Fatalf("reason=%q", decision.Reason)
	}
}

func TestDecideRouteExplainsManagedTunnelPhysicalPath(t *testing.T) {
	snapshot := fixture()
	// The tunnel is recognised by its interface type and the injected
	// predicate, not by its name, so a renamed adapter still works.
	snapshot.Adapters = append(snapshot.Adapters, network.Adapter{ID: "tunnel", Name: "Private Link", Kind: "Virtual", IfType: 53, Tunnel: true, Up: true})
	snapshot.Routes = append(snapshot.Routes, network.Route{
		InterfaceID: "tunnel", InterfaceName: "Private Link", Prefix: "128.0.0.0/1", NextHop: "0.0.0.0", Metric: 1,
	})
	policy := RouteQueryPolicy{ManagedTunnel: func(adapter network.Adapter) bool { return adapter.ID == "tunnel" }}
	decisions, err := DecideRouteWithPolicy(snapshot, "203.0.113.20", nil, policy, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if decisions[0].Adapter != "Private Link" || !strings.Contains(decisions[0].Line, "代理物理出口 → ") {
		t.Fatalf("decision=%+v", decisions[0])
	}
	if !strings.Contains(decisions[0].Line, "Ethernet") && !strings.Contains(decisions[0].Line, "WLAN") {
		t.Fatalf("physical egress not named: %+v", decisions[0])
	}
	// Without the managed-tunnel predicate the same adapter stays a plain
	// tunnel line instead of claiming a physical egress.
	plain, err := DecideRoute(snapshot, "203.0.113.20", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain[0].Line, "代理物理出口") {
		t.Fatalf("unmanaged tunnel reported as managed: %+v", plain[0])
	}
}

func TestDecideRoutePrefersConfiguredProxyUplink(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters = append(snapshot.Adapters, network.Adapter{ID: "tunnel", Name: "Private Link", Kind: "Virtual", IfType: 53, Tunnel: true, Up: true})
	snapshot.Routes = append(snapshot.Routes, network.Route{
		InterfaceID: "tunnel", InterfaceName: "Private Link", Prefix: "128.0.0.0/1", NextHop: "0.0.0.0", Metric: 1,
	})
	// The generated configuration binds proxy nodes to a specific adapter, so
	// that adapter wins over whichever interface holds the default route.
	policy := RouteQueryPolicy{
		ManagedTunnel: func(adapter network.Adapter) bool { return adapter.ID == "tunnel" },
		ProxyUplink:   "WLAN",
	}
	decisions, err := DecideRouteWithPolicy(snapshot, "203.0.113.20", nil, policy, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(decisions[0].Line, "WLAN") {
		t.Fatalf("configured proxy uplink not named: %+v", decisions[0])
	}
}

func TestDecideRouteUsesDomainPolicyAndDirectDNS(t *testing.T) {
	snapshot := fixture()
	var lookupDomainName, lookupDNS string
	policy := RouteQueryPolicy{
		DirectDNS: "10.0.0.53",
		DomainRules: []DomainRule{{
			Target: "internal.example", Kind: "domain", Mode: "direct", Enabled: true,
		}},
	}
	lookup := func(_ context.Context, domain, dns string) ([]netip.Addr, error) {
		lookupDomainName, lookupDNS = domain, dns
		return []netip.Addr{netip.MustParseAddr("192.168.30.20")}, nil
	}
	decisions, err := DecideRouteWithPolicy(snapshot, "kuboard.internal.example", nil, policy, nil, lookup)
	if err != nil {
		t.Fatal(err)
	}
	if lookupDomainName != "kuboard.internal.example" || lookupDNS != "10.0.0.53" {
		t.Fatalf("lookup domain=%q dns=%q", lookupDomainName, lookupDNS)
	}
	if len(decisions) != 1 || decisions[0].MatchedRule != "internal.example" || !strings.Contains(decisions[0].Reason, "域名分流") {
		t.Fatalf("decisions=%+v", decisions)
	}
}

func TestDecideRouteUsesDomainProxyPolicy(t *testing.T) {
	snapshot := fixture()
	policy := RouteQueryPolicy{DomainRules: []DomainRule{{
		Target: "example.com", Kind: "domain", Mode: "proxy", ProxyGroup: "海外线路", Enabled: true,
	}}}
	lookup := func(_ context.Context, _, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.20")}, nil
	}
	decisions, err := DecideRouteWithPolicy(snapshot, "www.example.com", nil, policy, nil, lookup)
	if err != nil {
		t.Fatal(err)
	}
	if len(decisions) != 1 || decisions[0].Adapter != "WLAN" ||
		!strings.Contains(decisions[0].Line, "海外线路") || decisions[0].MatchedRule != "example.com" {
		t.Fatalf("decisions=%+v", decisions)
	}
}

func TestDecideRouteUsesMostSpecificDomainIPPolicy(t *testing.T) {
	snapshot := fixture()
	policy := RouteQueryPolicy{DomainRules: []DomainRule{
		{Target: "203.0.113.0/24", Kind: "ip", Mode: "proxy", ProxyGroup: "默认代理", Enabled: true},
		{Target: "203.0.113.128/25", Kind: "ip", Mode: "direct", Enabled: true},
	}}
	decisions, err := DecideRouteWithPolicy(snapshot, "203.0.113.188", nil, policy, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(decisions) != 1 || decisions[0].MatchedRule != "203.0.113.128/25" {
		t.Fatalf("decisions=%+v", decisions)
	}
}

func TestTopologyConnectionEgressUsesActualDirectRoute(t *testing.T) {
	snapshot := fixture()
	snapshot.Routes = append(snapshot.Routes,
		network.Route{InterfaceID: "wired", InterfaceName: "Ethernet", Prefix: "203.0.113.0/24", NextHop: "192.168.30.1", Metric: 1},
	)
	connection := flClashConnection{Chains: []string{"DIRECT"}}
	connection.Metadata.Destination = "203.0.113.188"
	got := topologyConnectionEgress(connection, snapshot, "split", "公司线路", "个人热点")
	if got != "公司线路" {
		t.Fatalf("direct egress=%q", got)
	}
}

func TestTopologyConnectionEgressLabelsProxyPhysicalPath(t *testing.T) {
	connection := flClashConnection{Chains: []string{"海外节点", "自动选择"}}
	connection.Metadata.Destination = "203.0.113.20"
	got := topologyConnectionEgress(connection, fixture(), "split", "公司线路", "个人热点")
	if got != "个人热点（代理出口）" {
		t.Fatalf("proxy egress=%q", got)
	}
}

func TestPageTopologyRowsClampsAndSlices(t *testing.T) {
	rows := make([]TopologyRow, 205)
	pageRows, page, pages := pageTopologyRows(rows, 2, 100)
	if len(pageRows) != 5 || page != 2 || pages != 3 {
		t.Fatalf("rows=%d page=%d pages=%d", len(pageRows), page, pages)
	}
	pageRows, page, pages = pageTopologyRows(rows, 99, 100)
	if len(pageRows) != 5 || page != 2 || pages != 3 {
		t.Fatalf("clamped rows=%d page=%d pages=%d", len(pageRows), page, pages)
	}
}

func TestAutoCompleteRuleNetworkUsesConfiguredCoverage(t *testing.T) {
	got, err := autoCompleteRuleNetwork("47.0.0.0", "47.0.0.0/9\n47.92.0.0/16", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != "47.0.0.0/9" {
		t.Fatalf("network = %s", got)
	}
}

func TestAutoCompleteRuleNetworkFallsBackByBoundary(t *testing.T) {
	cases := map[string]string{
		"203.0.113.8": "203.0.113.8/32",
		"203.1.2.0":   "203.1.2.0/24",
		"203.1.0.0":   "203.1.0.0/16",
		"203.0.0.0":   "203.0.0.0/8",
	}
	for input, want := range cases {
		got, err := autoCompleteRuleNetwork(input, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("%s => %s, want %s", input, got, want)
		}
	}
}
