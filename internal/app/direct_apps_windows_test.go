package app

import (
	"path/filepath"
	"reflect"
	"testing"
)

func TestRoutingPolicyStoreRoundTrip(t *testing.T) {
	store := RoutingPolicyStore{Root: t.TempDir()}
	if err := store.Save(NetworkPolicy{
		DirectDomains: []string{"example.test", "+.corp.example", "EXAMPLE.TEST"},
		Programs: []ProgramRule{
			{ID: "beta", Process: "beta.exe", Mode: "direct", Enabled: true},
			{ID: "alpha", Process: "Alpha.exe", Mode: "proxy", ProxyGroup: "PROXY", Enabled: true},
		},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.DirectDomains, []string{"corp.example", "example.test"}) ||
		len(got.DomainRules) != 2 ||
		len(got.Programs) != 2 || got.Programs[0].Process != "Alpha.exe" ||
		got.Programs[0].Mode != "proxy" || got.Programs[1].Process != "beta.exe" {
		t.Fatalf("policy = %+v", got)
	}
}

func TestRoutingPolicyStoreRoundTripsDomainRouting(t *testing.T) {
	store := RoutingPolicyStore{Root: t.TempDir()}
	if err := store.Save(NetworkPolicy{DomainRules: []DomainRule{
		{ID: "direct-domain", Target: "corp.example", Kind: "domain", Mode: "direct", Enabled: true},
		{ID: "proxy-domain", Target: "API.EXAMPLE", Kind: "domain", Mode: "proxy", ProxyGroup: "PROXY", Enabled: true},
		{ID: "direct-ip", Target: "47.0.0.0", Kind: "ip", Mode: "direct", Enabled: true},
		{ID: "proxy-network", Target: "8.8.8.0/24", Kind: "ip", Mode: "proxy", ProxyGroup: "PROXY", Enabled: false},
	}}); err != nil {
		t.Fatal(err)
	}
	got, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(got.DomainRules) != 4 ||
		!reflect.DeepEqual(got.DirectDomains, []string{"corp.example"}) {
		t.Fatalf("domain routing = %+v", got)
	}
	targets := make(map[string]DomainRule)
	for _, rule := range got.DomainRules {
		targets[rule.ID] = rule
	}
	if targets["proxy-domain"].Target != "api.example" ||
		targets["direct-ip"].Target != "47.0.0.0/32" ||
		targets["direct-ip"].Kind != "ip" ||
		targets["proxy-network"].ProxyGroup != "PROXY" {
		t.Fatalf("normalized domain routing = %+v", got.DomainRules)
	}
}

func TestDomainRulesSortMostSpecificFirst(t *testing.T) {
	store := RoutingPolicyStore{Root: t.TempDir()}
	if err := store.Save(NetworkPolicy{DomainRules: []DomainRule{
		{Target: "example.com", Kind: "domain", Mode: "proxy", ProxyGroup: "PROXY", Enabled: true},
		{Target: "z.example.com", Kind: "domain", Mode: "direct", Enabled: true},
		{Target: "203.0.113.0/24", Kind: "ip", Mode: "proxy", ProxyGroup: "PROXY", Enabled: true},
		{Target: "203.0.113.128/25", Kind: "ip", Mode: "direct", Enabled: true},
	}}); err != nil {
		t.Fatal(err)
	}
	rules, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(rules.DomainRules) != 4 ||
		rules.DomainRules[0].Target != "z.example.com" ||
		rules.DomainRules[1].Target != "example.com" ||
		rules.DomainRules[2].Target != "203.0.113.128/25" ||
		rules.DomainRules[3].Target != "203.0.113.0/24" {
		t.Fatalf("rule order = %+v", rules.DomainRules)
	}
}

func TestRoutingPolicyStoreMigratesLegacyDirectProcesses(t *testing.T) {
	store := RoutingPolicyStore{Root: t.TempDir()}
	if err := store.Save(NetworkPolicy{DirectProcesses: []string{"Alpha.exe", "beta.exe"}}); err != nil {
		t.Fatal(err)
	}
	got, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Programs) != 2 || got.Programs[0].Mode != "direct" || !got.Programs[0].Enabled {
		t.Fatalf("legacy migration = %+v", got.Programs)
	}
}

func TestRoutingPolicyStoreRejectsPathsAndNonExecutables(t *testing.T) {
	store := RoutingPolicyStore{Root: filepath.Join(t.TempDir(), "data")}
	for _, value := range []string{"C:\\tools\\app.exe", "service", "bad,name.exe"} {
		if err := store.Save(NetworkPolicy{DirectProcesses: []string{value}}); err == nil {
			t.Fatalf("unsafe process accepted: %s", value)
		}
	}
	for _, value := range []string{"https://example.test", "bad domain.test", "-bad.test"} {
		if err := store.Save(NetworkPolicy{DirectDomains: []string{value}}); err == nil {
			t.Fatalf("unsafe domain accepted: %s", value)
		}
	}
}
