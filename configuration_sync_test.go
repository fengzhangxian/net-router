package main

import "testing"

func TestApplyDefaultRuleDNSUsesTargetAdapter(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters[1].DNS = []string{"1.1.1.1", "2606:4700:4700::1111"}
	rules := []RouteRule{{
		Match: "example.com", Kind: "domain", TargetID: "wifi", TargetName: "WLAN", Enabled: true,
	}}
	got := applyDefaultRuleDNS(rules, "192.168.30.1", snapshot)
	if len(got) != 1 || got[0].DNS != "1.1.1.1" {
		t.Fatalf("target DNS not selected: %+v", got)
	}
}

func TestApplyDefaultRuleDNSFallsBackToCompanyDNS(t *testing.T) {
	snapshot := fixture()
	rules := []RouteRule{{
		Match: "example.com", Kind: "domain", TargetID: "wifi", TargetName: "WLAN", Enabled: true,
	}}
	got := applyDefaultRuleDNS(rules, "192.168.30.1", snapshot)
	if len(got) != 1 || got[0].DNS != "192.168.30.1" {
		t.Fatalf("fallback DNS not selected: %+v", got)
	}
}
