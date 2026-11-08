package main

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestTransformProfileAddsCustomDomainAndIPRules(t *testing.T) {
	options := profileOptions()
	options.RouteRules = []RouteRule{
		{Match: "internal.example.com", Kind: "domain", DNS: "10.0.0.53", Enabled: true},
		{Match: "10.90.0.0/16", Kind: "ip", Enabled: true},
	}
	options.RulePrefixes = []string{"203.0.113.8/32"}
	out, _, err := TransformProfile([]byte(sampleProfile), options)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err = yaml.Unmarshal(out, &document); err != nil {
		t.Fatal(err)
	}
	compiled := strings.Join(stringSlice(document["rules"]), "\n")
	if !strings.Contains(compiled, "DOMAIN-SUFFIX,internal.example.com,DIRECT") || !strings.Contains(compiled, "IP-CIDR,10.90.0.0/16,DIRECT") {
		t.Fatalf("custom rules missing: %v", document["rules"])
	}
	exclusions := strings.Join(stringSlice(document["tun"].(map[string]any)["route-exclude-address"]), "\n")
	if !strings.Contains(exclusions, "203.0.113.8/32") || !strings.Contains(exclusions, "10.90.0.0/16") {
		t.Fatalf("custom endpoints missing from TUN exclusions: %s", exclusions)
	}
	policy := document["dns"].(map[string]any)["nameserver-policy"].(map[string]any)
	if stringSlice(policy["+.internal.example.com"])[0] != "10.0.0.53#DIRECT" {
		t.Fatalf("custom DNS policy=%v", policy)
	}
}

func TestWiredModeForcesDirectTraffic(t *testing.T) {
	options := profileOptions()
	options.Mode = "wired"
	out, summary, err := TransformProfile([]byte(sampleProfile), options)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	_ = yaml.Unmarshal(out, &document)
	rules := stringSlice(document["rules"])
	if !containsString(rules, "MATCH,DIRECT") {
		t.Fatalf("wired mode direct match missing: %v", rules)
	}
	exclusions := strings.Join(stringSlice(document["tun"].(map[string]any)["route-exclude-address"]), "\n")
	if !strings.Contains(exclusions, "0.0.0.0/0") || summary.Bound != 0 {
		t.Fatalf("wired mode not fully direct: summary=%+v exclusions=%s", summary, exclusions)
	}
}

func stringSlice(value any) []string {
	if value == nil {
		return nil
	}
	raw, _ := yaml.Marshal(value)
	var result []string
	_ = yaml.Unmarshal(raw, &result)
	return result
}
