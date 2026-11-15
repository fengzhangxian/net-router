package app

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestTransformProfileAddsCustomDomainAndIPRules(t *testing.T) {
	options := profileOptions()
	options.RouteRules = []RouteRule{
		{Match: "internal.example.com", Kind: "domain", DNS: "10.0.0.53", Enabled: true},
		{Match: "hao123.example", Kind: "domain", DNS: "223.5.5.5", Enabled: true},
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
	if !strings.Contains(exclusions, "223.5.5.5/32") || !strings.Contains(exclusions, "10.0.0.53/32") {
		t.Fatalf("rule resolvers must stay outside the tunnel: %s", exclusions)
	}
	policy := document["dns"].(map[string]any)["nameserver-policy"].(map[string]any)
	if got := stringSlice(policy["+.internal.example.com"])[0]; got != "10.0.0.53#DIRECT" {
		t.Fatalf("custom DNS policy=%v", policy)
	}
	if got := stringSlice(policy["+.hao123.example"]); len(got) != 2 || got[0] != "https://dns.alidns.com/dns-query#DIRECT" || got[1] != "223.5.5.5#DIRECT" {
		t.Fatalf("public DNS policy=%v", policy)
	}
	if got := stringSlice(policy["+.lan"])[0]; got != options.CompanyDNS+"#DIRECT" {
		t.Fatalf("company DNS policy=%v", policy)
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

func TestWifiDirectModeKeepsDirectPolicy(t *testing.T) {
	options := profileOptions()
	options.Mode = "wifi"
	options.DirectOnly = true
	out, _, err := TransformProfile([]byte(sampleProfile), options)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err = yaml.Unmarshal(out, &document); err != nil {
		t.Fatal(err)
	}
	if rules := stringSlice(document["rules"]); !containsString(rules, "MATCH,DIRECT") {
		t.Fatalf("wifi direct mode lost MATCH,DIRECT: %v", rules)
	}
	exclusions := strings.Join(stringSlice(document["tun"].(map[string]any)["route-exclude-address"]), "\n")
	if !strings.Contains(exclusions, "0.0.0.0/0") {
		t.Fatalf("wifi direct mode still captures traffic: %s", exclusions)
	}
	if document["interface-name"] != "WLAN" {
		t.Fatalf("wifi direct mode interface=%v", document["interface-name"])
	}
}

func TestWifiModeBindsWifiAndKeepsProxyRules(t *testing.T) {
	raw := `proxies:
  - {name: overseas, type: vless, server: 203.0.113.10, port: 443, uuid: test-only}
  - {name: intranet, type: tailscale, auth-key: test-only}
proxy-providers:
  primary:
    type: http
    url: https://provider.example/sub
    override:
      udp: true
rules:
  - IP-CIDR,192.168.31.0/24,PROXY,no-resolve
  - MATCH,PROXY
tun:
  route-exclude-address: [192.168.99.0/24]
`
	options := profileOptions()
	options.Mode = "wifi"
	options.Wired = ""
	out, summary, err := TransformProfile([]byte(raw), options)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err = yaml.Unmarshal(out, &document); err != nil {
		t.Fatal(err)
	}
	if document["interface-name"] != "WLAN" {
		t.Fatalf("wifi mode root interface = %v", document["interface-name"])
	}
	nodes := document["proxies"].([]any)
	if nodes[0].(map[string]any)["interface-name"] != "WLAN" {
		t.Fatalf("wifi mode node interface = %v", nodes[0])
	}
	if _, ok := nodes[1].(map[string]any)["interface-name"]; ok {
		t.Fatal("native tailscale rebound")
	}
	provider := document["proxy-providers"].(map[string]any)["primary"].(map[string]any)
	override := provider["override"].(map[string]any)
	if override["interface-name"] != "WLAN" || override["udp"] != true {
		t.Fatalf("wifi mode provider override = %v", override)
	}
	rules := stringSlice(document["rules"])
	if !containsString(rules, "MATCH,PROXY") || containsString(rules, "MATCH,DIRECT") {
		t.Fatalf("wifi mode should keep proxy rules: %v", rules)
	}
	exclusions := strings.Join(stringSlice(document["tun"].(map[string]any)["route-exclude-address"]), "\n")
	if strings.Contains(exclusions, "0.0.0.0/0") {
		t.Fatalf("wifi mode must not exclude the whole network: %s", exclusions)
	}
	if summary.Bound != 1 {
		t.Fatalf("wifi mode bound nodes = %d", summary.Bound)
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
