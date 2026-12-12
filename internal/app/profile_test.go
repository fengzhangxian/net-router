package app

import (
	"gopkg.in/yaml.v3"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const sampleProfile = `mixed-port: 7890
proxies:
  - {name: overseas, type: vless, server: example.com, port: 443, uuid: test-only}
  - {name: intranet, type: tailscale, auth-key: test-only}
proxy-groups:
  - {name: PROXY, type: select, proxies: [overseas]}
rules:
  - IP-CIDR,192.168.31.0/24,PROXY,no-resolve
  - IP-CIDR,100.64.0.0/10,intranet,no-resolve
  - MATCH,PROXY
tun:
  route-exclude-address: [192.168.99.0/24]
dns:
  fake-ip-filter: [localhost]
  nameserver-policy:
    +.example.org: [1.1.1.1]
`

func profileOptions() ProfileOptions {
	return ProfileOptions{
		Wifi:            "WLAN",
		Wired:           "Ethernet",
		CompanyDNS:      "192.168.30.1",
		Exclusions:      "203.0.113.0/24\n198.51.100.0/24\n10.31.0.0/16",
		DirectDomains:   []string{"corp.example"},
		DirectProcesses: []string{"DirectApp.exe"},
	}
}

func TestTransformProfileDisablesPersistedFakeIPLeases(t *testing.T) {
	raw := "profile:\n  store-selected: true\n  store-fake-ip: true\n" + sampleProfile
	out, _, err := TransformProfile([]byte(raw), profileOptions())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err = yaml.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	profile, ok := m["profile"].(map[string]any)
	if !ok {
		t.Fatalf("generated profile lost its profile mapping: %v", m["profile"])
	}
	if value, exists := profile["store-fake-ip"]; !exists || value != false {
		t.Fatalf("store-fake-ip must be false, got %v", value)
	}
	if profile["store-selected"] != true {
		t.Fatalf("existing profile field was changed: %v", profile)
	}
}

func TestProfilePreservesRulesAndCredentials(t *testing.T) {
	out, s, err := TransformProfile([]byte(sampleProfile), profileOptions())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err = yaml.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	if s.Nodes != 2 || s.Bound != 1 || s.Groups != 1 || s.Rules < 3 || s.Exclusions != 6 {
		t.Fatalf("unexpected counts: %+v", s)
	}
	excluded := strings.Join(stringSlice(m["tun"].(map[string]any)["route-exclude-address"]), "\n")
	if !strings.Contains(excluded, "192.168.30.1/32") || !strings.Contains(excluded, "1.1.1.1/32") {
		t.Fatalf("company and source DNS must stay outside the tunnel: %s", excluded)
	}
	nodes := m["proxies"].([]any)
	proxy := nodes[0].(map[string]any)
	ts := nodes[1].(map[string]any)
	if proxy["interface-name"] != "WLAN" || proxy["uuid"] != "test-only" {
		t.Fatal("node data lost")
	}
	if _, ok := ts["interface-name"]; ok {
		t.Fatal("native tailscale rebound")
	}
	rules := m["rules"].([]any)
	if rules[len(rules)-1] != "MATCH,PROXY" || rules[len(rules)-3] != "IP-CIDR,192.168.31.0/24,PROXY,no-resolve" {
		t.Fatal("business rules lost")
	}
	if m["interface-name"] != "Ethernet" || m["ipv6"] != false {
		t.Fatal("DIRECT carrier missing")
	}
	var exclusionValues []string
	for _, value := range m["tun"].(map[string]any)["route-exclude-address"].([]any) {
		exclusionValues = append(exclusionValues, value.(string))
	}
	exclusions := strings.Join(exclusionValues, "\n")
	for _, endpoint := range []string{"203.0.113.0/24", "198.51.100.0/24", "10.31.0.0/16"} {
		if !strings.Contains(exclusions, endpoint) {
			t.Fatalf("configured exclusion missing: %s", endpoint)
		}
	}
	dns := m["dns"].(map[string]any)
	policy := dns["nameserver-policy"].(map[string]any)
	if policy["+.example.org"].([]any)[0] != "1.1.1.1" || policy["+.corp.example"].([]any)[0] != "192.168.30.1#DIRECT" {
		t.Fatal("DNS policy missing")
	}
	filters := stringSlice(dns["fake-ip-filter"])
	if !containsString(filters, "+.corp.example") {
		t.Fatal("configured domain missing from fake-IP filter")
	}
	ruleValues := stringSlice(m["rules"])
	if !containsString(ruleValues, "PROCESS-NAME,DirectApp.exe,DIRECT") {
		t.Fatal("configured process direct rule missing")
	}
	if m["find-process-mode"] != "always" {
		t.Fatalf("process matching mode = %v", m["find-process-mode"])
	}
	second, s2, err := TransformProfile(out, profileOptions())
	if err != nil {
		t.Fatal(err)
	}
	var m2 map[string]any
	_ = yaml.Unmarshal(second, &m2)
	if !reflect.DeepEqual(m, m2) || s2.Rules != s.Rules {
		t.Fatal("repeated conversion changed rules")
	}
}

func TestProfileAppliesDomainRoutingTargets(t *testing.T) {
	options := profileOptions()
	options.DirectDomains = nil
	options.DomainRules = []DomainRule{
		{Target: "corp.example", Kind: "domain", Mode: "direct", Enabled: true},
		{Target: "api.example", Kind: "domain", Mode: "proxy", ProxyGroup: "PROXY", Enabled: true},
		{Target: "47.0.0.0/9", Kind: "ip", Mode: "direct", Enabled: true},
		{Target: "8.8.8.0/24", Kind: "ip", Mode: "proxy", ProxyGroup: "PROXY", Enabled: true},
	}
	out, _, err := TransformProfile([]byte(sampleProfile), options)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err = yaml.Unmarshal(out, &parsed); err != nil {
		t.Fatal(err)
	}
	rules := stringSlice(parsed["rules"])
	for _, expected := range []string{
		"DOMAIN-SUFFIX,corp.example,DIRECT",
		"DOMAIN-SUFFIX,api.example,PROXY",
		"IP-CIDR,47.0.0.0/9,DIRECT,no-resolve",
		"IP-CIDR,8.8.8.0/24,PROXY,no-resolve",
	} {
		if !containsString(rules, expected) {
			t.Fatalf("domain routing rule missing: %s", expected)
		}
	}
	exclusions := stringSlice(parsed["tun"].(map[string]any)["route-exclude-address"])
	if !containsString(exclusions, "47.0.0.0/9") || containsString(exclusions, "8.8.8.0/24") {
		t.Fatalf("direct-only IP exclusion mismatch: %v", exclusions)
	}
	dnsPolicy := parsed["dns"].(map[string]any)["nameserver-policy"].(map[string]any)
	if _, ok := dnsPolicy["+.corp.example"]; !ok {
		t.Fatal("direct domain DNS policy missing")
	}
	if _, ok := dnsPolicy["+.api.example"]; ok {
		t.Fatal("proxy domain should not use direct DNS policy")
	}
}

func TestProfileRejectsUnsafeInputs(t *testing.T) {
	cases := []struct {
		name, raw string
		options   ProfileOptions
	}{
		{"invalid YAML", "{", profileOptions()},
		{"duplicate keys", sampleProfile + "\nmixed-port: 9999\n", profileOptions()},
	}
	bad := profileOptions()
	bad.Exclusions = "0.0.0.0/0"
	cases = append(cases, struct {
		name, raw string
		options   ProfileOptions
	}{"default exclusion", sampleProfile, bad})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := TransformProfile([]byte(tc.raw), tc.options); err == nil {
				t.Fatal("unsafe input accepted")
			}
		})
	}
}

func TestExportNeverOverwritesAndKeepsSource(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source.yaml")
	destination := filepath.Join(root, "export.yaml")
	if err := os.WriteFile(source, []byte(sampleProfile), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ExportProfile(source, destination, profileOptions()); err != nil {
		t.Fatal(err)
	}
	if _, err := ExportProfile(source, destination, profileOptions()); err == nil {
		t.Fatal("existing export overwritten")
	}
	raw, _ := os.ReadFile(source)
	if string(raw) != sampleProfile {
		t.Fatal("source was modified")
	}
	if strings.Contains(string(raw), "interface-name") {
		t.Fatal("source unexpectedly patched")
	}
}

func TestTransformProfileForcesRuleDoHPolicyOverSourceDNS(t *testing.T) {
	raw := `mixed-port: 7890
proxies:
  - {name: overseas, type: vless, server: example.com, port: 443, uuid: test-only}
proxy-groups:
  - {name: PROXY, type: select, proxies: [overseas]}
rules:
  - MATCH,PROXY
dns:
  nameserver:
    - https://cloudflare-dns.com/dns-query#DNS故障切换
    - https://dns.google/dns-query#DNS故障切换
  nameserver-policy:
    +.chatgpt.com: [https://cloudflare-dns.com/dns-query#DNS故障切换]
  fake-ip-filter: [localhost]
`
	options := profileOptions()
	domains := []string{
		"one.example.com", "two.example.com", "three.example.com", "four.example.com",
		"five.example.com", "six.example.com", "seven.example.com",
	}
	for _, domain := range domains {
		options.RouteRules = append(options.RouteRules, RouteRule{
			ID: domain, Match: domain, Kind: "domain", Enabled: true, TargetID: "vpn", TargetName: "OpenVPN",
		})
	}
	out, _, err := TransformProfile([]byte(raw), options)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err = yaml.Unmarshal(out, &parsed); err != nil {
		t.Fatal(err)
	}
	dns := parsed["dns"].(map[string]any)
	policy := dns["nameserver-policy"].(map[string]any)
	for _, domain := range domains {
		value, ok := policy["+."+domain].([]any)
		if !ok || len(value) == 0 || value[0] != "192.168.30.1#DIRECT" {
			t.Fatalf("rule domain %s did not get the company resolver: %v", domain, policy["+."+domain])
		}
	}
	if value, ok := policy["+.chatgpt.com"].([]any); !ok || len(value) != 1 || value[0] != "https://cloudflare-dns.com/dns-query#DNS故障切换" {
		t.Fatalf("unrelated source policy was overwritten: %v", policy["+.chatgpt.com"])
	}
	filters := stringSlice(dns["fake-ip-filter"])
	for _, domain := range domains {
		if !containsString(filters, "+."+domain) {
			t.Fatalf("rule domain %s missing from fake-IP filter: %v", domain, filters)
		}
	}
}

func TestRuleDNSResolversFallsBackToDoHOnlyWithoutCompanyDNS(t *testing.T) {
	value := ruleDNSResolvers("", "")
	if len(value) != 1 || value[0] != defaultRuleDoH+"#DIRECT" {
		t.Fatalf("unexpected fallback resolver: %v", value)
	}
}

func TestTransformProfileUsesCompanyDNSForRuleWithoutOwnResolver(t *testing.T) {
	options := profileOptions()
	options.CompanyDNS = "10.0.0.53"
	options.RouteRules = []RouteRule{{
		ID: "intranet", Match: "intranet.example", Kind: "domain", Enabled: true,
		TargetID: "vpn", TargetName: "OpenVPN",
	}}
	out, _, err := TransformProfile([]byte(sampleProfile), options)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err = yaml.Unmarshal(out, &parsed); err != nil {
		t.Fatal(err)
	}
	dns := parsed["dns"].(map[string]any)
	policy := dns["nameserver-policy"].(map[string]any)
	value, ok := policy["+.intranet.example"].([]any)
	if !ok || len(value) != 1 || value[0] != "10.0.0.53#DIRECT" {
		t.Fatalf("empty rule DNS did not use the company resolver: %v", policy["+.intranet.example"])
	}
	if strings.Contains(string(out), "alidns") {
		t.Fatal("company resolver was overwritten by the public DoH fallback")
	}
}

func TestTransformProfileDeterministicNameserverPolicyAndCaseFolding(t *testing.T) {
	source := `mixed-port: 7890
proxies:
  - name: HK-1
    type: vless
    server: example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
proxy-groups:
  - name: Proxy
    type: select
    proxies: [HK-1]
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver-policy:
    'GeoSite:CN': [223.5.5.5]
    'Rule-Set:Private': [223.5.5.5]
    '+.Alpha.Example.com': [1.1.1.1]
hosts:
  'Pinned.Example.com': 192.0.2.1
rules:
  - MATCH,Proxy
`
	options := profileOptions()
	options.HostOverrides = "pinned.example.com 192.0.2.99"
	options.RouteRules = []RouteRule{
		{ID: "r1", Match: "Zeta.Example.com", Kind: "domain", DNS: "10.0.0.1", Enabled: true},
		{ID: "r2", Match: "Alpha.Example.com", Kind: "domain", DNS: "10.0.0.2", Enabled: true},
		{ID: "r3", Match: "beta.example.com", Kind: "domain", DNS: "10.0.0.3", Enabled: true},
		{ID: "r4", Match: "ALPHA.EXAMPLE.COM", Kind: "domain", DNS: "10.0.0.4", Enabled: true},
	}

	first, _, err := TransformProfile([]byte(source), options)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 15; i++ {
		again, _, err := TransformProfile([]byte(source), options)
		if err != nil {
			t.Fatal(err)
		}
		if string(again) != string(first) {
			t.Fatalf("TransformProfile output was non-deterministic on iteration %d", i)
		}
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(first, &doc); err != nil {
		t.Fatal(err)
	}
	root := doc.Content[0]
	policy := field(field(root, "dns"), "nameserver-policy")
	if policy == nil {
		t.Fatal("missing nameserver-policy")
	}
	var keys []string
	alphaCount := 0
	for i := 0; i+1 < len(policy.Content); i += 2 {
		k := policy.Content[i].Value
		keys = append(keys, k)
		if strings.EqualFold(k, "+.alpha.example.com") {
			alphaCount++
		}
	}
	if alphaCount != 1 {
		t.Fatalf("expected 1 case-folded +.alpha.example.com entry, got %d (%v)", alphaCount, keys)
	}
	// Category matchers (GeoSite:, Rule-Set:) must appear after explicit domains regardless of case.
	lastExplicit, firstCategory := -1, len(keys)
	for i, k := range keys {
		lower := strings.ToLower(k)
		if strings.HasPrefix(lower, "geosite:") || strings.HasPrefix(lower, "rule-set:") {
			if i < firstCategory {
				firstCategory = i
			}
		} else {
			lastExplicit = i
		}
	}
	if firstCategory < lastExplicit {
		t.Fatalf("case-variant category policy was not ordered after explicit domains: %v", keys)
	}

	hostsNode := field(root, "hosts")
	if hostsNode == nil || len(hostsNode.Content) != 2 {
		t.Fatalf("expected deduplicated hosts mapping with 1 entry, got %+v", hostsNode)
	}
	if hostsNode.Content[0].Value != "pinned.example.com" || hostsNode.Content[1].Value != "192.0.2.99" {
		t.Fatalf("unexpected hosts entry: %s=%s", hostsNode.Content[0].Value, hostsNode.Content[1].Value)
	}
}

func TestTransformProfileOverridableDefaults(t *testing.T) {
	options := profileOptions()
	options.CompanyDNS = "10.0.0.53"
	options.LocalDomainSuffixes = []string{}
	out, _, err := TransformProfile([]byte(sampleProfile), options)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "+.lan") {
		t.Fatalf("empty LocalDomainSuffixes should disable +.lan: %s", string(out))
	}

	options.LocalDomainSuffixes = []string{"+.corp.local"}
	out, _, err = TransformProfile([]byte(sampleProfile), options)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "+.corp.local") || strings.Contains(string(out), "+.lan") {
		t.Fatalf("custom LocalDomainSuffixes not applied: %s", string(out))
	}

	resolvers := ruleDNSResolversWithDefault("", "", "https://custom-doh.example/dns-query")
	if len(resolvers) != 1 || resolvers[0] != "https://custom-doh.example/dns-query#DIRECT" {
		t.Fatalf("custom DefaultRuleDoH not applied: %v", resolvers)
	}
}

func TestTransformProfileDefaultsToRedirHostAndSnifferWithOverride(t *testing.T) {
	source := strings.Replace(sampleProfile, "dns:\n", "dns:\n  enable: true\n  enhanced-mode: fake-ip\n", 1)
	out, _, err := TransformProfile([]byte(source), profileOptions())
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := yaml.Unmarshal(out, &parsed); err != nil {
		t.Fatal(err)
	}
	dns := parsed["dns"].(map[string]any)
	if dns["enhanced-mode"] != "redir-host" {
		t.Fatalf("default enhanced-mode=%v, want redir-host", dns["enhanced-mode"])
	}
	sniffer, ok := parsed["sniffer"].(map[string]any)
	if !ok || sniffer["enable"] != true || sniffer["parse-pure-ip"] != true {
		t.Fatalf("expected sniffer enabled for redir-host, got %#v", parsed["sniffer"])
	}

	// Explicit ProfileOverrides opting back into fake-ip must be respected.
	opts := profileOptions()
	opts.ProfileOverrides = "dns:\n  enhanced-mode: fake-ip\nsniffer:\n  enable: false\n"
	outOverride, _, err := TransformProfile([]byte(source), opts)
	if err != nil {
		t.Fatal(err)
	}
	var parsedOverride map[string]any
	if err := yaml.Unmarshal(outOverride, &parsedOverride); err != nil {
		t.Fatal(err)
	}
	dnsOverride := parsedOverride["dns"].(map[string]any)
	if dnsOverride["enhanced-mode"] != "fake-ip" {
		t.Fatalf("override enhanced-mode=%v, want fake-ip", dnsOverride["enhanced-mode"])
	}
	snifferOverride := parsedOverride["sniffer"].(map[string]any)
	if snifferOverride["enable"] != false {
		t.Fatalf("override sniffer.enable=%v, want false", snifferOverride["enable"])
	}
}
