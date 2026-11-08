package main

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

func TestProfilePreservesRulesAndCredentials(t *testing.T) {
	out, s, err := TransformProfile([]byte(sampleProfile), profileOptions())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err = yaml.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	if s.Nodes != 2 || s.Bound != 1 || s.Groups != 1 || s.Rules < 3 || s.Exclusions != 4 {
		t.Fatalf("unexpected counts: %+v", s)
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
		{"dynamic providers", sampleProfile + "\nproxy-providers: {remote: {type: http}}\n", profileOptions()},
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
