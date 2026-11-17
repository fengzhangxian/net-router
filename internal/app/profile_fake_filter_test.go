package app

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestProfileManagedDNSProtectsSuffixWithoutPublicFallback(t *testing.T) {
	options := profileOptions()
	options.ManagedDNS = ManagedDNSSettings{Enabled: true, ListenAddress: "127.0.0.1:15353"}
	options.RouteRules = []RouteRule{
		{Enabled: true, Kind: "domain", Match: "db.example.com", DNS: "8.8.8.8"},
		{Enabled: false, Kind: "domain", Match: "off.example.com"},
	}
	raw := sampleProfile + `
hosts:
  db.example.com: 10.0.0.1
  child.db.example.com: 10.0.0.2
  '*.db.example.com': 10.0.0.3
  '+.deep.db.example.com': 10.0.0.4
  ordinary.example.com: 10.0.0.5
`
	options.ProfileOverrides = `dns:
  use-system-hosts: true
  ipv6: true
  nameserver-policy:
    '+.example.com': [1.1.1.1]
    db.example.com: [127.0.0.1:53#DIRECT]
    '+.db.example.com': [127.0.0.1:5353]
    child.db.example.com: [127.0.0.1:7874#DIRECT]
    '+.deep.db.example.com': [127.0.0.1:1053]
    '*.db.example.com': [127.0.0.1:53]
    ordinary.example.com: [9.9.9.9]
    off.example.com: [9.9.9.9]
`
	out, _, err := TransformProfile([]byte(raw), options)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := yaml.Unmarshal(out, &document); err != nil {
		t.Fatal(err)
	}
	dns := document["dns"].(map[string]any)
	policy := dns["nameserver-policy"].(map[string]any)
	managed := stringSlice(policy["+.db.example.com"])
	if len(managed) != 1 || managed[0] != "127.0.0.1:15353#DIRECT" {
		t.Fatalf("managed resolver must be exclusive and direct: %v", managed)
	}
	for _, key := range []string{"db.example.com", "child.db.example.com", "+.deep.db.example.com", "*.db.example.com"} {
		if _, ok := policy[key]; ok {
			t.Errorf("conflicting policy retained: %s", key)
		}
	}
	for _, key := range []string{"+.example.com", "ordinary.example.com", "off.example.com"} {
		if _, ok := policy[key]; !ok {
			t.Errorf("unrelated policy removed: %s", key)
		}
	}
	hosts := document["hosts"].(map[string]any)
	if len(hosts) != 1 || hosts["ordinary.example.com"] != "10.0.0.5" {
		t.Fatalf("hosts filtering failed: %v", hosts)
	}
	if dns["ipv6"] != false || dns["use-system-hosts"] != false || dns["fake-ip-filter-mode"] != "blacklist" {
		t.Fatalf("DNS safety settings: %v", dns)
	}
	if !containsString(stringSlice(dns["fake-ip-filter"]), "+.db.example.com") {
		t.Fatalf("managed suffix missing from fake filter: %v", dns)
	}
}

func TestProfileManagedDNSPinsDirectWhenSourceRespectsRules(t *testing.T) {
	options := profileOptions()
	options.ManagedDNS = ManagedDNSSettings{Enabled: true, ListenAddress: "127.0.0.1:5359"}
	options.RouteRules = []RouteRule{{Enabled: true, Kind: "domain", Match: "mysql.corp.example"}}
	options.ProfileOverrides = `dns:
  respect-rules: true
  nameserver-policy:
    ordinary.example.com: [9.9.9.9]
    'geosite:cn': [223.5.5.5]
`
	out, _, err := TransformProfile([]byte(sampleProfile), options)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := yaml.Unmarshal(out, &document); err != nil {
		t.Fatal(err)
	}
	dns := document["dns"].(map[string]any)
	if dns["respect-rules"] != true {
		t.Fatalf("source respect-rules changed: %v", dns)
	}
	policy := dns["nameserver-policy"].(map[string]any)
	managed := stringSlice(policy["+.mysql.corp.example"])
	if len(managed) != 1 || managed[0] != "127.0.0.1:5359#DIRECT" {
		t.Fatalf("managed resolver must be direct-only: %v", managed)
	}
	if got := stringSlice(policy["ordinary.example.com"]); len(got) != 1 || got[0] != "9.9.9.9" {
		t.Fatalf("ordinary policy changed: %v", got)
	}
	if got := stringSlice(policy["geosite:cn"]); len(got) != 1 || got[0] != "223.5.5.5" {
		t.Fatalf("geosite policy changed: %v", got)
	}
}

func TestProfileManagedDNSKeepsPinnedAddresses(t *testing.T) {
	options := profileOptions()
	options.ManagedDNS = ManagedDNSSettings{Enabled: true, ListenAddress: "127.0.0.1:5359"}
	options.RouteRules = []RouteRule{{Enabled: true, Kind: "domain", Match: "corp.example"}}
	options.ProfileOverrides = "hosts:\n  stale.corp.example: 10.0.0.9\n  keep.example: 192.0.2.9\n"
	options.HostOverrides = "app.corp.example 203.0.113.10"
	out, _, err := TransformProfile([]byte(sampleProfile), options)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := yaml.Unmarshal(out, &document); err != nil {
		t.Fatal(err)
	}
	hosts, ok := document["hosts"].(map[string]any)
	if !ok {
		t.Fatalf("hosts missing: %s", out)
	}
	if hosts["app.corp.example"] != "203.0.113.10" {
		t.Fatalf("pinned address was dropped: %v", hosts)
	}
	if _, present := hosts["stale.corp.example"]; present {
		t.Fatalf("inherited hosts for a managed domain must be dropped: %v", hosts)
	}
	if hosts["keep.example"] != "192.0.2.9" {
		t.Fatalf("unrelated hosts entry changed: %v", hosts)
	}
	dns := document["dns"].(map[string]any)
	if dns["use-hosts"] != true {
		t.Fatalf("managed profile must keep hosts enabled: %v", dns)
	}
}

func TestProfileManagedDNSPrecedesMatchersAndPreservesSourceOrder(t *testing.T) {
	options := profileOptions()
	options.ManagedDNS = ManagedDNSSettings{Enabled: true, ListenAddress: "127.0.0.1:15353"}
	options.RouteRules = []RouteRule{{Enabled: true, Kind: "domain", Match: "db.example.com"}}
	options.ProfileOverrides = `dns:
  nameserver-policy:
    'geosite:cn': [223.5.5.5]
    child.db.example.com: [8.8.8.8]
    ordinary.example.com: [9.9.9.9]
    'rule-set:private,corp': [10.0.0.53]
    '+.example.com': [1.1.1.1]
    'geosite:geolocation-!cn': [8.8.4.4]
`
	out, _, err := TransformProfile([]byte(sampleProfile), options)
	if err != nil {
		t.Fatal(err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	policy := field(field(doc.Content[0], "dns"), "nameserver-policy")
	if policy.Content[0].Value != "+.db.example.com" {
		t.Fatalf("managed suffix is not first: %s", out)
	}
	// sampleProfile already owns +.example.org, so only the relative order of the
	// source entries matters; generation may add unrelated keys around them.
	// Explicit names keep their source order and every category entry follows
	// them, because mihomo matches the policy list top-down.
	positions := map[string]int{}
	for i := 0; i+1 < len(policy.Content); i += 2 {
		if _, seen := positions[policy.Content[i].Value]; !seen {
			positions[policy.Content[i].Value] = i
		}
	}
	ordered := []string{"+.example.org", "ordinary.example.com", "+.example.com", "geosite:cn", "rule-set:private,corp", "geosite:geolocation-!cn"}
	for i, key := range ordered {
		position, ok := positions[key]
		if !ok {
			t.Fatalf("source policy %s missing: %s", key, out)
		}
		if i > 0 && position <= positions[ordered[i-1]] {
			t.Fatalf("source order changed at %s: %s", key, out)
		}
		var resolvers []string
		if err := policy.Content[position+1].Decode(&resolvers); err != nil || len(resolvers) == 0 {
			t.Fatalf("source policy %s lost its resolver: %v (%v)", key, resolvers, err)
		}
	}
	if field(policy, "child.db.example.com") != nil {
		t.Fatal("more-specific source name survived")
	}
}

func TestProfileManagedDNSRejectsAmbiguousOverrides(t *testing.T) {
	for _, override := range []string{
		"dns:\n  nameserver-policy:\n    '*.*.example.com': [8.8.8.8]\n",
		"dns:\n  nameserver-policy:\n    '*.example.com': [8.8.8.8]\n",
		"hosts:\n  '+.example.com': 10.0.0.1\n",
		"hosts:\n  '*.example.com': 10.0.0.1\n",
		"dns:\n  <<: {nameserver-policy: {db.example.com: [8.8.8.8]}}\n",
		"<<: {hosts: {db.example.com: 10.0.0.1}}\n",
	} {
		t.Run(override, func(t *testing.T) {
			options := profileOptions()
			options.ManagedDNS = ManagedDNSSettings{Enabled: true, ListenAddress: "127.0.0.1:15353"}
			options.RouteRules = []RouteRule{{Enabled: true, Kind: "domain", Match: "db.example.com"}}
			options.ProfileOverrides = override
			if _, _, err := TransformProfile([]byte(sampleProfile), options); err == nil {
				t.Fatal("ambiguous source configuration accepted")
			}
		})
	}
}

func TestProfileManagedDNSInactivePreservesSource(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		options := profileOptions()
		options.ManagedDNS = ManagedDNSSettings{Enabled: enabled, ListenAddress: "127.0.0.1:15353"}
		options.RouteRules = []RouteRule{{Enabled: !enabled, Kind: "domain", Match: "db.example.com"}}
		options.ProfileOverrides = "hosts:\n  db.example.com: 10.0.0.1\ndns:\n  use-system-hosts: true\n  nameserver-policy:\n    'geosite:cn': [8.8.8.8]\n"
		out, _, err := TransformProfile([]byte(sampleProfile), options)
		if err != nil {
			t.Fatal(err)
		}
		var document map[string]any
		if err := yaml.Unmarshal(out, &document); err != nil {
			t.Fatal(err)
		}
		dns := document["dns"].(map[string]any)
		if dns["use-system-hosts"] != true || document["hosts"].(map[string]any)["db.example.com"] != "10.0.0.1" {
			t.Fatalf("inactive managed DNS changed hosts: %s", out)
		}
		if _, ok := dns["nameserver-policy"].(map[string]any)["geosite:cn"]; !ok {
			t.Fatalf("inactive managed DNS removed source policy: %s", out)
		}
	}
}

func TestProfileManagedDNSValidatesListener(t *testing.T) {
	for _, address := range []string{"", "127.0.0.1", "127.0.0.1:0", "192.0.2.1:53", "https://dns.example.com/dns-query", "[::1]:53"} {
		options := profileOptions()
		options.ManagedDNS = ManagedDNSSettings{Enabled: true, ListenAddress: address}
		options.RouteRules = []RouteRule{{Enabled: true, Kind: "domain", Match: "db.example.com"}}
		if _, _, err := TransformProfile([]byte(sampleProfile), options); err == nil {
			t.Errorf("invalid listener accepted: %q", address)
		}
	}
}

func TestProfileManagedDNSAllDomainsUseListenerDirect(t *testing.T) {
	for _, respectRules := range []string{"false", "true"} {
		t.Run("respect-rules="+respectRules, func(t *testing.T) {
			options := profileOptions()
			options.ManagedDNS = ManagedDNSSettings{Enabled: true, ListenAddress: "127.0.0.1:5359"}
			domains := []string{"a.corp.example", "b.corp.example", "c.corp.example", "d.corp.example", "e.corp.example", "f.corp.example", "g.corp.example"}
			options.ProfileOverrides = "dns:\n  respect-rules: " + respectRules + "\n  nameserver-policy:\n    'geosite:cn': [127.0.0.1:53]\n    'rule-set:corp': [127.0.0.1:7874]\n"
			for _, domain := range domains {
				options.RouteRules = append(options.RouteRules, RouteRule{Enabled: true, Kind: "domain", Match: domain})
			}
			out, _, err := TransformProfile([]byte(sampleProfile), options)
			if err != nil {
				t.Fatal(err)
			}
			var doc yaml.Node
			if err := yaml.Unmarshal(out, &doc); err != nil {
				t.Fatal(err)
			}
			dns := field(doc.Content[0], "dns")
			policy := field(dns, "nameserver-policy")
			var filter []string
			if err := field(dns, "fake-ip-filter").Decode(&filter); err != nil {
				t.Fatal(err)
			}
			for i, domain := range domains {
				if policy.Content[2*i].Value != "+."+domain {
					t.Fatalf("managed domain must precede all source policies: %s", out)
				}
				var upstreams []string
				if err := policy.Content[2*i+1].Decode(&upstreams); err != nil || len(upstreams) != 1 || upstreams[0] != "127.0.0.1:5359#DIRECT" {
					t.Fatalf("%s must use only listener#DIRECT, got %v (%v)", domain, upstreams, err)
				}
				if !containsString(filter, "+."+domain) {
					t.Fatalf("managed fake-IP exception missing for %s: %v", domain, filter)
				}
			}
		})
	}
}

func TestProfileManagedDNSDisabledRegeneratesFromSource(t *testing.T) {
	options := profileOptions()
	options.ManagedDNS = ManagedDNSSettings{Enabled: true, ListenAddress: "127.0.0.1:5359"}
	options.RouteRules = []RouteRule{{Enabled: true, Kind: "domain", Match: "db.example.com"}}
	options.ProfileOverrides = "hosts:\n  db.example.com: 10.0.0.1\ndns:\n  use-system-hosts: true\n  nameserver-policy:\n    child.db.example.com: [9.9.9.9]\n"
	active, _, err := TransformProfile([]byte(sampleProfile), options)
	if err != nil || !strings.Contains(string(active), "127.0.0.1:5359#DIRECT") {
		t.Fatalf("active managed policy missing: %s (%v)", active, err)
	}
	options.ManagedDNS.Enabled = false
	for _, ruleEnabled := range []bool{true, false} {
		options.RouteRules[0].Enabled = ruleEnabled
		out, _, err := TransformProfile([]byte(sampleProfile), options)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(out), "127.0.0.1:5359") {
			t.Fatalf("disabled managed listener retained: %s", out)
		}
		var document map[string]any
		if err := yaml.Unmarshal(out, &document); err != nil {
			t.Fatal(err)
		}
		dns := document["dns"].(map[string]any)
		policy := dns["nameserver-policy"].(map[string]any)
		if dns["use-system-hosts"] != true || document["hosts"].(map[string]any)["db.example.com"] != "10.0.0.1" {
			t.Fatalf("managed hosts restrictions survived disabling: %s", out)
		}
		if got := stringSlice(policy["child.db.example.com"]); len(got) != 1 || got[0] != "9.9.9.9" {
			t.Fatalf("source child policy not restored: %v", got)
		}
		if got := containsString(stringSlice(dns["fake-ip-filter"]), "+.db.example.com"); got != ruleEnabled {
			t.Fatalf("fake-IP exception must follow direct rule after managed DNS disabled: enabled=%t filter=%v", ruleEnabled, dns["fake-ip-filter"])
		}
		if !ruleEnabled {
			if _, exists := policy["+.db.example.com"]; exists {
				t.Fatalf("managed-only suffix policy survived disabling: %s", out)
			}
		}
	}
}

func TestProfileKeepsSourceResolversOutsideTun(t *testing.T) {
	options := profileOptions()
	raw := `proxies:
  - {name: test-node, type: vless, server: example.com, port: 443, uuid: test-only}
proxy-groups:
  - {name: PROXY, type: select, proxies: [test-node]}
rules:
  - MATCH,PROXY
dns:
  default-nameserver: [203.0.113.53]
  nameserver: [udp://198.51.100.53:53#DIRECT]
  proxy-server-nameserver: [192.0.2.53#WLAN]
  nameserver-policy:
    '+.example.com': [192.0.2.54#DIRECT]
    '+.local': [127.0.0.1:5359#DIRECT]
`
	out, _, err := TransformProfile([]byte(raw), options)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := yaml.Unmarshal(out, &document); err != nil {
		t.Fatal(err)
	}
	tun := document["tun"].(map[string]any)
	excluded := stringSlice(tun["route-exclude-address"])
	for _, want := range []string{"203.0.113.53/32", "198.51.100.53/32", "192.0.2.53/32", "192.0.2.54/32"} {
		if !containsString(excluded, want) {
			t.Fatalf("resolver %s missing from TUN exclusions: %v", want, excluded)
		}
	}
	if containsString(excluded, "127.0.0.1/32") {
		t.Fatalf("loopback listener must not become a physical route: %v", excluded)
	}
}

func TestFakeFilterAddsExceptionForEveryEnabledDomainRule(t *testing.T) {
	options := profileOptions()
	options.RouteRules = []RouteRule{
		{ID: "mysql", Match: "mysql.example.com", Kind: "domain", TargetID: "wired", TargetName: "Ethernet", DNS: "10.0.0.53", Enabled: true},
		{ID: "off", Match: "off.example.com", Kind: "domain", TargetID: "wired", TargetName: "Ethernet", DNS: "10.0.0.53", Enabled: false},
	}
	transformed, _, err := TransformProfile([]byte(sampleProfile), options)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err = yaml.Unmarshal(transformed, &document); err != nil {
		t.Fatal(err)
	}
	dns := document["dns"].(map[string]any)
	filter := strings.Join(stringSlice(dns["fake-ip-filter"]), "\n")
	if !strings.Contains(filter, "+.mysql.example.com") {
		t.Fatalf("fake-ip-filter=%s", filter)
	}
	if strings.Contains(filter, "off.example.com") {
		t.Fatalf("disabled rule leaked into filter=%s", filter)
	}
	policy := dns["nameserver-policy"].(map[string]any)
	if _, ok := policy["+.mysql.example.com"]; !ok {
		t.Fatalf("nameserver-policy=%v", policy)
	}
}
