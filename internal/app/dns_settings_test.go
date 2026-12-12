package app

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
	"net-router/internal/network"
)

func TestDNSMigrationPreservesOtherOverrides(t *testing.T) {
	s := AppSettings{ProfileOverrides: `log-level: warning
dns:
  direct-nameserver: [192.168.30.1#DIRECT]
  direct-nameserver-follow-policy: false
  proxy-server-nameserver: [192.168.0.1#WLAN]
  nameserver-policy:
    geosite:cn: [192.168.30.1#DIRECT]
    +.custom.example: [10.0.0.53]
`}
	if err := migrateDNSSettings(&s); err != nil {
		t.Fatal(err)
	}
	if s.DNS == nil || !s.DNS.Enabled || !s.DNS.DomesticDirect || s.DNS.DirectServers != "192.168.30.1" || s.DNS.NodeServers != "192.168.0.1" {
		t.Fatalf("migration=%+v", s.DNS)
	}
	if strings.Contains(s.ProfileOverrides, "direct-nameserver") || strings.Contains(s.ProfileOverrides, "geosite:cn") || !strings.Contains(s.ProfileOverrides, "custom.example") || !strings.Contains(s.ProfileOverrides, "log-level") {
		t.Fatal(s.ProfileOverrides)
	}
	store := AppSettingsStore{Root: t.TempDir()}
	if err := store.Save(s); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Load()
	if err != nil || loaded.DNS == nil || loaded.DNS.NodeServers != s.DNS.NodeServers {
		t.Fatalf("roundtrip=%+v %v", loaded.DNS, err)
	}
}

func TestDNSAutoUsesAdaptersAndFallback(t *testing.T) {
	snap := fixture()
	snap.Adapters[0].DNS = []string{"192.168.30.1"}
	snap.Adapters[1].DNS = []string{"192.168.43.1"}
	scheme := DesktopScheme{Mode: "split", WiredID: "wired", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN"}
	d := defaultDNSSettings()
	d.Enabled = true
	s := AppSettings{DNS: &d, ProfileOverrides: "log-level: warning"}
	raw, err := settingsProfileOverrides(s, scheme, snap)
	if err != nil {
		t.Fatal(err)
	}
	wifiBind := "#" + proxyBindInterfaceName("wifi", "WLAN")
	if !strings.Contains(raw, "192.168.30.1#DIRECT") || !strings.Contains(raw, "192.168.43.1"+wifiBind) {
		t.Fatal(raw)
	}
	scheme.Mode = "wired"
	snap.Adapters[1].Up = false
	d.NodeAuto = false
	d.NodeServers = "192.168.43.1"
	raw, err = settingsProfileOverrides(s, scheme, snap)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, wifiBind) || strings.Contains(raw, "192.168.43.1") {
		t.Fatal(raw)
	}
	var doc map[string]any
	if err = yaml.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["log-level"] != "warning" {
		t.Fatal("unrelated override lost")
	}
}

func TestDNSWifiModeUsesWifiAdapter(t *testing.T) {
	snap := fixture()
	snap.Adapters[0].DNS = []string{"192.168.30.1"}
	snap.Adapters[1].DNS = []string{"192.168.43.1"}
	scheme := DesktopScheme{Mode: "wifi", WiredID: "wired", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN"}
	d := defaultDNSSettings()
	d.Enabled = true
	raw, err := settingsProfileOverrides(AppSettings{DNS: &d}, scheme, snap)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err = yaml.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatal(err)
	}
	dns := doc["dns"].(map[string]any)
	wifiBind := "#" + proxyBindInterfaceName("wifi", "WLAN")
	for _, key := range []string{"direct-nameserver", "proxy-server-nameserver"} {
		servers := stringSlice(dns[key])
		if len(servers) != 1 || servers[0] != "192.168.43.1"+wifiBind {
			t.Fatalf("wifi mode %s = %v", key, servers)
		}
	}
	if strings.Contains(raw, "192.168.30.1") {
		t.Fatalf("wifi mode used the wired DNS: %s", raw)
	}
}

func TestWifiModeCompanyDNSUsesWifiAdapter(t *testing.T) {
	snap := fixture()
	snap.Adapters[0].DNS = []string{"192.168.30.1"}
	snap.Adapters[1].DNS = []string{"fe80::1", "127.0.0.1", "192.168.43.1"}
	scheme := DesktopScheme{WiredID: "wired", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN"}
	base := ProfileOptions{Wifi: "WLAN", Wired: "Ethernet", CompanyDNS: "192.168.30.1"}
	options, err := profileOptionsForMode(AppSettings{}, scheme, snap, base, "wifi")
	if err != nil {
		t.Fatal(err)
	}
	if options.CompanyDNS != "192.168.43.1" {
		t.Fatalf("wifi mode CompanyDNS = %s", options.CompanyDNS)
	}
	out, _, err := TransformProfile([]byte(sampleProfile), options)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "192.168.43.1#DIRECT") || strings.Contains(string(out), "192.168.30.1") {
		t.Fatalf("wifi mode nameserver-policy uses wrong DNS:\n%s", out)
	}
	split, err := profileOptionsForMode(AppSettings{}, scheme, snap, base, "split")
	if err != nil || split.CompanyDNS != "192.168.30.1" {
		t.Fatalf("split mode CompanyDNS changed: %s %v", split.CompanyDNS, err)
	}
}

func TestWifiModeCompanyDNSRequiresWifiDNS(t *testing.T) {
	scheme := DesktopScheme{WiredID: "wired", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN"}
	base := ProfileOptions{Wifi: "WLAN", Wired: "Ethernet", CompanyDNS: "192.168.30.1"}
	cases := map[string]func(*network.Snapshot){
		"no DNS":       func(s *network.Snapshot) { s.Adapters[1].DNS = nil },
		"only invalid": func(s *network.Snapshot) { s.Adapters[1].DNS = []string{"0.0.0.0", "::1"} },
		"adapter down": func(s *network.Snapshot) { s.Adapters[1].DNS = []string{"192.168.43.1"}; s.Adapters[1].Up = false },
		"missing":      func(s *network.Snapshot) { s.Adapters = s.Adapters[:1] },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			snap := fixture()
			snap.Adapters[0].DNS = []string{"192.168.30.1"}
			mutate(&snap)
			if _, err := profileOptionsForMode(AppSettings{}, scheme, snap, base, "wifi"); err == nil {
				t.Fatal("wifi mode silently fell back to the wired DNS")
			}
		})
	}
}

func TestDirectWifiModeDoesNotRequireLineDNS(t *testing.T) {
	scheme := DesktopScheme{WiredID: "wired", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN"}
	snap := fixture()
	snap.Adapters[1].DNS = nil
	settings := AppSettings{DNS: &DNSSettings{Enabled: true, DirectAuto: true, NodeAuto: true}}
	options, err := profileOptionsForMode(settings, scheme, snap, ProfileOptions{Wifi: "WLAN", CompanyDNS: "192.168.30.1", DirectOnly: true}, "wifi")
	if err != nil {
		t.Fatalf("direct wifi mode required unusable DNS: %v", err)
	}
	if options.CompanyDNS != "192.168.30.1" {
		t.Fatalf("direct wifi mode replaced the stored fallback DNS: %s", options.CompanyDNS)
	}
}

func TestDNSManualValidation(t *testing.T) {
	for _, value := range []string{"", "bad-host", "0.0.0.0", "1.1.1.1#GROUP"} {
		err := validateDNSSettings(DNSSettings{Enabled: true, DirectServers: value, NodeAuto: true})
		if err == nil {
			t.Fatalf("invalid DNS accepted: %q", value)
		}
	}
}

func TestParseDNSServersAcceptsSupportedEndpoints(t *testing.T) {
	cases := []struct {
		input string
		want  []string
	}{
		{"1.1.1.1", []string{"1.1.1.1"}},
		{"1.1.1.1, 8.8.8.8;9.9.9.9", []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"}},
		{"1.1.1.1\n1.1.1.1\r\n", []string{"1.1.1.1"}},
		{"https://dns.google/dns-query", []string{"https://dns.google/dns-query"}},
		{"https://dns.google/dns-query?ct=application/dns-message", []string{"https://dns.google/dns-query?ct=application/dns-message"}},
		{"HTTPS://DNS.Google/dns-query", []string{"https://dns.google/dns-query"}},
		{"tls://1.1.1.1", []string{"tls://1.1.1.1"}},
		{"tls://dns.example.com:853", []string{"tls://dns.example.com:853"}},
		{"tls://resolver tcp://dns_local:53", []string{"tls://resolver", "tcp://dns_local:53"}},
		{"https://dns.example./dns-query?a=b,c;d=e\ttls://resolver", []string{"https://dns.example./dns-query?a=b,c;d=e", "tls://resolver"}},
		{"tls://[2001:db8::1]:853", []string{"tls://[2001:db8::1]:853"}},
		{"tcp://dns.example.com:5353", []string{"tcp://dns.example.com:5353"}},
		{"1.1.1.1\nhttps://doh.example/dns-query?name=a,b", []string{"1.1.1.1", "https://doh.example/dns-query?name=a,b"}},
	}
	for _, c := range cases {
		got, err := parseDNSServers(c.input)
		if err != nil {
			t.Fatalf("parse %q: %v", c.input, err)
		}
		if strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Fatalf("parse %q = %v, want %v", c.input, got, c.want)
		}
	}
}

func TestParseDNSServersRejectsInvalidEndpoints(t *testing.T) {
	invalid := []string{
		"https://user@dns.example/dns-query",
		"https://dns.example/dns-query#DIRECT",
		"tls://dns.example#WLAN",
		"udp://8.8.8.8",
		"https://",
		"https://:443/dns-query",
		"https://dns.example:abc/dns-query",
		"https://dns.example:",
		"https://dns.example:/dns-query",
		"tls://dns.example:853:853",
		"tcp://2001:db8::1",
		"tls://[dns.example]:853",
		"https://dns..example/dns-query",
		"https://.example/dns-query",
		"https://-dns.example/dns-query",
		"https://dns!example/dns-query",
		"tls://[::ffff:127.0.0.1]:853",
		"127.0.0.1",
		"0.0.0.0",
		"224.0.0.1",
		"tls://dns.example:0",
		"tls://dns.example:65536",
		"tls://dns.example:853/path",
		"tls://dns.example:853?x=1",
		"tcp://dns.example?x=1",
		"https://127.0.0.1/dns-query",
		"tcp://0.0.0.0:53",
		"tls://224.0.0.1",
	}
	for _, value := range invalid {
		if got, err := parseDNSServers(value); err == nil {
			t.Fatalf("invalid endpoint accepted: %q -> %v", value, got)
		}
	}
}

func TestDNSOverridesBindEndpointServersToLine(t *testing.T) {
	snap := fixture()
	scheme := DesktopScheme{Mode: "split", WiredID: "wired", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN"}
	d := defaultDNSSettings()
	d.Enabled = true
	d.DirectAuto = false
	d.NodeAuto = false
	d.DirectServers = "https://doh.example/dns-query?ct=application/dns-message\ntls://dot.example:853"
	d.NodeServers = "tcp://1.1.1.1:53"
	raw, err := settingsProfileOverrides(AppSettings{DNS: &d}, scheme, snap)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err = yaml.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatal(err)
	}
	dns := doc["dns"].(map[string]any)
	direct := stringSlice(dns["direct-nameserver"])
	wantDirect := []string{
		"https://doh.example/dns-query?ct=application/dns-message#DIRECT",
		"tls://dot.example:853#DIRECT",
	}
	if strings.Join(direct, "|") != strings.Join(wantDirect, "|") {
		t.Fatalf("direct-nameserver = %v", direct)
	}
	node := stringSlice(dns["proxy-server-nameserver"])
	wantNode := "tcp://1.1.1.1:53#" + proxyBindInterfaceName("wifi", "WLAN")
	if len(node) != 1 || node[0] != wantNode {
		t.Fatalf("proxy-server-nameserver = %v", node)
	}
}

func TestDNSHostOverridesWriteHosts(t *testing.T) {
	snap := fixture()
	scheme := DesktopScheme{Mode: "split", WiredID: "wired", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN"}
	d := defaultDNSSettings()
	d.Enabled = true
	d.DirectAuto = false
	d.DirectServers = "https://doh.example/dns-query"
	d.NodeAuto = false
	d.NodeServers = "1.1.1.1"
	d.HostOverrides = "app.example.com 203.0.113.10\n*.corp.example 10.20.0.5\n# 注释\napp.example.com=203.0.113.11"
	s := AppSettings{DNS: &d, ProfileOverrides: "hosts:\n  keep.example: 192.0.2.9\ndns:\n  geoip: false\n"}
	raw, err := settingsProfileOverrides(s, scheme, snap)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err = yaml.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatal(err)
	}
	hosts, ok := doc["hosts"].(map[string]any)
	if !ok {
		t.Fatalf("hosts missing: %s", raw)
	}
	want := map[string]string{
		"keep.example":    "192.0.2.9",
		"app.example.com": "203.0.113.11",
		"*.corp.example":  "10.20.0.5",
	}
	if len(hosts) != len(want) {
		t.Fatalf("hosts = %v", hosts)
	}
	for name, address := range want {
		if hosts[name] != address {
			t.Fatalf("hosts[%s] = %v, want %s", name, hosts[name], address)
		}
	}
	if doc["dns"].(map[string]any)["geoip"] != false {
		t.Fatalf("other overrides lost: %s", raw)
	}
}

func TestDNSHostOverridesRejectInvalidLines(t *testing.T) {
	for _, value := range []string{
		"app.example.com",
		"app.example.com 203.0.113.10 extra",
		"app.example.com not-an-address",
		"app.example.com 127.0.0.1",
		"app.example.com 224.0.0.1",
		"bad..example.com 203.0.113.10",
	} {
		d := defaultDNSSettings()
		d.Enabled = true
		d.HostOverrides = value
		if err := validateDNSSettings(d); err == nil {
			t.Fatalf("accepted %q", value)
		}
	}
}

func TestDNSMigrationIgnoresEndpointOverrides(t *testing.T) {
	for _, server := range []string{
		"https://doh.example/dns-query", "tls://dot.example:853", "tcp://dns.example:53",
		"127.0.0.1", "0.0.0.0", "224.0.0.1",
	} {
		t.Run(server, func(t *testing.T) {
			overrides := "dns:\n  direct-nameserver: [" + server + "#DIRECT]\n  proxy-server-nameserver: [1.1.1.1#WLAN]\n"
			s := AppSettings{ProfileOverrides: overrides}
			if err := migrateDNSSettings(&s); err != nil {
				t.Fatal(err)
			}
			if s.DNS != nil {
				t.Fatalf("custom or invalid overrides migrated into settings: %+v", s.DNS)
			}
			if s.ProfileOverrides != overrides {
				t.Fatalf("overrides rewritten:\n%s", s.ProfileOverrides)
			}
		})
	}
}

func TestWifiModeStripsWiredPublicRuleExclusionsButKeepsVPNAndPrivate(t *testing.T) {
	snapshot := network.Snapshot{
		Adapters: []network.Adapter{
			{ID: "wired", Name: "Ethernet", Kind: "Ethernet", Up: false},
			{ID: "wifi", Name: "WLAN", Kind: "Wi-Fi", Up: true, DNS: []string{"192.168.0.1"}},
			{ID: "vpn", Name: "OpenVPN", Kind: "Virtual", Tunnel: true, Up: true},
		},
	}
	scheme := DesktopScheme{Mode: "split", WiredID: "wired", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN"}
	base := ProfileOptions{
		Wired:      "Ethernet",
		Wifi:       "WLAN",
		CompanyDNS: "192.168.30.1",
		Exclusions: "198.51.100.0/24\n192.0.2.0/24\n10.80.0.0/16\n192.168.30.0/24\n100.66.1.0/24",
		RouteRules: []RouteRule{
			{ID: "wired-pub", Match: "198.51.100.0/24", Kind: "ip", TargetID: "wired", TargetName: "Ethernet", Enabled: true},
			{ID: "wired-pub-2", Match: "192.0.2.0/24", Kind: "ip", TargetID: "wired", TargetName: "Ethernet", Enabled: true},
			{ID: "wired-priv", Match: "192.168.0.0/16", Kind: "ip", TargetID: "wired", TargetName: "Ethernet", Enabled: true},
			{ID: "vpn-rule", Match: "10.80.0.0/16", Kind: "ip", TargetID: "vpn", TargetName: "OpenVPN", Enabled: true},
			{ID: "vpn-pub", Match: "203.0.113.44/32", Kind: "ip", TargetID: "vpn", TargetName: "OpenVPN", Enabled: true},
		},
		RulePrefixes: []string{"198.51.100.0/24", "192.0.2.0/24", "10.80.0.0/16", "203.0.113.44/32"},
	}
	got, err := profileOptionsForMode(AppSettings{}, scheme, snapshot, base, "wifi")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got.Exclusions, "198.51.100.0/24") || strings.Contains(got.Exclusions, "192.0.2.0/24") {
		t.Fatalf("wired public exclusions leaked into wifi mode: %q", got.Exclusions)
	}
	for _, keep := range []string{"10.80.0.0/16", "192.168.30.0/24", "100.66.1.0/24"} {
		if !strings.Contains(got.Exclusions, keep) {
			t.Fatalf("private/VPN exclusion %s was dropped in wifi mode: %q", keep, got.Exclusions)
		}
	}
	if containsString(got.RulePrefixes, "198.51.100.0/24") || containsString(got.RulePrefixes, "192.0.2.0/24") {
		t.Fatalf("wired public rule prefixes leaked into wifi mode: %v", got.RulePrefixes)
	}
	if !containsString(got.RulePrefixes, "203.0.113.44/32") || !containsString(got.RulePrefixes, "10.80.0.0/16") {
		t.Fatalf("VPN rule prefixes were dropped in wifi mode: %v", got.RulePrefixes)
	}
	if len(got.RouteRules) != 2 || got.RouteRules[0].ID != "vpn-rule" || got.RouteRules[1].ID != "vpn-pub" {
		t.Fatalf("unexpected wifi route rules: %+v", got.RouteRules)
	}
}

func TestProfileOptionsIncludeLineProbeExclusions(t *testing.T) {
	snapshot := fixture()
	scheme := DesktopScheme{WiredID: "wired", WifiID: "wifi", Mode: "split"}
	got, err := profileOptionsForMode(AppSettings{
		LineProbeTargets: []string{"119.29.29.29:443", "223.5.5.5:443"},
	}, scheme, snapshot, ProfileOptions{}, "split")
	if err != nil {
		t.Fatalf("profileOptionsForMode error: %v", err)
	}
	for _, want := range []string{"119.29.29.29/32", "223.5.5.5/32"} {
		if !strings.Contains(got.Exclusions, want) {
			t.Fatalf("expected probe target %s in Exclusions, got %q", want, got.Exclusions)
		}
	}
	disabled, err := profileOptionsForMode(AppSettings{
		LineProbeDisabled: true,
		LineProbeTargets:  []string{"119.29.29.29:443"},
	}, scheme, snapshot, ProfileOptions{}, "split")
	if err != nil {
		t.Fatalf("profileOptionsForMode disabled error: %v", err)
	}
	if strings.Contains(disabled.Exclusions, "119.29.29.29/32") {
		t.Fatalf("disabled probe target leaked into Exclusions: %q", disabled.Exclusions)
	}
}
