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
	if !strings.Contains(raw, "192.168.30.1#DIRECT") || !strings.Contains(raw, "192.168.43.1#WLAN") {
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
	if strings.Contains(raw, "#WLAN") || strings.Contains(raw, "192.168.43.1") {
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
	for _, key := range []string{"direct-nameserver", "proxy-server-nameserver"} {
		servers := stringSlice(dns[key])
		if len(servers) != 1 || servers[0] != "192.168.43.1#WLAN" {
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
