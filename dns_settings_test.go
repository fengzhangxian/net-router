package main

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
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

func TestDNSManualValidation(t *testing.T) {
	for _, value := range []string{"", "bad-host", "0.0.0.0", "1.1.1.1#GROUP"} {
		err := validateDNSSettings(DNSSettings{Enabled: true, DirectServers: value, NodeAuto: true})
		if err == nil {
			t.Fatalf("invalid DNS accepted: %q", value)
		}
	}
}
