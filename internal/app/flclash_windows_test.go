package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestAddWifiNetworksExcludesHotspotFromTun(t *testing.T) {
	options := ProfileOptions{
		Wifi:       "WLAN",
		Exclusions: "192.168.30.0/24\n10.7.0.0/24",
	}
	snapshot := fixture()
	snapshot.Adapters[1].Addresses = []string{"192.168.0.41/24", "fe80::1/64"}
	got := addWifiNetworks(options, snapshot)
	if !strings.Contains(got.Exclusions, "192.168.0.0/24") {
		t.Fatalf("hotspot network missing from exclusions: %q", got.Exclusions)
	}
	if strings.Count(got.Exclusions, "10.7.0.0/24") != 1 {
		t.Fatalf("existing exclusions changed: %q", got.Exclusions)
	}
}

func TestBuildFlClashProfileWifiMode(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source.yaml")
	raw := `proxies:
  - {name: overseas, type: vless, server: 203.0.113.10, port: 443, uuid: test-only}
rules:
  - MATCH,PROXY
`
	if err := os.WriteFile(source, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	built, err := buildFlClashProfile(root, source, ProfileOptions{Mode: "wifi", Wifi: "WLAN", CompanyDNS: "192.168.43.1"})
	if err != nil {
		t.Fatal(err)
	}
	if built.RuntimeName != "flclash-wifi-runtime.yaml" {
		t.Fatalf("wifi runtime = %s", built.RuntimeName)
	}
	var document map[string]any
	if err = yaml.Unmarshal(built.Data, &document); err != nil {
		t.Fatal(err)
	}
	if document["interface-name"] != "WLAN" {
		t.Fatalf("wifi root interface = %v", document["interface-name"])
	}
	node := document["proxies"].([]any)[0].(map[string]any)
	if node["interface-name"] != "WLAN" {
		t.Fatalf("wifi node interface = %v", node)
	}
	if rules := stringSlice(document["rules"]); !containsString(rules, "MATCH,PROXY") || containsString(rules, "MATCH,DIRECT") {
		t.Fatalf("wifi rules changed: %v", rules)
	}
}

func TestResolveProxyEndpointsHandlesLiteralServerWithoutDNS(t *testing.T) {
	got := resolveProxyEndpoints([]string{"203.0.113.10", "2001:db8::1"}, "")
	if len(got) != 1 || got[0] != "203.0.113.10/32" {
		t.Fatalf("literal proxy endpoint = %v", got)
	}
}

func TestAddWifiNetworksExcludesAllActivePhysicalLANs(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters[0].Addresses = []string{"192.168.30.133/24"}
	snapshot.Adapters[1].Addresses = []string{"192.168.0.41/24"}
	got := addWifiNetworks(ProfileOptions{Wired: "Ethernet"}, snapshot)
	if !strings.Contains(got.Exclusions, "192.168.30.0/24") || !strings.Contains(got.Exclusions, "192.168.0.0/24") {
		t.Fatalf("expected both active physical LANs excluded, got %q", got.Exclusions)
	}
}
