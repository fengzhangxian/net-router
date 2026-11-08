package main

import (
	"strings"
	"testing"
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

func TestResolveProxyEndpointsHandlesLiteralServerWithoutDNS(t *testing.T) {
	got := resolveProxyEndpoints([]string{"203.0.113.10", "2001:db8::1"}, "")
	if len(got) != 1 || got[0] != "203.0.113.10/32" {
		t.Fatalf("literal proxy endpoint = %v", got)
	}
}
