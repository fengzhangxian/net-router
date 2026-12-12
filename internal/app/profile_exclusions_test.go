package app

import (
	"net-router/internal/network"
	"strings"
	"testing"
)

func TestMergeTunnelExclusionsProtectsVPNNetworks(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters = append(snapshot.Adapters, network.Adapter{
		ID: "nodebaby", Name: "NodeBabyLink", Kind: "Virtual", IfType: 53, Tunnel: true, Up: true,
	})
	snapshot.Adapters = append(snapshot.Adapters, network.Adapter{
		ID: "flclash", Name: "FlClash", Kind: "Virtual", IfType: 53, Tunnel: true, Up: true,
	})
	snapshot.Routes = append(snapshot.Routes,
		network.Route{InterfaceID: "nodebaby", Prefix: "192.168.31.0/24", NextHop: "0.0.0.0"},
		network.Route{InterfaceID: "nodebaby", Prefix: "10.0.0.0/24", NextHop: "0.0.0.0"},
		network.Route{InterfaceID: "nodebaby", Prefix: "10.0.0.255/32", NextHop: "0.0.0.0"},
		network.Route{InterfaceID: "flclash", Prefix: "38.0.0.0/7", NextHop: "198.18.0.2"},
	)

	got := mergeTunnelExclusions(strings.Join([]string{
		"192.168.30.0/24",
		"8.142.242.64/32",
		"103.216.155.11/32",
		"103.216.155.157/32",
		"182.90.217.189/32",
	}, "\n"), snapshot)
	for _, want := range []string{
		"192.168.30.0/24",
		"192.168.31.0/24",
		"10.0.0.0/24",
		"8.142.242.64/32",
		"103.216.155.11/32",
		"103.216.155.157/32",
		"182.90.217.189/32",
	} {
		if !strings.Contains("\n"+got+"\n", "\n"+want+"\n") {
			t.Fatalf("missing %s in %q", want, got)
		}
	}
	for _, unwanted := range []string{"10.0.0.255/32", "38.0.0.0/7"} {
		if strings.Contains("\n"+got+"\n", "\n"+unwanted+"\n") {
			t.Fatalf("unexpected %s in %q", unwanted, got)
		}
	}
}

func TestMergeTunnelExclusionsIncludesGatewayRoutedVPNSubnets(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters = append(snapshot.Adapters,
		network.Adapter{ID: "ovpn1", Name: "OpenVPN Data Channel Offload", Kind: "Virtual", IfType: 53, Tunnel: true, Up: true},
		network.Adapter{ID: "ovpn2", Name: "OpenVPN Data Channel Offload #2", Kind: "Virtual", IfType: 53, Tunnel: true, Up: true},
		network.Adapter{ID: "flclash", Name: "FlClash", Kind: "Virtual", IfType: 53, Tunnel: true, Up: true},
	)
	snapshot.Routes = append(snapshot.Routes,
		network.Route{InterfaceID: "ovpn1", Prefix: "10.80.0.0/16", NextHop: "10.8.0.1"},
		network.Route{InterfaceID: "ovpn1", Prefix: "10.31.0.0/16", NextHop: "10.8.0.1"},
		network.Route{InterfaceID: "ovpn2", Prefix: "172.30.0.0/16", NextHop: "10.7.0.1"},
		network.Route{InterfaceID: "ovpn2", Prefix: "47.117.73.188/32", NextHop: "10.7.0.1"},
		network.Route{InterfaceID: "ovpn2", Prefix: "0.0.0.0/1", NextHop: "10.7.0.1"},
		network.Route{InterfaceID: "ovpn2", Prefix: "255.255.255.255/32", NextHop: "10.7.0.1"},
		network.Route{InterfaceID: "flclash", Prefix: "10.80.0.0/16", NextHop: "198.18.0.2"},
		network.Route{InterfaceID: "flclash", Prefix: "64.0.0.0/3", NextHop: "198.18.0.2"},
	)

	got := mergeTunnelExclusions("192.168.30.0/24", snapshot)
	for _, want := range []string{"192.168.30.0/24", "10.80.0.0/16", "10.31.0.0/16", "172.30.0.0/16", "47.117.73.188/32"} {
		if !strings.Contains("\n"+got+"\n", "\n"+want+"\n") {
			t.Fatalf("missing VPN gateway route %s in %q", want, got)
		}
	}
	for _, unwanted := range []string{"0.0.0.0/1", "255.255.255.255/32", "64.0.0.0/3"} {
		if strings.Contains("\n"+got+"\n", "\n"+unwanted+"\n") {
			t.Fatalf("unexpected %s in %q", unwanted, got)
		}
	}
}

func TestMergeTunnelExclusionsIncludesVPNDNSServers(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters = append(snapshot.Adapters, network.Adapter{
		ID: "ovpn1", Name: "OpenVPN", Kind: "Virtual", IfType: 53, Tunnel: true, Up: true,
		DNS: []string{"10.80.0.2", "198.18.0.2", "127.0.0.1"},
	})
	got := mergeTunnelExclusions("", snapshot)
	if !strings.Contains("\n"+got+"\n", "\n10.80.0.2/32\n") {
		t.Fatalf("expected VPN DNS 10.80.0.2/32 excluded, got %q", got)
	}
	for _, unwanted := range []string{"198.18.0.2/32", "127.0.0.1/32"} {
		if strings.Contains("\n"+got+"\n", "\n"+unwanted+"\n") {
			t.Fatalf("unexpected %s in %q", unwanted, got)
		}
	}
}
