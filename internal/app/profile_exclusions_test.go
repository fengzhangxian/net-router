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
