package network

import "testing"

func TestNetworkAdapterClassificationUsesIfType(t *testing.T) {
	for _, tc := range []struct {
		ifType           uint32
		hardware         bool
		kind             string
		tunnel, loopback bool
	}{
		{6, true, "Ethernet", false, false},
		{71, true, "Wi-Fi", false, false},
		{53, false, "Virtual", true, false},
		{53, true, "Virtual", true, false},
		{24, false, "Virtual", false, true},
		{131, true, "Virtual", false, false},
		{999, false, "Virtual", false, false},
		// A hypervisor switch reports an Ethernet type without hardware flag.
		{6, false, "Virtual", false, false},
		{71, false, "Virtual", false, false},
	} {
		kind, tunnel, loopback := classifyAdapter(tc.ifType, tc.hardware)
		if kind != tc.kind || tunnel != tc.tunnel || loopback != tc.loopback {
			t.Fatalf("ifType %d hardware %v: got %s/%v/%v", tc.ifType, tc.hardware, kind, tunnel, loopback)
		}
	}
}

func TestNetworkTunnelIgnoresProductNames(t *testing.T) {
	if !IsTunnel(Adapter{Name: "Private Link", IfType: 53, Addresses: []string{"10.222.222.1/24"}}) {
		t.Fatal("unnamed vendor tunnel was not recognized")
	}
	if IsTunnel(Adapter{Name: "flclash", IfType: 6, Kind: "Ethernet"}) {
		t.Fatal("physical adapter name changed its role")
	}
}
