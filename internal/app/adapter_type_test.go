package app

import (
	"net-router/internal/network"
	"net/netip"
	"strings"
	"testing"
)

func testManagedTunnel(adapter network.Adapter) bool {
	for _, value := range adapter.Addresses {
		prefix, err := netip.ParsePrefix(value)
		if err == nil && netip.MustParsePrefix("198.18.0.0/15").Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}

func TestAdapterBoardTunnelEligibilityUsesTypeAndInjectedPredicate(t *testing.T) {
	board := adapterBoardState{IsManagedTunnel: testManagedTunnel}
	other := network.Adapter{ID: "other", Name: "Private Link", IfType: 53, Tunnel: true, Kind: "Virtual", Up: true, Addresses: []string{"10.222.222.1/24"}}
	managed := network.Adapter{ID: "managed", Name: "Local Link", IfType: 53, Tunnel: true, Kind: "Virtual", Up: true, Addresses: []string{"198.18.0.1/30"}}
	physical := network.Adapter{ID: "physical", Name: "flclash", IfType: 6, Kind: "Ethernet", Up: true, Addresses: []string{"192.168.1.2/24"}}
	if !board.isTarget(other) || !board.isTarget(physical) || board.isTarget(managed) {
		t.Fatal("type/predicate eligibility incorrect")
	}
	if !board.isRelevant(adapterBoardGroup{Adapter: other}) {
		t.Fatal("external tunnel hidden")
	}
	board.IsManagedTunnel = nil
	if !board.isTarget(managed) {
		t.Fatal("nil predicate must not exclude a tunnel")
	}
	physical.Name = "WFP QoS Packet Scheduler Filter Driver Virtual WiFi Loopback WAN Miniport ISATAP Teredo Kernel Debug"
	if !board.isTarget(physical) || !board.isRelevant(adapterBoardGroup{Adapter: physical}) {
		t.Fatal("display name changed type/state classification")
	}
	physical.Loopback = true
	if board.isTarget(physical) || board.isRelevant(adapterBoardGroup{Adapter: physical}) {
		t.Fatal("loopback metadata was ignored")
	}
}

func TestEngineMetricRejectsTunnelMetadata(t *testing.T) {
	state := fixture()
	state.Adapters[0].Name = "Private Link"
	state.Adapters[0].IfType = 53
	state.Adapters[0].Tunnel = true
	// Tunnel metadata wins even if an older snapshot retained a physical Kind.
	f := &fakeNetwork{State: state}
	e := Engine{Net: f, Store: Store{Root: t.TempDir()}}
	if err := e.ApplyAdapterMetric("wired", 1); err == nil || f.Sets != 0 {
		t.Fatal("tunnel accepted as physical metric target")
	}
	f.State.Adapters[0].IfType = 6
	f.State.Adapters[0].Tunnel = false
	f.State.Adapters[0].Name = "flclash"
	if err := e.ApplyAdapterMetric("wired", 1); err != nil {
		t.Fatalf("physical adapter rejected by name: %v", err)
	}
}

func TestDefaultEgressRoleUsesInterfaceType(t *testing.T) {
	if egressRoleOf(network.Adapter{Name: "Private Link", IfType: 53, Kind: "Virtual"}) != egressRoleVPN {
		t.Fatal("external tunnel omitted")
	}
	if egressRoleOf(network.Adapter{Name: "flclash", IfType: 6, Kind: "Ethernet"}) != egressRolePhysical {
		t.Fatal("name overrode physical interface type")
	}
}

func TestProfileTunnelExclusionsUseInjectedManagedPredicate(t *testing.T) {
	snapshot := network.Snapshot{
		Adapters: []network.Adapter{
			{ID: "other", Name: "Private Link", IfType: 53, Tunnel: true, Up: true, Addresses: []string{"10.222.222.1/24"}},
			{ID: "managed", Name: "Local Link", IfType: 53, Tunnel: true, Up: true, Addresses: []string{"198.18.0.1/30"}},
			{ID: "physical", Name: "flclash", IfType: 6, Kind: "Ethernet", Up: true},
		},
		Routes: []network.Route{
			{InterfaceID: "other", Prefix: "10.222.222.0/24", NextHop: "0.0.0.0"},
			{InterfaceID: "managed", Prefix: "198.18.0.0/24", NextHop: "0.0.0.0"},
			{InterfaceID: "physical", Prefix: "192.168.1.0/24", NextHop: "0.0.0.0"},
		},
	}
	got := mergeTunnelExclusions("2001:db8:1::/48", snapshot, testManagedTunnel)
	if got != "10.222.222.0/24\n2001:db8:1::/48" {
		t.Fatalf("unexpected exclusions: %s", got)
	}
	if !strings.Contains(mergeTunnelExclusions("", snapshot, nil), "198.18.0.0/24") {
		t.Fatal("nil predicate unexpectedly excluded tunnel")
	}
}
