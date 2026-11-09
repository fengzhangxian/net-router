package app

import (
	"os"
	"path/filepath"
	"testing"

	"net-router/internal/network"
)

type fakeIPv6Routes struct {
	routes []network.Route
}

func (f *fakeIPv6Routes) list() ([]network.Route, error) {
	return append([]network.Route(nil), f.routes...), nil
}

func (f *fakeIPv6Routes) add(route network.Route) error {
	f.routes = append(f.routes, route)
	return nil
}

func (f *fakeIPv6Routes) delete(route network.Route) error {
	kept := make([]network.Route, 0, len(f.routes))
	for _, current := range f.routes {
		if current.Key() != route.Key() {
			kept = append(kept, current)
		}
	}
	f.routes = kept
	return nil
}

func (f *fakeIPv6Routes) ops() ipv6EgressGuardOps {
	return ipv6EgressGuardOps{List: f.list, Add: f.add, Delete: f.delete}
}

func (f *fakeIPv6Routes) has(interfaceID, prefix, nextHop string) bool {
	key := (network.Route{InterfaceID: interfaceID, Prefix: prefix, NextHop: nextHop}).Key()
	for _, route := range f.routes {
		if route.Key() == key {
			return true
		}
	}
	return false
}

func ipv6GuardFixture() *fakeIPv6Routes {
	return &fakeIPv6Routes{routes: []network.Route{
		{InterfaceID: "wired", Prefix: "::/0", NextHop: "fe80::1", Metric: 256},
		{InterfaceID: "wifi", Prefix: "::/0", NextHop: "fe80::2", Metric: 256},
		{InterfaceID: "vpn", Prefix: "::/0", NextHop: "fe80::3", Metric: 50},
		{InterfaceID: "wifi", Prefix: "2001:db8::/64", NextHop: "::", Metric: 256},
		{InterfaceID: "wired", Prefix: "0.0.0.0/0", NextHop: "192.168.30.1", Metric: 0},
	}}
}

func readIPv6GuardState(t *testing.T, root string) (ipv6EgressGuardState, bool) {
	t.Helper()
	state, exists, err := loadIPv6EgressGuardState(filepath.Join(root, ipv6EgressGuardFileName))
	if err != nil {
		t.Fatal(err)
	}
	return state, exists
}

func TestIPv6EgressGuardRemovesAndRestoresSelectedDefaults(t *testing.T) {
	root := t.TempDir()
	fake := ipv6GuardFixture()

	if err := reconcileIPv6EgressGuard(root, true, []string{"wired", "wifi"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if fake.has("wired", "::/0", "fe80::1") || fake.has("wifi", "::/0", "fe80::2") {
		t.Fatal("selected IPv6 default routes were not removed")
	}
	if !fake.has("vpn", "::/0", "fe80::3") {
		t.Fatal("unselected adapter default route was removed")
	}
	if !fake.has("wifi", "2001:db8::/64", "::") || !fake.has("wired", "0.0.0.0/0", "192.168.30.1") {
		t.Fatal("non-default or IPv4 route was removed")
	}
	state, exists := readIPv6GuardState(t, root)
	if !exists || state.Version != 1 || len(state.AdapterIDs) != 2 || len(state.Routes) != 2 {
		t.Fatalf("guard state = %+v", state)
	}

	if err := reconcileIPv6EgressGuard(root, true, []string{"wifi", "wired"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	again, _ := readIPv6GuardState(t, root)
	if len(again.Routes) != 2 {
		t.Fatalf("repeated apply duplicated guard state: %+v", again)
	}

	if err := reconcileIPv6EgressGuard(root, false, nil, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if !fake.has("wired", "::/0", "fe80::1") || !fake.has("wifi", "::/0", "fe80::2") {
		t.Fatal("IPv6 default routes were not restored")
	}
	if _, err := os.Stat(filepath.Join(root, ipv6EgressGuardFileName)); !os.IsNotExist(err) {
		t.Fatal("guard state file was not removed")
	}
}

func TestIPv6EgressGuardRemovesReappearedRoutesWithoutChangingBackup(t *testing.T) {
	root := t.TempDir()
	fake := ipv6GuardFixture()
	if err := reconcileIPv6EgressGuard(root, true, []string{"wired", "wifi"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	fake.routes = append(fake.routes, network.Route{InterfaceID: "wifi", Prefix: "::/0", NextHop: "fe80::9", Metric: 128})

	if err := reconcileIPv6EgressGuard(root, true, []string{"wired", "wifi"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if fake.has("wifi", "::/0", "fe80::9") {
		t.Fatal("reappeared IPv6 default route was not removed")
	}
	state, _ := readIPv6GuardState(t, root)
	if len(state.Routes) != 2 {
		t.Fatalf("reappeared route replaced the original backup: %+v", state)
	}

	if err := reconcileIPv6EgressGuard(root, false, nil, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if !fake.has("wifi", "::/0", "fe80::2") || fake.has("wifi", "::/0", "fe80::9") {
		t.Fatal("backup did not restore the original wireless gateway")
	}
}

func TestIPv6EgressGuardRestoresWhenAdapterSelectionChanges(t *testing.T) {
	root := t.TempDir()
	fake := ipv6GuardFixture()
	if err := reconcileIPv6EgressGuard(root, true, []string{"wired", "wifi"}, fake.ops()); err != nil {
		t.Fatal(err)
	}

	if err := reconcileIPv6EgressGuard(root, true, []string{"wired", "vpn"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if !fake.has("wifi", "::/0", "fe80::2") {
		t.Fatal("old wireless default route was not restored")
	}
	if fake.has("wired", "::/0", "fe80::1") || fake.has("vpn", "::/0", "fe80::3") {
		t.Fatal("new adapter selection was not guarded")
	}
	state, _ := readIPv6GuardState(t, root)
	if len(state.AdapterIDs) != 2 || state.AdapterIDs[0] != "vpn" || state.AdapterIDs[1] != "wired" {
		t.Fatalf("guard state adapters = %+v", state.AdapterIDs)
	}

	if err := reconcileIPv6EgressGuard(root, false, nil, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if !fake.has("wired", "::/0", "fe80::1") || !fake.has("vpn", "::/0", "fe80::3") {
		t.Fatal("new selection routes were not restored")
	}
}

func TestIPv6EgressGuardRejectsCorruptState(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, ipv6EgressGuardFileName)
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reconcileIPv6EgressGuard(root, false, nil, ipv6GuardFixture().ops()); err == nil {
		t.Fatal("corrupt guard state was accepted")
	}
	if err := os.WriteFile(path, []byte(`{"Version":1,"AdapterIDs":["wifi"],"Routes":[{"InterfaceID":"wifi","Prefix":"2001:db8::/64"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reconcileIPv6EgressGuard(root, false, nil, ipv6GuardFixture().ops()); err == nil {
		t.Fatal("non-default guard route was accepted")
	}
}

func TestIPv6EgressGuardRequiresSelectedAdapters(t *testing.T) {
	fake := ipv6GuardFixture()
	err := reconcileIPv6EgressGuard(t.TempDir(), true, nil, fake.ops())
	if err == nil {
		t.Fatal("guard accepted an empty adapter selection")
	}
	if !fake.has("wired", "::/0", "fe80::1") || !fake.has("wifi", "::/0", "fe80::2") {
		t.Fatal("guard changed routes without a selected adapter pair")
	}
}

func TestIPv6EgressGuardLeavesRoutesWhenDisabledWithoutState(t *testing.T) {
	root := t.TempDir()
	fake := ipv6GuardFixture()
	if err := reconcileIPv6EgressGuard(root, false, []string{"wired", "wifi"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if len(fake.routes) != 5 {
		t.Fatalf("disabled guard changed routes: %+v", fake.routes)
	}
	if _, err := os.Stat(filepath.Join(root, ipv6EgressGuardFileName)); !os.IsNotExist(err) {
		t.Fatal("disabled guard created a state file")
	}
}
