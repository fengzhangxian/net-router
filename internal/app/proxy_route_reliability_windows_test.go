package app

import (
	"errors"
	"net-router/internal/network"
	"path/filepath"
	"strings"
	"testing"
)

func TestVPNRouteGatewaySelection(t *testing.T) {
	base := network.Snapshot{Adapters: []network.Adapter{{ID: "vpn", Name: "renamed VPN", Up: true, Addresses: []string{"10.7.0.2/24"}}}, Routes: []network.Route{
		{InterfaceID: "vpn", Prefix: "10.0.0.0/8", NextHop: "10.7.0.1", Metric: 9},
		{InterfaceID: "vpn", Prefix: "10.31.0.0/16", NextHop: "10.7.0.3", Metric: 20},
	}}
	for _, tc := range []struct {
		name, prefix, hop string
		change            func(*network.Snapshot)
		fail              bool
	}{
		{name: "longest prefix", prefix: "10.31.2.0/24", hop: "10.7.0.3"},
		{name: "direct address", prefix: "10.7.0.8/32", hop: "0.0.0.0"},
		{name: "unknown target", prefix: "192.0.2.0/24", fail: true},
		{name: "partial coverage", prefix: "0.0.0.0/0", fail: true},
		{name: "equal cost ambiguous", prefix: "10.31.2.0/24", fail: true, change: func(s *network.Snapshot) {
			s.Routes = append(s.Routes, network.Route{InterfaceID: "vpn", Prefix: "10.31.0.0/16", NextHop: "10.7.0.4", Metric: 20})
		}},
		{name: "lower metric", prefix: "10.31.2.0/24", hop: "10.7.0.4", change: func(s *network.Snapshot) {
			s.Routes = append(s.Routes, network.Route{InterfaceID: "vpn", Prefix: "10.31.0.0/16", NextHop: "10.7.0.4", Metric: 2})
		}},
		{name: "explicit onlink", prefix: "192.0.2.8/32", hop: "0.0.0.0", change: func(s *network.Snapshot) {
			s.Routes = append(s.Routes, network.Route{InterfaceID: "vpn", Prefix: "192.0.2.0/24", NextHop: "0.0.0.0"})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := base
			s.Routes = append([]network.Route{}, base.Routes...)
			if tc.change != nil {
				tc.change(&s)
			}
			got, err := desiredRoutesForAdapter(s, "vpn", "old VPN", "rule:x", []string{tc.prefix}, false)
			if tc.fail {
				if err == nil {
					t.Fatalf("expected error, got %v", got)
				}
				return
			}
			if err != nil || len(got) != 1 || got[0].NextHop != tc.hop || got[0].InterfaceName != "renamed VPN" {
				t.Fatalf("got %+v err %v", got, err)
			}
		})
	}
	if _, err := desiredRoutesForAdapter(base, "gone", "renamed VPN", "rule:x", []string{"10.7.0.8/32"}, false); err == nil {
		t.Fatal("stale ID rebound by name")
	}
}

func routeReliabilityFixture(t *testing.T) (string, network.Snapshot) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	return t.TempDir(), fixture()
}
func reliabilityRule(id string) ResolvedRouteRule {
	return ResolvedRouteRule{Rule: RouteRule{ID: id, TargetID: "wired", TargetName: "Ethernet", Match: "203.0.113.0/24"}, Prefixes: []string{"203.0.113.0/24"}}
}

func TestManagedRoutesExternalOwnership(t *testing.T) {
	root, s := routeReliabilityFixture(t)
	desired, w := desiredRuleRoutes(s, []ResolvedRouteRule{reliabilityRule("one")})
	if len(w) > 0 {
		t.Fatal(w)
	}
	r := desired[0]
	s.Routes = append(s.Routes, network.Route{InterfaceID: r.InterfaceID, Prefix: r.Prefix, NextHop: r.NextHop})
	op := &failingManagedRouteOperator{routes: map[string]ManagedNetworkRoute{r.Prefix + "|" + r.NextHop: r}}
	if _, err := reconcileManagedRoutesWithOperator(root, s, "split", "WLAN", "Ethernet", nil, []ResolvedRouteRule{reliabilityRule("one")}, false, op); err != nil {
		t.Fatal(err)
	}
	if len(loadProxyRouteState(filepath.Join(root, proxyRoutesFileName)).Routes) != 0 {
		t.Fatal("external route acquired ownership")
	}
	if _, err := reconcileManagedRoutesWithOperator(root, s, "wifi", "WLAN", "Ethernet", nil, nil, false, op); err != nil {
		t.Fatal(err)
	}
	if op.addCalls != 0 || op.deleteCalls != 0 || len(op.routes) != 1 {
		t.Fatalf("external route modified: %+v", op)
	}
}

func TestManagedRoutesSharePhysicalRoute(t *testing.T) {
	root, s := routeReliabilityFixture(t)
	op := &failingManagedRouteOperator{routes: map[string]ManagedNetworkRoute{}}
	run := func(rules []ResolvedRouteRule) {
		t.Helper()
		if _, err := reconcileManagedRoutesWithOperator(root, s, "split", "WLAN", "Ethernet", nil, rules, false, op); err != nil {
			t.Fatal(err)
		}
	}
	run([]ResolvedRouteRule{reliabilityRule("one"), reliabilityRule("two")})
	if op.addCalls != 1 {
		t.Fatalf("shared add calls %d", op.addCalls)
	}
	for _, r := range op.routes {
		s.Routes = append(s.Routes, network.Route{InterfaceID: r.InterfaceID, Prefix: r.Prefix, NextHop: r.NextHop})
	}
	run([]ResolvedRouteRule{reliabilityRule("two")})
	if op.deleteCalls != 0 || op.addCalls != 1 {
		t.Fatal("removing one owner changed physical route")
	}
	run(nil)
	if op.deleteCalls != 1 {
		t.Fatalf("last owner delete calls %d", op.deleteCalls)
	}
}

func TestManagedRouteConflicts(t *testing.T) {
	s := network.Snapshot{Adapters: []network.Adapter{{ID: "vpn", Metric: 50}, {ID: "other", Metric: 5}}, Routes: []network.Route{
		{InterfaceID: "other", Prefix: "10.1.0.0/16", NextHop: "192.0.2.1", Metric: 100},
		{InterfaceID: "other", Prefix: "10.0.0.0/8", NextHop: "192.0.2.1", Metric: 1},
		{InterfaceID: "other", Prefix: "0.0.0.0/0", NextHop: "192.0.2.1", Metric: 0},
	}}
	desired := []ManagedNetworkRoute{{Scope: "rule:x", InterfaceID: "vpn", Prefix: "10.0.0.0/8", NextHop: "10.7.0.1"}}
	got := DetectManagedRouteConflicts(s, desired, nil)
	if len(got) != 2 {
		t.Fatalf("conflicts %+v", got)
	}
	owned := []ManagedNetworkRoute{{InterfaceID: "other", Prefix: "10.1.0.0/16", NextHop: "192.0.2.1"}}
	if len(DetectManagedRouteConflicts(s, desired, owned)) != 1 {
		t.Fatal("owned route reported external")
	}
}

func TestManagedRoutesRollbackOnStateSaveFailure(t *testing.T) {
	root, s := routeReliabilityFixture(t)
	old := ManagedNetworkRoute{Scope: "rule:old", InterfaceID: "wired", Prefix: "203.0.112.0/24", NextHop: "192.168.30.1"}
	s.Routes = append(s.Routes, network.Route{InterfaceID: old.InterfaceID, Prefix: old.Prefix, NextHop: old.NextHop})
	desired, _ := desiredRuleRoutes(s, []ResolvedRouteRule{reliabilityRule("new")})
	op := &failingManagedRouteOperator{routes: map[string]ManagedNetworkRoute{old.Prefix + "|" + old.NextHop: old}}
	// A directory cannot be atomically replaced by the state file.
	_, err := reconcileDesiredRoutesWithOperator(root, s, desired, proxyRouteState{Version: 1, Routes: []ManagedNetworkRoute{old}}, nil, false, op)
	if err == nil || !strings.Contains(err.Error(), "已回滚") {
		t.Fatalf("error %v", err)
	}
	if len(op.routes) != 1 || op.routes[old.Prefix+"|"+old.NextHop].Scope != old.Scope {
		t.Fatalf("rollback routes %+v", op.routes)
	}
}

func TestEnsureManagedRoutesRefreshesVPNGateway(t *testing.T) {
	root := t.TempDir()
	old := ManagedNetworkRoute{Scope: "rule:vpn", InterfaceID: "vpn", InterfaceName: "Old VPN", Prefix: "10.31.1.0/24", NextHop: "10.7.0.1", InterfaceIndex: 4}
	s := network.Snapshot{Elevated: true, Adapters: []network.Adapter{{ID: "vpn", Name: "New VPN", Index: 8, Up: true}}, Routes: []network.Route{
		{InterfaceID: "vpn", Prefix: old.Prefix, NextHop: old.NextHop, Metric: 1},
		{InterfaceID: "vpn", Prefix: "10.0.0.0/8", NextHop: "10.8.0.1", Metric: 5},
	}}
	if err := saveProxyRouteState(filepath.Join(root, proxyRoutesFileName), []ManagedNetworkRoute{old}); err != nil {
		t.Fatal(err)
	}
	op := &failingManagedRouteOperator{routes: map[string]ManagedNetworkRoute{old.Prefix + "|" + old.NextHop: old}}
	count, err := ensureManagedRoutesWithOperator(root, s, op)
	if err != nil || count != 1 || op.addCalls != 1 || op.deleteCalls != 1 {
		t.Fatalf("count=%d err=%v operator=%+v", count, err, op)
	}
	state := loadProxyRouteState(filepath.Join(root, proxyRoutesFileName))
	if len(state.Routes) != 1 || state.Routes[0].NextHop != "10.8.0.1" || state.Routes[0].InterfaceIndex != 8 {
		t.Fatalf("stale gateway %+v", state)
	}
}

func TestEnsureManagedRoutesRejectsUnknownVPNGateway(t *testing.T) {
	root := t.TempDir()
	old := ManagedNetworkRoute{Scope: "rule:vpn", InterfaceID: "vpn", Prefix: "10.31.0.0/16", NextHop: "10.7.0.1"}
	if err := saveProxyRouteState(filepath.Join(root, proxyRoutesFileName), []ManagedNetworkRoute{old}); err != nil {
		t.Fatal(err)
	}
	s := network.Snapshot{Elevated: true, Adapters: []network.Adapter{{ID: "vpn", Name: "VPN", Up: true}}}
	op := &failingManagedRouteOperator{routes: map[string]ManagedNetworkRoute{}}
	if _, err := ensureManagedRoutesWithOperator(root, s, op); err == nil {
		t.Fatal("unknown gateway accepted")
	}
	if op.addCalls != 0 || op.deleteCalls != 0 {
		t.Fatal("stale gateway replayed")
	}
}

type rollbackFailureOperator struct{ failingManagedRouteOperator }

func (f *rollbackFailureOperator) ForceDelete(network.Snapshot, ManagedNetworkRoute) error {
	return errors.New("injected rollback failure")
}
func TestManagedRoutesKeepOwnershipAfterRollbackFailure(t *testing.T) {
	root, s := routeReliabilityFixture(t)
	rule := reliabilityRule("one")
	rule.Prefixes = append(rule.Prefixes, "203.0.114.0/24")
	op := &rollbackFailureOperator{failingManagedRouteOperator{routes: map[string]ManagedNetworkRoute{}, failAddCall: 2}}
	_, err := reconcileManagedRoutesWithOperator(root, s, "split", "WLAN", "Ethernet", nil, []ResolvedRouteRule{rule}, false, op)
	if err == nil || !strings.Contains(err.Error(), "injected rollback failure") {
		t.Fatalf("error %v", err)
	}
	state := loadProxyRouteState(filepath.Join(root, proxyRoutesFileName))
	if len(state.Routes) != 1 || state.Routes[0].Prefix != "203.0.113.0/24" {
		t.Fatalf("lost rollback residue ownership: %+v", state)
	}
}
