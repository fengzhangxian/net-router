package app

import (
	"context"
	"errors"
	"net-router/internal/network"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
)

func TestDomainRouteRetentionOneGeneration(t *testing.T) {
	s := network.Snapshot{Elevated: true, Adapters: []network.Adapter{{ID: "vpn", Name: "VPN", LUID: 7, Up: true}}, Routes: []network.Route{{InterfaceID: "vpn", Prefix: "0.0.0.0/0", NextHop: "10.7.0.1"}}}
	rules := []RouteRule{{ID: "domain", Kind: "domain", Match: "example.com", Enabled: true, TargetID: "vpn", LastAddress: []string{"203.0.113.1/32"}}}
	commitDomainRouteGenerations(s, rules)
	owned := []ManagedNetworkRoute{{Scope: "rule:domain", InterfaceID: "vpn", Prefix: "203.0.113.1/32", NextHop: "10.7.0.1"}}
	lookup := func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.2")}, nil
	}
	for cycle := 0; cycle < 2; cycle++ {
		prepareDomainRouteRetention(s, rules, owned, nil)
		resolved, warnings := ResolveRouteRules(s, rules, lookup)
		if len(warnings) != 0 {
			t.Fatal(warnings)
		}
		routes, warnings := desiredRuleRoutes(s, resolved)
		if len(warnings) != 0 {
			t.Fatal(warnings)
		}
		guards, err := targetGuardRulesFromSnapshot(s, rules, resolved)
		if err != nil {
			t.Fatal(err)
		}
		want := 2 - cycle
		if len(routes) != want || len(guards) != 1 || len(guards[0].Prefixes) != want {
			t.Fatalf("cycle %d routes=%+v guards=%+v", cycle, routes, guards)
		}
		if len(rules[0].LastAddress) != 1 || rules[0].LastAddress[0] != "203.0.113.2/32" {
			t.Fatalf("grace polluted current generation: %+v", rules[0])
		}
		commitDomainRouteGenerations(s, rules)
		store := RouteRuleStore{Root: t.TempDir()}
		if err := store.Save(rules); err != nil {
			t.Fatal(err)
		}
		rules, err = store.Load()
		if err != nil {
			t.Fatal(err)
		}
		// The watchdog, which has no resolution result, must keep the same set.
		guards, err = targetGuardRulesFromSnapshot(s, rules, nil)
		if err != nil || len(guards[0].Prefixes) != want {
			t.Fatalf("watchdog dropped grace: %+v %v", guards, err)
		}
		owned = routes
	}
}

func TestDomainRouteRetentionRejectsUnsafeHistoryAndRebinding(t *testing.T) {
	for _, change := range []string{"invalid", "target", "luid", "disabled", "domain", "unowned"} {
		t.Run(change, func(t *testing.T) {
			s := network.Snapshot{Adapters: []network.Adapter{{ID: "vpn", LUID: 7, Up: true}, {ID: "other", LUID: 8, Up: true}}}
			rules := []RouteRule{{ID: "r", Kind: "domain", Match: "example.com", TargetID: "vpn", Enabled: true, LastAddress: []string{"203.0.113.1/32", "198.18.0.1/32", "100.64.0.1/32", "0.0.0.0/32", "127.0.0.1/32", "::1/128"}}}
			commitDomainRouteGenerations(s, rules)
			var owned []ManagedNetworkRoute
			for _, p := range rules[0].LastAddress {
				owned = append(owned, ManagedNetworkRoute{Scope: "rule:r", InterfaceID: "vpn", Prefix: p})
			}
			switch change {
			case "target":
				rules[0].TargetID = "other"
			case "luid":
				s.Adapters[0].LUID = 9
			case "disabled":
				rules[0].Enabled = false
			case "domain":
				rules[0].Match = "other.example"
			case "unowned":
				owned = nil
			}
			prepareDomainRouteRetention(s, rules, owned, []string{"100.64.0.0/10"})
			want := 0
			if change == "invalid" {
				want = 1
			}
			if len(rules[0].RetainedAddresses) != want {
				t.Fatalf("retained %+v", rules[0].RetainedAddresses)
			}
		})
	}
}

func TestDomainRouteRetentionOfflinePolicy(t *testing.T) {
	s := network.Snapshot{Adapters: []network.Adapter{{ID: "vpn", LUID: 7, Up: true}, {ID: "backup", LUID: 8, Up: true}}, Routes: []network.Route{{InterfaceID: "backup", Prefix: "0.0.0.0/0", NextHop: "192.0.2.1"}}}
	rules := []RouteRule{{ID: "r", Kind: "domain", Match: "example.com", TargetID: "vpn", Enabled: true, LastAddress: []string{"203.0.113.1/32"}}}
	commitDomainRouteGenerations(s, rules)
	rules[0].LastAddress = []string{"203.0.113.2/32"}
	owned := []ManagedNetworkRoute{{Scope: "rule:r", InterfaceID: "vpn", Prefix: "203.0.113.1/32"}}
	s.Adapters[0].Up = false
	prepareDomainRouteRetention(s, rules, owned, nil)
	for _, policy := range []string{OfflineBlock, OfflineDefault, OfflineBackup} {
		rules[0].OfflinePolicy = policy
		rules[0].FallbackID = "backup"
		resolved, _ := ResolveRouteRules(s, rules, func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.2")}, nil
		})
		guards, err := targetGuardRulesFromSnapshot(s, rules, resolved)
		if err != nil {
			t.Fatal(err)
		}
		filters, err := planTargetGuards(guards)
		if err != nil {
			t.Fatal(err)
		}
		if policy == OfflineDefault {
			if len(filters) != 0 {
				t.Fatal(filters)
			}
			continue
		}
		if len(filters) != 2 {
			t.Fatalf("policy=%s filters=%+v", policy, filters)
		}
		if policy == OfflineBackup {
			routes, warnings := desiredRuleRoutes(s, resolved)
			if len(routes) != 2 || len(warnings) != 0 {
				t.Fatalf("backup routes=%+v warnings=%v", routes, warnings)
			}
		}
	}
}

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

func TestManagedRouteConflictWarningsOnlyReportNewOverlaps(t *testing.T) {
	root := t.TempDir()
	statePath := filepath.Join(root, proxyRoutesFileName)
	snapshot := network.Snapshot{
		Elevated: true,
		Adapters: []network.Adapter{{ID: "vpn", Metric: 50}, {ID: "other", Name: "Other VPN", Metric: 5}},
		Routes: []network.Route{
			{InterfaceID: "other", InterfaceName: "Other VPN", LUID: 10, Prefix: "10.0.0.0/8", NextHop: "192.0.2.1", Metric: 1},
		},
	}
	desired := []ManagedNetworkRoute{{Scope: "rule:one", Prefix: "10.0.0.0/8", NextHop: "10.7.0.1", InterfaceID: "vpn"}}
	operator := &failingManagedRouteOperator{routes: map[string]ManagedNetworkRoute{}}
	warnings, err := reconcileDesiredRoutesWithOperator(statePath, snapshot, desired, proxyRouteState{Version: 1}, nil, false, operator)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "10.0.0.0/8") {
		t.Fatalf("first overlap was not reported: %v", warnings)
	}
	warnings, err = reconcileDesiredRoutesWithOperator(statePath, snapshot, desired, loadProxyRouteState(statePath), nil, false, operator)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("existing overlap was reported again: %v", warnings)
	}

	// Simulate an upgraded state file: routes exist but no conflict history.
	legacy := loadProxyRouteState(statePath)
	legacy.Conflicts = nil
	legacy.ConflictHistoryInitialized = false
	warnings, err = reconcileDesiredRoutesWithOperator(statePath, snapshot, desired, legacy, nil, false, operator)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("upgrade replayed the existing conflict backlog: %v", warnings)
	}

	// A VPN reconnect changes the adapter LUID/ID but not the actual overlap.
	snapshot.Routes[0].InterfaceID = "other-reconnected"
	snapshot.Routes[0].LUID = 99
	warnings, err = reconcileDesiredRoutesWithOperator(statePath, snapshot, desired, loadProxyRouteState(statePath), nil, false, operator)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("reconnect made an old overlap look new: %v", warnings)
	}

	snapshot.Routes = append(snapshot.Routes, network.Route{InterfaceID: "other", Prefix: "172.16.0.0/12", NextHop: "192.0.2.1", Metric: 1})
	desired = append(desired, ManagedNetworkRoute{Scope: "rule:two", Prefix: "172.16.0.0/12", NextHop: "10.7.0.1", InterfaceID: "vpn"})
	warnings, err = reconcileDesiredRoutesWithOperator(statePath, snapshot, desired, loadProxyRouteState(statePath), nil, false, operator)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "172.16.0.0/12") || strings.Contains(warnings[0], "10.0.0.0/8") {
		t.Fatalf("new overlap was not isolated: %v", warnings)
	}

	// A rebound target is a different egress: the same external route must be
	// reported again instead of matching the old conflict history.
	desired[0].InterfaceID = "vpn-b"
	snapshot.Adapters = append(snapshot.Adapters, network.Adapter{ID: "vpn-b", Metric: 60})
	warnings, err = reconcileDesiredRoutesWithOperator(statePath, snapshot, desired, loadProxyRouteState(statePath), nil, false, operator)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "10.0.0.0/8") || strings.Contains(warnings[0], "172.16.0.0/12") {
		t.Fatalf("rebound target hid its conflict: %v", warnings)
	}
}

// A state file written by this version with no conflicts must not be mistaken
// for a pre-history upgrade: the first conflict on an already owned prefix is
// a new risk and must be reported.
func TestManagedRouteConflictAfterCleanHistoryIsReported(t *testing.T) {
	root := t.TempDir()
	statePath := filepath.Join(root, proxyRoutesFileName)
	snapshot := network.Snapshot{
		Elevated: true,
		Adapters: []network.Adapter{{ID: "vpn", Metric: 50}, {ID: "other", Name: "Other VPN", Metric: 5}},
	}
	desired := []ManagedNetworkRoute{{Scope: "rule:one", Prefix: "10.0.0.0/8", NextHop: "10.7.0.1", InterfaceID: "vpn"}}
	operator := &failingManagedRouteOperator{routes: map[string]ManagedNetworkRoute{}}
	warnings, err := reconcileDesiredRoutesWithOperator(statePath, snapshot, desired, proxyRouteState{Version: 1}, nil, false, operator)
	if err != nil || len(warnings) != 0 {
		t.Fatalf("clean apply warnings=%v err=%v", warnings, err)
	}
	snapshot.Routes = append(snapshot.Routes, network.Route{InterfaceID: "other", InterfaceName: "Other VPN", Prefix: "10.1.0.0/16", NextHop: "192.0.2.1", Metric: 1})
	warnings, err = reconcileDesiredRoutesWithOperator(statePath, snapshot, desired, loadProxyRouteState(statePath), nil, false, operator)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "10.1.0.0/16") {
		t.Fatalf("first conflict on an owned prefix was swallowed: %v", warnings)
	}
	apply := func(want int) {
		t.Helper()
		warnings, err := reconcileDesiredRoutesWithOperator(statePath, snapshot, desired, loadProxyRouteState(statePath), nil, false, operator)
		if err != nil || len(warnings) != want {
			t.Fatalf("want %d warnings, got %v, err=%v", want, warnings, err)
		}
	}
	apply(0)
	// Both sides' gateway changes can introduce a different routing risk.
	snapshot.Routes[0].NextHop = "192.0.2.2"
	apply(1)
	apply(0)
	desired[0].NextHop = "10.7.0.2"
	apply(1)
	apply(0)
	// Disappearance clears the observed conflict set, but not its initialized
	// status. A returning overlap must therefore produce a fresh warning.
	external := snapshot.Routes[0]
	snapshot.Routes = nil
	apply(0)
	snapshot.Routes = []network.Route{external}
	apply(1)
	apply(0)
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

func TestManagedRoutesRejectConflictingEgressWithoutGuard(t *testing.T) {
	root, s := routeReliabilityFixture(t)
	first := reliabilityRule("one")
	second := reliabilityRule("two")
	second.Rule.TargetID, second.Rule.TargetName = "wifi", "WLAN"
	op := &failingManagedRouteOperator{routes: map[string]ManagedNetworkRoute{}}
	_, err := reconcileManagedRoutesWithOperator(root, s, "split", "WLAN", "Ethernet", nil, []ResolvedRouteRule{first, second}, false, op)
	if err == nil || !strings.Contains(err.Error(), "不同出口") {
		t.Fatalf("conflicting egress accepted: %v", err)
	}
	if op.addCalls != 0 || op.deleteCalls != 0 {
		t.Fatalf("mutated routes before validation: %+v", op)
	}
}

func TestOuterRouteRollbackPhysicalIdentity(t *testing.T) {
	for _, change := range []string{"interface", "gateway"} {
		t.Run(change, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), proxyRoutesFileName)
			old := ManagedNetworkRoute{Scope: "rule:x", InterfaceID: "wired", Prefix: "203.0.113.1/32", NextHop: "192.168.30.1"}
			current := old
			if change == "interface" {
				current.InterfaceID = "wifi"
			} else {
				current.NextHop = "192.168.30.2"
			}
			s := network.Snapshot{
				Adapters: []network.Adapter{{ID: "wired", Up: true}, {ID: "wifi", Up: true}},
				Routes:   []network.Route{{InterfaceID: current.InterfaceID, Prefix: current.Prefix, NextHop: current.NextHop}},
			}
			op := &failingManagedRouteOperator{routes: map[string]ManagedNetworkRoute{current.Prefix + "|" + current.NextHop: current}}
			err := restoreManagedRouteStateWithOperator(path, s, proxyRouteState{Routes: []ManagedNetworkRoute{current}}, proxyRouteState{Routes: []ManagedNetworkRoute{old}}, op)
			if err != nil || op.forceDeleteCalls != 1 || op.addCalls != 1 || len(op.routes) != 1 {
				t.Fatalf("restore err=%v op=%+v", err, op)
			}
			if got := op.routes[old.Prefix+"|"+old.NextHop]; managedPhysicalKey(got) != managedPhysicalKey(old) {
				t.Fatalf("wrong route: %+v", got)
			}
		})
	}
}

func TestOuterRouteRollbackSkipsDownInterface(t *testing.T) {
	path := filepath.Join(t.TempDir(), proxyRoutesFileName)
	old := ManagedNetworkRoute{Scope: "rule:x", InterfaceID: "wifi", Prefix: "203.0.113.1/32", NextHop: "192.168.0.1"}
	// The wireless line dropped while the apply ran: the route cannot be put
	// back now, and failing the rollback would block the wired fallback too.
	s := network.Snapshot{Adapters: []network.Adapter{{ID: "wifi", Up: false}}}
	op := &failingManagedRouteOperator{routes: map[string]ManagedNetworkRoute{}}
	if err := restoreManagedRouteStateWithOperator(path, s, proxyRouteState{}, proxyRouteState{Routes: []ManagedNetworkRoute{old}}, op); err != nil {
		t.Fatalf("rollback failed over a down adapter: %v", err)
	}
	if op.addCalls != 0 {
		t.Fatalf("route restore attempted on a down adapter: %+v", op)
	}
}

func TestOuterRouteRollbackRetainsResidueForRetry(t *testing.T) {
	root, s := routeReliabilityFixture(t)
	path := filepath.Join(root, proxyRoutesFileName)
	tx, err := beginApplyTransaction(root, []string{proxyRoutesFileName})
	if err != nil {
		t.Fatal(err)
	}
	rule := reliabilityRule("one")
	rule.Prefixes = append(rule.Prefixes, "203.0.114.0/24")
	op := &rollbackFailureOperator{failingManagedRouteOperator{routes: map[string]ManagedNetworkRoute{}, failAddCall: 2}}
	_, cause := reconcileManagedRoutesWithOperator(root, s, "split", "WLAN", "Ethernet", nil, []ResolvedRouteRule{rule}, false, op)
	if cause == nil {
		t.Fatal("expected inner failure")
	}
	applied := loadProxyRouteState(path)
	for _, r := range op.routes {
		s.Routes = append(s.Routes, network.Route{InterfaceID: r.InterfaceID, Prefix: r.Prefix, NextHop: r.NextHop})
	}
	tx.OnRestore(func() error { return restoreManagedRouteStateWithOperator(path, s, applied, proxyRouteState{}, op) })
	err = tx.Rollback(cause)
	if err == nil || !strings.Contains(err.Error(), "injected rollback failure") || tx.state.Result != "rollback-failed" {
		t.Fatalf("rollback err=%v state=%s", err, tx.state.Result)
	}
	retained := loadProxyRouteState(path)
	if len(retained.Routes) != 1 {
		t.Fatalf("lost ownership: %+v", retained)
	}
	_, err = reconcileDesiredRoutesWithOperator(path, s, nil, retained, nil, false, &op.failingManagedRouteOperator)
	if err != nil || len(op.routes) != 0 || len(loadProxyRouteState(path).Routes) != 0 {
		t.Fatalf("retry failed: %v routes=%+v", err, op.routes)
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
