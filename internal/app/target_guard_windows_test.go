package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net-router/internal/network"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestTargetGuardDNSRotationAndFailure(t *testing.T) {
	snapshot := network.Snapshot{Adapters: []network.Adapter{{ID: "target", Name: "Ethernet", LUID: 11, Up: true}}}
	rules := []RouteRule{{ID: "dns", Enabled: true, Kind: "domain", Match: "example.test", TargetID: "target", TargetName: "Ethernet"}}
	op := &fakeTargetGuardOperator{}
	for _, addresses := range [][]string{{"192.0.2.1", "192.0.2.2"}, {"192.0.2.3"}, {"192.0.2.4", "192.0.2.5"}} {
		resolved, warnings := ResolveRouteRules(snapshot, rules, func(context.Context, string, string) ([]netip.Addr, error) {
			var result []netip.Addr
			for _, address := range addresses {
				result = append(result, netip.MustParseAddr(address))
			}
			return result, nil
		})
		if len(warnings) != 0 {
			t.Fatal(warnings)
		}
		planned, err := targetGuardRulesFromSnapshot(snapshot, rules, resolved)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = reconcileTargetGuards(planned, op); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range op.filters {
			got = append(got, f.Prefix.String())
		}
		var want []string
		for _, address := range addresses {
			want = append(want, address+"/32")
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("rotation: got=%v want=%v", got, want)
		}
	}
	before := append([]targetGuardFilter(nil), op.filters...)
	resolved, _ := ResolveRouteRules(snapshot, rules, func(context.Context, string, string) ([]netip.Addr, error) { return nil, errors.New("DNS unavailable") })
	planned, err := targetGuardRulesFromSnapshot(snapshot, rules, resolved)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = reconcileTargetGuards(planned, op); err != nil || !reflect.DeepEqual(op.filters, before) {
		t.Fatalf("failed lookup: filters=%v err=%v", op.filters, err)
	}
	snapshot.Adapters[0].Up = false
	planned, err = targetGuardRulesFromSnapshot(snapshot, rules, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = reconcileTargetGuards(planned, op); err != nil {
		t.Fatal(err)
	}
	if len(op.filters) != len(before) {
		t.Fatalf("offline filters=%v", op.filters)
	}
	for i, f := range op.filters {
		if f.AllowedLUID != 0 || f.Prefix != before[i].Prefix {
			t.Fatalf("offline filter=%v", f)
		}
	}
}

func TestTargetGuardRebindingDropsHistoricalPrefixes(t *testing.T) {
	for _, fresh := range []bool{false, true} {
		t.Run(fmt.Sprint(fresh), func(t *testing.T) {
			op := &fakeTargetGuardOperator{filters: []targetGuardFilter{{"dns", netip.MustParsePrefix("192.0.2.1/32"), 11}}}
			rule := targetGuardRule{ID: "dns", Enabled: true, Target: targetGuardAdapter{22, true}}
			if fresh {
				rule.Prefixes = []netip.Prefix{netip.MustParsePrefix("192.0.2.2/32")}
			}
			if _, err := reconcileTargetGuards([]targetGuardRule{rule}, op); err != nil {
				t.Fatal(err)
			}
			if len(op.filters) != len(rule.Prefixes) {
				t.Fatalf("historical prefixes retained: %v", op.filters)
			}
			if fresh && (op.filters[0].Prefix != rule.Prefixes[0] || op.filters[0].AllowedLUID != 22) {
				t.Fatal(op.filters)
			}
		})
	}
}

func TestTargetGuardRebuiltPhysicalAdapterRequiresReassociation(t *testing.T) {
	for _, tc := range []struct {
		name, target, id string
		up, missing      bool
		luid             uint64
		duplicate        bool
	}{
		{"rebuilt online", "Ethernet", "old", true, false, 22, false},
		{"rebuilt offline", "Ethernet", "old", false, false, 0, false},
		{"duplicate name", "Ethernet", "old", true, true, 0, true},
		{"ID wins", "Other", "current", true, false, 11, false},
		{"absent", "Absent", "old", true, true, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := network.Snapshot{Adapters: []network.Adapter{{ID: "new", Name: "Ethernet", LUID: 22, Up: tc.up}, {ID: "current", Name: "Other", LUID: 11, Up: true}}}
			if tc.duplicate {
				snapshot.Adapters = append(snapshot.Adapters, network.Adapter{ID: "new2", Name: "Ethernet", LUID: 23, Up: true})
			}
			planned, err := targetGuardRulesFromSnapshot(snapshot, []RouteRule{{ID: "ip", Enabled: true, Kind: "ip", Match: "192.0.2.0/24", TargetID: tc.id, TargetName: tc.target}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if planned[0].TargetMissing != tc.missing {
				t.Fatalf("planned=%v", planned)
			}
			filters, err := planTargetGuards(planned)
			if err != nil {
				t.Fatal(err)
			}
			if tc.missing {
				if len(filters) != 0 {
					t.Fatal(filters)
				}
				return
			}
			if len(filters) != 1 || filters[0].AllowedLUID != tc.luid {
				t.Fatal(filters)
			}
		})
	}
}

func TestTargetGuardMissingIdentitySkipsAndWarns(t *testing.T) {
	var warnings bytes.Buffer
	oldWriter := log.Writer()
	log.SetOutput(&warnings)
	t.Cleanup(func() { log.SetOutput(oldWriter) })
	for _, policy := range []string{OfflineBlock, OfflineDefault, OfflineBackup} {
		rules, err := targetGuardRulesFromSnapshot(network.Snapshot{Adapters: []network.Adapter{
			{ID: "replacement", Name: "Target", LUID: 22, Up: true},
		}}, []RouteRule{{ID: "missing", Enabled: true, Kind: "ip", Match: "192.0.2.0/24", TargetID: "deleted", TargetName: "Absent", OfflinePolicy: policy, FallbackID: "replacement"}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := planTargetGuards(rules)
		if err != nil || len(plan) != 0 {
			t.Fatalf("policy=%s plan=%+v err=%v", policy, plan, err)
		}
	}
	for _, text := range []string{"WARNING", `rule="missing"`, `target_id="deleted"`, "adapter absent"} {
		if !strings.Contains(warnings.String(), text) {
			t.Fatalf("missing diagnostic %q: %s", text, &warnings)
		}
	}
}

func TestTargetGuardPresentOfflinePreservesPolicy(t *testing.T) {
	for _, tc := range []struct {
		policy string
		count  int
		luid   uint64
	}{
		{OfflineBlock, 1, 0}, {OfflineDefault, 0, 0}, {OfflineBackup, 1, 22},
	} {
		rules, err := targetGuardRulesFromSnapshot(network.Snapshot{Adapters: []network.Adapter{
			{ID: "target", LUID: 11, Up: false}, {ID: "backup", LUID: 22, Up: true},
		}}, []RouteRule{{ID: "offline", Enabled: true, Kind: "ip", Match: "192.0.2.0/24", TargetID: "target", OfflinePolicy: tc.policy, FallbackID: "backup"}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := planTargetGuards(rules)
		if err != nil || len(plan) != tc.count {
			t.Fatalf("policy=%s plan=%+v err=%v", tc.policy, plan, err)
		}
		if len(plan) > 0 && plan[0].AllowedLUID != tc.luid {
			t.Fatalf("plan=%+v", plan)
		}
	}
}

func TestTargetGuardReconcileHealsStaleLUIDAndRollback(t *testing.T) {
	for _, present := range []bool{true, false} {
		t.Run(fmt.Sprintf("present_%t", present), func(t *testing.T) {
			snapshot := network.Snapshot{}
			if present {
				snapshot.Adapters = []network.Adapter{{ID: "target", LUID: 22, Up: true}}
			}
			rules, err := targetGuardRulesFromSnapshot(snapshot, []RouteRule{{ID: "dns", Enabled: true, Kind: "domain", TargetID: "target", LastAddress: []string{"198.51.100.1/32"}}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			op := &fakeTargetGuardOperator{filters: []targetGuardFilter{{"dns", netip.MustParsePrefix("198.51.100.1/32"), 11}}}
			undo, err := reconcileTargetGuards(rules, op, snapshot)
			if err != nil {
				t.Fatal(err)
			}
			if present {
				if len(op.filters) != 1 || op.filters[0].AllowedLUID != 22 {
					t.Fatalf("stale LUID not rebuilt: %+v", op.filters)
				}
			} else if len(op.filters) != 0 {
				t.Fatalf("missing adapter retained: %+v", op.filters)
			}
			first := append([]targetGuardFilter(nil), op.filters...)
			if _, err := reconcileTargetGuards(rules, op, snapshot); err != nil || !reflect.DeepEqual(first, op.filters) {
				t.Fatalf("unstable reconcile: %+v %v", op.filters, err)
			}
			if err := undo(); err != nil || len(op.filters) != 0 {
				t.Fatalf("rollback resurrected stale LUID: %+v %v", op.filters, err)
			}
		})
	}
}

func TestTargetGuardNestedCarvingOrderAndReconcileStable(t *testing.T) {
	base := []targetGuardRule{
		{ID: "broad", Enabled: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Target: targetGuardAdapter{1, true}},
		{ID: "host", Enabled: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}, Target: targetGuardAdapter{3, true}},
		{ID: "narrow", Enabled: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/25")}, Target: targetGuardAdapter{2, true}},
		{ID: "duplicate", Enabled: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/25")}, Target: targetGuardAdapter{2, true}},
	}
	var expected []targetGuardFilter
	var visit func([]targetGuardRule, []targetGuardRule)
	visit = func(order, remaining []targetGuardRule) {
		if len(remaining) > 0 {
			for i, r := range remaining {
				next := append([]targetGuardRule(nil), remaining[:i]...)
				next = append(next, remaining[i+1:]...)
				visit(append(append([]targetGuardRule(nil), order...), r), next)
			}
			return
		}
		op := &fakeTargetGuardOperator{}
		for run := 0; run < 3; run++ {
			if _, err := reconcileTargetGuards(order, op); err != nil {
				t.Fatal(err)
			}
			if expected == nil {
				expected = append([]targetGuardFilter(nil), op.filters...)
			}
			if !reflect.DeepEqual(expected, op.filters) {
				t.Fatalf("order/reconcile changed result: %+v vs %+v", expected, op.filters)
			}
			for i, a := range op.filters {
				for _, b := range op.filters[i+1:] {
					if a.AllowedLUID != b.AllowedLUID && a.Prefix.Overlaps(b.Prefix) {
						t.Fatalf("conflicting overlap: %+v %+v", a, b)
					}
				}
			}
			for i := 0; i < 256; i++ {
				addr := netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})
				want := uint64(1)
				if i < 128 {
					want = 2
				}
				if i == 1 {
					want = 3
				}
				found := false
				for _, f := range op.filters {
					if f.Prefix.Contains(addr) {
						found = true
						if f.AllowedLUID != want {
							t.Fatalf("%s: got %d want %d", addr, f.AllowedLUID, want)
						}
					}
				}
				if !found {
					t.Fatalf("coverage lost for %s", addr)
				}
			}
		}
	}
	visit(nil, base)
}

func TestTargetGuardEmptyReconcileDeletesProviderRepeatedly(t *testing.T) {
	f := targetGuardFilter{"old", netip.MustParsePrefix("203.0.113.0/24"), 11}
	native := &fakeTargetGuardNative{filters: []tgEntry{{tgFilterKey(f), f}}}
	for run := 0; run < 2; run++ {
		native.log = nil
		if _, err := reconcileTargetGuards(nil, windowsTargetGuardOperator{Native: native}); err != nil {
			t.Fatal(err)
		}
		if len(native.filters) != 0 || !strings.Contains(strings.Join(native.log, ","), "delete-sublayer,delete-provider,commit") {
			t.Fatalf("cleanup=%+v %v", native.filters, native.log)
		}
	}
}

func TestTargetGuardStartupRefreshUsesLatestSettingAndSerializes(t *testing.T) {
	root := t.TempDir()
	net := &fakeNetwork{State: fixture()}
	net.State.Elevated = true
	store := AppSettingsStore{Root: root}
	if err := store.Save(AppSettings{Version: appSettingsVersion, TargetGuardEnabled: true}); err != nil {
		t.Fatal(err)
	}
	a := newApp(Engine{Net: net, Store: Store{Root: root}})
	a.snapshot = net.State
	a.companyDNS = "192.0.2.53"
	if err := a.ruleStore.Save([]RouteRule{{ID: "dns", Kind: "domain", Match: "db.example.test", Enabled: true, TargetID: "wired", TargetName: "Ethernet", LastAddress: []string{"192.0.2.10/32"}}}); err != nil {
		t.Fatal(err)
	}
	filters := []targetGuardFilter{{"dns", netip.MustParsePrefix("192.0.2.10/32"), 1}}
	reconcile := func(_ network.Snapshot, _ []RouteRule, _ []ResolvedRouteRule) (func() error, error) {
		filters = []targetGuardFilter{{"dns", netip.MustParsePrefix("192.0.2.10/32"), 1}}
		return func() error { return nil }, nil
	}
	cleanup := func() error { filters = nil; return nil }
	block := make(chan struct{})
	entered := make(chan struct{})
	first := make(chan struct{})
	go func() {
		_ = a.networkRunner.Do("hold", func() error { close(entered); <-block; close(first); return nil })
	}()
	<-entered
	stale := make(chan error, 1)
	go func() { stale <- a.refreshTargetGuardsWith(reconcile, cleanup) }()
	if err := store.Save(AppSettings{Version: appSettingsVersion, TargetGuardEnabled: false}); err != nil {
		t.Fatal(err)
	}
	close(block)
	<-first
	if err := <-stale; err != nil {
		t.Fatal(err)
	}
	if len(filters) != 0 {
		t.Fatalf("stale refresh installed filters after disable: %+v", filters)
	}
	if got := a.networkRunner.status(); got.Last != "刷新目标断线保护" || got.LastErr != "" {
		t.Fatalf("refresh bypassed runner: %+v", got)
	}
	close(a.networkRunner.commands)
}

func TestTargetGuardRefreshReloadsRulesAndAdapterIdentity(t *testing.T) {
	root := t.TempDir()
	net := &fakeNetwork{State: network.Snapshot{Elevated: true, Adapters: []network.Adapter{{ID: "target", Name: "Target", Up: true, LUID: 22}}}}
	a := newApp(Engine{Net: net, Store: Store{Root: root}})
	defer close(a.networkRunner.commands)
	a.snapshot = network.Snapshot{Elevated: true, Adapters: []network.Adapter{{ID: "target", Name: "Target", Up: true, LUID: 11}}}
	settings := testSettingsBaseline()
	settings.TargetGuardEnabled = true
	if err := a.appSettingsStore.Save(settings); err != nil {
		t.Fatal(err)
	}
	if err := a.ruleStore.Save([]RouteRule{{ID: "fresh", Kind: "ip", Match: "192.0.2.0/24", Enabled: true, TargetID: "target", TargetName: "Target"}}); err != nil {
		t.Fatal(err)
	}
	op := &fakeTargetGuardOperator{}
	if err := a.refreshTargetGuardsWith(func(snapshot network.Snapshot, rules []RouteRule, resolved []ResolvedRouteRule) (func() error, error) {
		planned, err := targetGuardRulesFromSnapshot(snapshot, rules, resolved)
		if err != nil {
			return nil, err
		}
		return reconcileTargetGuards(planned, op, snapshot)
	}, func() error { t.Fatal("enabled refresh called cleanup"); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(op.filters) != 1 || op.filters[0].RuleID != "fresh" || op.filters[0].AllowedLUID != 22 {
		t.Fatalf("refresh reused stale inputs: %+v", op.filters)
	}
}

func TestTargetGuardStartupCleanupFailureIsVisible(t *testing.T) {
	root := t.TempDir()
	net := &fakeNetwork{State: fixture()}
	net.State.Elevated = true
	if err := (AppSettingsStore{Root: root}).Save(AppSettings{Version: appSettingsVersion, TargetGuardEnabled: false}); err != nil {
		t.Fatal(err)
	}
	a := newApp(Engine{Net: net, Store: Store{Root: root}})
	cause := errors.New("delete denied")
	err := a.refreshTargetGuardsWith(func(network.Snapshot, []RouteRule, []ResolvedRouteRule) (func() error, error) {
		t.Fatal("disabled setting must not reconcile")
		return nil, nil
	}, func() error { return cause })
	if !errors.Is(err, cause) || !strings.Contains(a.status, "刷新目标断线保护失败") {
		t.Fatalf("status=%q err=%v", a.status, err)
	}
	raw, readErr := os.ReadFile(filepath.Join(root, "net-router.log"))
	if readErr != nil || !strings.Contains(string(raw), "刷新目标断线保护失败") {
		t.Fatalf("runtime log missing: %v %s", readErr, raw)
	}
}

func TestSettingsTunnelExclusionsDirtySaveReload(t *testing.T) {
	root := t.TempDir()
	net := &fakeNetwork{State: fixture()}
	net.State.Elevated = true
	schemeStore := SchemeStore{Root: root}
	scheme := DesktopScheme{Version: 4, ID: "default", Mode: "split", WiredID: "wired", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN"}
	if err := schemeStore.Save(scheme); err != nil {
		t.Fatal(err)
	}
	loaded, err := schemeStore.Load()
	if err != nil {
		t.Fatal(err)
	}
	a := newApp(Engine{Net: net, Store: Store{Root: root}})
	a.scheme = loaded
	a.exclusions = loaded.ProfileExclusions
	a.applyAppSettings(testSettingsBaseline())
	if a.settingsDirty() {
		t.Fatal("freshly loaded exclusions reported dirty")
	}
	a.exclusions = "203.0.113.0/24"
	if !a.settingsDirty() {
		t.Fatal("exclusion-only change not dirty")
	}
	if err := a.saveSettingsSchemeFields(a.companyDNS, a.companyDNSManual, a.exclusions); err != nil {
		t.Fatal(err)
	}
	if err := saveSchemeSyncMetadata(schemeStore, *loaded, "split", "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	reloaded, err := schemeStore.Load()
	if err != nil || reloaded.ProfileExclusions != "203.0.113.0/24" {
		t.Fatalf("reloaded=%+v err=%v", reloaded, err)
	}
	a2 := newApp(Engine{Net: net, Store: Store{Root: root}})
	a2.scheme = reloaded
	a2.loadSchemeProfile(*reloaded)
	a2.applyAppSettings(testSettingsBaseline())
	if a2.exclusions != "203.0.113.0/24" || a2.settingsDirty() {
		t.Fatalf("reload exclusions=%q dirty=%t", a2.exclusions, a2.settingsDirty())
	}
	a2.exclusions = ""
	if !a2.settingsDirty() {
		t.Fatal("clearing exclusions was not dirty")
	}
	if err := a2.saveSettingsSchemeFields(a2.companyDNS, a2.companyDNSManual, a2.exclusions); err != nil {
		t.Fatal(err)
	}
	empty, err := schemeStore.Load()
	if err != nil {
		t.Fatal(err)
	}
	a2.scheme = empty
	a2.exclusions = "old value"
	a2.loadSchemeProfile(*empty)
	if a2.exclusions != "" || a2.settingsDirty() {
		t.Fatalf("empty exclusions failed reload: %q", a2.exclusions)
	}
	close(a.networkRunner.commands)
	close(a2.networkRunner.commands)
}

func TestTargetGuardPlanFallback(t *testing.T) {
	p := netip.MustParsePrefix("203.0.113.9/24")
	for _, tc := range []struct {
		name           string
		target, backup targetGuardAdapter
		fallback       targetGuardFallback
		count          int
		luid           uint64
	}{
		{"online", targetGuardAdapter{42, true}, targetGuardAdapter{}, targetGuardPause, 1, 42},
		{"offline", targetGuardAdapter{42, false}, targetGuardAdapter{}, "", 1, 0},
		{"missing LUID", targetGuardAdapter{0, true}, targetGuardAdapter{}, "", 1, 0},
		{"default_while_offline", targetGuardAdapter{42, false}, targetGuardAdapter{}, targetGuardDefault, 0, 0},
		{"default_while_online", targetGuardAdapter{42, true}, targetGuardAdapter{}, targetGuardDefault, 1, 42},
		{"backup", targetGuardAdapter{42, false}, targetGuardAdapter{43, true}, targetGuardBackup, 1, 43},
		{"backup down", targetGuardAdapter{42, false}, targetGuardAdapter{43, false}, targetGuardBackup, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := planTargetGuards([]targetGuardRule{{ID: "rule-a", Enabled: true, Prefixes: []netip.Prefix{p, p}, Target: tc.target, Backup: tc.backup, Fallback: tc.fallback}})
			if err != nil || len(plan) != tc.count {
				t.Fatalf("plan=%+v err=%v", plan, err)
			}
			if len(plan) > 0 && (plan[0].AllowedLUID != tc.luid || plan[0].Prefix != p.Masked()) {
				t.Fatalf("plan=%+v", plan)
			}
		})
	}
}
func TestTargetGuardInvalidInputs(t *testing.T) {
	for _, rules := range [][]targetGuardRule{
		{{ID: ""}}, {{ID: "x"}, {ID: "x"}}, {{ID: "x", Fallback: "silently-open"}},
		{{ID: "x", Prefixes: []netip.Prefix{netip.MustParsePrefix("::/0")}}},
		{{ID: "x", Prefixes: []netip.Prefix{{}}}},
	} {
		if _, err := planTargetGuards(rules); err == nil {
			t.Fatalf("accepted %+v", rules)
		}
	}
}

type fakeTargetGuardOperator struct {
	filters                 []targetGuardFilter
	snapshotErr, replaceErr error
	writes                  int
}

func (f *fakeTargetGuardOperator) Snapshot() ([]targetGuardFilter, error) {
	return append([]targetGuardFilter(nil), f.filters...), f.snapshotErr
}
func (f *fakeTargetGuardOperator) Replace(plan []targetGuardFilter) error {
	f.writes++
	if f.replaceErr != nil {
		return f.replaceErr
	}
	f.filters = append([]targetGuardFilter(nil), plan...)
	return nil
}
func TestTargetGuardDNSRestartRollbackAndDisable(t *testing.T) {
	old := targetGuardFilter{"dns", netip.MustParsePrefix("192.0.2.1/32"), 55}
	op := &fakeTargetGuardOperator{filters: []targetGuardFilter{old}}
	rules := []targetGuardRule{{ID: "dns", Enabled: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.2/32")}, Target: targetGuardAdapter{55, true}}}
	undo, err := reconcileTargetGuards(rules, op)
	if err != nil || len(op.filters) != 1 || op.filters[0].Prefix != rules[0].Prefixes[0] {
		t.Fatalf("filters=%+v err=%v", op.filters, err)
	}
	if len(rules[0].Prefixes) != 1 {
		t.Fatal("planner mutated input")
	}
	if err = undo(); err != nil || !reflect.DeepEqual(op.filters, []targetGuardFilter{old}) {
		t.Fatalf("undo=%+v %v", op.filters, err)
	}
	// A new operator/process recovers ownership directly from persistent WFP data.
	restarted := &fakeTargetGuardOperator{filters: append([]targetGuardFilter(nil), op.filters...)}
	rules[0].Prefixes = []netip.Prefix{old.Prefix} // DNS failure supplies the persisted rule cache.
	rules[0].Target.Online = false
	if _, err = reconcileTargetGuards(rules, restarted); err != nil || len(restarted.filters) != 1 || restarted.filters[0].AllowedLUID != 0 {
		t.Fatalf("restart=%+v %v", restarted.filters, err)
	}
	rules[0].Enabled = false
	if _, err = reconcileTargetGuards(rules, restarted); err != nil || len(restarted.filters) != 0 {
		t.Fatalf("disable=%+v %v", restarted.filters, err)
	}
	if err = cleanupTargetGuards(restarted); err != nil {
		t.Fatal(err)
	}
}
func TestTargetGuardFailurePreservesPrevious(t *testing.T) {
	original := []targetGuardFilter{{"a", netip.MustParsePrefix("198.51.100.0/24"), 4}}
	cause := errors.New("injected failure")
	op := &fakeTargetGuardOperator{filters: original, snapshotErr: cause}
	if undo, err := reconcileTargetGuards(nil, op); !errors.Is(err, cause) || undo != nil || op.writes != 0 {
		t.Fatalf("snapshot failure: %v", err)
	}
	op.snapshotErr = nil
	op.replaceErr = cause
	if undo, err := reconcileTargetGuards(nil, op); !errors.Is(err, cause) || undo != nil || !reflect.DeepEqual(op.filters, original) {
		t.Fatalf("replace failure: %v", err)
	}
	op.replaceErr = nil
	undo, err := reconcileTargetGuards(nil, op)
	if err != nil {
		t.Fatal(err)
	}
	op.replaceErr = cause
	if err = undo(); !errors.Is(err, cause) {
		t.Fatal("rollback failure hidden")
	}
	if _, err = reconcileTargetGuards(nil, nil); err == nil {
		t.Fatal("nil operator accepted")
	}
}
func TestTargetGuardRuleOwnership(t *testing.T) {
	p := netip.MustParsePrefix("192.0.2.0/24")
	a, b := targetGuardFilter{"a", p, 1}, targetGuardFilter{"b", p, 1}
	if tgFilterKey(a) == tgFilterKey(b) {
		t.Fatal("rule IDs share resources")
	}
	op := &fakeTargetGuardOperator{filters: []targetGuardFilter{a, b}}
	if _, err := reconcileTargetGuards([]targetGuardRule{{ID: "b", Enabled: true, Prefixes: []netip.Prefix{p}, Target: targetGuardAdapter{1, true}}}, op); err != nil || !reflect.DeepEqual(op.filters, []targetGuardFilter{b}) {
		t.Fatalf("owned deletion: %+v %v", op.filters, err)
	}
}
func TestTargetGuardNativePacketConditions(t *testing.T) {
	for _, bits := range []int{0, 24, 32} {
		f := targetGuardFilter{"vpn", netip.PrefixFrom(netip.MustParseAddr("203.0.113.4"), bits).Masked(), 42}
		n := tgBuild(f)
		if n.Filter.Layer != tgOutboundV4 || n.Filter.Action.Type != 0x1001 || n.Filter.Flags != 1 || n.Filter.Count != 2 {
			t.Fatalf("native filter=%+v", n.Filter)
		}
		if n.Conditions[0].Field != tgRemoteAddress || n.Conditions[0].Value.Type != 0x100 || n.Mask.Mask != uint32(0xffffffff)<<(32-bits) {
			t.Fatalf("prefix condition=%+v", n)
		}
		c := n.Conditions[1]
		// NOT_EQUAL keeps the allowed interface exempt; EQUAL would invert it.
		if c.Field != tgLocalInterface || c.Match != 10 || c.Value.Type != 4 || *(*uint64)(c.Value.Value) != 42 {
			t.Fatalf("non-target interface is not blocked: %+v", c)
		}
		f.AllowedLUID = 0
		if all := tgBuild(f); all.Filter.Count != 1 {
			t.Fatal("offline filter contains interface exemption")
		}
	}
}
func TestTargetGuardWindows64ABI(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("native backend explicitly rejects 32-bit Windows")
	}
	f := tgFilter{}
	for name, pair := range map[string][2]uintptr{
		"filter size": {unsafe.Sizeof(f), 200}, "provider": {unsafe.Offsetof(f.Provider), 40},
		"layer": {unsafe.Offsetof(f.Layer), 64}, "weight": {unsafe.Offsetof(f.Weight), 96},
		"conditions": {unsafe.Offsetof(f.Conditions), 120}, "action": {unsafe.Offsetof(f.Action), 128},
		"context": {unsafe.Offsetof(f.Context), 152}, "ID": {unsafe.Offsetof(f.ID), 176},
		"effective weight": {unsafe.Offsetof(f.EffectiveWeight), 184},
		"condition size":   {unsafe.Sizeof(tgCondition{}), 40},
		"provider size":    {unsafe.Sizeof(tgProvider{}), 64}, "sublayer size": {unsafe.Sizeof(tgSublayer{}), 72},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s: got %d want %d", name, pair[0], pair[1])
		}
	}
}

type fakeTargetGuardNative struct {
	filters, pending, saved []tgEntry
	log                     []string
	adds, failAddAt         int
	failCommit, failAbort   bool
}

func (f *fakeTargetGuardNative) Open() (uintptr, error) { f.log = append(f.log, "open"); return 1, nil }
func (f *fakeTargetGuardNative) Close(uintptr) error    { f.log = append(f.log, "close"); return nil }
func (f *fakeTargetGuardNative) List(uintptr) ([]tgEntry, error) {
	f.log = append(f.log, "list")
	return append([]tgEntry(nil), f.filters...), nil
}
func (f *fakeTargetGuardNative) Begin(uintptr) error {
	f.log = append(f.log, "begin")
	f.pending = append([]tgEntry(nil), f.filters...)
	f.saved = append([]tgEntry(nil), f.filters...)
	return nil
}
func (f *fakeTargetGuardNative) Commit(uintptr) error {
	f.log = append(f.log, "commit")
	if f.failCommit {
		return errors.New("commit failed")
	}
	f.filters = append([]tgEntry(nil), f.pending...)
	return nil
}
func (f *fakeTargetGuardNative) Abort(uintptr) error {
	f.log = append(f.log, "abort")
	if f.failAbort {
		return errors.New("abort failed")
	}
	f.filters = append([]tgEntry(nil), f.saved...)
	return nil
}
func (f *fakeTargetGuardNative) DeleteFilter(_ uintptr, key windows.GUID) error {
	f.log = append(f.log, "delete-filter")
	for i, e := range f.pending {
		if e.Key == key {
			f.pending = append(f.pending[:i], f.pending[i+1:]...)
			return nil
		}
	}
	return nil
}
func (f *fakeTargetGuardNative) AddProvider(uintptr, string) error {
	f.log = append(f.log, "provider")
	return nil
}
func (f *fakeTargetGuardNative) AddSublayer(uintptr, string) error {
	f.log = append(f.log, "sublayer")
	return nil
}
func (f *fakeTargetGuardNative) AddFilter(_ uintptr, spec targetGuardFilter) error {
	f.adds++
	f.log = append(f.log, "filter")
	if f.failAddAt != 0 && f.adds == f.failAddAt {
		return errors.New("filter add failed")
	}
	f.pending = append(f.pending, tgEntry{tgFilterKey(spec), spec})
	return nil
}
func (f *fakeTargetGuardNative) DeleteSublayer(uintptr) error {
	f.log = append(f.log, "delete-sublayer")
	return nil
}
func (f *fakeTargetGuardNative) DeleteProvider(uintptr) error {
	f.log = append(f.log, "delete-provider")
	return nil
}

func indexOf(log []string, want string) int {
	for i, v := range log {
		if v == want {
			return i
		}
	}
	return -1
}
func indexAfter(log []string, start int, want string) int {
	for i := start + 1; i < len(log); i++ {
		if log[i] == want {
			return i
		}
	}
	return -1
}
func TestTargetGuardNativeTransaction(t *testing.T) {
	a := targetGuardFilter{"a", netip.MustParsePrefix("192.0.2.0/24"), 1}
	b := targetGuardFilter{"b", netip.MustParsePrefix("198.51.100.0/24"), 2}
	c := targetGuardFilter{"c", netip.MustParsePrefix("203.0.113.0/24"), 3}
	native := &fakeTargetGuardNative{filters: []tgEntry{{tgFilterKey(a), a}}}
	if err := (windowsTargetGuardOperator{Native: native}).Replace([]targetGuardFilter{b, c}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(native.filters, []tgEntry{{tgFilterKey(b), b}, {tgFilterKey(c), c}}) {
		t.Fatalf("filters=%+v", native.filters)
	}
	if indexOf(native.log, "abort") >= 0 {
		t.Fatalf("unexpected abort: %v", native.log)
	}
	ordered := []string{"open", "begin", "list", "delete-filter", "provider", "sublayer", "filter", "filter", "commit", "close"}
	last := -1
	for _, step := range ordered {
		i := indexAfter(native.log, last, step)
		if i < 0 {
			t.Fatalf("missing %s in order %v", step, native.log)
		}
		last = i
	}
}
func TestTargetGuardNativeFailureRollsBack(t *testing.T) {
	a := targetGuardFilter{"a", netip.MustParsePrefix("192.0.2.0/24"), 1}
	b := targetGuardFilter{"b", netip.MustParsePrefix("198.51.100.0/24"), 2}
	for name, setup := range map[string]func(*fakeTargetGuardNative){
		"filter": func(f *fakeTargetGuardNative) { f.failAddAt = 1 },
		"commit": func(f *fakeTargetGuardNative) { f.failCommit = true },
	} {
		t.Run(name, func(t *testing.T) {
			native := &fakeTargetGuardNative{filters: []tgEntry{{tgFilterKey(a), a}}}
			setup(native)
			err := (windowsTargetGuardOperator{Native: native}).Replace([]targetGuardFilter{b})
			if err == nil {
				t.Fatal("failure hidden")
			}
			if len(native.filters) != 1 || native.filters[0].Key != tgFilterKey(a) {
				t.Fatalf("old filters not restored: %+v", native.filters)
			}
			if indexOf(native.log, "abort") < 0 || indexOf(native.log, "close") < 0 {
				t.Fatalf("cleanup missing: %v", native.log)
			}
		})
	}
}
func TestTargetGuardNativeEmptyPlanDeletesObjects(t *testing.T) {
	a := targetGuardFilter{"a", netip.MustParsePrefix("192.0.2.0/24"), 1}
	native := &fakeTargetGuardNative{filters: []tgEntry{{tgFilterKey(a), a}}}
	if err := (windowsTargetGuardOperator{Native: native}).Replace(nil); err != nil {
		t.Fatal(err)
	}
	if len(native.filters) != 0 {
		t.Fatalf("filters=%+v", native.filters)
	}
	log := strings.Join(native.log, ",")
	if !strings.Contains(log, "delete-sublayer,delete-provider,commit") {
		t.Fatalf("order=%s", log)
	}
}
func TestTargetGuardNativeAbortFailureSurfaces(t *testing.T) {
	native := &fakeTargetGuardNative{failCommit: true, failAbort: true}
	err := (windowsTargetGuardOperator{Native: native}).Replace([]targetGuardFilter{{"a", netip.MustParsePrefix("192.0.2.0/24"), 1}})
	if err == nil || !strings.Contains(err.Error(), "abort target guard transaction") {
		t.Fatalf("abort failure lost: %v", err)
	}
}
func TestTargetGuardDedupeAndKey(t *testing.T) {
	a := tgFilterKey(targetGuardFilter{"a", netip.MustParsePrefix("192.0.2.0/24"), 1})
	entries := []tgEntry{{a, targetGuardFilter{"a", netip.MustParsePrefix("192.0.2.0/24"), 1}}, {a, targetGuardFilter{"a", netip.MustParsePrefix("192.0.2.0/24"), 1}}}
	if got := dedupeTargetGuardEntries(entries); len(got) != 1 {
		t.Fatalf("dedupe=%+v", got)
	}
	if tgFilterKey(targetGuardFilter{"a", netip.MustParsePrefix("192.0.2.0/24"), 2}) == a {
		t.Fatal("LUID not part of identity")
	}
}
func TestTargetGuardErrorPredicates(t *testing.T) {
	if !tgIsExists(windows.Errno(0x80320009)) || tgIsExists(windows.Errno(0x80320008)) {
		t.Fatal("FWP_E_ALREADY_EXISTS mapping")
	}
	for _, code := range []uint32{0x80320005, 0x80320007, 0x80320008} {
		if !tgIsMissing(windows.Errno(code)) {
			t.Fatalf("missing code 0x%x", code)
		}
	}
	if tgIsMissing(windows.Errno(0x8032000e)) {
		t.Fatal("transaction-in-progress is not absence")
	}
}
func TestTargetGuardRulesFromSnapshot(t *testing.T) {
	snapshot := network.Snapshot{Elevated: true, Adapters: []network.Adapter{
		{ID: "vpn", Name: "VPN", LUID: 10, Up: true},
		{ID: "backup", Name: "Backup", LUID: 20, Up: true},
		{ID: "no-luid", Name: "Odd", LUID: 0, Up: true},
		{ID: "offline-primary", Name: "Offline target", LUID: 30, Up: false},
	}}
	rules := []RouteRule{
		{ID: "online", Kind: "domain", Match: "db.example.com", Enabled: true, TargetID: "vpn", TargetName: "VPN", OfflinePolicy: OfflineBlock, LastAddress: []string{"198.51.100.7/32"}},
		{ID: "offline", Kind: "domain", Match: "api.example.com", Enabled: true, TargetID: "offline-primary", TargetName: "Offline target", OfflinePolicy: OfflineBackup, FallbackID: "backup", FallbackName: "Backup", LastAddress: []string{"10.1.2.3/32"}},
		{ID: "default", Kind: "domain", Match: "any.example.com", Enabled: true, TargetID: "vpn", TargetName: "VPN", OfflinePolicy: OfflineDefault, LastAddress: []string{"203.0.113.128/32"}},
		{ID: "ip", Kind: "ip", Match: "203.0.113.9/24", Enabled: true, TargetID: "vpn", TargetName: "VPN", OfflinePolicy: OfflineBlock},
		{ID: "disabled", Kind: "domain", Match: "off.example.com", Enabled: false, TargetID: "vpn", TargetName: "VPN", OfflinePolicy: OfflineBlock, LastAddress: []string{"192.0.2.1/32"}},
		{ID: "no-luid", Kind: "ip", Match: "10.9.0.0/16", Enabled: true, TargetID: "no-luid", OfflinePolicy: OfflineBlock},
	}
	resolved := []ResolvedRouteRule{{Rule: rules[0], Prefixes: []string{"192.0.2.5/32"}}}
	planned, err := targetGuardRulesFromSnapshot(snapshot, rules, resolved)
	if err != nil {
		t.Fatal(err)
	}
	if len(planned[0].Prefixes) != 1 || planned[0].Prefixes[0].String() != "192.0.2.5/32" || planned[0].Target.LUID != 10 {
		t.Fatalf("online=%+v", planned[0])
	}
	if planned[1].Fallback != targetGuardBackup || planned[1].Backup.LUID != 20 || len(planned[1].Prefixes) != 1 {
		t.Fatalf("offline=%+v", planned[1])
	}
	if planned[3].Prefixes[0] != netip.MustParsePrefix("203.0.113.0/24") {
		t.Fatalf("ip=%+v", planned[3])
	}
	if len(planned[4].Prefixes) != 0 {
		t.Fatalf("disabled kept addresses: %+v", planned[4])
	}
	if len(rules[0].LastAddress) != 1 {
		t.Fatal("input mutated")
	}
	plan, err := planTargetGuards(planned)
	if err != nil {
		t.Fatal(err)
	}
	var onlineBackup bool
	defaultLUID := uint64(0)
	defaultCount := 0
	for _, f := range plan {
		if f.RuleID == "offline" && f.AllowedLUID != 20 {
			t.Fatalf("backup egress not allowed: %+v", f)
		}
		if f.RuleID == "default" {
			defaultCount++
			defaultLUID = f.AllowedLUID
		}
		if f.RuleID == "online" {
			onlineBackup = f.AllowedLUID == 20
		}
		if f.RuleID == "no-luid" && f.AllowedLUID != 0 {
			t.Fatalf("missing LUID guessed: %+v", f)
		}
	}
	if defaultCount != 1 || defaultLUID != 10 || onlineBackup {
		t.Fatalf("plan=%+v", plan)
	}
	planned[2].Target.Online = false
	plan, err = planTargetGuards(planned)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range plan {
		if f.RuleID == "default" {
			t.Fatalf("offline default still guarded: %+v", f)
		}
	}
	planned[2].Target.Online = true
	legacy, err := targetGuardRulesFromSnapshot(snapshot, []RouteRule{{ID: "legacy", Kind: "ip", Match: "10.7.0.0/16", Enabled: true, TargetName: "VPN"}}, nil)
	if err != nil || legacy[0].Target.LUID != 10 {
		t.Fatalf("name-only target match: %+v %v", legacy, err)
	}
	planned[1].Target = targetGuardAdapter{}
	planned[1].Backup = targetGuardAdapter{20, false}
	plan, err = planTargetGuards(planned)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range plan {
		if f.RuleID == "offline" && f.AllowedLUID != 0 {
			t.Fatalf("offline backup not fail-closed: %+v", f)
		}
	}
	if _, err = targetGuardRulesFromSnapshot(snapshot, []RouteRule{{ID: "bad", Enabled: true, TargetID: "vpn", OfflinePolicy: "open"}}, nil); err == nil {
		t.Fatal("invalid policy accepted")
	}
	if _, err = targetGuardRulesFromSnapshot(snapshot, []RouteRule{{ID: "bad", Enabled: true, TargetID: "vpn", Kind: "ip", Match: "::1/128"}}, nil); err == nil {
		t.Fatal("IPv6 guard accepted")
	}
	if _, err := ReconcileTargetGuards(network.Snapshot{}, nil, nil); !errors.Is(err, ErrElevationRequired) {
		t.Fatalf("elevation gate: %v", err)
	}
}

func TestTargetGuardCarvesNarrowTargetFromBroaderLine(t *testing.T) {
	plan := []targetGuardFilter{
		{RuleID: "wired-10", Prefix: netip.MustParsePrefix("10.0.0.0/8"), AllowedLUID: 1},
		{RuleID: "vpn-1080", Prefix: netip.MustParsePrefix("10.80.0.0/16"), AllowedLUID: 2},
		{RuleID: "vpn-host", Prefix: netip.MustParsePrefix("10.80.11.73/32"), AllowedLUID: 2},
	}
	got := carveTargetGuardOverlaps(plan)
	target := netip.MustParseAddr("10.80.11.73")
	for _, f := range got {
		if f.AllowedLUID == 1 && f.Prefix.Contains(target) {
			t.Fatalf("wired guard %s still covers the VPN target", f.Prefix)
		}
	}
	covered := false
	restOfWired := false
	for _, f := range got {
		if f.Prefix.Contains(target) && f.AllowedLUID == 2 {
			covered = true
		}
		if f.Prefix.Contains(netip.MustParseAddr("10.9.9.9")) && f.AllowedLUID == 1 {
			restOfWired = true
		}
	}
	if !covered {
		t.Fatal("VPN target lost its guard")
	}
	if !restOfWired {
		t.Fatal("wired guard no longer covers the rest of 10.0.0.0/8")
	}
}

func TestTargetGuardSamePrefixDifferentLUIDFailsPlanning(t *testing.T) {
	rules := []targetGuardRule{
		{ID: "a", Enabled: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("10.80.11.73/32")}, Target: targetGuardAdapter{2, true}},
		{ID: "b", Enabled: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("10.80.11.73/32")}, Target: targetGuardAdapter{3, true}},
	}
	if _, err := planTargetGuards(rules); err == nil || !strings.Contains(err.Error(), "10.80.11.73/32") {
		t.Fatalf("conflicting same-prefix targets were not rejected: %v", err)
	}
	// The conflict must also be rejected when one rule comes from DNS resolution.
	snapshot := network.Snapshot{Adapters: []network.Adapter{
		{ID: "a", Name: "A", LUID: 2, Up: true},
		{ID: "b", Name: "B", LUID: 3, Up: true},
	}}
	domainRules := []RouteRule{
		{ID: "a", Kind: "domain", Match: "a.example.com", TargetID: "a", Enabled: true},
		{ID: "b", Kind: "domain", Match: "b.example.com", TargetID: "b", Enabled: true},
	}
	resolved := []ResolvedRouteRule{
		{Rule: domainRules[0], Prefixes: []string{"10.80.11.73/32"}},
		{Rule: domainRules[1], Prefixes: []string{"10.80.11.73/32"}},
	}
	planned, err := targetGuardRulesFromSnapshot(snapshot, domainRules, resolved)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = planTargetGuards(planned); err == nil {
		t.Fatal("two domains resolving to the same IP on different adapters were accepted")
	}
}

func TestTargetGuardSamePrefixConflictPreservesPreviousFilters(t *testing.T) {
	previous := []targetGuardFilter{
		{"a", netip.MustParsePrefix("198.51.100.1/32"), 2},
		{"b", netip.MustParsePrefix("203.0.113.9/32"), 3},
	}
	op := &fakeTargetGuardOperator{filters: append([]targetGuardFilter(nil), previous...)}
	rules := []targetGuardRule{
		{ID: "a", Enabled: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("10.80.11.73/32")}, Target: targetGuardAdapter{2, true}},
		{ID: "b", Enabled: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("10.80.11.73/32")}, Target: targetGuardAdapter{3, true}},
	}
	undo, err := reconcileTargetGuards(rules, op)
	if err == nil || undo != nil {
		t.Fatalf("conflict installed a partial plan: undo=%v err=%v", undo != nil, err)
	}
	if op.writes != 0 || !reflect.DeepEqual(op.filters, previous) {
		t.Fatalf("previous filters changed: writes=%d filters=%+v", op.writes, op.filters)
	}
}

func TestTargetGuardSamePrefixConflictFailsApplyBeforeRoutes(t *testing.T) {
	tx, err := beginApplyTransaction(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	previous := []targetGuardFilter{{"a", netip.MustParsePrefix("198.51.100.1/32"), 2}}
	op := &fakeTargetGuardOperator{filters: append([]targetGuardFilter(nil), previous...)}
	snapshot := network.Snapshot{Adapters: []network.Adapter{
		{ID: "a", Name: "A", LUID: 2, Up: true},
		{ID: "b", Name: "B", LUID: 3, Up: true},
	}}
	rules := []RouteRule{
		{ID: "a", Kind: "domain", Match: "a.example.com", TargetID: "a", Enabled: true},
		{ID: "b", Kind: "domain", Match: "b.example.com", TargetID: "b", Enabled: true},
	}
	resolved := []ResolvedRouteRule{
		{Rule: rules[0], Prefixes: []string{"203.0.113.7/32"}},
		{Rule: rules[1], Prefixes: []string{"203.0.113.7/32"}},
	}
	routesApplied := false
	err = applyConfigurationWithTargetGuard(tx, true, targetGuardActions{
		Reconcile: func() (func() error, error) {
			planned, planErr := targetGuardRulesFromSnapshot(snapshot, rules, resolved)
			if planErr != nil {
				return nil, planErr
			}
			return reconcileTargetGuards(planned, op, snapshot)
		},
	}, func() error {
		routesApplied = true
		return nil
	})
	if err == nil || routesApplied {
		t.Fatalf("conflicting guard continued to routes: err=%v applied=%t", err, routesApplied)
	}
	if !reflect.DeepEqual(op.filters, previous) {
		t.Fatalf("previous guards not preserved: %+v", op.filters)
	}
	if err = tx.Rollback(err); err == nil {
		t.Fatal("rollback reported success for a rejected apply")
	}
	journal, loadErr := loadApplyJournal(tx.root)
	if loadErr != nil || journal.Result != "rolled-back" || journal.Steps[0].Status != "failed" {
		t.Fatalf("journal=%+v err=%v", journal, loadErr)
	}
}

func TestTargetGuardKeepsSharedPrefixSingle(t *testing.T) {
	plan := []targetGuardFilter{
		{RuleID: "a", Prefix: netip.MustParsePrefix("10.80.0.0/16"), AllowedLUID: 2},
		{RuleID: "b", Prefix: netip.MustParsePrefix("10.80.11.62/32"), AllowedLUID: 2},
	}
	got := carveTargetGuardOverlaps(plan)
	if len(got) != 2 {
		t.Fatalf("same-LUID overlays must not be split, got %v", got)
	}
	for _, f := range got {
		if f.Prefix.String() != "10.80.0.0/16" && f.Prefix.String() != "10.80.11.62/32" {
			t.Fatalf("unexpected carved piece %s", f.Prefix)
		}
	}
}

func TestTargetGuardSanitizesRetainedAddressesWithCustomFakeIPRanges(t *testing.T) {
	snap := network.Snapshot{
		Elevated: true,
		Adapters: []network.Adapter{{ID: "wired", Name: "Wired", LUID: 11, Up: true}},
		Routes:   []network.Route{{InterfaceID: "wired", Prefix: "0.0.0.0/0", NextHop: "192.0.2.1"}},
	}
	rules := []RouteRule{{
		ID:                "dom",
		Kind:              "domain",
		Match:             "example.test",
		Enabled:           true,
		TargetID:          "wired",
		TargetName:        "Wired",
		RetainedAddresses: []string{"10.99.1.5/32", "203.0.113.5/32"},
		DomainGeneration:  &domainRouteGeneration{Match: "example.test", TargetID: "wired", TargetLUID: 11},
	}}
	planned, err := targetGuardRulesFromSnapshot(snap, rules, nil, "10.99.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	if len(planned) != 1 || len(planned[0].Prefixes) != 1 || planned[0].Prefixes[0].String() != "203.0.113.5/32" {
		t.Fatalf("custom fake-IP was not sanitized from retained addresses: %+v", planned)
	}
}
