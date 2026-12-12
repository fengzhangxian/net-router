package app

import (
	"context"
	"errors"
	"net-router/internal/network"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func publicationFixture(t *testing.T) (string, network.Snapshot, []RouteRule, AppSettings, *failingManagedRouteOperator, *fakeTargetGuardOperator) {
	t.Helper()
	s := network.Snapshot{Elevated: true, Adapters: []network.Adapter{{ID: "target", Name: "Target", Index: 3, LUID: 11, Up: true}}, Routes: []network.Route{{InterfaceID: "target", Prefix: "0.0.0.0/0", NextHop: "192.0.2.1"}}}
	rules := []RouteRule{{ID: "domain", Kind: "domain", Match: "example.test", Enabled: true, TargetID: "target", TargetName: "Target"}}
	settings := AppSettings{}
	settings.ManagedDNS.MaxPublishedAddresses = 8
	// 默认视出口身份不变；需要模拟重连的用例在测试内再次覆盖点查。
	previousIdentity := managedDNSAdapterIdentity
	managedDNSAdapterIdentity = func(string, uint64) (bool, error) { return true, nil }
	t.Cleanup(func() { managedDNSAdapterIdentity = previousIdentity })
	return t.TempDir(), s, rules, settings, &failingManagedRouteOperator{routes: map[string]ManagedNetworkRoute{}}, &fakeTargetGuardOperator{}
}
func publicationAddresses(values ...string) []netip.Addr {
	var out []netip.Addr
	for _, v := range values {
		out = append(out, netip.MustParseAddr(v))
	}
	return out
}

func TestManagedDNSPublicationRetainsUnionThroughRollback(t *testing.T) {
	root, s, rules, settings, routes, guards := publicationFixture(t)
	for _, address := range []string{"203.0.113.7", "203.0.113.8"} {
		if err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "child.example.test", publicationAddresses(address), settings, routes, guards); err != nil {
			t.Fatal(err)
		}
		s.Routes = append(s.Routes, network.Route{InterfaceID: "target", Prefix: address + "/32", NextHop: "192.0.2.1"})
	}
	state, err := loadManagedDNSPublications(root)
	if err != nil || len(state.Entries) != 2 || !state.Entries[1].Prepared {
		t.Fatalf("%+v %v", state, err)
	}
	path := filepath.Join(root, proxyRoutesFileName)
	applied := loadProxyRouteState(path)
	if err = restoreManagedRouteStateWithOperator(path, s, applied, proxyRouteState{}, routes); err != nil {
		t.Fatal(err)
	}
	if routes.deleteCalls+routes.forceDeleteCalls != 0 || len(loadProxyRouteState(path).Routes) != 2 {
		t.Fatal("rollback released published routes")
	}
	wrapped := managedDNSGuardOperator{base: guards, root: root, snapshot: s}
	if err = wrapped.Replace(nil); err != nil {
		t.Fatal(err)
	}
	if len(guards.filters) != 2 {
		t.Fatal("guard undo released published addresses")
	}
}
func TestManagedDNSPublicationBusyPreparedAndUnknown(t *testing.T) {
	root, s, rules, settings, routes, guards := publicationFixture(t)
	addr := publicationAddresses("203.0.113.7")
	if err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "child.example.test", addr, settings, routes, guards); err != nil {
		t.Fatal(err)
	}
	s.Routes = append(s.Routes, network.Route{InterfaceID: "target", Prefix: "203.0.113.7/32", NextHop: "192.0.2.1"})
	unlock, ok := TryLockManagedDNSPublication()
	if !ok {
		t.Fatal("gate busy")
	}
	defer unlock()
	writes := guards.writes
	if err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "child.example.test", addr, settings, routes, guards); err != nil {
		t.Fatal(err)
	}
	if err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "child.example.test", publicationAddresses("203.0.113.8"), settings, routes, guards); err == nil {
		t.Fatal("unprepared busy answer allowed")
	}
	if guards.writes != writes {
		t.Fatal("busy reader mutated guards")
	}
	// 已发布答案按台账直接服务（零快照）；接口身份变化由新地址的冷路径发现，
	// 因此这里改用未发布地址验证它仍然失败关闭。
	s.Adapters[0].LUID = 12
	if err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "child.example.test", publicationAddresses("203.0.113.8"), settings, routes, guards); err == nil {
		t.Fatal("reused identity allowed")
	}
}
func TestManagedDNSPublicationIntentSurvivesFailure(t *testing.T) {
	root, s, rules, settings, routes, guards := publicationFixture(t)
	routes.failAddCall = 1
	if err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "example.test", publicationAddresses("203.0.113.7"), settings, routes, guards); err == nil {
		t.Fatal("expected failure")
	}
	state, err := loadManagedDNSPublications(root)
	if err != nil || len(state.Entries) != 1 || state.Entries[0].Prepared {
		t.Fatalf("intent lost: %+v %v", state, err)
	}
	if len(guards.filters) != 1 {
		t.Fatal("guard lost after route error")
	}
	if err = mergeRecoveredRouteState(root, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if len(loadProxyRouteState(filepath.Join(root, proxyRoutesFileName)).Routes) != 1 {
		t.Fatal("recovery lost intent")
	}
}
func TestManagedDNSPublicationRejectsInvalidAndLimit(t *testing.T) {
	for _, address := range []string{"198.18.0.3", "::1", "127.0.0.1", "224.0.0.1"} {
		t.Run(address, func(t *testing.T) {
			root, s, rules, settings, routes, guards := publicationFixture(t)
			if err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "example.test", publicationAddresses(address), settings, routes, guards); err == nil {
				t.Fatal("invalid answer accepted")
			}
			if guards.writes != 0 || routes.addCalls != 0 {
				t.Fatal("mutated on invalid answer")
			}
		})
	}
	root, s, rules, settings, routes, guards := publicationFixture(t)
	settings.ManagedDNS.MaxPublishedAddresses = 1
	if err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "example.test", publicationAddresses("203.0.113.7", "203.0.113.8"), settings, routes, guards); err == nil {
		t.Fatal("limit not enforced")
	}
	if guards.writes != 0 {
		t.Fatal("mutated before capacity check")
	}
}

// 目标离线期间重启会按台账装上零出口的全阻断保护；接口以同一身份恢复后，
// 该保护必须按当前接口状态重新推导，否则恢复被永久阻塞（P1-A）。
func TestManagedDNSPublicationRepairsStaleZeroLUIDGuard(t *testing.T) {
	root, s, rules, settings, routes, guards := publicationFixture(t)
	addr := publicationAddresses("203.0.113.7")
	if err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "child.example.test", addr, settings, routes, guards); err != nil {
		t.Fatal(err)
	}
	s.Routes = append(s.Routes, network.Route{InterfaceID: "target", Prefix: "203.0.113.7/32", NextHop: "192.0.2.1"})
	guards.filters = []targetGuardFilter{
		{RuleID: "domain", Prefix: netip.MustParsePrefix("203.0.113.7/32")},
		// 普通规则的保护不来自台账，合并时不得被清理。
		{RuleID: "ip", Prefix: netip.MustParsePrefix("10.20.0.0/16")},
	}
	if err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "child.example.test", addr, settings, routes, guards); err != nil {
		t.Fatalf("stale zero-exit guard blocked recovery: %v", err)
	}
	repaired, kept := false, false
	for _, f := range guards.filters {
		if f.Prefix.String() == "203.0.113.7/32" && f.AllowedLUID == 11 {
			repaired = true
		}
		if f.AllowedLUID == 0 && f.Prefix.Contains(netip.MustParseAddr("203.0.113.7")) {
			t.Fatalf("published address still blocked: %v", f)
		}
		if f.RuleID == "ip" {
			kept = true
		}
	}
	if !repaired || !kept {
		t.Fatalf("repaired=%v kept=%v guards=%v", repaired, kept, guards.filters)
	}
}

// 宽前缀普通规则已占用 10.20.0.0/16 时，台账里的窄前缀例外必须按最长前缀
// carve 出去，而不能整体判为冲突（P2-B）。
func TestManagedDNSPublicationCarvesBroadRuleGuard(t *testing.T) {
	root, s, rules, settings, routes, guards := publicationFixture(t)
	guards.filters = []targetGuardFilter{{RuleID: "ip", Prefix: netip.MustParsePrefix("10.20.0.0/16"), AllowedLUID: 7}}
	for _, address := range []string{"10.20.1.2", "10.20.2.2"} {
		if err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "child.example.test", publicationAddresses(address), settings, routes, guards); err != nil {
			t.Fatalf("%s rejected by broad rule guard: %v", address, err)
		}
		s.Routes = append(s.Routes, network.Route{InterfaceID: "target", Prefix: address + "/32", NextHop: "192.0.2.1"})
	}
	for _, prefix := range []string{"10.20.1.2/32", "10.20.2.2/32"} {
		matched := false
		for _, f := range guards.filters {
			if f.Prefix.String() == prefix && f.AllowedLUID == 11 {
				matched = true
			}
		}
		if !matched {
			t.Fatalf("%s exception missing: %v", prefix, guards.filters)
		}
	}
	for _, f := range guards.filters {
		if f.AllowedLUID == 11 {
			continue
		}
		if f.Prefix.Contains(netip.MustParseAddr("10.20.1.2")) || f.Prefix.Contains(netip.MustParseAddr("10.20.2.2")) {
			t.Fatalf("broad guard still routes published address: %v", f)
		}
	}
}

// 调用方在发布过程中取消时，不得再写入台账或安装网络对象（P2-C）。
// 已发布答案的快速路径必须点查出口身份：LUID 变化或接口消失都不再回答该地址，
// 身份未变则仍是零快照、不等发布锁（锁被占用也能返回）。
func TestManagedDNSPublicationFastPathRejectsChangedIdentity(t *testing.T) {
	root, s, rules, settings, routes, guards := publicationFixture(t)
	addr := publicationAddresses("203.0.113.7")
	if err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "child.example.test", addr, settings, routes, guards); err != nil {
		t.Fatal(err)
	}
	s.Routes = append(s.Routes, network.Route{InterfaceID: "target", Prefix: "203.0.113.7/32", NextHop: "192.0.2.1"})
	writes := guards.writes
	unlock, ok := TryLockManagedDNSPublication()
	if !ok {
		t.Fatal("gate busy")
	}
	defer unlock()
	// 身份未变：直接返回，不等发布锁、不改网络对象。
	if err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "child.example.test", addr, settings, routes, guards); err != nil {
		t.Fatalf("steady state blocked: %v", err)
	}
	if guards.writes != writes {
		t.Fatal("steady state mutated guards")
	}
	for _, tc := range []struct {
		name  string
		probe func(string, uint64) (bool, error)
	}{
		{"luid changed", func(string, uint64) (bool, error) { return false, nil }},
		{"interface gone", func(string, uint64) (bool, error) { return false, errors.New("interface not found") }},
	} {
		managedDNSAdapterIdentity = tc.probe
		if err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "child.example.test", addr, settings, routes, guards); err == nil {
			t.Fatalf("%s: fast path answered stale egress", tc.name)
		}
		if guards.writes != writes {
			t.Fatalf("%s: mutated guards while gate busy", tc.name)
		}
	}
}

// 生产点查本身：非法或已消失的适配器 ID 一律视为不一致。
func TestManagedDNSAdapterIdentityDefaultsFailClosed(t *testing.T) {
	// 本用例不使用 fixture，因此这里拿到的就是生产实现（其余用例的桩在
	// t.Cleanup 中已还原）。
	real := managedDNSAdapterIdentity
	for _, id := range []string{"", "target", "not-a-guid"} {
		if same, err := real(id, 11); same || err == nil {
			t.Fatalf("%q accepted: same=%v err=%v", id, same, err)
		}
	}
	missing := "{00000000-0000-0000-0000-000000000000}"
	if same, err := real(missing, 1); same {
		t.Fatalf("vanished interface accepted: err=%v", err)
	}
}

func TestManagedDNSPublicationCancelBeforeMutation(t *testing.T) {
	root, initial, rules, settings, routes, guards := publicationFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	provider := func() (network.Snapshot, error) {
		// 持锁后、持久化前取消：后续每个阶段都不得启动。
		cancel()
		return initial, nil
	}
	err := publishManagedDNSAddressesWithOperators(ctx, root, initial, rules, "child.example.test", publicationAddresses("203.0.113.7"), settings, routes, guards, provider)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error=%v", err)
	}
	if guards.writes != 0 || routes.addCalls != 0 {
		t.Fatalf("mutated after cancel: writes=%d adds=%d", guards.writes, routes.addCalls)
	}
	if _, statErr := os.Stat(filepath.Join(root, managedDNSPublicationFileName)); !os.IsNotExist(statErr) {
		t.Fatalf("ledger written after cancel: %v", statErr)
	}
}

// 台账已写入但保护尚未替换时策略过期：意图保留为 Prepared=false 供修复回收，
// 不再继续安装网络对象，也不占用已发布地址额度。
func TestManagedDNSPublicationKeepsIntentBeforeGuardReplace(t *testing.T) {
	root, initial, rules, settings, routes, guards := publicationFixture(t)
	calls := 0
	check := func() error {
		calls++
		// 第 3 次校验位于台账持久化之后、保护替换之前。
		if calls >= 3 {
			return errors.New("managed DNS policy changed")
		}
		return nil
	}
	ctx := context.WithValue(context.Background(), managedDNSPolicyContextKey{}, check)
	err := publishManagedDNSAddressesWithOperators(ctx, root, initial, rules, "child.example.test", publicationAddresses("203.0.113.7"), settings, routes, guards, func() (network.Snapshot, error) { return initial, nil })
	if err == nil || err.Error() != "managed DNS policy changed" {
		t.Fatalf("error=%v", err)
	}
	if guards.writes != 0 || routes.addCalls != 0 {
		t.Fatal("installed network objects after policy change")
	}
	state, loadErr := loadManagedDNSPublications(root)
	if loadErr != nil || len(state.Entries) != 1 || state.Entries[0].Prepared {
		t.Fatalf("intent not retained for repair: %+v %v", state, loadErr)
	}
	// 未安装的意图不占额度：把上限设为 1 仍允许发布一个新地址。
	settings.ManagedDNS.MaxPublishedAddresses = 1
	if err = publishManagedDNSAddressesWithOperators(context.Background(), root, initial, rules, "child.example.test", publicationAddresses("203.0.113.9"), settings, routes, guards); err != nil {
		t.Fatalf("uninstalled intent consumed quota: %v", err)
	}
}

func TestManagedDNSPublicationLongestSuffixAndConflict(t *testing.T) {
	root, s, rules, settings, routes, guards := publicationFixture(t)
	child := rules[0]
	child.ID = "child"
	child.Match = "child.example.test"
	rules = append(rules, child)
	got, err := matchingManagedDNSRule(rules, "a.child.example.test.")
	if err != nil || got.ID != "child" {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err = matchingManagedDNSRule(rules, "notexample.test"); err == nil {
		t.Fatal("suffix boundary ignored")
	}
	if err = publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "child.example.test", publicationAddresses("203.0.113.7"), settings, routes, guards); err != nil {
		t.Fatal(err)
	}
	// When the target adapter goes offline, mergeManagedDNSGuards must emit a block-all (LUID 0) filter.
	offlineSnap := s
	offlineSnap.Adapters = append([]network.Adapter(nil), s.Adapters...)
	offlineSnap.Adapters[0].Up = false
	retained, err := mergeManagedDNSGuards(root, offlineSnap, nil)
	if err != nil || len(retained) != 1 || retained[0].AllowedLUID != 0 {
		t.Fatalf("offline identity must block: %+v %v", retained, err)
	}
	// Cross-egress reassignment (different TargetID) must fail closed.
	s.Adapters = append(s.Adapters, network.Adapter{ID: "other", Name: "Other", Index: 4, LUID: 22, Up: true})
	s.Routes = append(s.Routes, network.Route{InterfaceID: "other", Prefix: "0.0.0.0/0", NextHop: "198.51.100.1"})
	rules[1].TargetID = "other"
	rules[1].TargetName = "Other"
	if err = publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "child.example.test", publicationAddresses("203.0.113.7"), settings, routes, guards); err == nil {
		t.Fatal("published address reassigned to another egress")
	}
}
func TestManagedDNSPublicationCorruptLedgerFailsClosed(t *testing.T) {
	root, s, rules, settings, routes, guards := publicationFixture(t)
	path := filepath.Join(root, managedDNSPublicationFileName)
	if err := os.WriteFile(path, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "example.test", publicationAddresses("203.0.113.7"), settings, routes, guards); err == nil {
			t.Fatal("corrupt ledger accepted")
		}
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("ledger was quarantined and forgotten")
	}
	if guards.writes != 0 {
		t.Fatal("mutated with corrupt ledger")
	}
}
func TestManagedDNSPublicationRefreshesSnapshotInsideGate(t *testing.T) {
	root, stale, rules, settings, routes, guards := publicationFixture(t)
	addresses := publicationAddresses("203.0.113.7")
	if err := publishManagedDNSAddressesWithOperators(context.Background(), root, stale, rules, "example.test", addresses, settings, routes, guards); err != nil {
		t.Fatal(err)
	}
	fresh := stale
	fresh.Routes = append(append([]network.Route(nil), stale.Routes...), network.Route{InterfaceID: "target", Prefix: "203.0.113.7/32", NextHop: "192.0.2.1"})
	var reads []bool
	provider := func() (network.Snapshot, error) {
		reads = append(reads, gateHeldByOther())
		return fresh, nil
	}
	// A repeated question that is already prepared is verified without the gate,
	// so a busy gate can no longer stall a steady-state answer.
	adds, writes := routes.addCalls, guards.writes
	if err := publishManagedDNSAddressesWithOperators(context.Background(), root, stale, rules, "example.test", addresses, settings, routes, guards, provider); err != nil {
		t.Fatal(err)
	}
	if routes.addCalls != adds || guards.writes != writes {
		t.Fatalf("duplicate mutation: adds=%d writes=%d", routes.addCalls, guards.writes)
	}
	// A new address must be installed from a snapshot read under the gate; a
	// pre-gate snapshot could carry an adapter identity that already changed.
	reads = reads[:0]
	adds, writes = routes.addCalls, guards.writes
	if err := publishManagedDNSAddressesWithOperators(context.Background(), root, stale, rules, "example.test", publicationAddresses("203.0.113.8"), settings, routes, guards, provider); err != nil {
		t.Fatal(err)
	}
	if len(reads) == 0 || !reads[len(reads)-1] {
		t.Fatalf("mutation used a snapshot read outside the gate: %v", reads)
	}
	if routes.addCalls == adds || guards.writes == writes {
		t.Fatalf("new address was not installed: adds=%d writes=%d", routes.addCalls, guards.writes)
	}
	// Candidate planning must also use the refreshed adapter identity (LUID churn on same TargetID migrates cleanly).
	fresh.Adapters = append([]network.Adapter(nil), stale.Adapters...)
	fresh.Adapters[0].LUID++
	if err := publishManagedDNSAddressesWithOperators(context.Background(), root, stale, rules, "example.test", publicationAddresses("203.0.113.9"), settings, routes, guards, provider); err != nil {
		t.Fatalf("same-target LUID churn failed: %v", err)
	}
	state, err := loadManagedDNSPublications(root)
	if err != nil || len(state.Entries) != 3 {
		t.Fatalf("state=%+v err=%v", state, err)
	}
	for _, e := range state.Entries {
		if e.TargetLUID != fresh.Adapters[0].LUID {
			t.Fatalf("entry %s kept stale LUID %d, want %d", e.Route.Prefix, e.TargetLUID, fresh.Adapters[0].LUID)
		}
	}
}

// gateHeldByOther reports whether the publication gate is currently taken, so a
// snapshot provider can tell a read-only verification from a mutating read.
func gateHeldByOther() bool {
	unlock, ok := TryLockManagedDNSPublication()
	if ok {
		unlock()
		return false
	}
	return true
}

func TestManagedDNSPublicationSteadyStateConcurrentBurst(t *testing.T) {
	root, s, rules, settings, routes, guards := publicationFixture(t)
	addresses := publicationAddresses("203.0.113.7")
	if err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "example.test", addresses, settings, routes, guards); err != nil {
		t.Fatal(err)
	}
	// A real snapshot lists the dedicated route the first answer installed; the
	// fixture must describe that state or the prepared check cannot pass.
	published := s
	published.Routes = append(append([]network.Route(nil), s.Routes...), network.Route{InterfaceID: "target", Prefix: "203.0.113.7/32", NextHop: "192.0.2.1"})
	// A health check flushes the kernel cache and then asks every rule domain at
	// once, while the apply or refresh it triggered still holds the gate.
	unlock, ok := TryLockManagedDNSPublication()
	if !ok {
		t.Fatal("gate already taken")
	}
	defer unlock()
	const queries = 8
	var wg sync.WaitGroup
	errs := make([]error, queries)
	started := time.Now()
	for i := 0; i < queries; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			errs[i] = publishManagedDNSAddressesWithOperators(ctx, root, published, rules, "example.test", addresses, settings, routes, guards)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("burst query %d failed: %v", i, err)
		}
	}
	if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
		t.Fatalf("burst verification serialized for %v", elapsed)
	}
}

func TestManagedDNSPublicationSteadyStateIgnoresBusyGate(t *testing.T) {
	root, s, rules, settings, routes, guards := publicationFixture(t)
	addresses := publicationAddresses("203.0.113.7")
	if err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "example.test", addresses, settings, routes, guards); err != nil {
		t.Fatal(err)
	}
	published := s
	published.Routes = append(append([]network.Route(nil), s.Routes...), network.Route{InterfaceID: "target", Prefix: "203.0.113.7/32", NextHop: "192.0.2.1"})
	// Held by an apply or health check that will not finish within the query
	// deadline: the prepared answer must still be served instead of timing out.
	unlock, ok := TryLockManagedDNSPublication()
	if !ok {
		t.Fatal("gate already taken")
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	adds, writes := routes.addCalls, guards.writes
	if err := publishManagedDNSAddressesWithOperators(ctx, root, published, rules, "example.test", addresses, settings, routes, guards); err != nil {
		t.Fatalf("prepared answer blocked by busy gate: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("steady-state verification waited for the gate: %v", elapsed)
	}
	if routes.addCalls != adds || guards.writes != writes {
		t.Fatal("steady-state verification mutated state")
	}
}

func TestManagedDNSPublicationSnapshotFailureReleasesGate(t *testing.T) {
	root, s, rules, settings, routes, guards := publicationFixture(t)
	failed := errors.New("snapshot failed")
	provider := func() (network.Snapshot, error) { return network.Snapshot{}, failed }
	err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "example.test", publicationAddresses("203.0.113.7"), settings, routes, guards, provider)
	if !errors.Is(err, failed) {
		t.Fatalf("error=%v", err)
	}
	if routes.addCalls != 0 || guards.writes != 0 {
		t.Fatal("mutation after failed snapshot")
	}
	unlock, ok := TryLockManagedDNSPublication()
	if !ok {
		t.Fatal("snapshot failure leaked publication gate")
	}
	unlock()
}

func TestManagedDNSPublicationRollbackDoesNotRestoreLedgerFile(t *testing.T) {
	root, s, rules, settings, routes, guards := publicationFixture(t)
	tx, err := beginApplyTransaction(root, []string{managedDNSPublicationFileName})
	if err != nil {
		t.Fatal(err)
	}
	if err = publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "example.test", publicationAddresses("203.0.113.7"), settings, routes, guards); err != nil {
		t.Fatal(err)
	}
	_ = tx.Rollback(errors.New("apply failed"))
	state, err := loadManagedDNSPublications(root)
	if err != nil || len(state.Entries) != 1 {
		t.Fatalf("rollback erased ledger: %+v %v", state, err)
	}
}

func TestManagedDNSPublicationWaitsForBusyGate(t *testing.T) {
	root, s, rules, settings, routes, guards := publicationFixture(t)
	unlock, ok := TryLockManagedDNSPublication()
	if !ok {
		t.Fatal("gate busy")
	}
	var once sync.Once
	release := func() { once.Do(unlock) }
	defer release()
	released := make(chan struct{})
	go func() {
		time.Sleep(100 * time.Millisecond)
		release()
		close(released)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := publishManagedDNSAddressesWithOperators(ctx, root, s, rules, "example.test", publicationAddresses("203.0.113.7"), settings, routes, guards); err != nil {
		t.Fatalf("waited publication failed: %v", err)
	}
	<-released
	if guards.writes == 0 || routes.addCalls == 0 {
		t.Fatalf("waited publication skipped mutations: writes=%d adds=%d", guards.writes, routes.addCalls)
	}
	state, err := loadManagedDNSPublications(root)
	if err != nil || len(state.Entries) != 1 || !state.Entries[0].Prepared {
		t.Fatalf("state=%+v err=%v", state, err)
	}
	if unlock, ok := TryLockManagedDNSPublication(); !ok {
		t.Fatal("waited publication leaked gate")
	} else {
		unlock()
	}
}

func TestManagedDNSPublicationBusyGateDeadlineFailsClosed(t *testing.T) {
	root, s, rules, settings, routes, guards := publicationFixture(t)
	unlock, ok := TryLockManagedDNSPublication()
	if !ok {
		t.Fatal("gate busy")
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	err := publishManagedDNSAddressesWithOperators(ctx, root, s, rules, "example.test", publicationAddresses("203.0.113.7"), settings, routes, guards)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err=%v", err)
	}
	if guards.writes != 0 || routes.addCalls != 0 || routes.deleteCalls != 0 || routes.forceDeleteCalls != 0 {
		t.Fatalf("mutated while gate stayed busy: writes=%d adds=%d deletes=%d force=%d", guards.writes, routes.addCalls, routes.deleteCalls, routes.forceDeleteCalls)
	}
	if _, statErr := os.Stat(filepath.Join(root, managedDNSPublicationFileName)); !os.IsNotExist(statErr) {
		t.Fatalf("published ledger written while gate stayed busy: %v", statErr)
	}
}

// offlinePublicationRules 给夹具补一条目标网卡离线的域名规则，用于验证逐域跳过。
func offlinePublicationRules(t *testing.T, s *network.Snapshot, rules []RouteRule) []RouteRule {
	t.Helper()
	s.Adapters = append(s.Adapters, network.Adapter{ID: "offline", Name: "Offline", Index: 4, LUID: 12})
	offline := rules[0]
	offline.ID = "offline"
	offline.Match = "offline.test"
	offline.TargetID = "offline"
	offline.TargetName = "Offline"
	return append(rules, offline)
}

// 目标网卡离线只跳过该域名：其余域名照常发布，跳过项不写台账、路由或保护。
func TestManagedDNSPublicationSkipsOfflineTargetPerDomain(t *testing.T) {
	root, s, rules, settings, routes, guards := publicationFixture(t)
	rules = offlinePublicationRules(t, &s, rules)
	answers := []managedDNSAnswer{
		{domain: "example.test", addresses: publicationAddresses("203.0.113.7")},
		{domain: "offline.test", addresses: publicationAddresses("203.0.113.8")},
	}
	result, err := publishManagedDNSBatchWithOperators(context.Background(), root, s, rules, answers, settings, routes, guards)
	if err != nil {
		t.Fatalf("offline target aborted the batch: %v", err)
	}
	if !result.skipped("offline.test") || result.skipped("example.test") {
		t.Fatalf("skipped domains=%v", result.skippedDomains)
	}
	state, err := loadManagedDNSPublications(root)
	if err != nil || len(state.Entries) != 1 || state.Entries[0].Domain != "example.test" || !state.Entries[0].Prepared {
		t.Fatalf("ledger=%+v err=%v", state, err)
	}
	if len(routes.routes) != 1 || len(guards.filters) != 1 {
		t.Fatalf("routes=%v guards=%+v", routes.routes, guards.filters)
	}
	for _, route := range routes.routes {
		if route.Prefix != "203.0.113.7/32" {
			t.Fatalf("unexpected route for skipped domain: %+v", route)
		}
	}
	if guards.filters[0].Prefix.String() != "203.0.113.7/32" || guards.filters[0].AllowedLUID != 11 {
		t.Fatalf("unexpected guard for skipped domain: %+v", guards.filters)
	}
}

// 单答案发布被跳过时没有可保护的内容，监听器必须据此返回 SERVFAIL。
func TestManagedDNSPublicationSingleAnswerOfflineTargetFailsClosed(t *testing.T) {
	root, s, rules, settings, routes, guards := publicationFixture(t)
	s.Adapters[0].Up = false
	err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "example.test", publicationAddresses("203.0.113.7"), settings, routes, guards)
	if !errors.Is(err, errManagedDNSTargetUnavailable) {
		t.Fatalf("err=%v", err)
	}
	if routes.addCalls != 0 || guards.writes != 0 {
		t.Fatalf("installed network objects for skipped answer: adds=%d guards=%d", routes.addCalls, guards.writes)
	}
}

// 全部答案都因目标离线被跳过：按无可发布内容正常返回，不安装任何网络对象。
func TestManagedDNSPublicationAllTargetsOfflinePublishesNothing(t *testing.T) {
	root, s, rules, settings, routes, guards := publicationFixture(t)
	s.Adapters[0].Up = false
	s.Adapters = append(s.Adapters, network.Adapter{ID: "backup", Name: "Backup", Index: 4, LUID: 12, Up: false})
	rules[0].OfflinePolicy = OfflineBackup
	rules[0].FallbackID = "backup"
	rules[0].FallbackName = "Backup"
	result, err := publishManagedDNSBatchWithOperators(context.Background(), root, s, rules, []managedDNSAnswer{{domain: "example.test", addresses: publicationAddresses("203.0.113.7")}}, settings, routes, guards)
	if err != nil {
		t.Fatalf("all-offline batch failed: %v", err)
	}
	if !result.skipped("example.test") {
		t.Fatalf("offline answer not reported as skipped: %v", result.skippedDomains)
	}
	if routes.addCalls != 0 || routes.deleteCalls != 0 || routes.forceDeleteCalls != 0 || guards.writes != 0 {
		t.Fatalf("installed network objects for skipped answers: adds=%d deletes=%d force=%d guards=%d", routes.addCalls, routes.deleteCalls, routes.forceDeleteCalls, guards.writes)
	}
	if _, statErr := os.Stat(filepath.Join(root, managedDNSPublicationFileName)); !os.IsNotExist(statErr) {
		t.Fatalf("ledger written without publishable content: %v", statErr)
	}
}

func TestManagedDNSPublicationStaleTargetIDHealsAndMissingTargetSkips(t *testing.T) {
	// 1. Stale GUID with unique matching display name heals automatically and publishes.
	root, s, rules, settings, routes, guards := publicationFixture(t)
	rules[0].TargetID = "{STALE-GUID-FROM-OTHER-PC}"
	result, err := publishManagedDNSBatchWithOperators(context.Background(), root, s, rules, []managedDNSAnswer{{domain: "example.test", addresses: publicationAddresses("203.0.113.7")}}, settings, routes, guards)
	if err != nil {
		t.Fatalf("stale GUID with unique name should heal automatically, got err=%v", err)
	}
	if result.skipped("example.test") || routes.addCalls != 1 {
		t.Fatalf("expected healed publication, skipped=%v adds=%d", result.skippedDomains, routes.addCalls)
	}

	// 2. Truly removed adapter (not found by ID or name) is skipped without aborting the batch.
	root2, s2, rules2, settings2, routes2, guards2 := publicationFixture(t)
	rules2[0].TargetID = "{REMOVED-GUID}"
	rules2[0].TargetName = "Removed VPN"
	result2, err2 := publishManagedDNSBatchWithOperators(context.Background(), root2, s2, rules2, []managedDNSAnswer{{domain: "example.test", addresses: publicationAddresses("203.0.113.7")}}, settings2, routes2, guards2)
	if err2 != nil {
		t.Fatalf("removed target adapter should skip cleanly instead of aborting batch, got err=%v", err2)
	}
	if !result2.skipped("example.test") || routes2.addCalls != 0 {
		t.Fatalf("expected removed adapter skipped, skipped=%v adds=%d", result2.skippedDomains, routes2.addCalls)
	}
}

// 地址安全错误不属于逐域可恢复原因：即使同批另有离线域名，也必须整批失败。
func TestManagedDNSPublicationSafetyErrorStillAbortsBatch(t *testing.T) {
	root, s, rules, settings, routes, guards := publicationFixture(t)
	rules = offlinePublicationRules(t, &s, rules)
	answers := []managedDNSAnswer{
		{domain: "offline.test", addresses: publicationAddresses("203.0.113.8")},
		{domain: "example.test", addresses: publicationAddresses("198.18.0.3")},
	}
	if _, err := publishManagedDNSBatchWithOperators(context.Background(), root, s, rules, answers, settings, routes, guards); err == nil {
		t.Fatal("unsafe answer accepted")
	}
	if routes.addCalls != 0 || guards.writes != 0 {
		t.Fatalf("mutated after unsafe answer: adds=%d guards=%d", routes.addCalls, guards.writes)
	}
	if _, statErr := os.Stat(filepath.Join(root, managedDNSPublicationFileName)); !os.IsNotExist(statErr) {
		t.Fatalf("ledger written after unsafe answer: %v", statErr)
	}
}

// 路由冲突不被逐域跳过掩盖：已发布地址换了不同出口仍然失败且不新增网络对象。
func TestManagedDNSPublicationRouteConflictStillAbortsBatch(t *testing.T) {
	root, s, rules, settings, routes, guards := publicationFixture(t)
	if err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "example.test", publicationAddresses("203.0.113.7"), settings, routes, guards); err != nil {
		t.Fatal(err)
	}
	writes, adds := guards.writes, routes.addCalls
	// 规则目标改指另一块物理/VPN 网卡：已发布地址不得静默切换到不同出口。
	s.Adapters = append(s.Adapters, network.Adapter{ID: "other-egress", Name: "Other", Index: 5, LUID: 13, Up: true})
	s.Routes = append(s.Routes, network.Route{InterfaceID: "other-egress", Prefix: "0.0.0.0/0", NextHop: "198.51.100.1"})
	rules[0].TargetID = "other-egress"
	rules[0].TargetName = "Other"
	rules = offlinePublicationRules(t, &s, rules)
	answers := []managedDNSAnswer{
		{domain: "offline.test", addresses: publicationAddresses("203.0.113.8")},
		{domain: "example.test", addresses: publicationAddresses("203.0.113.7")},
	}
	_, err := publishManagedDNSBatchWithOperators(context.Background(), root, s, rules, answers, settings, routes, guards)
	if err == nil || !strings.Contains(err.Error(), "another egress") {
		t.Fatalf("route conflict accepted: %v", err)
	}
	if guards.writes != writes || routes.addCalls != adds {
		t.Fatalf("mutated on conflict: guards=%d adds=%d", guards.writes, routes.addCalls)
	}
}

func TestManagedDNSPublicationMigratesLUIDChurnOnSameTarget(t *testing.T) {
	root, s, rules, settings, routes, guards := publicationFixture(t)
	addr := publicationAddresses("203.0.113.7")
	if err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "example.test", addr, settings, routes, guards); err != nil {
		t.Fatal(err)
	}
	// Simulate VPN reconnect: same TargetID ("target"), new LUID (11 -> 42) and new NextHop.
	previousIdentity := managedDNSAdapterIdentity
	managedDNSAdapterIdentity = func(id string, wantLUID uint64) (bool, error) {
		return id == "target" && wantLUID == 42, nil
	}
	t.Cleanup(func() { managedDNSAdapterIdentity = previousIdentity })

	s.Adapters[0].LUID = 42
	s.Routes = []network.Route{{InterfaceID: "target", Prefix: "0.0.0.0/0", NextHop: "192.0.2.99"}}
	if err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "example.test", addr, settings, routes, guards); err != nil {
		t.Fatalf("same-target LUID churn failed: %v", err)
	}
	state, err := loadManagedDNSPublications(root)
	if err != nil || len(state.Entries) != 1 {
		t.Fatalf("state=%+v err=%v", state, err)
	}
	if state.Entries[0].TargetLUID != 42 || state.Entries[0].Route.NextHop != "192.0.2.99" || !state.Entries[0].Prepared {
		t.Fatalf("migrated entry mismatch: %+v", state.Entries[0])
	}
	if len(guards.filters) != 1 || guards.filters[0].AllowedLUID != 42 {
		t.Fatalf("migrated guard mismatch: %+v", guards.filters)
	}
}

func TestManagedDNSPublicationExpiryAndRulePruning(t *testing.T) {
	root, s, rules, settings, routes, guards := publicationFixture(t)
	settings.ManagedDNS.MaxPublishedAddresses = 1
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	prevNow := managedDNSNow
	managedDNSNow = func() time.Time { return now }
	t.Cleanup(func() { managedDNSNow = prevNow })

	ctx := context.WithValue(context.Background(), managedDNSTTLContextKey{}, 30*time.Second) // clamped to 60s
	if err := publishManagedDNSAddressesWithOperators(ctx, root, s, rules, "example.test", publicationAddresses("203.0.113.7"), settings, routes, guards); err != nil {
		t.Fatal(err)
	}
	state, err := loadManagedDNSPublications(root)
	if err != nil || len(state.Entries) != 1 || state.Entries[0].ExpiresAt == "" || state.Entries[0].UpdatedAt == "" {
		t.Fatalf("timestamps missing: %+v err=%v", state, err)
	}
	// Before expiry (30s elapsed, clamped min TTL is 60s), limit=1 blocks a second address.
	now = now.Add(30 * time.Second)
	if err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "example.test", publicationAddresses("203.0.113.8"), settings, routes, guards); err == nil {
		t.Fatal("clamped min TTL not honored")
	}
	// After 61s, the first entry expires and is pruned, freeing capacity for the new address.
	now = now.Add(31 * time.Second)
	if err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "example.test", publicationAddresses("203.0.113.8"), settings, routes, guards); err != nil {
		t.Fatalf("expired entry not pruned: %v", err)
	}
	state, err = loadManagedDNSPublications(root)
	if err != nil || len(state.Entries) != 1 || state.Entries[0].Route.Prefix != "203.0.113.8/32" {
		t.Fatalf("pruned ledger=%+v err=%v", state, err)
	}
	// Disabling the rule prunes its entries during pruneManagedDNSPublications.
	rules[0].Enabled = false
	if err := pruneManagedDNSPublications(root, rules); err != nil {
		t.Fatal(err)
	}
	state, err = loadManagedDNSPublications(root)
	if err != nil || len(state.Entries) != 0 {
		t.Fatalf("disabled rule entry not pruned: %+v err=%v", state, err)
	}
}

func TestManagedDNSPublicationFastPathChecksPolicyTargetAndPeek(t *testing.T) {
	root, s, rules, settings, routes, guards := publicationFixture(t)
	addr := publicationAddresses("203.0.113.7")
	if err := publishManagedDNSAddressesWithOperators(context.Background(), root, s, rules, "example.test", addr, settings, routes, guards); err != nil {
		t.Fatal(err)
	}
	// 1. Policy recheck failure must reject fast path.
	policyCtx := context.WithValue(context.Background(), managedDNSPolicyContextKey{}, func() error {
		return errors.New("managed DNS policy changed")
	})
	if ok, reason := managedDNSPublishedFastPath(policyCtx, root, "example.test", addr, rules, guards); ok || reason != "policy" {
		t.Fatalf("stale policy fast path = (%v, %q), want (false, policy)", ok, reason)
	}
	// 2. Target mismatch must reject fast path.
	changedRules := append([]RouteRule(nil), rules...)
	changedRules[0].TargetID = "different-target"
	if ok, reason := managedDNSPublishedFastPath(context.Background(), root, "example.test", addr, changedRules, guards); ok || reason != "target" {
		t.Fatalf("mismatched target fast path = (%v, %q), want (false, target)", ok, reason)
	}
	// 3. OfflineBackup fallback matches when primary is offline, rejects when primary returns online.
	prevOnline := managedDNSAdapterOnline
	t.Cleanup(func() { managedDNSAdapterOnline = prevOnline })
	backupRules := append([]RouteRule(nil), rules...)
	backupRules[0].TargetID = "primary-down"
	backupRules[0].OfflinePolicy = OfflineBackup
	backupRules[0].FallbackID = "target"
	managedDNSAdapterOnline = func(string) bool { return false }
	if ok, reason := managedDNSPublishedFastPath(context.Background(), root, "example.test", addr, backupRules, guards); !ok {
		t.Fatalf("offline backup fast path rejected: %q", reason)
	}
	managedDNSAdapterOnline = func(id string) bool { return id == "primary-down" }
	if ok, reason := managedDNSPublishedFastPath(context.Background(), root, "example.test", addr, backupRules, guards); ok || reason != "target" {
		t.Fatalf("online primary fast path = (%v, %q), want (false, target)", ok, reason)
	}
	// 4. Corrupt proxy-routes.json must NOT be quarantined by lock-free fast path.
	routePath := filepath.Join(root, proxyRoutesFileName)
	if err := os.WriteFile(routePath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, reason := managedDNSPublishedFastPath(context.Background(), root, "example.test", addr, rules, guards); ok || reason != "route" {
		t.Fatalf("corrupt routes fast path = (%v, %q), want (false, route)", ok, reason)
	}
	if _, err := os.Stat(routePath); err != nil {
		t.Fatalf("fast path quarantined proxy-routes.json: %v", err)
	}
	matches, _ := filepath.Glob(routePath + ".corrupt-*")
	if len(matches) != 0 {
		t.Fatalf("fast path created quarantine file: %v", matches)
	}
}

func TestManagedDNSPublicationSkipsRedundantGuardReplaceWhenUnchanged(t *testing.T) {
	root, initial, rules, settings, routes, guards := publicationFixture(t)
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	prevNow := managedDNSNow
	managedDNSNow = func() time.Time { return now }
	t.Cleanup(func() { managedDNSNow = prevNow })

	addr := publicationAddresses("203.0.113.7")
	if err := publishManagedDNSAddressesWithOperators(context.Background(), root, initial, rules, "child.example.test", addr, settings, routes, guards); err != nil {
		t.Fatal(err)
	}
	if guards.writes != 1 {
		t.Fatalf("initial guard writes = %d, want 1", guards.writes)
	}

	// Expire the ledger entry TTL so fast path misses and enters cold publish with
	// the exact same IP: WFP guard set is unchanged, so Replace must be skipped.
	now = now.Add(2 * time.Hour)
	if err := publishManagedDNSAddressesWithOperators(context.Background(), root, initial, rules, "child.example.test", addr, settings, routes, guards); err != nil {
		t.Fatal(err)
	}
	if guards.writes != 1 {
		t.Fatalf("unchanged guard set triggered redundant Replace: writes=%d", guards.writes)
	}
}
