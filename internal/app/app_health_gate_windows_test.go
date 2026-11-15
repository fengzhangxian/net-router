package app

import (
	"errors"
	"net-router/internal/network"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type healthSnapshotNetwork struct {
	fakeNetwork
	t         *testing.T
	snapshots int
}

func (n *healthSnapshotNetwork) Snapshot() (network.Snapshot, error) {
	n.snapshots++
	unlock, ok := TryLockManagedDNSPublication()
	if !ok {
		n.t.Fatal("network snapshot enumerated under publication lock")
	}
	unlock()
	return n.State, nil
}

func TestRefreshTargetSnapshotOutsidePublicationGate(t *testing.T) {
	n := &healthSnapshotNetwork{fakeNetwork: fakeNetwork{State: fixture()}, t: t}
	n.State.Elevated = true
	a := newApp(Engine{Net: n, Store: Store{Root: t.TempDir()}})
	defer close(a.networkRunner.commands)
	called := false
	err := a.refreshTargetGuardsWith(nil, func() error {
		called = true
		if unlock, ok := TryLockManagedDNSPublication(); ok {
			unlock()
			t.Fatal("cleanup escaped publication gate")
		}
		return nil
	})
	if err != nil || !called || n.snapshots != 1 {
		t.Fatalf("err=%v cleanup=%v snapshots=%d", err, called, n.snapshots)
	}
}

func TestHealthPublicationBusySkipsWithoutSideEffects(t *testing.T) {
	root := t.TempDir()
	state, err := readHealthPublicationState(root)
	if err != nil {
		t.Fatal(err)
	}
	unlock, ok := TryLockManagedDNSPublication()
	if !ok {
		t.Fatal("gate unexpectedly busy")
	}
	defer unlock()
	err = withHealthPublication(root, fixture(), state, func(network.Snapshot) error { t.Fatal("busy gate validated"); return nil }, func() error { t.Fatal("busy gate mutated state"); return nil })
	if !errors.Is(err, errHealthInspectionSkipped) {
		t.Fatalf("got %v", err)
	}
}

func TestHealthPublicationChangedPrefixesSkip(t *testing.T) {
	for _, name := range []string{proxyRoutesFileName, managedDNSPublicationFileName} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			state, err := readHealthPublicationState(root)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, name), []byte(`{"Version":1,"Routes":[]}`), 0600); err != nil {
				t.Fatal(err)
			}
			err = withHealthPublication(root, fixture(), state, nil, func() error { t.Fatal("stale plan applied"); return nil })
			if !errors.Is(err, errHealthInspectionSkipped) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestHealthPublicationChangedIdentitySkips(t *testing.T) {
	root := t.TempDir()
	state, _ := readHealthPublicationState(root)
	err := withHealthPublication(root, fixture(), state, func(network.Snapshot) error { return errHealthInspectionSkipped }, func() error { t.Fatal("stale identity applied"); return nil })
	if !errors.Is(err, errHealthInspectionSkipped) {
		t.Fatalf("got %v", err)
	}
}

type healthGuardOperator struct {
	t       *testing.T
	filters []targetGuardFilter
}

func (o *healthGuardOperator) Snapshot() ([]targetGuardFilter, error) {
	o.t.Fatal("health refresh took unnecessary WFP rollback snapshot")
	return nil, nil
}
func (o *healthGuardOperator) Replace(filters []targetGuardFilter) error {
	if unlock, ok := TryLockManagedDNSPublication(); ok {
		unlock()
		o.t.Fatal("filter replacement escaped gate")
	}
	o.filters = filters
	return nil
}

func TestHealthPublicationReplacesGuardsAndRebuildsRoutes(t *testing.T) {
	root, snapshot := routeReliabilityFixture(t)
	snapshot.Elevated = true
	snapshot.Adapters[0].LUID = 11
	rules := []RouteRule{{ID: "health", Enabled: true, Kind: "ip", Match: "203.0.113.0/24", TargetID: "wired", TargetName: "Ethernet"}}
	desired, warnings := desiredRuleRoutes(snapshot, []ResolvedRouteRule{{Rule: rules[0], Prefixes: []string{"203.0.113.0/24"}}})
	if len(warnings) != 0 || len(desired) != 1 {
		t.Fatalf("desired=%v warnings=%v", desired, warnings)
	}
	if err := saveProxyRouteState(filepath.Join(root, proxyRoutesFileName), desired); err != nil {
		t.Fatal(err)
	}
	state, err := readHealthPublicationState(root)
	if err != nil {
		t.Fatal(err)
	}
	guards := &healthGuardOperator{t: t}
	replace, err := prepareHealthTargetGuards(root, snapshot, rules, guards)
	if err != nil {
		t.Fatal(err)
	}
	routes := &failingManagedRouteOperator{routes: map[string]ManagedNetworkRoute{}}
	err = withHealthPublication(root, snapshot, state, nil, func() error {
		if err := replace(); err != nil {
			return err
		}
		_, err := ensureManagedRoutesWithOperator(root, snapshot, routes)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(guards.filters) != 1 || routes.addCalls != 1 {
		t.Fatalf("filters=%v route adds=%d", guards.filters, routes.addCalls)
	}
	for _, route := range routes.routes {
		snapshot.Routes = append(snapshot.Routes, network.Route{InterfaceID: route.InterfaceID, Prefix: route.Prefix, NextHop: route.NextHop})
	}
	state, err = readHealthPublicationState(root)
	if err != nil {
		t.Fatal(err)
	}
	err = withHealthPublication(root, snapshot, state, nil, func() error { _, err := ensureManagedRoutesWithOperator(root, snapshot, routes); return err })
	if err != nil || routes.addCalls != 1 {
		t.Fatalf("second reconciliation err=%v adds=%d", err, routes.addCalls)
	}
}

func TestHealthTargetOfflineStillBlocks(t *testing.T) {
	snapshot := network.Snapshot{Elevated: true, Adapters: []network.Adapter{{ID: "target", LUID: 11, Up: false}}}
	rules := []RouteRule{{ID: "health", Enabled: true, Kind: "ip", Match: "203.0.113.0/24", TargetID: "target"}}
	root := t.TempDir()
	state, _ := readHealthPublicationState(root)
	guards := &healthGuardOperator{t: t}
	replace, err := prepareHealthTargetGuards(root, snapshot, rules, guards)
	if err != nil {
		t.Fatal(err)
	}
	if err := withHealthPublication(root, snapshot, state, nil, replace); err != nil {
		t.Fatal(err)
	}
	if len(guards.filters) != 1 || guards.filters[0].AllowedLUID != 0 {
		t.Fatalf("offline target not blocked: %+v", guards.filters)
	}
}

func retryFixture(t *testing.T) *App {
	t.Helper()
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	return a
}

func retryState(a *App) (int, time.Duration, bool) {
	a.autoRetry.mu.Lock()
	defer a.autoRetry.mu.Unlock()
	return a.autoRetry.attempts, a.autoRetry.next, a.autoRetry.timer != nil
}

func TestAutoApplyRetryBacksOffWithCap(t *testing.T) {
	a := retryFixture(t)
	defer a.stopAutoApplyRetry()
	want := []time.Duration{15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute, 5 * time.Minute}
	reason := errors.New("受管 DNS 准备失败")
	for i, delay := range want {
		a.scheduleAutoApplyRetry(reason)
		attempts, next, armed := retryState(a)
		if attempts != i+1 || next != delay || !armed {
			t.Fatalf("attempt %d: attempts=%d next=%s armed=%t want=%s", i+1, attempts, next, armed, delay)
		}
	}
	for i := len(want); i < autoApplyMaxRetries; i++ {
		a.scheduleAutoApplyRetry(reason)
		if attempts, _, _ := retryState(a); attempts != i+1 {
			t.Fatalf("attempt %d not recorded: %d", i+1, attempts)
		}
	}
	a.scheduleAutoApplyRetry(reason)
	if attempts, _, armed := retryState(a); attempts != autoApplyMaxRetries || armed {
		t.Fatalf("retry budget not bounded: attempts=%d armed=%t", attempts, armed)
	}
}

func TestAutoApplyRetryResetsAfterSuccess(t *testing.T) {
	a := retryFixture(t)
	calls := 0
	a.autoRetry.apply = func() error { calls++; return nil }
	a.scheduleAutoApplyRetry(errors.New("首次失败"))
	a.runAutoApplyRetry()
	if calls != 1 {
		t.Fatalf("retry calls=%d", calls)
	}
	if attempts, _, armed := retryState(a); attempts != 0 || armed {
		t.Fatalf("success did not reset: attempts=%d armed=%t", attempts, armed)
	}
}

func TestAutoApplyRetryFailureStaysBounded(t *testing.T) {
	a := retryFixture(t)
	defer a.stopAutoApplyRetry()
	calls := 0
	a.autoRetry.apply = func() error { calls++; return errors.New("仍然失败") }
	a.scheduleAutoApplyRetry(errors.New("首次失败"))
	a.runAutoApplyRetry()
	if calls != 1 {
		t.Fatalf("retry calls=%d", calls)
	}
	if attempts, next, armed := retryState(a); attempts != 2 || next != 30*time.Second || !armed {
		t.Fatalf("failure did not re-arm with backoff: attempts=%d next=%s armed=%t", attempts, next, armed)
	}
}

func TestAutoApplyRetryCancelledOnManualApply(t *testing.T) {
	a := retryFixture(t)
	calls := 0
	a.autoRetry.apply = func() error { calls++; return nil }
	a.scheduleAutoApplyRetry(errors.New("启动失败"))
	a.cancelAutoApplyRetry("用户手动应用")
	if attempts, _, armed := retryState(a); attempts != 0 || armed {
		t.Fatalf("cancel kept retry: attempts=%d armed=%t", attempts, armed)
	}
	a.runAutoApplyRetry()
	if calls != 0 {
		t.Fatal("cancelled retry still applied")
	}
}

func TestAutoApplyRetryStoppedOnExit(t *testing.T) {
	a := retryFixture(t)
	calls := 0
	a.autoRetry.apply = func() error { calls++; return nil }
	a.scheduleAutoApplyRetry(errors.New("启动失败"))
	a.stopAutoApplyRetry()
	if _, _, armed := retryState(a); armed {
		t.Fatal("exit left the retry timer armed")
	}
	a.runAutoApplyRetry()
	if calls != 0 {
		t.Fatal("exit-stopped retry still applied")
	}
}

func TestPendingGuardRefreshIsSingleBoundedBatch(t *testing.T) {
	a := retryFixture(t)
	a.markTargetGuardRefreshPending()
	a.markTargetGuardRefreshPending()
	taken := 0
	for a.takeTargetGuardRefreshPending() {
		taken++
	}
	if taken != maxPendingGuardRefreshAttempts {
		t.Fatalf("pending budget=%d", taken)
	}
}
