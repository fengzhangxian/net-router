package app

import (
	"errors"
	"net-router/internal/network"
	"os"
	"path/filepath"
	"testing"
)

func TestCleanupTargetGuardsReleasesOfflinePublishedDNSGuards(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, managedDNSPublicationFileName)
	state := managedDNSPublicationState{
		Version: stateFileVersion,
		Entries: []managedDNSPublication{{
			Domain: "example.test", RuleID: "domain", Match: "example.test",
			TargetID: "offline-target", TargetLUID: 11, Prepared: true,
			Route: ManagedNetworkRoute{InterfaceID: "offline-target", Prefix: "203.0.113.7/32"},
		}},
	}
	if err := saveVersionedState(path, state); err != nil {
		t.Fatal(err)
	}
	// With the target absent, retaining this ledger would recreate a block-all
	// filter. Keep the ledger present throughout the explicit release.
	retained, err := mergeManagedDNSGuards(root, network.Snapshot{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(retained) != 1 || retained[0].AllowedLUID != 0 {
		t.Fatalf("expected one offline publication guard, got %+v", retained)
	}
	op := &fakeTargetGuardOperator{filters: retained}
	// The no-roots branch uses the bare operator, not managedDNSGuardOperator.
	if err := cleanupTargetGuards(op); err != nil {
		t.Fatal(err)
	}
	if op.writes != 1 {
		t.Fatalf("Replace calls = %d, want 1", op.writes)
	}
	if len(op.filters) != 0 {
		t.Fatalf("explicit cleanup retained published guards: %+v", op.filters)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("ledger must still exist to exercise release independently of deletion: %v", err)
	}
}

func TestReleaseTargetGuardsDropsFiltersThenLedger(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, managedDNSPublicationFileName)
	state := managedDNSPublicationState{
		Version: stateFileVersion,
		Entries: []managedDNSPublication{{
			Domain: "example.test", RuleID: "domain", Match: "example.test",
			TargetID: "offline-target", TargetLUID: 11, Prepared: true,
			Route: ManagedNetworkRoute{InterfaceID: "offline-target", Prefix: "203.0.113.7/32"},
		}},
	}
	if err := saveVersionedState(path, state); err != nil {
		t.Fatal(err)
	}
	op := &fakeTargetGuardOperator{}
	if err := releaseTargetGuards(root, op); err != nil {
		t.Fatal(err)
	}
	if op.writes != 1 || len(op.filters) != 0 {
		t.Fatalf("release writes=%d filters=%+v, want one full release", op.writes, op.filters)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("publication ledger survived explicit release: %v", err)
	}
	// A second run has no ledger left and must not report a failure.
	if err := releaseTargetGuards(root, &fakeTargetGuardOperator{}); !os.IsNotExist(err) {
		t.Fatalf("missing ledger should surface only os.ErrNotExist, got %v", err)
	}
}

type partialFailForceDeleter struct {
	failPrefix string
	deleted    []string
}

func (p *partialFailForceDeleter) ForceDelete(_ network.Snapshot, route ManagedNetworkRoute) error {
	if route.Prefix == p.failPrefix {
		return errors.New("access denied")
	}
	p.deleted = append(p.deleted, route.Prefix)
	return nil
}

func TestCleanupRemovesRemainingRoutesAfterPartialDeleteFailure(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, proxyRoutesFileName)
	r1 := ManagedNetworkRoute{InterfaceID: "wired", Prefix: "203.0.113.1/32", NextHop: "192.0.2.1"}
	r2 := ManagedNetworkRoute{InterfaceID: "wired", Prefix: "203.0.113.2/32", NextHop: "192.0.2.1"}
	if err := saveProxyRouteState(path, []ManagedNetworkRoute{r1, r2}); err != nil {
		t.Fatal(err)
	}
	snap := network.Snapshot{
		Routes: []network.Route{
			{InterfaceID: "wired", Prefix: "203.0.113.1/32", NextHop: "192.0.2.1"},
			{InterfaceID: "wired", Prefix: "203.0.113.2/32", NextHop: "192.0.2.1"},
		},
	}
	op := &partialFailForceDeleter{failPrefix: "203.0.113.1/32"}
	removed, err := removeManagedRoutesWithOperator(root, snap, op)
	if err == nil {
		t.Fatal("expected partial delete error")
	}
	if removed != 1 || len(op.deleted) != 1 || op.deleted[0] != "203.0.113.2/32" {
		t.Fatalf("removed=%d deleted=%v, want second route deleted", removed, op.deleted)
	}
	remaining := loadProxyRouteState(path).Routes
	if len(remaining) != 1 || remaining[0].Prefix != "203.0.113.1/32" {
		t.Fatalf("remaining routes=%+v, want only failed route saved", remaining)
	}
}

func TestCleanupSkipsRouteRemovalWhenTargetGuardReleaseFails(t *testing.T) {
	useTestNetworkResourceMutex(t)
	root := t.TempDir()
	path := filepath.Join(root, proxyRoutesFileName)
	r1 := ManagedNetworkRoute{InterfaceID: "wired", Prefix: "203.0.113.1/32", NextHop: "192.0.2.1"}
	if err := saveProxyRouteState(path, []ManagedNetworkRoute{r1}); err != nil {
		t.Fatal(err)
	}
	snap := network.Snapshot{
		Routes: []network.Route{{InterfaceID: "wired", Prefix: "203.0.113.1/32", NextHop: "192.0.2.1"}},
	}
	op := &fakeTargetGuardOperator{replaceErr: errors.New("wfp busy")}
	report, err := cleanupNetworkState(root, "", snap, op)
	if err == nil || report.TargetGuardsRemoved || report.RoutesRemoved != 0 {
		t.Fatalf("report=%+v err=%v, want guard failure and 0 routes removed", report, err)
	}
	if len(loadProxyRouteState(path).Routes) != 1 {
		t.Fatal("routes were removed while target guards failed to release")
	}
}

func TestApplyWithMetricRollbackMarksBackupRestored(t *testing.T) {
	store := Store{Root: t.TempDir()}
	adapter := network.Adapter{ID: "wired", Name: "Wired", Metric: 25, Automatic: true}
	backup := Backup{
		Version:       1,
		ID:            "20261122-120000.000000000",
		Kind:          "metric",
		Adapter:       adapter,
		AppliedMetric: 5,
		State:         "applied",
	}
	if err := store.Save(backup); err != nil {
		t.Fatal(err)
	}
	cause := errors.New("sync failed")
	restoredMetric := false
	err := applyWithMetricRollback(adapter, func(a network.Adapter, metric uint32, automatic bool) error {
		restoredMetric = a.ID == "wired" && metric == 25 && automatic
		return nil
	}, func() error {
		return cause
	}, store)
	if !errors.Is(err, cause) || !restoredMetric {
		t.Fatalf("err=%v restoredMetric=%t", err, restoredMetric)
	}
	backups, _, loadErr := store.Inventory()
	if loadErr != nil || len(backups) != 1 || backups[0].State != "restored" {
		t.Fatalf("backups=%+v err=%v, want State=restored", backups, loadErr)
	}
}
