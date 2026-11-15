package app

import (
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
