package app

import (
	"net-router/internal/network"
	"os"
	"path/filepath"
	"testing"
)

func TestForwardingGuardRestoresOnlySelectedAdapter(t *testing.T) {
	root := t.TempDir()
	states := map[string]bool{"wired": true, "vpn": true}
	writes := 0
	access := func(id string, set *bool) (bool, error) {
		old := states[id]
		if set != nil {
			states[id] = *set
			writes++
		}
		return old, nil
	}
	adapter := network.Adapter{ID: "wired", Kind: "Ethernet"}
	if err := reconcileForwardingGuard(root, true, adapter, access); err != nil {
		t.Fatal(err)
	}
	if states["wired"] || !states["vpn"] {
		t.Fatal(states)
	}
	if err := reconcileForwardingGuard(root, true, adapter, access); err != nil {
		t.Fatal(err)
	}
	if writes != 1 {
		t.Fatalf("repeated mutation: %d", writes)
	}
	if err := reconcileForwardingGuard(root, false, adapter, access); err != nil {
		t.Fatal(err)
	}
	if !states["wired"] || !states["vpn"] {
		t.Fatal(states)
	}
	if _, err := os.Stat(filepath.Join(root, forwardingGuardFileName)); !os.IsNotExist(err) {
		t.Fatal("stale recovery record", err)
	}
}

func TestForwardingGuardRejectsVirtualAdapter(t *testing.T) {
	err := reconcileForwardingGuard(t.TempDir(), true, network.Adapter{ID: "vpn", Kind: "Virtual"}, func(string, *bool) (bool, error) { t.Fatal("virtual adapter touched"); return true, nil })
	if err == nil {
		t.Fatal("virtual adapter accepted")
	}
}
