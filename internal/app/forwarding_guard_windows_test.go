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

func TestForwardingGuardMigratesLegacyState(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, forwardingGuardFileName)
	if err := os.WriteFile(path, []byte(`{"AdapterID":"wired","Original":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	states := map[string]bool{"wired": false}
	access := func(id string, set *bool) (bool, error) {
		old := states[id]
		if set != nil {
			states[id] = *set
		}
		return old, nil
	}
	if err := reconcileForwardingGuard(root, false, network.Adapter{ID: "wired", Kind: "Ethernet"}, access); err != nil {
		t.Fatal(err)
	}
	if !states["wired"] {
		t.Fatal("legacy forwarding guard state was not restored")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("legacy state file was not removed")
	}
}

func TestForwardingGuardQuarantinesCorruptState(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, forwardingGuardFileName)
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := reconcileForwardingGuard(root, false, network.Adapter{ID: "wired", Kind: "Ethernet"}, func(string, *bool) (bool, error) {
		return true, nil
	})
	if err != nil {
		t.Fatalf("quarantined state blocked reconciliation: %v", err)
	}
	matches, _ := filepath.Glob(path + ".corrupt-*")
	if len(matches) != 1 {
		t.Fatal("corrupt forwarding guard state was not quarantined")
	}
}
