package app

import (
	"golang.org/x/sys/windows"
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

func TestForwardingGuardUnpluggedAdapterMovesToPendingAndRetries(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, forwardingGuardFileName)
	present := map[string]bool{"wired": true}
	states := map[string]bool{"wired": true}
	access := func(id string, set *bool) (bool, error) {
		if !present[id] {
			return false, windows.ERROR_NOT_FOUND
		}
		old := states[id]
		if set != nil {
			states[id] = *set
		}
		return old, nil
	}
	adapter := network.Adapter{ID: "wired", Kind: "Ethernet"}
	if err := reconcileForwardingGuard(root, true, adapter, access); err != nil {
		t.Fatal(err)
	}
	if states["wired"] {
		t.Fatal("forwarding was not disabled")
	}
	// Unplug the adapter and disable protection: must succeed and move to Pending.
	present["wired"] = false
	if err := reconcileForwardingGuard(root, false, adapter, access); err != nil {
		t.Fatalf("disable with unplugged adapter failed: %v", err)
	}
	saved, exists, err := peekForwardingGuardState(path)
	if err != nil || !exists || saved.active() || len(saved.Pending) != 1 || saved.Pending[0].AdapterID != "wired" || !saved.Pending[0].Original {
		t.Fatalf("pending state=%+v exists=%t err=%v", saved, exists, err)
	}
	// Replug the adapter and run reconcile(false): Pending is restored and state file removed.
	present["wired"] = true
	if err := reconcileForwardingGuard(root, false, adapter, access); err != nil {
		t.Fatalf("retry pending after replug failed: %v", err)
	}
	if !states["wired"] {
		t.Fatal("forwarding was not restored after replug")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("forwarding guard state file survived restore: %v", err)
	}
}

func TestForwardingGuardProtectsWiredAndWifiAndRestoresBoth(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, forwardingGuardFileName)
	present := map[string]bool{"wired": true, "wifi": true}
	states := map[string]bool{"wired": true, "wifi": true}
	access := func(id string, set *bool) (bool, error) {
		if !present[id] {
			return false, windows.ERROR_NOT_FOUND
		}
		old := states[id]
		if set != nil {
			states[id] = *set
		}
		return old, nil
	}
	wired := network.Adapter{ID: "wired", Name: "Ethernet", Kind: "Ethernet"}
	wifi := network.Adapter{ID: "wifi", Name: "WLAN", Kind: "Wi-Fi"}

	// Split mode disables forwarding on both wired and wifi.
	if err := reconcileForwardingGuards(root, true, []network.Adapter{wired, wifi}, access); err != nil {
		t.Fatalf("split guard failed: %v", err)
	}
	if states["wired"] || states["wifi"] {
		t.Fatalf("expected both wired and wifi forwarding disabled, got %+v", states)
	}

	// Simulate wired unplugged during wifi failover: wifi stays protected, wired moves to Pending.
	present["wired"] = false
	if err := reconcileForwardingGuards(root, true, []network.Adapter{wifi}, access); err != nil {
		t.Fatalf("wifi guard failed: %v", err)
	}
	if states["wifi"] {
		t.Fatalf("wifi forwarding should remain disabled during wifi failover: %+v", states)
	}
	saved, exists, err := peekForwardingGuardState(path)
	if err != nil || !exists || len(saved.activeEntries()) != 1 || saved.activeEntries()[0].AdapterID != "wifi" || len(saved.Pending) != 1 || saved.Pending[0].AdapterID != "wired" {
		t.Fatalf("unexpected state during wifi failover: state=%+v exists=%t err=%v", saved, exists, err)
	}

	// Replug wired and disable protection: both wired and wifi must restore to true.
	present["wired"] = true
	if err := reconcileForwardingGuards(root, false, nil, access); err != nil {
		t.Fatalf("disable guard failed: %v", err)
	}
	if !states["wired"] || !states["wifi"] {
		t.Fatalf("expected both adapters restored to true, got %+v", states)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("state file survived full restore: %v", err)
	}
}
