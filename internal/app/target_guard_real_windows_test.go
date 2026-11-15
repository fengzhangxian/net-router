package app

import (
	"errors"
	"net/netip"
	"os"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"net-router/internal/network"
)

// TestTargetGuardRealWFP is an opt-in smoke test against the real WFP service.
// Run it only from an elevated shell with NETROUTER_REAL_WFP=1. It installs a
// persistent block filter for a documentation-only address, then removes it.
func TestTargetGuardRealWFP(t *testing.T) {
	if os.Getenv("NETROUTER_REAL_WFP") != "1" {
		t.Skip("set NETROUTER_REAL_WFP=1 in an elevated shell to run the real WFP smoke test")
	}
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("target guard native layout is 64-bit only")
	}
	// The smoke test writes the shared provider/sublayer directly, so it must
	// own the same machine-wide lock the application uses.
	resource, acquired, err := acquireNetworkResourceGuard()
	if err != nil || !acquired {
		t.Fatalf("shared network resources are owned by another Net Router instance: %v", err)
	}
	restore := installNetworkResourceState(resource, "")
	t.Cleanup(func() {
		restore()
		resource.Close()
	})
	op := windowsTargetGuardOperator{}
	spec := targetGuardFilter{RuleID: "smoke", Prefix: netip.MustParsePrefix("203.0.113.7/32")}
	if err := op.Replace([]targetGuardFilter{spec}); err != nil {
		if errors.Is(err, windows.Errno(tgErrIncompatibleLayer)) {
			t.Fatalf("FWP_E_INCOMPATIBLE_LAYER: OUTBOUND_IPPACKET_V4 does not accept this filter; switch the guard layer to ALE_AUTH_CONNECT_V4: %v", err)
		}
		t.Fatalf("install smoke filter: %v", err)
	}
	t.Cleanup(func() { _ = op.Replace(nil) })

	snapshot, err := op.Snapshot()
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if len(snapshot) != 1 || snapshot[0].RuleID != spec.RuleID || snapshot[0].Prefix != spec.Prefix || snapshot[0].AllowedLUID != spec.AllowedLUID {
		t.Fatalf("installed filter not visible: %+v", snapshot)
	}

	if _, err := ReconcileTargetGuards(network.Snapshot{Elevated: true}, nil, nil); err != nil {
		t.Fatalf("reconcile empty plan: %v", err)
	}
	snapshot, err = op.Snapshot()
	if err != nil {
		t.Fatalf("snapshot after cleanup: %v", err)
	}
	if len(snapshot) != 0 {
		t.Fatalf("filters survived empty plan: %+v", snapshot)
	}
	for name, proc := range map[string]string{
		"provider": "FwpmProviderGetByKey0",
		"sublayer": "FwpmSubLayerGetByKey0",
	} {
		key := tgProviderKey
		if name == "sublayer" {
			key = tgSublayerKey
		}
		exists, err := targetGuardObjectExists(proc, key)
		if err != nil {
			t.Fatalf("%s lookup: %v", name, err)
		}
		if exists {
			t.Fatalf("%s still present after empty plan", name)
		}
	}
}

func targetGuardObjectExists(proc string, key windows.GUID) (bool, error) {
	handle, err := tgOpen()
	if err != nil {
		return false, err
	}
	defer tgCall("FwpmEngineClose0", handle)
	var object unsafe.Pointer
	if err := tgCall(proc, handle, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&object))); err != nil {
		if tgIsMissing(err) {
			return false, nil
		}
		return false, err
	}
	if object != nil {
		tgCallVoid("FwpmFreeMemory0", uintptr(unsafe.Pointer(&object)))
	}
	return true, nil
}
