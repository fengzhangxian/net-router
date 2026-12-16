package app

import (
	"errors"
	"strings"
	"testing"
)

func TestApplyResultPropagatesRealErrorsWithoutLegacyFlClashFalseFailure(t *testing.T) {
	if err := configurationApplyError(ConfigurationSyncResult{}, errors.New("gateway route failed"), true); err == nil {
		t.Fatal("real apply error was swallowed")
	}
	// Under transparent-gateway architecture, Generated/FlClashApplied are legacy
	// no-ops and must not cause rule edits or unelevated imports to roll back.
	if err := configurationApplyError(ConfigurationSyncResult{}, nil, true); err != nil {
		t.Fatalf("nil err with legacy zero flags unexpectedly failed: %v", err)
	}
	if err := configurationApplyError(ConfigurationSyncResult{}, nil, false); err != nil {
		t.Fatal("route-only plan rejected", err)
	}
}

func TestManagedDNSToleratesEmptyYAMLDocument(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters[0].DNS = []string{"192.168.30.1"}
	snapshot.Adapters[1].DNS = []string{"192.168.43.1"}
	d := defaultDNSSettings()
	d.Enabled = true
	scheme := DesktopScheme{Mode: "split", WiredID: "wired", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN"}
	for _, raw := range []string{"null", "# only a comment\n"} {
		out, err := settingsProfileOverrides(AppSettings{DNS: &d, ProfileOverrides: raw}, scheme, snapshot)
		if err != nil || !strings.Contains(out, "direct-nameserver") {
			t.Fatalf("input=%q out=%s err=%v", raw, out, err)
		}
	}
}
