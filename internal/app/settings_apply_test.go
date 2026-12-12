package app

import (
	"strings"
	"testing"
)

func TestApplyResultDoesNotReportSuccessForFailedRuntime(t *testing.T) {
	if configurationApplyError(ConfigurationSyncResult{Generated: true, Warnings: []string{"controller timeout"}}, nil, true) == nil {
		t.Fatal("failed apply reported success")
	}
	if err := configurationApplyError(ConfigurationSyncResult{Generated: true, FlClashApplied: true}, nil, true); err != nil {
		t.Fatal(err)
	}
	if err := configurationApplyError(ConfigurationSyncResult{}, nil, false); err != nil {
		t.Fatal("route-only plan rejected", err)
	}
}

func TestModeSpecificProfilesDoNotShareWirelessDNS(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters[0].DNS = []string{"192.168.30.1"}
	snapshot.Adapters[1].DNS = []string{"192.168.43.1"}
	d := defaultDNSSettings()
	d.Enabled = true
	settings := AppSettings{DNS: &d}
	scheme := DesktopScheme{Mode: "split", WiredID: "wired", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN"}
	split, err := profileOptionsForMode(settings, scheme, snapshot, ProfileOptions{}, "split")
	if err != nil {
		t.Fatal(err)
	}
	wired, err := profileOptionsForMode(settings, scheme, snapshot, ProfileOptions{}, "wired")
	if err != nil {
		t.Fatal(err)
	}
	wifiBind := "#" + proxyBindInterfaceName("wifi", "WLAN")
	if !strings.Contains(split.ProfileOverrides, wifiBind) || strings.Contains(wired.ProfileOverrides, wifiBind) {
		t.Fatalf("split=%s wired=%s", split.ProfileOverrides, wired.ProfileOverrides)
	}
	snapshot.Adapters[1].Up = false
	if _, err = profileOptionsForMode(settings, scheme, snapshot, ProfileOptions{}, "wired"); err != nil {
		t.Fatal("wired fallback depends on offline WiFi", err)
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
