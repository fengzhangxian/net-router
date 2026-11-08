package main

import "testing"

func TestResolveEffectiveModeFallsBackWhenWifiIsDown(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters[1].Up = false
	scheme := DesktopScheme{Mode: "split", WifiID: "wifi", WiredID: "wired"}
	mode, reason := resolveEffectiveMode(t.TempDir(), scheme, snapshot, AppSettings{AutoFallback: true})
	if mode != "wired" || reason == "" {
		t.Fatalf("mode=%s reason=%s", mode, reason)
	}
}

func TestResolveEffectiveModeCanBeDisabled(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters[1].Up = false
	scheme := DesktopScheme{Mode: "split", WifiID: "wifi", WiredID: "wired"}
	mode, reason := resolveEffectiveMode(t.TempDir(), scheme, snapshot, AppSettings{AutoFallback: false})
	if mode != "split" || reason != "" {
		t.Fatalf("mode=%s reason=%s", mode, reason)
	}
}

func TestResolveEffectiveModeStaysSplitWhenFallbackInputsRecover(t *testing.T) {
	scheme := DesktopScheme{Mode: "split", WifiID: "wifi", WiredID: "wired"}
	mode, reason := resolveEffectiveMode(t.TempDir(), scheme, fixture(), AppSettings{AutoFallback: true})
	if mode != "split" || reason != "" {
		t.Fatalf("mode=%s reason=%s", mode, reason)
	}
}
