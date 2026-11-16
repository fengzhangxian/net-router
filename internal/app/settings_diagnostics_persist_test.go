package app

import (
	"testing"

	"net-router/internal/network"
)

// A restart seeds the diagnostics form fields from the stored settings, so
// saving any unrelated setting round-trips them instead of erasing the user's
// configured MTU / speed targets.
func TestSettingsDraftRoundTripsDiagnosticsTargets(t *testing.T) {
	a := newAcceptanceApp(t)
	settings := testSettingsBaseline()
	settings.DiagnosticsMTUHost = "10.80.11.73"
	settings.DiagnosticsSpeedURL = "http://speed.example.test/100m"
	a.applyAppSettings(settings)

	if a.mtuHost != "10.80.11.73" || a.speedURL != "http://speed.example.test/100m" {
		t.Fatalf("form not seeded: mtu=%q speed=%q", a.mtuHost, a.speedURL)
	}
	if err := a.appSettingsStore.Save(a.settingsDraft()); err != nil {
		t.Fatal(err)
	}
	saved, err := a.appSettingsStore.Load()
	if err != nil {
		t.Fatal(err)
	}
	if saved.DiagnosticsMTUHost != "10.80.11.73" || saved.DiagnosticsSpeedURL != "http://speed.example.test/100m" {
		t.Fatalf("targets erased: mtu=%q speed=%q", saved.DiagnosticsMTUHost, saved.DiagnosticsSpeedURL)
	}
	if a.settingsDirty() {
		t.Fatal("untouched settings reported dirty")
	}
}

// Only stored rules may be published by the start-up warm-up: an unsaved editor
// draft must never install routes or target guards.
func TestPrewarmPublishesOnlyStoredRules(t *testing.T) {
	a := newAcceptanceApp(t)
	settings := testSettingsBaseline()
	settings.ManagedDNS = ManagedDNSSettings{Enabled: true, ListenAddress: "127.0.0.1:5399", QueryTimeoutMilliseconds: 3000, MaxConcurrent: 64, MaxPublishedAddresses: 1024}
	a.applyAppSettings(settings)
	if err := a.appSettingsStore.Save(settings); err != nil {
		t.Fatal(err)
	}
	stored := []RouteRule{{ID: "stored", Match: "mysql.example.test", Kind: "domain", Enabled: true, TargetID: "wired", TargetName: "Ethernet"}}
	if err := a.ruleStore.Save(stored); err != nil {
		t.Fatal(err)
	}
	var prepared []RouteRule
	a.prewarmPrepare = func(_ string, _ AppSettings, _ network.Snapshot, rules []RouteRule, _ string) error {
		prepared = rules
		return nil
	}
	a.prewarmManagedDNS()
	if len(prepared) != 1 || prepared[0].ID != "stored" {
		t.Fatalf("warm-up published %v", prepared)
	}
	if !a.managedDNSPrewarmed.Load() {
		t.Fatal("warm-up did not mark completion")
	}
}
