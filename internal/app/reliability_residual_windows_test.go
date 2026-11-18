package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestLocationConsentValueAllows(t *testing.T) {
	for value, want := range map[string]bool{
		"Allow": true, "allow": true, " Deny": false, "": false,
	} {
		if got := locationConsentValueAllows(value); got != want {
			t.Fatalf("%q => %t want %t", value, got, want)
		}
	}
}

func TestRouteRulesUnsupportedVersionNotRepaired(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, routeRulesFileName), []byte(`{"Version":9,"Rules":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	store := RouteRuleStore{Root: root}
	if _, err := store.Load(); !errors.Is(err, errRouteRulesUnsupportedVersion) {
		t.Fatalf("load: %v", err)
	}
	if _, repaired, err := store.LoadOrRepairResult(); repaired || err == nil || !errors.Is(err, errRouteRulesUnsupportedVersion) {
		t.Fatalf("repaired=%t err=%v", repaired, err)
	}
}

func TestRouteRulesSaveHeldByWriteLock(t *testing.T) {
	root := t.TempDir()
	store := RouteRuleStore{Root: root}
	routeRulesWriteMu.Lock()
	defer routeRulesWriteMu.Unlock()
	// Repair must not quarantine the file while Save holds the same mutex.
	if err := store.saveRulesUnlocked([]RouteRule{{
		Match: "10.0.0.0/24", Kind: "ip", TargetID: "wired", TargetName: "Ethernet", Enabled: true,
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err != nil {
		t.Fatalf("load after guarded save: %v", err)
	}
}

func TestRouteRulesSaveSerializesWrites(t *testing.T) {
	store := RouteRuleStore{Root: t.TempDir()}
	if _, err := store.Load(); err != nil {
		t.Fatal(err)
	}
	for n := 0; n < 4; n++ {
		if _, err := store.Upsert(RouteRule{
			Match: fmt.Sprintf("203.0.113.%d/32", n), Kind: "ip",
			TargetID: "wired", TargetName: "Ethernet", Enabled: true,
		}); err != nil {
			t.Fatal(err)
		}
	}
	rules, err := store.Load()
	if err != nil || len(rules) != 4 {
		t.Fatalf("rules=%d err=%v", len(rules), err)
	}
}

func TestWaitForDesktopLocationMarkerSuccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "marker.done")
	go func() {
		writeCleanupMarker(path, "desktop location access enabled")
	}()
	if err := waitForDesktopLocationMarker(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("marker not removed: %v", err)
	}
}

func TestWaitForDesktopLocationMarkerReportsFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "marker.fail")
	go func() {
		writeCleanupMarker(path, "error: denied")
	}()
	if err := waitForDesktopLocationMarker(path); err == nil || err.Error() != "denied" {
		t.Fatalf("err=%v", err)
	}
}
