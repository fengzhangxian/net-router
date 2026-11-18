package app

import (
	"errors"
	"fmt"
	"net-router/internal/network"
	"os"
	"path/filepath"
	"strings"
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

func TestExistingRouteOverlapsLoggedOnce(t *testing.T) {
	root := t.TempDir()
	conflict := ManagedRouteConflict{
		Desired:  ManagedNetworkRoute{Scope: "rule", Prefix: "10.0.0.0/8", InterfaceID: "wired", NextHop: "192.168.1.1"},
		External: network.Route{Prefix: "10.8.0.0/24", InterfaceName: "VPN", InterfaceID: "vpn", NextHop: "0.0.0.0"},
		Reason:   "更具体的外部路由优先",
	}
	for i := 0; i < 5; i++ {
		logNewRouteOverlaps(root, []ManagedRouteConflict{conflict})
	}
	if got := countRuntimeLines(t, root, "既有路由重叠"); got != 1 {
		t.Fatalf("repeat logged %d times", got)
	}
	// Once the overlap disappears it stops being remembered, so a recurrence is
	// reported again instead of being silently dropped.
	logNewRouteOverlaps(root, nil)
	logNewRouteOverlaps(root, []ManagedRouteConflict{conflict})
	if got := countRuntimeLines(t, root, "既有路由重叠"); got != 2 {
		t.Fatalf("recurrence logged %d times", got)
	}
}

func countRuntimeLines(t *testing.T, root, needle string) int {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "net-router.log"))
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.Contains(line, needle) {
			count++
		}
	}
	return count
}
