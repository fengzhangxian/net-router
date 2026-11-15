package app

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A scheduled probe that reaches one source and fails another must still hand
// a usable profile to the apply; the failed source stays a warning instead of
// blocking the update until every source answers.
func TestInspectSubscriptionsForApplyKeepsPartialSuccess(t *testing.T) {
	t.Cleanup(clearInspectedSubscription)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok" {
			_, _ = fmt.Fprint(w, "proxies:\n  - {name: fresh, type: direct}\n")
			return
		}
		http.Error(w, "offline", http.StatusBadRequest)
	}))
	defer server.Close()
	root := t.TempDir()
	scheme := DesktopScheme{Subscriptions: []SubscriptionSource{
		{Name: "可用", URL: server.URL + "/ok", Enabled: true, Priority: 1},
		{Name: "不可用", URL: server.URL + "/down", Enabled: true, Priority: 2},
	}}
	result, fresh, err := inspectSubscriptionsForApply(root, scheme)
	if !fresh {
		t.Fatalf("partial success reported as no fresh document: %v", err)
	}
	if err == nil {
		t.Fatal("unreachable source was not kept as a warning")
	}
	inspected, readErr := os.ReadFile(result.Path)
	if readErr != nil || !strings.Contains(string(inspected), "name: fresh") {
		t.Fatalf("inspected profile missing the healthy source: %v\n%s", readErr, inspected)
	}
	applied, applyErr := prepareSubscriptions(root, scheme, true)
	if applied.FromCache || applied.Path != filepath.Join(root, subscriptionCacheFileName) {
		t.Fatalf("staged profile was not applied: %+v err=%v", applied, applyErr)
	}
	if applyErr == nil {
		t.Fatal("failed source warning disappeared during apply")
	}
	cached, _ := os.ReadFile(applied.Path)
	if !strings.Contains(string(cached), "name: fresh") {
		t.Fatalf("applied cache does not hold the probed profile:\n%s", cached)
	}
}

// The pre-check already downloaded every source, so the apply that follows
// must commit that snapshot instead of fetching the same documents again.
func TestInspectSubscriptionsForApplyFetchesEachSourceOnce(t *testing.T) {
	t.Cleanup(clearInspectedSubscription)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		call := calls.Add(1)
		_, _ = fmt.Fprintf(w, "proxies:\n  - {name: node-%d, type: direct}\n", call)
	}))
	defer server.Close()
	root := t.TempDir()
	scheme := DesktopScheme{Subscriptions: []SubscriptionSource{
		{Name: "主订阅", URL: server.URL + "/sub", Enabled: true, Priority: 1},
	}}
	if _, fresh, err := inspectSubscriptionsForApply(root, scheme); !fresh || err != nil {
		t.Fatalf("probe fresh=%t err=%v", fresh, err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("probe downloaded %d times", got)
	}
	applied, err := prepareSubscriptions(root, scheme, true)
	if err != nil {
		t.Fatal(err)
	}
	if applied.FromCache {
		t.Fatalf("apply reported a cached profile: %+v", applied)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("apply downloaded the sources again: %d requests", got)
	}
	cached, _ := os.ReadFile(filepath.Join(root, subscriptionCacheFileName))
	if !strings.Contains(string(cached), "name: node-1") {
		t.Fatalf("apply did not commit the probed document:\n%s", cached)
	}
}

// The scheduled probe may run for a scheme whose rollback is pinned; it must
// not touch the applied cache, the rollback slot or the pin before the apply.
func TestInspectSubscriptionsForApplyKeepsAppliedState(t *testing.T) {
	t.Cleanup(clearInspectedSubscription)
	root := t.TempDir()
	source := filepath.Join(root, "source.yaml")
	writeProfileFixture(t, source, "proxies:\n  - {name: a, type: direct}\n")
	scheme := DesktopScheme{Subscriptions: []SubscriptionSource{{Name: "本地", ProfileSource: source, Enabled: true, Priority: 1}}}
	if _, err := prepareSubscriptions(root, scheme, true); err != nil {
		t.Fatal(err)
	}
	writeProfileFixture(t, source, "proxies:\n  - {name: b, type: direct}\n")
	if _, err := prepareSubscriptions(root, scheme, true); err != nil {
		t.Fatal(err)
	}
	if _, err := rollbackMergedSubscription(root, subscriptionIdentityForScheme(scheme)); err != nil {
		t.Fatal(err)
	}
	cacheBefore, _ := os.ReadFile(filepath.Join(root, subscriptionCacheFileName))
	previousBefore, _ := os.ReadFile(filepath.Join(root, subscriptionPreviousFileName))
	writeProfileFixture(t, source, "proxies:\n  - {name: c, type: direct}\n")
	if _, fresh, err := inspectSubscriptionsForApply(root, scheme); !fresh || err != nil {
		t.Fatalf("probe fresh=%t err=%v", fresh, err)
	}
	cacheAfter, _ := os.ReadFile(filepath.Join(root, subscriptionCacheFileName))
	previousAfter, _ := os.ReadFile(filepath.Join(root, subscriptionPreviousFileName))
	if string(cacheBefore) != string(cacheAfter) || string(previousBefore) != string(previousAfter) {
		t.Fatal("scheduled probe changed the applied cache or rollback slot")
	}
	if !subscriptionPinnedForScheme(root, scheme) {
		t.Fatal("scheduled probe cleared the rollback pin")
	}
}

// A check or export must not leave a staged snapshot behind: the next manual
// forced update has to reach the network instead of replaying the preview.
func TestInspectSubscriptionsDoesNotStageForCheckOrExport(t *testing.T) {
	t.Cleanup(clearInspectedSubscription)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		call := calls.Add(1)
		_, _ = fmt.Fprintf(w, "proxies:\n  - {name: node-%d, type: direct}\n", call)
	}))
	defer server.Close()
	root := t.TempDir()
	scheme := DesktopScheme{Subscriptions: []SubscriptionSource{
		{Name: "主订阅", URL: server.URL + "/sub", Enabled: true, Priority: 1},
	}}
	if _, err := inspectSubscriptions(root, scheme); err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("check downloaded %d times", got)
	}
	if _, err := prepareSubscriptions(root, scheme, true); err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("check left a snapshot that skipped the manual fetch: %d requests", got)
	}
}

// A snapshot is only valid for the data root and source set it was fetched
// for, and a single apply consumes it.
func TestTakeInspectedSubscriptionMatchesRootAndIdentity(t *testing.T) {
	t.Cleanup(clearInspectedSubscription)
	stageInspectedSubscription(inspectedSubscription{dataRoot: "root-a", identity: "id-a", merged: []byte("merged"), at: time.Now()})
	if got := takeInspectedSubscription("root-b", "id-a"); got != nil {
		t.Fatal("snapshot leaked to another data root")
	}
	if got := takeInspectedSubscription("root-a", "id-b"); got != nil {
		t.Fatal("snapshot leaked to another source identity")
	}
	got := takeInspectedSubscription("root-a", "id-a")
	if got == nil || string(got.merged) != "merged" {
		t.Fatalf("snapshot not consumed by its own root and identity: %+v", got)
	}
	if again := takeInspectedSubscription("root-a", "id-a"); again != nil {
		t.Fatal("snapshot was applied twice")
	}
}

func TestInspectedSubscriptionExpires(t *testing.T) {
	t.Cleanup(clearInspectedSubscription)
	now := time.Now()
	stageInspectedSubscription(inspectedSubscription{
		dataRoot: "root", identity: "id", merged: []byte("merged"),
		at: now.Add(-inspectedSubscriptionTTL - time.Second),
	})
	if got := takeInspectedSubscriptionAt("root", "id", now); got != nil {
		t.Fatal("expired snapshot was still applied")
	}
	inspectedSubscriptionSlot.Lock()
	pending := inspectedSubscriptionSlot.pending
	inspectedSubscriptionSlot.Unlock()
	if pending != nil {
		t.Fatal("expired snapshot was left in the slot")
	}
}

// When the scheduled probe reaches nothing, an earlier snapshot must not be
// applied afterwards: the apply may only use documents this probe observed.
func TestFailedProbeDropsOlderSnapshot(t *testing.T) {
	t.Cleanup(clearInspectedSubscription)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "offline", http.StatusBadRequest)
	}))
	defer server.Close()
	root := t.TempDir()
	scheme := DesktopScheme{Subscriptions: []SubscriptionSource{
		{Name: "主订阅", URL: server.URL + "/sub", Enabled: true, Priority: 1},
	}}
	stageInspectedSubscription(inspectedSubscription{
		dataRoot: root, identity: subscriptionIdentityForScheme(scheme),
		merged: []byte("proxies:\n  - {name: old, type: direct}\n"), at: time.Now(),
	})
	if _, fresh, err := inspectSubscriptionsForApply(root, scheme); fresh || err == nil {
		t.Fatalf("failed probe fresh=%t err=%v", fresh, err)
	}
	if got := takeInspectedSubscription(root, subscriptionIdentityForScheme(scheme)); got != nil {
		t.Fatal("failed probe left an older snapshot to be applied")
	}
}
