package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeProfileFixture(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestMergeSubscriptionDocumentsCombinesNodesGroupsAndRules(t *testing.T) {
	first := []byte(`proxies:
  - {name: a, type: vless, server: a.example, port: 443, uuid: x}
proxy-groups:
  - {name: PROXY, type: select, proxies: [a]}
rules:
  - DOMAIN-SUFFIX,corp.example,PROXY
  - MATCH,DIRECT
`)
	second := []byte(`proxies:
  - {name: b, type: vless, server: b.example, port: 443, uuid: y}
  - {name: a, type: vless, server: duplicate.example, port: 443, uuid: z}
proxy-providers:
  remote:
    type: http
    url: https://provider.example/sub
    path: ./remote.yaml
proxy-groups:
  - {name: PROXY, type: select, proxies: [b]}
  - {name: AUTO, type: url-test, proxies: [b]}
rules:
  - DOMAIN-SUFFIX,corp.example,PROXY
  - DOMAIN,api.example,AUTO
  - MATCH,DIRECT
`)
	merged, err := mergeSubscriptionDocuments([][]byte{first, second})
	if err != nil {
		t.Fatal(err)
	}
	text := string(merged)
	if !strings.Contains(text, "name: b") || !strings.Contains(text, "name: AUTO") || !strings.Contains(text, "provider.example") {
		t.Fatalf("merged document missing second subscription content:\n%s", text)
	}
	if strings.Count(text, "name: a") != 1 {
		t.Fatalf("duplicate proxy name should be dropped:\n%s", text)
	}
	ruleIndex := func(rule string) int { return strings.Index(text, rule) }
	corp := ruleIndex("DOMAIN-SUFFIX,corp.example,PROXY")
	api := ruleIndex("DOMAIN,api.example,AUTO")
	match := ruleIndex("MATCH,DIRECT")
	if corp < 0 || api < 0 || match < 0 || !(corp < api && api < match) {
		t.Fatalf("rules must be merged before MATCH in order:\n%s", text)
	}
	root, err := decodeSubscriptionDocument(merged)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(sequenceContent(field(root, "proxies"))); got != 2 {
		t.Fatalf("proxy count = %d", got)
	}
}

func TestPrepareSubscriptionsMergesLocalSourcesAndRollsBack(t *testing.T) {
	root := t.TempDir()
	first := filepath.Join(root, "first.yaml")
	second := filepath.Join(root, "second.yaml")
	writeProfileFixture(t, first, "proxies:\n  - {name: one, type: direct}\nrules:\n  - MATCH,DIRECT\n")
	writeProfileFixture(t, second, "proxies:\n  - {name: two, type: direct}\n")
	scheme := DesktopScheme{Subscriptions: []SubscriptionSource{
		{Name: "本地一", ProfileSource: first, Enabled: true, Priority: 1},
		{Name: "本地二", ProfileSource: second, Enabled: true, Priority: 2},
	}}
	result, err := prepareSubscriptions(root, scheme, true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Sources != 2 {
		t.Fatalf("sources = %d", result.Sources)
	}
	cached, err := os.ReadFile(result.Path)
	if err != nil || !strings.Contains(string(cached), "name: one") || !strings.Contains(string(cached), "name: two") {
		t.Fatalf("merged cache missing source nodes: %v\n%s", err, cached)
	}
	writeProfileFixture(t, second, "proxies:\n  - {name: three, type: direct}\n")
	updated, err := prepareSubscriptions(root, scheme, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(updated.Diff.AddedProxies) != 1 || updated.Diff.AddedProxies[0] != "three" || len(updated.Diff.RemovedProxies) != 1 || updated.Diff.RemovedProxies[0] != "two" {
		t.Fatalf("diff = %+v", updated.Diff)
	}
	if _, err = os.Stat(filepath.Join(root, subscriptionPreviousFileName)); err != nil {
		t.Fatal("previous subscription was not saved")
	}
	rollbackDiff, err := rollbackMergedSubscription(root, subscriptionIdentityForScheme(scheme))
	if err != nil {
		t.Fatal(err)
	}
	if len(rollbackDiff.AddedProxies) != 1 || rollbackDiff.AddedProxies[0] != "two" {
		t.Fatalf("rollback diff = %+v", rollbackDiff)
	}
	restored, _ := os.ReadFile(result.Path)
	if !strings.Contains(string(restored), "name: two") || strings.Contains(string(restored), "name: three") {
		t.Fatalf("rollback did not restore previous merge:\n%s", restored)
	}
}

func TestPrepareSubscriptionsSkipsFailedSourceWithoutReusingAnotherSource(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			http.Error(w, "offline", http.StatusServiceUnavailable)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/")
		_, _ = w.Write([]byte("proxies:\n  - {name: " + name + ", type: direct}\n"))
	}))
	defer server.Close()
	root := t.TempDir()
	scheme := DesktopScheme{Subscriptions: []SubscriptionSource{
		{ID: "one", Name: "正常", URL: server.URL + "/one", Enabled: true, Priority: 1},
		{ID: "two", Name: "正常二", URL: server.URL + "/two", Enabled: true, Priority: 2},
	}}
	if _, err := prepareSubscriptions(root, scheme, true); err != nil {
		t.Fatal(err)
	}
	scheme.Subscriptions[1] = SubscriptionSource{ID: "fail", Name: "故障", URL: server.URL + "/fail", Enabled: true, Priority: 2}
	result, err := prepareSubscriptions(root, scheme, true)
	if err == nil {
		t.Fatal("failed source should be reported")
	}
	if result.Path == "" {
		t.Fatal("available source should still produce a merged cache")
	}
	raw, _ := os.ReadFile(result.Path)
	if strings.Contains(string(raw), "name: two") {
		t.Fatal("failed changed source reused its previous cache")
	}
	if !strings.Contains(string(raw), "name: one") {
		t.Fatalf("healthy source missing:\n%s", raw)
	}
}

func TestSubscriptionSourcesMigrationAndNormalization(t *testing.T) {
	root := t.TempDir()
	store := SchemeStore{Root: root}
	legacy := map[string]any{
		"Version": 3, "WiredID": "wired", "WifiID": "wifi",
		"SubscriptionURL": "https://sub.example/config", "ProfileSource": `D:\local.yaml`,
	}
	raw, _ := json.Marshal(legacy)
	if err := os.WriteFile(store.Path(), raw, 0600); err != nil {
		t.Fatal(err)
	}
	scheme, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(scheme.Subscriptions) != 2 || scheme.Subscriptions[0].URL == "" {
		t.Fatalf("legacy sources not migrated: %+v", scheme.Subscriptions)
	}
	if scheme.Subscriptions[1].Enabled {
		t.Fatal("legacy local file must stay disabled while subscription URL is set")
	}
	normalized := normalizeSubscriptionSources([]SubscriptionSource{
		{Name: "b", URL: "https://sub.example/b", Enabled: true, Priority: 2},
		{Name: "a", URL: "https://sub.example/a", Enabled: true, Priority: 1},
		{Name: "duplicate", URL: "https://sub.example/a", Enabled: true, Priority: 3},
		{Name: "empty"},
	})
	if len(normalized) != 2 || normalized[0].Name != "a" || normalized[0].ID == "" {
		t.Fatalf("normalized sources = %+v", normalized)
	}
	if err := store.Save(DesktopScheme{WiredID: "wired", WifiID: "wifi", Subscriptions: normalized}); err != nil {
		t.Fatal(err)
	}
	reloaded, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(reloaded.Subscriptions) != 2 || reloaded.SubscriptionURL != "https://sub.example/a" || reloaded.ProfileSource != "" {
		t.Fatalf("saved sources mismatch: %+v", reloaded)
	}
}

func TestSubscriptionIdentityTracksPriorityAndDisabledSources(t *testing.T) {
	scheme := DesktopScheme{SubscriptionURL: "https://old.invalid", Subscriptions: []SubscriptionSource{
		{URL: "https://one.invalid", Enabled: true, Priority: 1},
		{URL: "https://two.invalid", Enabled: true, Priority: 2},
	}}
	before := subscriptionIdentityForScheme(scheme)
	scheme.Subscriptions[0].Priority = 3
	if before == subscriptionIdentityForScheme(scheme) {
		t.Fatal("priority change must invalidate merged cache")
	}
	for i := range scheme.Subscriptions {
		scheme.Subscriptions[i].Enabled = false
	}
	if subscriptionIdentityForScheme(scheme) != "" {
		t.Fatal("disabled subscriptions revived legacy URL")
	}
}

func TestMergeKeepsPrimaryCatchAllAndCombinesGroupMembers(t *testing.T) {
	merged, err := mergeSubscriptionDocuments([][]byte{
		[]byte("proxies: [{name: a, type: direct}]\nproxy-groups: [{name: PROXY, type: select, proxies: [a]}]\nrules: ['MATCH,DIRECT']\n"),
		[]byte("proxies: [{name: b, type: direct}]\nproxy-groups: [{name: PROXY, type: select, proxies: [b]}]\nrules: ['DOMAIN,example.org,PROXY', 'MATCH,PROXY']\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	root, _ := decodeSubscriptionDocument(merged)
	groups := sequenceContent(field(root, "proxy-groups"))
	if len(sequenceContent(field(groups[0], "proxies"))) != 2 {
		t.Fatal("secondary nodes are inaccessible from shared group")
	}
	if strings.Contains(string(merged), "MATCH,PROXY") {
		t.Fatal("secondary catch-all overrides primary")
	}
}

func TestSubscriptionDiffDetectsChangedNodeWithoutRename(t *testing.T) {
	diff := computeSubscriptionDiff([]byte("proxies: [{name: same, server: one.example}]"), []byte("proxies: [{name: same, server: two.example}]"))
	if len(diff.ChangedProxies) != 1 || diff.ChangedProxies[0] != "same" || len(diff.AddedProxies) != 0 {
		t.Fatalf("same-name update missing from diff: %+v", diff)
	}
}

func TestRollbackPinsMergedCacheUntilManualRefresh(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source.yaml")
	writeProfileFixture(t, source, "proxies:\n  - {name: good, type: direct}\n")
	scheme := DesktopScheme{Subscriptions: []SubscriptionSource{{Name: "本地", ProfileSource: source, Enabled: true, Priority: 1}}}
	if _, err := prepareSubscriptions(root, scheme, true); err != nil {
		t.Fatal(err)
	}
	writeProfileFixture(t, source, "proxies:\n  - {name: bad, type: direct}\n")
	if _, err := prepareSubscriptions(root, scheme, true); err != nil {
		t.Fatal(err)
	}
	if _, err := rollbackMergedSubscription(root, subscriptionIdentityForScheme(scheme)); err != nil {
		t.Fatal(err)
	}
	if !subscriptionPinnedForScheme(root, scheme) {
		t.Fatal("rollback did not pin the merged cache")
	}
	result, err := prepareSubscriptions(root, scheme, false)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(result.Path)
	if !strings.Contains(string(raw), "name: good") || strings.Contains(string(raw), "name: bad") {
		t.Fatalf("pinned cache was replaced by source: %s", raw)
	}
	if _, err = prepareSubscriptions(root, scheme, true); err != nil {
		t.Fatal(err)
	}
	if subscriptionPinnedForScheme(root, scheme) {
		t.Fatal("manual refresh must clear the rollback pin")
	}
}

func TestStoreListIgnoresApplyJournal(t *testing.T) {
	root := t.TempDir()
	journal, _ := json.Marshal(map[string]any{"Version": 1, "ID": "20260101-000000", "Result": "success"})
	if err := os.WriteFile(filepath.Join(root, applyJournalFileName), journal, 0600); err != nil {
		t.Fatal(err)
	}
	backups, err := (Store{Root: root}).List()
	if err != nil || len(backups) != 0 {
		t.Fatalf("apply journal treated as backup: %v %+v", err, backups)
	}
}

func TestTransformProfileSkipsRuleWithMissingProgramFile(t *testing.T) {
	raw := []byte("proxies:\n  - {name: node, type: direct}\nproxy-groups:\n  - {name: PROXY, type: select, proxies: [node]}\nrules:\n  - MATCH,DIRECT\n")
	options := ProfileOptions{
		Mode: "split", Wifi: "WLAN", Wired: "Ethernet", CompanyDNS: "192.168.30.1",
		Programs: []ProgramRule{{Process: "gone.exe", Path: filepath.Join(t.TempDir(), "gone.exe"), Mode: "proxy", ProxyGroup: "PROXY", Enabled: true}},
	}
	out, summary, err := TransformProfile(raw, options)
	if err != nil {
		t.Fatalf("missing program file aborted profile: %v", err)
	}
	if len(summary.Warnings) == 0 || strings.Contains(string(out), "PROCESS-PATH") {
		t.Fatalf("broken program rule not skipped: warnings=%v\n%s", summary.Warnings, out)
	}
}

func TestProfileConfiguredRecognizesEnabledSourcesOnly(t *testing.T) {
	scheme := DesktopScheme{Subscriptions: []SubscriptionSource{
		{Name: "disabled", URL: "https://sub.example/a", Enabled: false},
	}}
	if profileConfigured(scheme) {
		t.Fatal("disabled source considered configured")
	}
	scheme.Subscriptions[0].Enabled = true
	if !profileConfigured(scheme) {
		t.Fatal("enabled source not recognized")
	}
}
