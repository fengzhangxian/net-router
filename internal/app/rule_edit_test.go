package app

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"net-router/internal/network"
)

func newRuleEditTestApp(t *testing.T) *App {
	t.Helper()
	root := t.TempDir()
	return &App{
		engine:             Engine{Store: Store{Root: root}},
		schemeStore:        SchemeStore{Root: root},
		ruleStore:          RouteRuleStore{Root: root},
		routingPolicyStore: RoutingPolicyStore{Root: root},
		appSettingsStore:   AppSettingsStore{Root: root},
		networkRunner:      newSerialRunner(),
	}
}

func seedRuleEditConfig(t *testing.T, root string, routes []RouteRule, policy NetworkPolicy, subscriptions []SubscriptionSource) {
	t.Helper()
	if err := (RouteRuleStore{Root: root}).Save(routes); err != nil {
		t.Fatalf("seed route rules: %v", err)
	}
	if err := (RoutingPolicyStore{Root: root}).Save(policy); err != nil {
		t.Fatalf("seed policy: %v", err)
	}
	scheme := DesktopScheme{
		Version: 4, ID: "default", Name: "测试方案", Mode: "split", Enabled: true,
		WiredID: "nic-1", WiredName: "Ethernet", WifiID: "nic-2", WifiName: "Wi-Fi",
		Subscriptions: subscriptions,
	}
	if err := (SchemeStore{Root: root}).Save(scheme); err != nil {
		t.Fatalf("seed scheme: %v", err)
	}
}

func testNetworkSnapshot() network.Snapshot {
	return network.Snapshot{Adapters: []network.Adapter{
		{ID: "nic-1", Name: "Ethernet", Kind: "Ethernet", Up: true, Addresses: []string{"192.168.20.5/24"}},
		{ID: "nic-2", Name: "Wi-Fi", Kind: "Wi-Fi", Up: true, Addresses: []string{"192.168.31.10/24"}},
	}}
}

func TestRuleDraftEditsDoNotTouchLiveConfiguration(t *testing.T) {
	a := newRuleEditTestApp(t)
	a.snapshot = testNetworkSnapshot()
	root := a.ruleEditRoot()
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatalf("load draft: %v", err)
	}
	routeBefore, err := os.ReadFile((RouteRuleStore{Root: root}).Path())
	if err != nil {
		t.Fatalf("read route rules: %v", err)
	}
	policyBefore, _ := os.ReadFile((RoutingPolicyStore{Root: root}).Path())

	accessID, err := a.AddAccessRuleDraft(RouteRule{Match: "10.9.0.0/24", TargetID: "nic-1", TargetName: "Ethernet", Enabled: true})
	if err != nil {
		t.Fatalf("add access draft: %v", err)
	}
	domainID, err := a.AddDomainRuleDraft(DomainRule{Target: "example.com", Mode: "direct", Enabled: true})
	if err != nil {
		t.Fatalf("add domain draft: %v", err)
	}
	programID, err := a.AddProgramRuleDraft(ProgramRule{Process: "game.exe", Mode: "proxy", ProxyGroup: "HK", Enabled: true})
	if err != nil {
		t.Fatalf("add program draft: %v", err)
	}
	subscriptionID, err := a.AddSubscriptionDraft(SubscriptionSource{Name: "测试订阅", URL: "https://example.com/sub", Enabled: true})
	if err != nil {
		t.Fatalf("add subscription draft: %v", err)
	}
	if accessID == "" || domainID == "" || programID == "" || subscriptionID == "" {
		t.Fatalf("draft IDs must be assigned: %q %q %q %q", accessID, domainID, programID, subscriptionID)
	}
	if got := a.RulePendingChanges(); got != 4 {
		t.Fatalf("pending = %d, want 4", got)
	}
	routeAfter, _ := os.ReadFile((RouteRuleStore{Root: root}).Path())
	policyAfter, _ := os.ReadFile((RoutingPolicyStore{Root: root}).Path())
	if string(routeBefore) != string(routeAfter) {
		t.Fatal("draft edit changed live route-rules.json")
	}
	if string(policyBefore) != string(policyAfter) {
		t.Fatal("draft edit changed live routing-policy.json")
	}
	if _, err := os.Stat((RuleDraftStore{Root: root}).Path()); err != nil {
		t.Fatalf("draft file missing: %v", err)
	}
	preview := a.PreviewRuleChanges()
	if preview.Pending != 4 || preview.Adds != 4 || !preview.CanApply {
		t.Fatalf("preview = %+v, want 4 adds and applicable", preview)
	}
}

func TestRuleDraftBatchOperationsUseStableIDs(t *testing.T) {
	a := newRuleEditTestApp(t)
	a.snapshot = testNetworkSnapshot()
	root := a.ruleEditRoot()
	routes := []RouteRule{
		{ID: "r1", Match: "10.0.0.0/24", Kind: "ip", TargetID: "nic-1", TargetName: "Ethernet", Enabled: true},
		{ID: "r2", Match: "example.com", Kind: "domain", TargetID: "nic-1", TargetName: "Ethernet", Enabled: true},
	}
	policy := NetworkPolicy{
		DomainRules: []DomainRule{
			{ID: "d1", Target: "a.example.com", Kind: "domain", Mode: "direct", Enabled: true},
			{ID: "d2", Target: "10.1.0.0/24", Kind: "ip", Mode: "direct", Enabled: true},
		},
		Programs: []ProgramRule{
			{ID: "p1", Process: "alpha.exe", Mode: "direct", Enabled: true},
			{ID: "p2", Process: "beta.exe", Mode: "direct", Enabled: true},
		},
	}
	subscriptions := []SubscriptionSource{
		{Name: "A", URL: "https://example.com/a", Enabled: true, Priority: 1},
		{Name: "B", ProfileSource: `C:\profiles\b.yaml`, Enabled: true, Priority: 2},
	}
	seedRuleEditConfig(t, root, routes, policy, subscriptions)
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatalf("load draft: %v", err)
	}

	routeIDs := []string{a.ruleEdit.RouteRules[0].ID, a.ruleEdit.RouteRules[1].ID}
	domainIDs := []string{a.ruleEdit.DomainRules[0].ID, a.ruleEdit.DomainRules[1].ID}
	programIDs := []string{a.ruleEdit.ProgramRules[0].ID, a.ruleEdit.ProgramRules[1].ID}
	subscriptionIDs := []string{a.ruleEdit.Subscriptions[0].ID, a.ruleEdit.Subscriptions[1].ID}

	if n, err := a.BatchSetRulesEnabled(RuleKindAccess, routeIDs, false); err != nil || n != 2 {
		t.Fatalf("disable access: n=%d err=%v", n, err)
	}
	if n, err := a.BatchSetRulesEnabled(RuleKindDomain, domainIDs, false); err != nil || n != 2 {
		t.Fatalf("disable domain: n=%d err=%v", n, err)
	}
	if n, err := a.BatchSetRulesEnabled(RuleKindProgram, programIDs, false); err != nil || n != 2 {
		t.Fatalf("disable program: n=%d err=%v", n, err)
	}
	if n, err := a.BatchSetSubscriptionEnabled(subscriptionIDs, false); err != nil || n != 2 {
		t.Fatalf("disable subscriptions: n=%d err=%v", n, err)
	}
	for _, rule := range a.ruleEdit.RouteRules {
		if rule.Enabled {
			t.Fatalf("route rule still enabled: %+v", rule)
		}
	}
	for _, rule := range a.ruleEdit.DomainRules {
		if rule.Enabled {
			t.Fatalf("domain rule still enabled: %+v", rule)
		}
	}
	for _, rule := range a.ruleEdit.ProgramRules {
		if rule.Enabled {
			t.Fatalf("program rule still enabled: %+v", rule)
		}
	}
	for _, source := range a.ruleEdit.Subscriptions {
		if source.Enabled {
			t.Fatalf("subscription still enabled: %+v", source)
		}
	}

	if n, err := a.BatchSetAccessTarget(routeIDs, "Wi-Fi"); err != nil || n != 2 {
		t.Fatalf("set access target: n=%d err=%v", n, err)
	}
	for _, rule := range a.ruleEdit.RouteRules {
		if rule.TargetID != "nic-2" || rule.TargetName != "Wi-Fi" {
			t.Fatalf("access target not updated: %+v", rule)
		}
	}
	if n, err := a.BatchSetRuleMode(RuleKindDomain, domainIDs, "proxy", "HK"); err != nil || n != 2 {
		t.Fatalf("set domain mode: n=%d err=%v", n, err)
	}
	if n, err := a.BatchSetRuleMode(RuleKindProgram, programIDs, "proxy", "HK"); err != nil || n != 2 {
		t.Fatalf("set program mode: n=%d err=%v", n, err)
	}
	if n, err := a.BatchDeleteRules(RuleKindAccess, []string{routeIDs[0]}); err != nil || n != 1 {
		t.Fatalf("delete access: n=%d err=%v", n, err)
	}
	if len(a.ruleEdit.RouteRules) != 1 || a.ruleEdit.RouteRules[0].ID != routeIDs[1] {
		t.Fatalf("unexpected remaining access rules: %+v", a.ruleEdit.RouteRules)
	}
	if a.RulePendingChanges() == 0 {
		t.Fatal("pending changes should be non-zero")
	}
}

func TestUndoAndDiscardRestoreBase(t *testing.T) {
	a := newRuleEditTestApp(t)
	root := a.ruleEditRoot()
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatalf("load draft: %v", err)
	}
	if _, err := a.AddDomainRuleDraft(DomainRule{Target: "undo.example.com", Mode: "direct", Enabled: true}); err != nil {
		t.Fatalf("add draft: %v", err)
	}
	if a.RulePendingChanges() != 1 {
		t.Fatalf("pending = %d, want 1", a.RulePendingChanges())
	}
	if err := a.UndoRuleEdit(); err != nil {
		t.Fatalf("undo: %v", err)
	}
	if a.RulePendingChanges() != 0 || len(a.ruleEdit.DomainRules) != 0 {
		t.Fatalf("undo did not restore base: pending=%d rules=%+v", a.RulePendingChanges(), a.ruleEdit.DomainRules)
	}
	if _, err := a.AddDomainRuleDraft(DomainRule{Target: "undo.example.com", Mode: "direct", Enabled: true}); err != nil {
		t.Fatalf("re-add draft: %v", err)
	}
	if err := a.DiscardRuleDraft(); err != nil {
		t.Fatalf("discard: %v", err)
	}
	if a.RulePendingChanges() != 0 || a.ruleEdit.Dirty {
		t.Fatalf("discard left a dirty draft: %+v", a.ruleEdit)
	}
	if _, err := os.Stat((RuleDraftStore{Root: root}).Path()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("draft file should be removed after discard, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, ruleDraftDirName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("draft directory should be removed after discard, got %v", err)
	}
}

func TestRefreshKeepsDirtyDraftAndMarksBaseStale(t *testing.T) {
	a := newRuleEditTestApp(t)
	root := a.ruleEditRoot()
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatalf("load draft: %v", err)
	}
	if _, err := a.AddDomainRuleDraft(DomainRule{Target: "draft.example.com", Mode: "direct", Enabled: true}); err != nil {
		t.Fatalf("add draft: %v", err)
	}
	// Simulate another component updating the live configuration.
	live, err := a.ruleStore.Load()
	if err != nil {
		t.Fatalf("load live rules: %v", err)
	}
	live = append(live, RouteRule{ID: "live-1", Match: "1.1.1.0/24", Kind: "ip", TargetName: "Ethernet", Enabled: true})
	if err = a.ruleStore.Save(live); err != nil {
		t.Fatalf("save live rules: %v", err)
	}
	persisted, err := loadPersistedRuleEditSnapshot(root)
	if err != nil {
		t.Fatalf("load persisted: %v", err)
	}
	working, err := a.prepareRuleEditorRefresh(persisted)
	if err != nil {
		t.Fatalf("prepare refresh: %v", err)
	}
	foundDraft := false
	for _, rule := range working.DomainRules {
		if rule.Target == "draft.example.com" {
			foundDraft = true
		}
	}
	if !foundDraft {
		t.Fatal("refresh overwrote the dirty draft")
	}
	if !a.ruleEditSession.BaseStale {
		t.Fatal("refresh should mark the draft base stale when live config changed")
	}
	if a.RulePendingChanges() == 0 {
		t.Fatal("pending count must survive refresh")
	}

	if err := a.DiscardRuleDraft(); err != nil {
		t.Fatalf("discard: %v", err)
	}
	if _, err = a.prepareRuleEditorRefresh(persisted); err != nil {
		t.Fatalf("prepare refresh after discard: %v", err)
	}
	if a.ruleEditSession.BaseStale {
		t.Fatal("clean editor should not be stale")
	}
	foundLive := false
	for _, rule := range a.ruleEdit.RouteRules {
		if rule.ID == "live-1" {
			foundLive = true
		}
	}
	if !foundLive {
		t.Fatal("clean refresh should reload the live configuration")
	}
}

func TestDraftSurvivesAppRestart(t *testing.T) {
	a := newRuleEditTestApp(t)
	root := a.ruleEditRoot()
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatalf("load draft: %v", err)
	}
	if _, err := a.AddProgramRuleDraft(ProgramRule{Process: "persist.exe", Mode: "direct", Enabled: true}); err != nil {
		t.Fatalf("add draft: %v", err)
	}
	reopened := &App{
		engine:             Engine{Store: Store{Root: root}},
		schemeStore:        SchemeStore{Root: root},
		ruleStore:          RouteRuleStore{Root: root},
		routingPolicyStore: RoutingPolicyStore{Root: root},
		appSettingsStore:   AppSettingsStore{Root: root},
		networkRunner:      newSerialRunner(),
	}
	if err := reopened.LoadRuleDraft(); err != nil {
		t.Fatalf("reload draft: %v", err)
	}
	if reopened.RulePendingChanges() != 1 {
		t.Fatalf("reopened pending = %d, want 1", reopened.RulePendingChanges())
	}
	if len(reopened.ruleEdit.ProgramRules) != 1 || reopened.ruleEdit.ProgramRules[0].Process != "persist.exe" {
		t.Fatalf("reopened draft not restored: %+v", reopened.ruleEdit.ProgramRules)
	}
}

func TestRuleConflictDetection(t *testing.T) {
	session := ruleEditSession{
		Base: RuleEditSnapshot{},
		Working: RuleEditSnapshot{
			RouteRules: []RouteRule{
				{ID: "a-domain", Match: "example.com", Kind: "domain", TargetName: "Missing NIC", Enabled: true},
				{ID: "a-ip", Match: "10.0.0.0/24", Kind: "ip", TargetName: "Missing NIC", Enabled: true},
			},
			DomainRules: []DomainRule{
				{ID: "d-cross", Target: "example.com", Kind: "domain", Mode: "direct", Enabled: true},
				{ID: "d-overlap", Target: "10.0.0.0/24", Kind: "ip", Mode: "direct", Enabled: true},
				{ID: "d-error", Target: "bad.example.com", Kind: "domain", Mode: "proxy", ProxyGroup: "", Enabled: true},
			},
			ProgramRules: []ProgramRule{
				{ID: "p-error", Process: "bad.exe", Mode: "proxy", ProxyGroup: "", Enabled: true},
			},
			Subscriptions: []SubscriptionSource{{ID: "s1", Name: "唯一订阅", Enabled: false}},
		},
	}
	preview := buildRuleEditPreview(session, testNetworkSnapshot())
	if preview.CanApply {
		t.Fatal("error conflicts must block apply")
	}
	details := map[string]string{}
	for _, conflict := range preview.Conflicts {
		details[conflict.Detail] = conflict.Severity
	}
	if details["使用代理时必须选择代理组"] != "error" {
		t.Fatalf("missing proxy-group error not reported: %+v", preview.Conflicts)
	}
	if details["与访问规则 10.0.0.0/24 重叠，实际出口可能不一致"] != "warning" {
		t.Fatalf("IP overlap warning not reported: %+v", preview.Conflicts)
	}
	if details["同一域名同时存在访问规则与域名分流规则"] != "warning" {
		t.Fatalf("cross-kind warning not reported: %+v", preview.Conflicts)
	}
	if details["目标网卡不可用：Missing NIC"] != "warning" {
		t.Fatalf("missing adapter warning not reported: %+v", preview.Conflicts)
	}
	if details["所有订阅源均已停用，代理配置将无法生成"] != "warning" {
		t.Fatalf("disabled-subscription warning not reported: %+v", preview.Conflicts)
	}

	duplicate := ruleEditSession{
		Base: RuleEditSnapshot{},
		Working: RuleEditSnapshot{DomainRules: []DomainRule{
			{ID: "dup", Target: "a.example.com", Kind: "domain", Mode: "direct", Enabled: true},
			{ID: "dup", Target: "b.example.com", Kind: "domain", Mode: "direct", Enabled: true},
		}},
	}
	if preview := buildRuleEditPreview(duplicate, network.Snapshot{}); preview.CanApply {
		t.Fatal("duplicate rule IDs must block apply")
	}
}

func TestRuleApplyFailureKeepsDraftAndRetrySucceeds(t *testing.T) {
	a := newRuleEditTestApp(t)
	root := a.ruleEditRoot()
	if err := (AppSettingsStore{Root: root}).Save(AppSettings{ProxyCoreDisabled: false}); err != nil {
		t.Fatalf("save settings: %v", err)
	}
	seedRuleEditConfig(t, root, nil, NetworkPolicy{}, []SubscriptionSource{{Name: "A", URL: "https://example.com/a", Enabled: true}})
	a.snapshot = testNetworkSnapshot()
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatalf("load draft: %v", err)
	}
	if _, err := a.AddDomainRuleDraft(DomainRule{Target: "apply.example.com", Mode: "direct", Enabled: true}); err != nil {
		t.Fatalf("add draft: %v", err)
	}
	if _, err := a.AddAccessRuleDraft(RouteRule{Match: "10.7.0.0/24", TargetID: "nic-1", TargetName: "Ethernet", Enabled: true}); err != nil {
		t.Fatalf("add access draft: %v", err)
	}
	snapshot := a.ruleEditSession.Working.clone()
	base := a.ruleEditSession.Base.clone()
	pending := a.RulePendingChanges()
	a.ruleEditSync = func(forceFetch, forceReload bool) (ConfigurationSyncResult, error) {
		// The sync ran but FlClash did not load the generated profile. This must
		// be treated as a failed apply rather than "已生效".
		return ConfigurationSyncResult{Generated: true, FlClashApplied: false}, nil
	}
	scope := a.BeginApplyStatus("rule", "应用规则变更")
	a.busy = true
	a.ruleEditStatus.Applying = true
	a.runRuleDraftApply(snapshot, base, false, pending, "attempt-1", scope)
	if !a.ruleEditStatus.RetryAvailable || a.ruleEditStatus.LastResult != "failed" {
		t.Fatalf("failure not recorded: %+v", a.ruleEditStatus)
	}
	if a.ruleEditStatus.LastError == "" || a.busy {
		t.Fatalf("failure state incomplete: %+v busy=%v", a.ruleEditStatus, a.busy)
	}
	if _, err := os.Stat((RuleDraftStore{Root: root}).Path()); err != nil {
		t.Fatalf("failed apply must keep the draft: %v", err)
	}
	livePolicy, err := (RoutingPolicyStore{Root: root}).Load()
	if err != nil {
		t.Fatalf("load live policy: %v", err)
	}
	if len(livePolicy.DomainRules) != 0 {
		t.Fatalf("failed sync must restore the pre-apply rules: %+v", livePolicy.DomainRules)
	}

	a.ruleEditSync = func(forceFetch, forceReload bool) (ConfigurationSyncResult, error) {
		return ConfigurationSyncResult{Generated: true, FlClashApplied: true}, nil
	}
	scope = a.BeginApplyStatus("rule", "应用规则变更")
	a.busy = true
	a.ruleEditStatus.Applying = true
	a.runRuleDraftApply(snapshot, base, false, pending, "attempt-2", scope)
	if a.ruleEditStatus.RetryAvailable || a.ruleEditStatus.LastResult != "success" {
		t.Fatalf("retry not successful: %+v", a.ruleEditStatus)
	}
	if a.RulePendingChanges() != 0 || a.ruleEdit.Dirty {
		t.Fatalf("successful apply left pending state: %+v", a.ruleEdit)
	}
	if _, err := os.Stat((RuleDraftStore{Root: root}).Path()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("successful apply must remove the draft: %v", err)
	}
	if a.applyStatus.Kind != "rule" || a.applyStatus.Running || a.applyStatus.LastSuccessAt == "" {
		t.Fatalf("apply status not completed: %+v", a.applyStatus)
	}
}

func TestRuleApplyRejectsStaleDraftBase(t *testing.T) {
	a := newRuleEditTestApp(t)
	root := a.ruleEditRoot()
	seedRuleEditConfig(t, root, nil, NetworkPolicy{}, []SubscriptionSource{{Name: "A", URL: "https://example.com/a", Enabled: true}})
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatalf("load draft: %v", err)
	}
	if _, err := a.AddDomainRuleDraft(DomainRule{Target: "stale.example.com", Mode: "direct", Enabled: true}); err != nil {
		t.Fatalf("add draft: %v", err)
	}
	snapshot := a.ruleEditSession.Working.clone()
	base := a.ruleEditSession.Base.clone()
	pending := a.RulePendingChanges()
	// Another operation changes the live rule file after the draft base.
	if err := (RoutingPolicyStore{Root: root}).Save(NetworkPolicy{DomainRules: []DomainRule{
		{ID: "external", Target: "external.example.com", Kind: "domain", Mode: "direct", Enabled: true},
	}}); err != nil {
		t.Fatalf("write external rule: %v", err)
	}
	a.ruleEditSync = func(forceFetch, forceReload bool) (ConfigurationSyncResult, error) {
		return ConfigurationSyncResult{Generated: true, FlClashApplied: true}, nil
	}
	scope := a.BeginApplyStatus("rule", "应用规则变更")
	a.busy = true
	a.ruleEditStatus.Applying = true
	a.runRuleDraftApply(snapshot, base, false, pending, "stale", scope)
	if a.ruleEditStatus.LastResult != "failed" || !strings.Contains(a.ruleEditStatus.LastError, "刷新后重新预览") {
		t.Fatalf("stale draft was not rejected: %+v", a.ruleEditStatus)
	}
	if a.ruleEditStatus.RetryAvailable {
		t.Fatal("stale draft should not offer retry before a refresh")
	}
	if !a.ruleEditSession.BaseStale {
		t.Fatal("stale draft should be marked BaseStale")
	}
	if _, err := os.Stat((RuleDraftStore{Root: root}).Path()); err != nil {
		t.Fatalf("stale draft should be kept: %v", err)
	}
	policy, err := (RoutingPolicyStore{Root: root}).Load()
	if err != nil {
		t.Fatalf("load live policy: %v", err)
	}
	if len(policy.DomainRules) != 1 || policy.DomainRules[0].ID != "external" {
		t.Fatalf("stale apply overwrote the external change: %+v", policy.DomainRules)
	}
}

func TestRuleApplySavedOnlyWithoutScheme(t *testing.T) {
	a := newRuleEditTestApp(t)
	root := a.ruleEditRoot()
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatalf("load draft: %v", err)
	}
	if _, err := a.AddDomainRuleDraft(DomainRule{Target: "saved.example.com", Mode: "direct", Enabled: true}); err != nil {
		t.Fatalf("add draft: %v", err)
	}
	snapshot := a.ruleEditSession.Working.clone()
	base := a.ruleEditSession.Base.clone()
	pending := a.RulePendingChanges()
	a.ruleEditSync = func(forceFetch, forceReload bool) (ConfigurationSyncResult, error) {
		t.Fatal("sync must not run without a network scheme")
		return ConfigurationSyncResult{}, nil
	}
	scope := a.BeginApplyStatus("rule", "应用规则变更")
	a.busy = true
	a.ruleEditStatus.Applying = true
	a.runRuleDraftApply(snapshot, base, false, pending, "saved", scope)
	if a.ruleEditStatus.LastResult != "saved" || a.ruleEditStatus.LastAppliedAt != "" {
		t.Fatalf("saved-only result is misleading: %+v", a.ruleEditStatus)
	}
	if view := a.RuleEditorSnapshot(); view.Status.LastResult != "saved" || view.Status.LastAppliedAt != "" {
		t.Fatalf("draft bar would not show saved-only text: %+v", view.Status)
	}
	if a.applyStatus.LastSuccessAt != "" || !strings.Contains(a.applyStatus.Message, "尚未应用") {
		t.Fatalf("apply status should not claim effectiveness: %+v", a.applyStatus)
	}
	if !strings.Contains(a.status, "尚未应用网络方案") {
		t.Fatalf("status = %q", a.status)
	}
	if _, err := os.Stat((RuleDraftStore{Root: root}).Path()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("saved rules should clear the draft: %v", err)
	}
	policy, err := (RoutingPolicyStore{Root: root}).Load()
	if err != nil || len(policy.DomainRules) != 1 {
		t.Fatalf("rules were not saved: %+v err=%v", policy.DomainRules, err)
	}
}

func TestRuleApplySurfacesDraftCleanupFailure(t *testing.T) {
	a := newRuleEditTestApp(t)
	root := a.ruleEditRoot()
	seedRuleEditConfig(t, root, nil, NetworkPolicy{}, []SubscriptionSource{{Name: "A", URL: "https://example.com/a", Enabled: true}})
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatalf("load draft: %v", err)
	}
	if _, err := a.AddDomainRuleDraft(DomainRule{Target: "cleanup.example.com", Mode: "direct", Enabled: true}); err != nil {
		t.Fatalf("add draft: %v", err)
	}
	snapshot := a.ruleEditSession.Working.clone()
	base := a.ruleEditSession.Base.clone()
	pending := a.RulePendingChanges()
	a.ruleEditSync = func(forceFetch, forceReload bool) (ConfigurationSyncResult, error) {
		return ConfigurationSyncResult{Generated: true, FlClashApplied: true}, nil
	}
	// Turn the draft path into a non-empty directory so both Remove and the
	// fallback rewrite fail. This simulates a locked/undeletable draft file.
	draftPath := (RuleDraftStore{Root: root}).Path()
	if err := os.Remove(draftPath); err != nil {
		t.Fatalf("remove draft file: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(draftPath, "blocker"), 0o700); err != nil {
		t.Fatalf("create blocking directory: %v", err)
	}
	scope := a.BeginApplyStatus("rule", "应用规则变更")
	a.busy = true
	a.ruleEditStatus.Applying = true
	a.runRuleDraftApply(snapshot, base, false, pending, "cleanup", scope)
	if a.ruleEditStatus.LastResult != "failed" || !strings.Contains(a.ruleEditStatus.LastError, "草稿清理失败") {
		t.Fatalf("draft cleanup failure was silent: %+v", a.ruleEditStatus)
	}
}

func TestRuleApplyReleasesHistoryRestorePause(t *testing.T) {
	a := newRuleEditTestApp(t)
	root := a.ruleEditRoot()
	seedRuleEditConfig(t, root, nil, NetworkPolicy{}, []SubscriptionSource{{Name: "A", URL: "https://example.com/a", Enabled: true}})
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatalf("load draft: %v", err)
	}
	if _, err := a.AddDomainRuleDraft(DomainRule{Target: "pause.example.com", Mode: "direct", Enabled: true}); err != nil {
		t.Fatalf("add draft: %v", err)
	}
	snapshot := a.ruleEditSession.Working.clone()
	base := a.ruleEditSession.Base.clone()
	pending := a.RulePendingChanges()
	a.ruleEditSync = func(forceFetch, forceReload bool) (ConfigurationSyncResult, error) {
		return ConfigurationSyncResult{Generated: true, FlClashApplied: true}, nil
	}
	a.pauseNetworkApply("历史配置恢复后等待确认应用")
	if !a.networkApplyPaused() {
		t.Fatal("test setup did not pause inspection applies")
	}
	scope := a.BeginApplyStatus("rule", "应用规则变更")
	a.busy = true
	a.ruleEditStatus.Applying = true
	a.runRuleDraftApply(snapshot, base, false, pending, "pause", scope)
	if a.networkApplyPaused() {
		t.Fatal("successful rule apply must release the history-restore pause")
	}
}

func TestSubscriptionDraftIDsAndBatch(t *testing.T) {
	a := newRuleEditTestApp(t)
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatalf("load draft: %v", err)
	}
	id, err := a.AddSubscriptionDraft(SubscriptionSource{Name: "主订阅", URL: "https://example.com/a", Enabled: true})
	if err != nil || id == "" {
		t.Fatalf("add subscription: id=%q err=%v", id, err)
	}
	if len(id) != 12 {
		t.Fatalf("subscription ID = %q, want 12 hex chars", id)
	}
	renamed, err := a.AddSubscriptionDraft(SubscriptionSource{Name: "备用", URL: "https://example.com/b", Enabled: true})
	if err != nil || renamed == "" {
		t.Fatalf("add second subscription: id=%q err=%v", renamed, err)
	}
	newID, err := a.UpdateSubscriptionDraft(id, SubscriptionSource{Name: "主订阅改名", URL: "https://example.com/a", Enabled: true})
	if err != nil {
		t.Fatalf("rename subscription: %v", err)
	}
	if newID != id {
		t.Fatalf("rename changed ID: %q -> %q", id, newID)
	}
	changedID, err := a.UpdateSubscriptionDraft(id, SubscriptionSource{Name: "主订阅改名", URL: "https://example.com/c", Enabled: true})
	if err != nil {
		t.Fatalf("change subscription URL: %v", err)
	}
	if changedID == id {
		t.Fatal("changing the subscription URL should change its identity/ID")
	}
	if n, err := a.BatchSetSubscriptionEnabled([]string{changedID, renamed}, false); err != nil || n != 2 {
		t.Fatalf("disable subscriptions: n=%d err=%v", n, err)
	}
	for _, source := range a.ruleEdit.Subscriptions {
		if source.Enabled {
			t.Fatalf("subscription still enabled: %+v", source)
		}
	}
	if err := a.MoveSubscriptionDraft(changedID, 1); err != nil {
		t.Fatalf("move subscription: %v", err)
	}
	if n, err := a.BatchDeleteRules(RuleKindSubscription, []string{renamed}); err != nil || n != 1 {
		t.Fatalf("delete subscription: n=%d err=%v", n, err)
	}
	if len(a.ruleEdit.Subscriptions) != 1 {
		t.Fatalf("unexpected subscriptions after delete: %+v", a.ruleEdit.Subscriptions)
	}
}

func TestCommitRuleEditSnapshotCanDeleteAllSubscriptions(t *testing.T) {
	a := newRuleEditTestApp(t)
	root := a.ruleEditRoot()
	seedRuleEditConfig(t, root, nil, NetworkPolicy{}, []SubscriptionSource{{Name: "A", URL: "https://example.com/a", Enabled: true}})
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatalf("load draft: %v", err)
	}
	if _, err := a.BatchDeleteRules(RuleKindSubscription, []string{a.ruleEdit.Subscriptions[0].ID}); err != nil {
		t.Fatalf("delete subscription: %v", err)
	}
	if err := commitRuleEditSnapshot(root, a.ruleEditSession.Working.clone()); err != nil {
		t.Fatalf("commit: %v", err)
	}
	scheme, err := (SchemeStore{Root: root}).Load()
	if err != nil {
		t.Fatalf("load scheme: %v", err)
	}
	if scheme == nil || len(scheme.Subscriptions) != 0 || scheme.SubscriptionURL != "" || scheme.ProfileSource != "" {
		t.Fatalf("deleted subscriptions were resurrected: %+v", scheme)
	}
}

func TestRuleFormErrorIsSetForEditorValidationFailures(t *testing.T) {
	a := newRuleEditTestApp(t)
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatalf("load draft: %v", err)
	}
	a.saveVerifiedProgramRule(NetworkPolicy{}, ProgramRule{Mode: "direct"})
	if a.ruleFormError == "" {
		t.Fatal("program validation failure did not set ruleFormError")
	}
	a.domainTarget = "not a valid domain"
	a.addDomainRule()
	if a.ruleFormError == "" {
		t.Fatal("domain validation failure did not set ruleFormError")
	}
	a.subscriptionFormURL = ""
	a.subscriptionFormSource = ""
	a.addSubscriptionSource()
	if a.ruleFormError == "" {
		t.Fatal("subscription validation failure did not set ruleFormError")
	}
	a.ruleFormError = ""
	a.subscriptionFormURL = "https://example.com/ok"
	a.addSubscriptionSource()
	if a.ruleFormError != "" {
		t.Fatalf("successful edit left ruleFormError: %q", a.ruleFormError)
	}
}

func TestBatchOperationsRejectInvalidIDsAndModes(t *testing.T) {
	a := newRuleEditTestApp(t)
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatalf("load draft: %v", err)
	}
	if _, err := a.BatchSetRulesEnabled(RuleKindDomain, nil, true); err == nil {
		t.Fatal("empty selection should fail")
	}
	if _, err := a.BatchDeleteRules(RuleKindDomain, []string{"missing"}); err == nil {
		t.Fatal("unknown ID should fail")
	}
	if _, err := a.BatchSetRuleMode(RuleKindAccess, []string{"missing"}, "proxy", "HK"); err == nil {
		t.Fatal("access rules must not accept a proxy mode")
	}
	if _, err := a.BatchSetAccessTarget([]string{"missing"}, "No Such NIC"); err == nil || !strings.Contains(err.Error(), "网卡") {
		t.Fatalf("missing adapter should fail, got %v", err)
	}
}

func TestBatchSetAccessTargetRejectsSameFallbackAdapter(t *testing.T) {
	a := newRuleEditTestApp(t)
	a.snapshot = testNetworkSnapshot()
	root := a.ruleEditRoot()
	routes := []RouteRule{
		{
			ID: "r-backup", Match: "10.8.0.0/24", Kind: "ip",
			TargetID: "nic-1", TargetName: "Ethernet", Enabled: true,
			OfflinePolicy: OfflineBackup, FallbackID: "nic-2", FallbackName: "Wi-Fi",
		},
	}
	seedRuleEditConfig(t, root, routes, NetworkPolicy{}, nil)
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatalf("load draft: %v", err)
	}
	if _, err := a.BatchSetAccessTarget([]string{"r-backup"}, "Wi-Fi"); err == nil || !strings.Contains(err.Error(), "备用网卡") {
		t.Fatalf("BatchSetAccessTarget should reject target == fallback, got %v", err)
	}
	if a.RuleEditorSnapshot().Draft.RouteRules[0].TargetID != "nic-1" {
		t.Fatalf("rejected batch target mutated rule: %+v", a.RuleEditorSnapshot().Draft.RouteRules[0])
	}

	conflictSession := ruleEditSession{
		Base: RuleEditSnapshot{},
		Working: RuleEditSnapshot{
			RouteRules: []RouteRule{{
				ID: "r-same", Match: "10.9.0.0/24", Kind: "ip",
				TargetID: "nic-1", TargetName: "Ethernet", Enabled: true,
				OfflinePolicy: OfflineBackup, FallbackID: "nic-1", FallbackName: "Ethernet",
			}},
		},
	}
	preview := buildRuleEditPreview(conflictSession, testNetworkSnapshot())
	if preview.CanApply {
		t.Fatal("target == fallback conflict must block apply")
	}
	found := false
	for _, c := range preview.Conflicts {
		if c.Severity == "error" && strings.Contains(c.Detail, "备用网卡") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected error conflict for target == fallback, got %+v", preview.Conflicts)
	}
}

func TestUndoAndDiscardRollbackOnPersistenceError(t *testing.T) {
	a := newRuleEditTestApp(t)
	root := a.ruleEditRoot()
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatalf("load draft: %v", err)
	}
	if _, err := a.AddDomainRuleDraft(DomainRule{Target: "rollback.example.com", Mode: "direct", Enabled: true}); err != nil {
		t.Fatalf("add draft: %v", err)
	}
	// Replace the draft file with a non-empty directory so both Save and Delete fail.
	draftPath := (RuleDraftStore{Root: root}).Path()
	if err := os.Remove(draftPath); err != nil {
		t.Fatalf("remove draft file: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(draftPath, "blocker"), 0o700); err != nil {
		t.Fatalf("create blocking directory: %v", err)
	}

	if err := a.UndoRuleEdit(); err == nil {
		t.Fatal("UndoRuleEdit should fail when draft save fails")
	}
	view := a.RuleEditorSnapshot()
	if !view.UndoAvailable || view.Draft.PendingCount != 1 || len(view.Draft.DomainRules) != 1 {
		t.Fatalf("UndoRuleEdit did not roll back in-memory state: %+v", view)
	}

	if err := a.DiscardRuleDraft(); err == nil {
		t.Fatal("DiscardRuleDraft should fail when draft delete fails")
	}
	view = a.RuleEditorSnapshot()
	if !view.UndoAvailable || view.Draft.PendingCount != 1 || len(view.Draft.DomainRules) != 1 {
		t.Fatalf("DiscardRuleDraft did not roll back in-memory state: %+v", view)
	}
}
