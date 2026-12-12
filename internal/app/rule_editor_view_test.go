package app

import (
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"
)

func TestDomainEditorStagesBatchAndUndoWithoutNetworkWrites(t *testing.T) {
	net := &fakeNetwork{State: fixture()}
	a := newApp(Engine{Net: net, Store: Store{Root: t.TempDir()}})
	a.snapshot = fixture()
	a.domainMode = "direct"
	a.domainTarget = "https://example.com/path?q=1"
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatal(err)
	}
	tester := ui.NewTester(a.domainRulesPage, 1220, 860)
	if err := tester.Click("添加到草稿"); err != nil {
		t.Fatal(err)
	}
	if len(a.domainRules) != 1 || a.domainRules[0].Target != "example.com" {
		t.Fatalf("URL was not normalized into a draft: %+v / %s", a.domainRules, a.status)
	}
	if err := tester.Click("全选筛选结果"); err != nil {
		t.Fatal(err)
	}
	if err := tester.Click("停用"); err != nil {
		t.Fatal(err)
	}
	if a.domainRules[0].Enabled {
		t.Fatal("batch disable failed")
	}
	if err := tester.Click("撤销"); err != nil {
		t.Fatal(err)
	}
	if !a.domainRules[0].Enabled {
		t.Fatal("undo did not restore enabled state")
	}
	if err := tester.Click("预览变更"); err != nil {
		t.Fatal(err)
	}
	text := strings.Join(tester.Texts(), "\n")
	if !strings.Contains(text, "example.com") || !strings.Contains(text, "确认并统一应用") {
		t.Fatal("preview not visible")
	}
	if net.Sets != 0 || a.busy {
		t.Fatal("draft edits triggered network work")
	}
}

func TestRulePreviewClosesAfterSuccessfulApply(t *testing.T) {
	a := newRuleEditTestApp(t)
	root := a.ruleEditRoot()
	seedRuleEditConfig(t, root, nil, NetworkPolicy{}, []SubscriptionSource{{Name: "A", URL: "https://example.com/a", Enabled: true}})
	a.snapshot = testNetworkSnapshot()
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatalf("load draft: %v", err)
	}
	if _, err := a.AddDomainRuleDraft(DomainRule{Target: "preview.example.com", Mode: "direct", Enabled: true}); err != nil {
		t.Fatalf("add draft: %v", err)
	}
	a.rulePreviewOpen = true
	a.ruleEditSync = func(forceFetch, forceReload bool) (ConfigurationSyncResult, error) {
		return ConfigurationSyncResult{Generated: true, FlClashApplied: true}, nil
	}
	snapshot := a.ruleEditSession.Working.clone()
	base := a.ruleEditSession.Base.clone()
	pending := a.RulePendingChanges()
	scope := a.BeginApplyStatus("rule", "应用规则变更")
	a.busy = true
	a.ruleEditStatus.Applying = true
	a.runRuleDraftApply(snapshot, base, false, pending, "attempt-preview", scope)
	if a.rulePreviewOpen {
		t.Fatal("preview stayed open after a successful apply")
	}
	if a.RulePendingChanges() != 0 {
		t.Fatalf("draft not cleared after apply: %d pending", a.RulePendingChanges())
	}
}

func TestRulePreviewAutoClosesWhenDraftIsEmpty(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.snapshot = fixture()
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatalf("load draft: %v", err)
	}
	a.rulePreviewOpen = true
	tester := ui.NewTester(a.domainRulesPage, 1220, 860)
	text := strings.Join(tester.Texts(), "\n")
	if a.rulePreviewOpen {
		t.Fatal("preview stayed open without pending changes")
	}
	if strings.Contains(text, "确认并统一应用") {
		t.Fatal("empty preview panel still rendered")
	}
}

func TestRuleEditorKeepsSelectionAcrossFilters(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.snapshot = fixture()
	first, err := a.AddDomainRuleDraft(DomainRule{Target: "one.example", Mode: "direct", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.AddDomainRuleDraft(DomainRule{Target: "two.example", Mode: "direct", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	a.ruleSelection = map[RuleKind]map[string]bool{RuleKindDomain: {first: true}}
	a.domainFilter = "two.example"
	if ids := a.selectedRuleIDs(RuleKindDomain); len(ids) != 1 || ids[0] != first {
		t.Fatal("filter changed stable selection")
	}
	if _, err = a.BatchSetRulesEnabled(RuleKindDomain, a.selectedRuleIDs(RuleKindDomain), false); err != nil {
		t.Fatal(err)
	}
	for _, r := range a.domainRules {
		if r.Target == "one.example" && r.Enabled {
			t.Fatal("wrong selected rule updated")
		}
		if r.Target == "two.example" && !r.Enabled {
			t.Fatal("visible unselected rule updated")
		}
	}
}

func TestSmallWindowRulePagesExposeLabelsAndDraftControls(t *testing.T) {
	views := []func(*App) func(*ui.Context){
		func(a *App) func(*ui.Context) { return a.programsPage },
		func(a *App) func(*ui.Context) { return a.domainRulesPage },
		func(a *App) func(*ui.Context) { return a.adapterRulesPage },
	}
	for idx, viewFn := range views {
		a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
		a.snapshot = fixture()
		a.adapterBoard.List = true // This test checks the fixed list editor; the board has its own coverage.
		tester := ui.NewTester(viewFn(a), 800, 560)
		for _, label := range []string{"添加或编辑规则", "预览变更"} {
			if _, ok := tester.Find(label); !ok {
				t.Fatalf("small window view %d lacks %s", idx, label)
			}
		}
		if err := tester.Click("添加或编辑规则"); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(tester.Texts(), "\n"), "添加到草稿") {
			t.Fatalf("small window view %d did not expand the editor", idx)
		}
	}
}

func TestSaveRuleFormReportsDeletedRule(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.snapshot = fixture()
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatal(err)
	}
	id, err := a.AddDomainRuleDraft(DomainRule{Target: "gone.example.com", Mode: "direct", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	a.editRuleForm(RuleKindDomain, id)
	if a.ruleEditingID != id {
		t.Fatalf("editRuleForm did not select %q, got %q", id, a.ruleEditingID)
	}
	if _, err := a.BatchDeleteRules(RuleKindDomain, []string{id}); err != nil {
		t.Fatal(err)
	}
	a.status = ""
	a.saveRuleForm(RuleKindDomain)
	if a.ruleFormError != "所选规则已不存在，请重新选择" {
		t.Fatalf("expected missing-rule error, got %q", a.ruleFormError)
	}
	if a.ruleEditingID != "" {
		t.Fatalf("ruleEditingID should be cleared, got %q", a.ruleEditingID)
	}
	if strings.Contains(a.status, "已保存") {
		t.Fatalf("deleted rule save must not report success, got status %q", a.status)
	}
}
