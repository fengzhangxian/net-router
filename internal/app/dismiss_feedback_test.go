package app

import (
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"
)

func TestRuleFeedbackDismissAcrossPages(t *testing.T) {
	views := []struct {
		name string
		fn   func(*App) func(*ui.Context)
	}{
		{"programs", func(a *App) func(*ui.Context) { return a.programsPage }},
		{"domains", func(a *App) func(*ui.Context) { return a.domainRulesPage }},
		{"rules", func(a *App) func(*ui.Context) { return a.adapterRulesPage }},
		{"dual", func(a *App) func(*ui.Context) { return a.dualNetwork }},
	}
	for _, item := range views {
		t.Run(item.name, func(t *testing.T) {
			a := newRuleEditTestApp(t)
			a.snapshot = fixture()
			if err := a.LoadRuleDraft(); err != nil {
				t.Fatal(err)
			}
			if _, err := a.AddDomainRuleDraft(DomainRule{Target: "dismiss.example.com", Mode: "direct", Enabled: true}); err != nil {
				t.Fatal(err)
			}
			pending := a.RulePendingChanges()
			a.domainTarget = "unfinished.example.com"
			a.ruleFormError = "duplicate target"
			a.status = a.ruleFormError
			a.ruleFormNotice = "legacy rule notice"
			tester := ui.NewTester(item.fn(a), 1220, 860)
			if err := tester.Click("关闭错误提示"); err != nil {
				t.Fatal(err)
			}
			if a.ruleFormError != "" || a.status != "" {
				t.Fatal("error remains visible")
			}
			if err := tester.Click("关闭提示"); err != nil {
				t.Fatal(err)
			}
			if a.ruleFormNotice != "" || a.RulePendingChanges() != pending || a.domainTarget != "unfinished.example.com" {
				t.Fatal("dismiss changed draft or input")
			}
			if err := tester.Click("预览变更"); err != nil {
				t.Fatal(err)
			}
			if err := tester.Click("收起预览"); err != nil {
				t.Fatal(err)
			}
			if a.rulePreviewOpen || a.RulePendingChanges() != pending {
				t.Fatal("preview dismiss changed draft")
			}
		})
	}
}

func TestApplyPlanErrorCanBeDismissed(t *testing.T) {
	a := newRuleEditTestApp(t)
	a.applyPreview = applyPreviewState{ready: true, err: "preview failed"}
	tester := ui.NewTester(a.renderApplyPlan, 1220, 860)
	if err := tester.Click("收起预览"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(tester.Texts(), "\n"), "preview failed") {
		t.Fatal("dismissed error is still visible")
	}
	if !a.applyPreview.dismissed {
		t.Fatal("preview not dismissed")
	}
}

func TestDismissApplyErrorPreservesDraft(t *testing.T) {
	a := newRuleEditTestApp(t)
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.AddDomainRuleDraft(DomainRule{Target: "retry.example.com", Mode: "direct", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	a.ruleEditMu.Lock()
	a.ruleEditStatus.LastError = "apply failed"
	a.publishRuleEditorLocked()
	a.ruleEditMu.Unlock()
	pending := a.RulePendingChanges()
	tester := ui.NewTester(a.ruleDraftBar, 1220, 860)
	if err := tester.Click("关闭应用错误"); err != nil {
		t.Fatal(err)
	}
	if a.RuleEditorSnapshot().Status.LastError != "" || a.RulePendingChanges() != pending {
		t.Fatal("dismiss must preserve pending changes for retry")
	}
}
