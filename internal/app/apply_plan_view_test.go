package app

import (
	"github.com/egoist/mygo/ui"
	"strings"
	"testing"
)

func TestPreviewErrorDisclosurePreservesOriginal(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	original := strings.Repeat("解析 example.invalid 失败；", 30) + "\n原始错误末尾"
	a.applyPreview = applyPreviewState{ready: true, err: original}
	tester := ui.NewTester(a.renderApplyPlan, 640, 900)
	if strings.Contains(strings.Join(tester.Texts(), "\n"), original) {
		t.Fatal("error should initially be collapsed")
	}
	if err := tester.Click("错误原文"); err != nil {
		t.Fatal(err)
	}
	if !a.applyPreview.errorOpen {
		t.Fatal("disclosure did not open")
	}
	if !strings.Contains(strings.Join(tester.Texts(), "\n"), original) {
		t.Fatal("expanded error lost original text")
	}
}
