package app

import (
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"
)

func assertRuleBoxesInside(t *testing.T, tester *ui.Tester, width int, labels []string) []ui.Rect {
	t.Helper()
	boxes := make([]ui.Rect, 0, len(labels))
	for _, label := range labels {
		box, ok := tester.Find(label)
		if !ok {
			t.Fatalf("missing %q", label)
		}
		if box.X < 0 || box.X+box.W > float32(width) {
			t.Fatalf("%q outside window: %+v", label, box)
		}
		for i, other := range boxes {
			if box.X < other.X+other.W-1 && box.X+box.W > other.X+1 &&
				box.Y < other.Y+other.H-1 && box.Y+box.H > other.Y+1 {
				t.Fatalf("%q overlaps %q", label, labels[i])
			}
		}
		boxes = append(boxes, box)
	}
	return boxes
}

func ruleBatchLabels(kind int) []string {
	labels := []string{"全选筛选结果", "清空选择", "启用", "停用", "编辑"}
	switch kind {
	case 2:
		return append(labels, "使用上方网卡")
	default:
		return append(labels, "应用线路到所选草稿")
	}
}

// 表单标题、说明和折叠按钮合并为一行；宽窗口筛选与批量操作并排，
// 控件必须留在窗口内，把剩余高度留给可滚动的规则表格。
func TestRulePagesKeepEditorCompactAndControlsReachable(t *testing.T) {
	views := []func(*App) func(*ui.Context){
		func(a *App) func(*ui.Context) { return a.programsPage },
		func(a *App) func(*ui.Context) { return a.domainRulesPage },
		func(a *App) func(*ui.Context) { return a.adapterRulesPage },
	}
	for _, tc := range []struct {
		width, height int
	}{
		{800, 560},
		{1180, 860},
		{1310, 860},
		{1320, 860},
		{1330, 860},
		{1600, 900},
	} {
		for page, viewFn := range views {
			a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
			a.snapshot = fixture()
			a.adapterBoard.List = true // This test covers the legacy list editor layout.
			tester := ui.NewTester(viewFn(a), tc.width, tc.height)
			batch := ruleBatchLabels(page)
			if tc.height >= 700 {
				// 高窗口默认展开表单，表单与列表同时可见。
				var boxes []ui.Rect
				if tc.width >= 1320 {
					boxes = assertRuleBoxesInside(t, tester, tc.width, append([]string{"收起编辑表单"}, batch...))
				} else {
					assertRuleBoxesInside(t, tester, tc.width, []string{"收起编辑表单"})
					boxes = assertRuleBoxesInside(t, tester, tc.width, batch)
				}
				// 宽窗口筛选与批量操作并排，批量按钮保持单行。
				if tc.width >= 1180 {
					for _, box := range boxes[1:] {
						if box.Y != boxes[1].Y {
							t.Fatalf("%dx%d page %d batch buttons wrapped", tc.width, tc.height, page)
						}
					}
				}
			} else {
				// Icon controls must be fully visible, including the draft toolbar.
				for _, label := range append(batch, "撤销", "放弃草稿", "预览变更") {
					box, ok := tester.Find(label)
					if !ok || box.Y < 0 || box.Y+box.H > float32(tc.height) {
						t.Fatalf("%dx%d page %d control %q is unreachable: %+v", tc.width, tc.height, page, label, box)
					}
				}
				// 小窗口首次展开表单后列表让位；收起表单恢复批量操作。
				if err := tester.Click("添加或编辑规则"); err != nil {
					t.Fatal(err)
				}
				assertRuleBoxesInside(t, tester, tc.width, []string{"收起编辑表单"})
				if err := tester.Click("收起编辑表单"); err != nil {
					t.Fatal(err)
				}
				assertRuleBoxesInside(t, tester, tc.width, batch)
			}
			if tc.width == 1330 && !strings.Contains(strings.Join(tester.Texts(), "\n"), "选择") {
				t.Fatalf("page %d lost the rule table", page)
			}
		}
	}
}
