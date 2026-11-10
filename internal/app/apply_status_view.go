package app

import (
	"github.com/egoist/mygo/ui"
)

func (a *App) applyStatusBar(c *ui.Context) {
	state := a.ApplyStatusSnapshot()
	// 列表页已有“待应用”操作栏，避免重复提示占用表格高度；
	// 仅在应用进行中或失败需要重试时显示全局状态。
	if fixedListPage(a.page) && !state.Running && state.Error == "" {
		return
	}
	if state.Label == "" && a.RulePendingChanges() == 0 {
		return
	}
	_, padding := pageLayout(c)
	ui.Column(c).FillWidth().Shrink(0).Padding(6, padding, 0).Children(func() {
		ui.Row(c).FillWidth().Gap(8).Padding(8, 12).Radius(8).Background(panel).AlignItems(ui.Center).Children(func() {
			text, color := state.Message, muted
			switch {
			case state.Running:
				text = state.Label + " · " + state.Stage
				color = warning
			case state.Error != "":
				text = state.Label + "失败：" + state.Error
				color = danger
			case a.RulePendingChanges() > 0:
				text = "规则草稿已保存，尚未应用"
				color = warning
			case state.LastSuccessAt != "":
				text = state.Label + " · 已完成 " + state.LastSuccessAt
				color = teal
			}
			ui.Text(c, text).FontSize(11).TextColor(color).Grow(1).SingleLine().Tooltip(text).Selectable()
			if state.RetryAvailable && state.Kind == "rule" {
				ui.Button(c, "重试应用").Disabled(a.busy || state.Running).OnClick(a.RetryApplyRuleDraft)
			}
		})
	})
}
