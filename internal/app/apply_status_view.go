package app

import "github.com/egoist/mygo/ui"

const secondarySectionGap = 8

// secondaryCard keeps secondary views aligned without changing shared chrome.
func secondaryCard(c *ui.Context, icon *ui.SVG, title, hint string, actions, body func()) ui.Element {
	return cardPanel(c, 12, secondarySectionGap).Children(func() {
		ui.Row(c).FillWidth().Gap(secondarySectionGap).AlignItems(ui.Center).Children(func() {
			ui.Icon(c, icon).Size(17, 17).TextColor(teal)
			ui.Text(c, title).FontSize(16).Bold().Grow(1).SingleLine().Tooltip(hint)
			if actions != nil {
				actions()
			}
			if hint != "" {
				ui.Icon(c, iconInfo).Size(16, 16).TextColor(muted).Tooltip(hint)
			}
		})
		body()
	})
}

func secondaryPoint(c *ui.Context, icon *ui.SVG, text string, color ui.Color) {
	ui.Row(c).FillWidth().Gap(secondarySectionGap).AlignItems(ui.Start).Children(func() {
		ui.Icon(c, icon).Size(15, 15).Shrink(0).TextColor(color)
		ui.Text(c, text).FontSize(12).TextColor(color).Grow(1)
	})
}

func (a *App) applyStatusBar(c *ui.Context) {
	state := a.ApplyStatusSnapshot()
	if fixedListPage(a.page) && !state.Running && state.Error == "" {
		return
	}
	if state.Label == "" && a.RulePendingChanges() == 0 {
		return
	}
	if a.applyPreview.statusError != state.Error {
		a.applyPreview.statusError = state.Error
		a.applyPreview.statusErrorOpen = false
	}
	_, padding := pageLayout(c)
	ui.Column(c).FillWidth().Shrink(0).Padding(6, padding, 0).Children(func() {
		text, color, icon := state.Message, muted, iconInfo
		switch {
		case state.Running:
			text, color, icon = state.Label+" · "+state.Stage, warning, iconRefresh
		case state.Error != "":
			text, color, icon = state.Label+"失败", danger, iconWarning
		case a.RulePendingChanges() > 0:
			text, color, icon = "规则草稿已保存，尚未应用", warning, iconEdit
		case state.LastSuccessAt != "":
			text, color, icon = state.Label+" · 已完成 "+state.LastSuccessAt, teal, iconCheck
		}
		secondaryCard(c, icon, "应用状态", "查看应用进度与结果", func() {
			if state.RetryAvailable && state.Kind == "rule" {
				iconButton(c, iconRefresh, "重试应用").Disabled(a.busy || state.Running).OnClick(a.RetryApplyRuleDraft)
			}
		}, func() {
			secondaryPoint(c, icon, text, color)
			if state.Error != "" {
				ui.Collapsible(c, "错误原文", &a.applyPreview.statusErrorOpen, func() {
					ui.Text(c, state.Error).FillWidth().FontSize(12).TextColor(danger).Selectable()
				})
			}
		})
	})
}
