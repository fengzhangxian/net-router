package app

import "github.com/egoist/mygo/ui"

const secondarySectionGap = 8

// secondaryCard keeps secondary views aligned with unified card styling.
func secondaryCard(c *ui.Context, icon *ui.SVG, title, hint string, actions, body func()) ui.Element {
	return cardPanel(c, 16, 10).Children(func() {
		ui.Row(c).FillWidth().Gap(secondarySectionGap).AlignItems(ui.Center).Children(func() {
			ui.Icon(c, icon).Size(17, 17).TextColor(teal)
			titleEl := ui.Text(c, title).FontSize(fontHeading).Bold().Grow(1).SingleLine()
			if hint != "" {
				titleEl.Tooltip(hint)
			}
			if actions != nil {
				actions()
			}
		})
		body()
	})
}

func secondaryPoint(c *ui.Context, icon *ui.SVG, text string, color ui.Color) {
	ui.Row(c).FillWidth().Gap(secondarySectionGap).AlignItems(ui.Start).Children(func() {
		ui.Icon(c, icon).Size(15, 15).Shrink(0).TextColor(color)
		ui.Text(c, text).FontSize(fontSmall).TextColor(color).Grow(1)
	})
}

func (a *App) applyStatusBar(c *ui.Context) {
	state := a.ApplyStatusSnapshot()
	// Never insert a transient top strip while an operation is running: fast
	// mode switches complete in tens of milliseconds, so mounting/unmounting a
	// top bar shifts the whole page down and snaps it back up (visible flash).
	// Live progress stays in the fixed-height bottom statusBar; this strip only
	// surfaces actionable errors that need details or retry.
	if state.Running || state.Error == "" {
		return
	}
	if a.applyPreview.statusError != state.Error {
		a.applyPreview.statusError = state.Error
		a.applyPreview.statusErrorOpen = false
	}
	_, padding := pageLayout(c)
	ui.Column(c).FillWidth().Shrink(0).Padding(8, padding, 0).Gap(6).Children(func() {
		text, color, icon := state.Label+"失败", danger, iconWarning
		ui.Column(c).FillWidth().Padding(8, 12).Gap(6).Radius(10).
			Background(color.Alpha(0.08)).Border(1, color.Alpha(0.30)).Children(func() {
			ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Icon(c, icon).Size(15, 15).TextColor(color).Shrink(0)
				ui.Text(c, text).FontSize(fontSmall).TextColor(color).Grow(1).MinWidth(0).SingleLine()
				if state.RetryAvailable && state.Kind == "rule" {
					iconButton(c, iconRefresh, "重试应用").Disabled(a.busy || state.Running).OnClick(a.RetryApplyRuleDraft)
				}
				iconButton(c, iconClose, "关闭错误提示").OnClick(func() {
					a.applyStatus.Error = ""
					a.applyPreview.statusError = ""
					a.applyPreview.statusErrorOpen = false
				})
			})
			ui.Collapsible(c, "错误原文", &a.applyPreview.statusErrorOpen, func() {
				ui.Text(c, state.Error).FillWidth().FontSize(fontSmall).TextColor(danger).Selectable()
			})
		})
	})
}
