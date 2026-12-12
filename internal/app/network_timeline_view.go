package app

import "github.com/egoist/mygo/ui"

// networkTimelineCard is the page integration contract: call it from the page
// body, e.g. `a.networkTimelineCard(c)`. It renders the current recovery phase
// and the newest events without touching view.go.
func (a *App) networkTimelineCard(c *ui.Context) ui.Element {
	phase, reason := a.networkRecovery.status()
	events := a.networkRecovery.snapshot()
	return secondaryCard(c, iconPulse, "网络恢复时间线", "", nil, func() {
		ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
			statusLed(c, timelinePhaseColor(phase), 7)
			ui.Text(c, phase).FontSize(fontSmall).Bold().TextColor(timelinePhaseColor(phase))
			if reason != "" {
				ui.Text(c, reason).FontSize(fontCaption).TextColor(muted).Grow(1).SingleLine()
			}
		})
		if len(events) == 0 {
			ui.Text(c, "暂无记录").FontSize(fontSmall).TextColor(muted)
			return
		}
		ui.Scroll(c).Height(float32(min(len(events), 7) * 32)).FillWidth().Children(func() {
			ui.Column(c).FillWidth().Gap(4).Children(func() {
				for index := len(events) - 1; index >= 0; index-- {
					event := events[index]
					ui.Row(c).FillWidth().Shrink(0).Gap(10).AlignItems(ui.Center).Padding(4, 0).Children(func() {
						ui.Text(c, event.At.Format("15:04:05")).FontSize(fontCaption).TextColor(muted).Width(54)
						ui.Text(c, event.Phase).FontSize(fontCaption).Bold().TextColor(timelinePhaseColor(event.Phase)).Width(42)
						ui.Text(c, event.Reason).FontSize(fontSmall).TextColor(ink).Grow(1).SingleLine().Tooltip(event.Reason).Selectable()
					})
					if index > 0 {
						ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.6))
					}
				}
			})
		})
	})
}

func timelinePhaseColor(phase string) ui.Color {
	switch phase {
	case networkPhaseRecovering:
		return blue
	case networkPhaseDone:
		return teal
	case networkPhaseWaiting:
		return warning
	default:
		return muted
	}
}

// networkTimelinePanel renders the full-height recovery timeline workbench
// panel that fills all remaining viewport height inside「诊断与日志 → 恢复时间线」.
func (a *App) networkTimelinePanel(c *ui.Context) ui.Element {
	phase, reason := a.networkRecovery.status()
	events := a.networkRecovery.snapshot()
	box := ui.Column(c).FillWidth().Grow(1).MinHeight(0).Radius(14).
		Background(panel).Border(1, line).Padding(16, 18).Gap(10).
		Label("网络恢复时间线面板")
	box.Children(func() {
		ui.Row(c).FillWidth().Shrink(0).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Icon(c, iconPulse).Size(16, 16).TextColor(teal).Shrink(0)
			ui.Text(c, "网络恢复时间线").FontSize(fontHeading).Bold().SingleLine()
			ui.Box(c).Grow(1)
			ui.Row(c).Shrink(0).Gap(6).Padding(3, 9).Radius(8).
				Background(timelinePhaseColor(phase).Alpha(0.12)).Border(1, timelinePhaseColor(phase).Alpha(0.35)).AlignItems(ui.Center).Children(func() {
				statusLed(c, timelinePhaseColor(phase), 6)
				ui.Text(c, phase).FontSize(fontCaption).Bold().TextColor(timelinePhaseColor(phase)).SingleLine()
			})
		})
		if reason != "" {
			ui.Text(c, reason).FontSize(fontSmall).TextColor(muted).SingleLine().Tooltip(reason).Selectable()
		}
		ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.7))
		if len(events) == 0 {
			ui.Column(c).FillWidth().Grow(1).Center().Children(func() {
				ui.Text(c, "暂无网络恢复记录").FontSize(fontSmall).TextColor(muted)
			})
			return
		}
		ui.Scroll(c).FillWidth().Grow(1).MinHeight(0).Label("恢复时间线滚动区").Children(func() {
			ui.Column(c).FillWidth().Gap(2).Children(func() {
				for index := len(events) - 1; index >= 0; index-- {
					event := events[index]
					ui.Row(c).FillWidth().Shrink(0).Gap(10).AlignItems(ui.Center).Padding(7, 2).Children(func() {
						ui.Text(c, event.At.Format("15:04:05")).FontSize(fontCaption).TextColor(muted).Width(58).Shrink(0).SingleLine()
						ui.Text(c, event.Phase).FontSize(fontCaption).Bold().TextColor(timelinePhaseColor(event.Phase)).Width(46).Shrink(0).SingleLine()
						ui.Text(c, event.Reason).FontSize(fontSmall).TextColor(ink).Grow(1).MinWidth(0).SingleLine().Tooltip(event.Reason).Selectable()
					})
					if index > 0 {
						ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.5))
					}
				}
			})
		})
	})
	return box
}

// networkTimelineView keeps the earlier integration name available.
func (a *App) networkTimelineView(c *ui.Context) ui.Element {
	return a.networkTimelineCard(c)
}
