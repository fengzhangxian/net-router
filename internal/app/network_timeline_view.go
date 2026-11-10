package app

import (
	"strconv"

	"github.com/egoist/mygo/ui"
)

// networkTimelineCard is the page integration contract: call it from the page
// body, e.g. `a.networkTimelineCard(c)`. It renders the current recovery phase
// and the newest events without touching view.go.
func (a *App) networkTimelineCard(c *ui.Context) ui.Element {
	phase, reason := a.networkRecovery.status()
	events := a.networkRecovery.snapshot()
	return card(c, "网络恢复时间线", "记录等待网络、恢复应用和完成结果，最多保留 "+strconv.Itoa(networkTimelineLimit)+" 条事件。", func() {
		ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
			statusLed(c, timelinePhaseColor(phase), 7)
			ui.Text(c, phase).FontSize(12).Bold().TextColor(timelinePhaseColor(phase))
			if reason != "" {
				ui.Text(c, reason).FontSize(11).TextColor(muted).Grow(1).SingleLine()
			}
		})
		if len(events) == 0 {
			emptyState(c, "还没有网络巡检记录", "网络变化、休眠唤醒和恢复结果会显示在这里。")
			return
		}
		ui.Scroll(c).Height(220).FillWidth().Children(func() {
			ui.Column(c).FillWidth().Gap(4).Children(func() {
				for index := len(events) - 1; index >= 0; index-- {
					event := events[index]
					ui.Row(c).FillWidth().Shrink(0).Gap(10).AlignItems(ui.Center).Padding(4, 0).Children(func() {
						ui.Text(c, event.At.Format("15:04:05")).FontSize(10).TextColor(muted).Width(54)
						ui.Text(c, event.Phase).FontSize(11).Bold().TextColor(timelinePhaseColor(event.Phase)).Width(42)
						ui.Text(c, event.Reason).FontSize(11).TextColor(ink).Grow(1).SingleLine().Tooltip(event.Reason).Selectable()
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

// networkTimelineView keeps the earlier integration name available.
func (a *App) networkTimelineView(c *ui.Context) ui.Element {
	return a.networkTimelineCard(c)
}
