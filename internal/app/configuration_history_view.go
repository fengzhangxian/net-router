package app

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/egoist/mygo/ui"
)

func (a *App) configurationHistoryCard(c *ui.Context) {
	issues := a.settingsValidation()
	secondaryCard(c, iconHistory, "配置历史", "应用前自动保存快照", func() {
		iconButton(c, iconSave, "保存数量").Disabled(a.busy).OnClick(a.saveHistoryLimit)
		iconButton(c, iconRefresh, "刷新历史").Disabled(a.busy || a.configurationHistory == nil).OnClick(func() { a.refreshConfigurationHistory(a.configurationHistory) })
	}, func() {
		settingsInput(c, &a.configurationHistoryLimit, "保留快照数量", "1–1000", 150, settingsIssueFor(issues, "historyLimit"))
		if a.configurationHistory == nil {
			ui.Text(c, "历史功能尚未初始化，请检查应用设置").TextColor(warning)
			return
		}
		entries := a.configurationHistory.CachedList()
		if len(entries) == 0 {
			ui.Text(c, "暂无已加载的历史；点击刷新历史查看已保存快照。").TextColor(muted)
		}
		if len(entries) > 0 {
			ui.Scroll(c).Height(float32(min(len(entries), 5) * 34)).FillWidth().Children(func() {
				ui.Column(c).FillWidth().Gap(6).Children(func() {
					for _, entry := range entries {
						entry := entry
						ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
							ui.Text(c, entry.CreatedAt.Format("01-02 15:04")+fmt.Sprintf(" · %d 类配置 · %.1f KB", entry.Files, float64(entry.Bytes)/1024)).FontSize(12).Grow(1).SingleLine().Tooltip(entry.CreatedAt.Format("2006-01-02 15:04:05"))
							iconButton(c, iconRestore, "预览恢复").Disabled(a.busy || a.RulePendingChanges() > 0).OnClick(func() {
								a.previewConfigurationHistory(a.configurationHistory, entry.ID, func(preview ConfigurationHistoryPreview) { a.configurationHistoryPreview = &preview })
							})
						})
					}
				})
			})
		}
		if a.RulePendingChanges() > 0 {
			ui.Text(c, "请先应用或放弃规则草稿，再恢复配置历史。").TextColor(warning)
		}
		if a.networkApplyPaused() {
			ui.Text(c, "历史配置已保存，自动应用暂时暂停。检查网卡后确认应用。").TextColor(warning)
			primaryButton(c, "应用恢复后的配置").Disabled(a.busy || a.RulePendingChanges() > 0).OnClick(a.applyRestoredConfiguration)
		}
		if preview := a.configurationHistoryPreview; preview != nil {
			ui.Text(c, preview.Notice).FontSize(12).TextColor(warning)
			for _, change := range preview.Changes {
				ui.Text(c, change.Section+" · "+change.Action).FontSize(12)
			}
			ui.Row(c).Gap(8).Children(func() {
				primaryButton(c, "确认恢复配置").Disabled(a.busy || a.RulePendingChanges() > 0).OnClick(func() {
					a.restoreConfigurationHistory(a.configurationHistory, *preview)
					a.configurationHistoryPreview = nil
				})
				iconButton(c, iconClose, "取消恢复").OnClick(func() { a.configurationHistoryPreview = nil })
			})
		}
	})
}

func (a *App) saveHistoryLimit() {
	if a.busy {
		return
	}
	limit, err := strconv.Atoi(strings.TrimSpace(a.configurationHistoryLimit))
	if err != nil || limit < 1 || limit > 1000 {
		a.status = "历史保留数量应为 1–1000 的整数"
		return
	}
	var settings AppSettings
	a.busy = true
	go func() {
		err := a.networkRunner.Do("保存历史保留数量", func() error {
			updated, err := a.appSettingsStore.Update(func(current *AppSettings) error {
				current.ConfigurationHistoryLimit = limit
				return nil
			})
			if err != nil {
				return err
			}
			settings = updated
			if a.configurationHistory != nil {
				a.configurationHistory.retention = limit
			}
			return nil
		})
		a.win.Update(func() {
			a.busy = false
			if err != nil {
				a.status = "保存历史数量失败：" + err.Error()
				return
			}
			a.appSettings = settings
			a.settingsBaseline = settings
			a.settingsBaselineSet = true
			a.status = "历史保留数量已保存，下次创建快照时生效"
		})
	}()
}
