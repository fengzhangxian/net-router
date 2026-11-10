package app

// newConfigurationHistory is called once after networkRunner is initialized.
// Integration fields on App (declared by the UI owner):
//
//	configurationHistory *ConfigurationHistory
//	configurationHistoryPreview *ConfigurationHistoryPreview
//
// The UI renders CachedList and the preview's safe Changes/Notice, never bundle
// bytes, settings values, subscription URLs, credentials or archive contents.
func (a *App) newConfigurationHistory(retention int) (*ConfigurationHistory, error) {
	return NewConfigurationHistory(a.engine.Store.Root, a.networkRunner, retention)
}

// Call on page entry or explicit refresh, not from a render function.
func (a *App) refreshConfigurationHistory(history *ConfigurationHistory) {
	if a.busy || history == nil {
		return
	}
	a.busy = true
	go func() {
		err := history.Refresh()
		a.win.Update(func() {
			a.busy = false
			if err != nil {
				a.status = "读取配置历史失败"
				return
			}
			a.status = "配置历史已刷新"
		})
	}()
}

// present runs on the UI thread. It should retain the preview and open the
// confirmation panel; restore must be a separate explicit user action.
func (a *App) previewConfigurationHistory(history *ConfigurationHistory, id string, present func(ConfigurationHistoryPreview)) {
	if a.busy || history == nil || present == nil {
		return
	}
	a.busy = true
	go func() {
		preview, err := history.Preview(id)
		a.win.Update(func() {
			a.busy = false
			if err != nil {
				a.status = "无法预览该历史配置，请刷新历史列表"
				return
			}
			present(preview)
		})
	}()
}

// Call only after confirmation. ConfigurationHistory itself serializes with
// networkRunner and rejects simultaneous restores and stale previews.
func (a *App) restoreConfigurationHistory(history *ConfigurationHistory, preview ConfigurationHistoryPreview) {
	if a.busy || history == nil {
		return
	}
	a.busy = true
	wasPaused := a.networkApplyPaused()
	a.pauseNetworkApply("历史配置恢复后等待确认应用")
	a.status = "正在恢复已保存的配置…"
	go func() {
		_, err := history.Restore(preview)
		a.win.Update(func() {
			a.busy = false
			if err != nil {
				if !wasPaused {
					a.cancelNetworkApplyPause()
				}
				a.status = err.Error()
				return
			}
			a.configBackupInfo = "历史配置已恢复；已保留恢复前安全备份。" + ConfigurationHistoryNotice
			a.status = ConfigurationHistoryNotice
			a.refresh() // reload UI stores; does not apply a network plan
		})
	}()
}
