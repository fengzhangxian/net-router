package app

func (a *App) applyRestoredConfiguration() {
	if a.busy {
		return
	}
	a.operation(operationConfig, "应用恢复后的配置", func() error {
		return a.networkRunner.Do("应用历史配置", func() error {
			scheme, err := a.schemeStore.Load()
			if err != nil {
				return err
			}
			result, err := a.synchronizeSavedSchemeLocked(false, true)
			settings, _ := a.appSettingsStore.Load()
			configured := scheme != nil && proxyCoreActive(settings, *scheme)
			err = configurationApplyError(result, err, configured)
			if err == nil {
				a.networkAppliedExplicitly()
			}
			return err
		})
	})
}
