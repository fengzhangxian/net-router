package app

func configurationApplyError(_ ConfigurationSyncResult, err error, _ bool) error {
	return err
}

func (a *App) saveDNSSettings() {
	if a.busy {
		return
	}
	dns := a.dnsSettings
	if err := validateDNSSettings(dns); err != nil {
		a.status = err.Error()
		return
	}
	a.operation(operationDNS, "保存并应用 DNS", func() error {
		var settings AppSettings
		err := a.networkRunner.Do("保存 DNS", func() error {
			if err := a.saveConfigurationHistoryBeforeApplyLocked("DNS 设置"); err != nil {
				return err
			}
			updated, err := a.appSettingsStore.Update(func(current *AppSettings) error {
				current.DNS = &dns
				return nil
			})
			if err != nil {
				return err
			}
			settings = updated
			return nil
		})
		if err != nil {
			return err
		}
		finish := func() {
			a.appSettings.DNS = &dns
			a.settingsBaseline.DNS = &dns
			a.profileOverrides = settings.ProfileOverrides
			a.customDirectDNSInput = false
			a.customProxyDNSInput = false
		}
		if a.win != nil {
			a.win.Update(finish)
		} else {
			finish()
		}
		scheme, err := a.schemeStore.Load()
		if err != nil {
			return err
		}
		if scheme == nil {
			return nil
		}
		result, err := a.synchronizeSavedScheme(false, true)
		return configurationApplyError(result, err, !settings.GatewayEnabled && proxyCoreActive(settings, *scheme))
	})
}
