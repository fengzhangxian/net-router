package main

import (
	"fmt"
	"strings"
)

func configurationApplyError(result ConfigurationSyncResult, err error, profileRequired bool) error {
	if err != nil {
		return err
	}
	if profileRequired && (!result.Generated || !result.FlClashApplied) {
		detail := strings.Join(result.Warnings, "；")
		if detail == "" {
			detail = "FlClash 运行配置尚未完成加载与校验"
		}
		return fmt.Errorf("设置已保存，但应用未完成：%s", detail)
	}
	return nil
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
	a.operation("保存并应用 DNS", func() error {
		a.syncMu.Lock()
		settings, err := a.appSettingsStore.Load()
		if err == nil {
			settings.DNS = &dns
			err = a.appSettingsStore.Save(settings)
		}
		a.syncMu.Unlock()
		if err != nil {
			return err
		}
		a.win.Update(func() { a.appSettings.DNS = &dns; a.profileOverrides = settings.ProfileOverrides })
		scheme, err := a.schemeStore.Load()
		if err != nil {
			return err
		}
		if scheme == nil {
			return nil
		}
		result, err := a.synchronizeSavedScheme(false, true)
		return configurationApplyError(result, err, profileConfigured(*scheme))
	})
}
