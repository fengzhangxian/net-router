package app

import (
	"fmt"
	"strings"
)

func configurationApplyError(result ConfigurationSyncResult, err error, profileRequired bool) error {
	if err != nil {
		return err
	}
	if result.GatewayRunning || result.ProxyCoreAutoSkipped {
		return nil
	}
	if profileRequired && (!result.Generated || !result.FlClashApplied) {
		detail := strings.Join(result.Warnings, "；")
		if detail == "" {
			detail = "代理内核运行配置尚未完成加载与校验"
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
