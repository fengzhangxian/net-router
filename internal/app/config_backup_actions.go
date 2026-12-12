package app

import (
	"path/filepath"
	"time"

	"github.com/egoist/mygo"
)

func (a *App) createConfigurationBackupNow() {
	if a.busy {
		return
	}
	a.busy = true
	a.status = "正在创建配置文件备份…"
	go func() {
		var path string
		var err error
		if runErr := a.networkRunner.Do("创建配置备份", func() error {
			path, err = createConfigurationBackup(a.engine.Store.Root)
			return err
		}); runErr != nil && err == nil {
			err = runErr
		}
		a.postUI(func() {
			a.busy = false
			if err != nil {
				a.configBackupInfo = "备份失败：" + err.Error()
				a.status = a.configBackupInfo
				return
			}
			a.configBackupInfo = "已备份到：" + path
			a.status = "配置备份已创建"
		})
	}()
}

func (a *App) exportConfigurationBackup() {
	if a.busy {
		return
	}
	a.busy = true
	defaultPath := filepath.Join(
		a.engine.Store.Root,
		"net-router-config-"+time.Now().Format("20060102-150405")+".zip",
	)
	go func() {
		destination, err := mygo.Dialog.Save(mygo.SaveDialogOptions{
			Parent: a.win, Title: "导出 Net Router 配置", DefaultPath: defaultPath,
			Filters: []mygo.FileFilter{{Name: "Net Router 配置备份", Extensions: []string{"zip"}}},
		})
		if err == nil && destination != "" {
			if runErr := a.networkRunner.Do("导出配置", func() error {
				err = writeConfigurationBundle(a.engine.Store.Root, destination)
				return err
			}); runErr != nil && err == nil {
				err = runErr
			}
		}
		a.postUI(func() {
			a.busy = false
			switch {
			case err != nil:
				a.configBackupInfo = "导出失败：" + err.Error()
				a.status = a.configBackupInfo
			case destination != "":
				a.configBackupInfo = "已导出到：" + destination
				a.status = "配置已导出"
			default:
				a.status = "已取消导出配置"
			}
		})
	}()
}

func (a *App) importConfigurationBackup() {
	if a.busy {
		return
	}
	a.busy = true
	go func() {
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
			Parent: a.win, Title: "选择 Net Router 配置备份",
			Filters: []mygo.FileFilter{{Name: "Net Router 配置备份", Extensions: []string{"zip"}}},
		})
		var safetyBackup string
		var syncResult ConfigurationSyncResult
		var syncErr error
		var proxyCoreDisabled bool
		if err == nil && len(paths) > 0 {
			if runErr := a.networkRunner.Do("导入配置", func() error {
				if histErr := a.saveConfigurationHistoryBeforeApplyLocked("导入配置"); histErr != nil {
					err = histErr
					return nil
				}
				safetyBackup, err = restoreConfigurationBundle(a.engine.Store.Root, paths[0])
				if err == nil {
					loadedSettings, _ := a.appSettingsStore.Load()
					proxyCoreDisabled = loadedSettings.ProxyCoreDisabled
					scheme, loadErr := a.schemeStore.Load()
					if loadErr != nil {
						syncErr = loadErr
					} else if scheme != nil {
						syncResult, syncErr = a.synchronizeSavedSchemeLocked(true, true)
						syncErr = configurationApplyError(syncResult, syncErr, proxyCoreActive(loadedSettings, *scheme))
					}
				}
				return nil
			}); runErr != nil && err == nil {
				err = runErr
			}
		}
		a.postUI(func() {
			a.busy = false
			switch {
			case err != nil:
				a.configBackupInfo = "导入失败：" + err.Error()
				a.status = a.configBackupInfo
			case len(paths) == 0:
				a.status = "已取消导入配置"
			case syncErr != nil:
				a.configBackupInfo = "配置已恢复，但自动应用失败：" + syncErr.Error()
				a.status = a.configBackupInfo
				a.refresh()
			default:
				a.configBackupInfo = "配置已恢复"
				if safetyBackup != "" {
					a.configBackupInfo += "；恢复前备份：" + safetyBackup
				}
				if !proxyCoreDisabled {
					if !syncResult.FlClashApplied {
						a.configBackupInfo += "；代理内核未就绪，将在代理隧道可用后自动同步"
					} else {
						a.configBackupInfo += "；代理内核配置已同步"
					}
				}
				a.status = "配置已恢复并重新读取"
				a.refresh()
			}
		})
	}()
}
