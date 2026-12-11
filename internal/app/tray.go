package app

import (
	"errors"
	"sync"

	"github.com/egoist/mygo"
)

func (a *App) showWindow() {
	if a.win == nil {
		return
	}
	if a.win.IsMinimized() {
		a.win.Restore()
	}
	a.win.Show()
	a.win.Focus()
}

func (a *App) isQuitting() bool {
	a.autoRetry.mu.Lock()
	defer a.autoRetry.mu.Unlock()
	return a.quitting
}

func (a *App) quit() {
	if a.busy {
		a.status = "正在处理任务，请完成后再退出"
		a.showWindow()
		if a.win != nil {
			a.win.Invalidate()
		}
		return
	}
	a.autoRetry.mu.Lock()
	a.quitting = true
	a.autoRetry.mu.Unlock()
	a.stopAutoApplyRetry()
	a.stopBackground()
	a.restoreTempFailoverMetric()
	if a.tray != nil {
		a.tray.Destroy()
		a.tray = nil
	}
	mygo.App.Quit()
}

func (a *App) startTray() error {
	menu := a.newTrayMenu()
	tray, err := mygo.NewTray(mygo.TrayOptions{ID: "net-router-main", Icon: trayPNG, ToolTip: "Net Router · 网络与路由管理", Menu: menu})
	if err != nil {
		return err
	}
	a.tray = tray
	tray.OnClick(a.showWindow)
	tray.OnRightClick(a.syncStartupMenu)
	a.syncStartupMenu()
	a.win.OnClose(func(event *mygo.CloseEvent) {
		if !a.isQuitting() && a.tray != nil {
			event.PreventDefault()
			a.win.Hide()
		}
	})
	return nil
}

func (a *App) newTrayMenu() *mygo.Menu {
	a.startupItem = &mygo.MenuItem{Label: "开机启动", Type: mygo.MenuItemCheckbox, Checked: a.startupEnabled, Click: func(*mygo.MenuItem, *mygo.Window) { a.toggleStartupFromTray() }}
	a.ipv6GuardItem = &mygo.MenuItem{Label: "IPv6 出口保护：" + a.ipv6GuardStatus, Click: func(*mygo.MenuItem, *mygo.Window) {
		a.settingsTab = settingsTabNetwork
		a.switchPage(pageSettings)
		a.showWindow()
	}}
	menu := mygo.NewMenu([]*mygo.MenuItem{
		{Label: "显示 Net Router", Click: func(*mygo.MenuItem, *mygo.Window) { a.showWindow() }},
		{Label: "刷新网络状态", Click: func(*mygo.MenuItem, *mygo.Window) { a.refresh() }},
		{Type: mygo.MenuItemSeparator},
		{Label: "切换为智能分流", Click: func(*mygo.MenuItem, *mygo.Window) { a.applyAndSaveScheme() }},
		{Label: "主线路优先", Click: func(*mygo.MenuItem, *mygo.Window) { a.applyWiredMode() }},
		{Type: mygo.MenuItemSeparator}, a.startupItem, a.ipv6GuardItem,
		{Type: mygo.MenuItemSeparator},
		{Label: "退出", Click: func(*mygo.MenuItem, *mygo.Window) { a.quit() }},
	})
	a.trayMenu = menu
	return menu
}

func (a *App) syncStartupMenu() {
	if a.startupItem == nil {
		return
	}
	a.startupItem.SetChecked(a.startupEnabled)
	a.startupItem.SetLabel("开机启动")
	if a.ipv6GuardItem != nil {
		a.ipv6GuardItem.SetLabel("IPv6 出口保护：" + a.ipv6GuardStatus)
	}
	if a.tray != nil && a.trayMenu != nil {
		a.tray.SetMenu(a.trayMenu)
	}
}

func (a *App) postUI(fn func()) {
	if a.win != nil {
		a.win.Update(fn)
		return
	}
	fn()
}

func (a *App) toggleStartupFromTray() {
	a.showWindow()
	if a.startup == nil {
		a.status = "开机启动服务未就绪"
		if a.win != nil {
			a.win.Invalidate()
		}
		return
	}
	if a.busy {
		a.status = "正在处理其他任务，请完成后设置开机启动"
		a.syncStartupMenu()
		if a.win != nil {
			a.win.Invalidate()
		}
		return
	}
	if !a.startupMu.TryLock() {
		a.status = "后台正在同步网络，请稍后设置开机启动"
		a.syncStartupMenu()
		if a.win != nil {
			a.win.Invalidate()
		}
		return
	}
	var schemeCopy *DesktopScheme
	if a.scheme != nil {
		s := *a.scheme
		schemeCopy = &s
	}
	dataRoot := a.engine.Store.Root
	startup := a.startup
	a.status = "正在读取开机启动状态…"
	if a.win != nil {
		a.win.Invalidate()
	}
	run := func() {
		var unlockOnce sync.Once
		releaseStartupLock := func() { unlockOnce.Do(func() { a.startupMu.Unlock() }) }
		defer releaseStartupLock()
		current, err := startup.Enabled()
		if err != nil {
			a.postUI(func() {
				a.status = "读取开机启动状态失败：" + err.Error()
				a.syncStartupMenu()
				if a.win != nil {
					a.win.Invalidate()
				}
			})
			return
		}
		a.applyStartupLocked(startup, !current, schemeCopy, dataRoot, releaseStartupLock)
	}
	if a.win == nil {
		run()
		return
	}
	go run()
}

func (a *App) setStartup(enabled bool) {
	if a.busy {
		a.status = "正在处理其他任务，请完成后设置开机启动"
		a.syncStartupMenu()
		if a.win != nil {
			a.win.Invalidate()
		}
		return
	}
	if a.startup == nil {
		a.syncStartupMenu()
		if a.win != nil {
			a.win.Invalidate()
		}
		return
	}
	if enabled && (a.scheme == nil || !a.scheme.Enabled) {
		a.startupEnabled = false
		if a.startupItem != nil {
			a.startupItem.SetChecked(false)
		}
		a.status = "请先在“双网卡分流”中保存并应用方案"
		a.syncStartupMenu()
		if a.win != nil {
			a.win.Invalidate()
		}
		return
	}
	if !a.startupMu.TryLock() {
		a.status = "后台正在同步网络，请稍后设置开机启动"
		a.syncStartupMenu()
		if a.win != nil {
			a.win.Invalidate()
		}
		return
	}
	var schemeCopy *DesktopScheme
	if a.scheme != nil {
		s := *a.scheme
		schemeCopy = &s
	}
	dataRoot := a.engine.Store.Root
	startup := a.startup
	a.status = "正在更新开机启动设置…"
	if a.win != nil {
		a.win.Invalidate()
	}
	run := func() {
		var unlockOnce sync.Once
		releaseStartupLock := func() { unlockOnce.Do(func() { a.startupMu.Unlock() }) }
		defer releaseStartupLock()
		a.applyStartupLocked(startup, enabled, schemeCopy, dataRoot, releaseStartupLock)
	}
	if a.win == nil {
		run()
		return
	}
	go run()
}

func (a *App) applyStartupLocked(startup Startup, enabled bool, schemeCopy *DesktopScheme, dataRoot string, releaseStartupLock func()) {
	if enabled && (schemeCopy == nil || !schemeCopy.Enabled) {
		a.postUI(func() {
			a.startupEnabled = false
			if a.startupItem != nil {
				a.startupItem.SetChecked(false)
			}
			a.status = "请先在“双网卡分流”中保存并应用方案"
			a.syncStartupMenu()
			if a.win != nil {
				a.win.Invalidate()
			}
		})
		return
	}
	err := startup.SetEnabled(enabled)
	if errors.Is(err, ErrElevationRequired) {
		flag := "--remove-startup"
		if enabled {
			flag = "--install-startup"
		}
		startErr := requestElevationArgs(flag, "--data-dir", dataRoot)
		a.postUI(func() {
			if startErr != nil {
				a.status = "未启动管理员授权：" + startErr.Error()
			} else {
				a.status = "请在 UAC 中确认更新开机自动应用任务"
				a.quit()
			}
			a.syncStartupMenu()
			if a.win != nil {
				a.win.Invalidate()
			}
		})
		return
	}
	current, readErr := startup.Enabled()
	// Release startupMu BEFORE entering networkRunner so lock order never inverts
	// against syncConfigurationLocked (which acquires startupMu inside networkRunner).
	if releaseStartupLock != nil {
		releaseStartupLock()
	}
	schemeSaved := true
	var updatedScheme *DesktopScheme
	startupNote := ""
	hasNoteUpdate := false
	if err == nil && readErr == nil && current == enabled && schemeCopy != nil {
		hasNoteUpdate = true
		saveStartOnLogin := func() error {
			latest, loadErr := a.schemeStore.Load()
			if loadErr != nil {
				return loadErr
			}
			scheme := *schemeCopy
			if latest != nil {
				scheme = *latest
			}
			scheme.StartOnLogin = enabled
			if saveErr := a.schemeStore.Save(scheme); saveErr != nil {
				return saveErr
			}
			updatedScheme = &scheme
			return nil
		}
		var saveErr error
		if a.networkRunner != nil {
			saveErr = a.networkRunner.Do("更新开机启动状态", saveStartOnLogin)
		} else {
			saveErr = saveStartOnLogin()
		}
		if saveErr != nil {
			schemeSaved = false
			startupNote = "开机任务已更新，但方案保存失败：" + saveErr.Error()
		} else {
			startupNote = ""
		}
	}
	a.postUI(func() {
		a.startupEnabled = current
		if readErr == nil {
			a.autoApply = current
		}
		if a.startupItem != nil {
			a.startupItem.SetChecked(current)
		}
		if hasNoteUpdate {
			a.startupNote = startupNote
			if updatedScheme != nil {
				a.scheme = updatedScheme
				a.autoApply = enabled
			}
		}
		switch {
		case err != nil:
			a.status = "开机启动设置失败：" + err.Error()
		case readErr != nil:
			a.status = "开机启动状态读取失败：" + readErr.Error()
		case current != enabled:
			a.status = "开机启动读回不一致，请检查 Windows 启动应用设置"
		case !schemeSaved:
			a.status = "开机任务已更新，但保存网络方案失败"
		case enabled:
			a.status = "已启用开机自动应用；后续生成配置不会关闭它"
		default:
			a.status = "已关闭开机启动"
		}
		a.syncStartupMenu()
		if a.win != nil {
			a.win.Invalidate()
		}
	})
}
