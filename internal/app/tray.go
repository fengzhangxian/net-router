package app

import (
	"errors"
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

func (a *App) quit() {
	if a.busy {
		a.status = "正在处理任务，请完成后再退出"
		a.showWindow()
		a.win.Invalidate()
		return
	}
	a.quitting = true
	a.stopAutoApplyRetry()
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
		if !a.quitting && a.tray != nil {
			event.PreventDefault()
			a.win.Hide()
		}
	})
	mygo.App.OnBeforeQuit(func(event *mygo.QuitEvent) {
		if a.busy {
			event.PreventDefault()
			a.status = "正在处理任务，请完成后再退出"
			a.showWindow()
			a.win.Invalidate()
		}
	})
	return nil
}

func (a *App) newTrayMenu() *mygo.Menu {
	a.startupItem = &mygo.MenuItem{Label: "开机启动", Type: mygo.MenuItemCheckbox, Checked: a.startupEnabled, Click: func(*mygo.MenuItem, *mygo.Window) { a.toggleStartupFromTray() }}
	a.ipv6GuardItem = &mygo.MenuItem{Label: "IPv6 出口保护：" + a.ipv6GuardStatus, Click: func(*mygo.MenuItem, *mygo.Window) {
		a.page = pageSettings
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

func (a *App) toggleStartupFromTray() {
	a.showWindow()
	if a.startup == nil {
		a.status = "开机启动服务未就绪"
		return
	}
	current, err := a.startup.Enabled()
	if err != nil {
		a.status = "读取开机启动状态失败：" + err.Error()
		a.syncStartupMenu()
		if a.win != nil {
			a.win.Invalidate()
		}
		return
	}
	a.startupEnabled = current
	a.setStartup(!current)
}

func (a *App) setStartup(enabled bool) {
	defer a.syncStartupMenu()
	defer func() {
		if a.win != nil {
			a.win.Invalidate()
		}
	}()
	if a.busy {
		a.status = "正在处理其他任务，请完成后设置开机启动"
		return
	}
	if !a.startupMu.TryLock() {
		a.status = "后台正在同步网络，请稍后设置开机启动"
		return
	}
	defer a.startupMu.Unlock()
	if a.startup == nil {
		return
	}
	if enabled && (a.scheme == nil || !a.scheme.Enabled) {
		a.startupEnabled = false
		if a.startupItem != nil {
			a.startupItem.SetChecked(false)
		}
		a.status = "请先在“双网卡分流”中保存并应用方案"
		if a.win != nil {
			a.win.Invalidate()
		}
		return
	}
	err := a.startup.SetEnabled(enabled)
	if errors.Is(err, ErrElevationRequired) {
		flag := "--remove-startup"
		if enabled {
			flag = "--install-startup"
		}
		if startErr := requestElevationArgs(flag, "--data-dir", a.engine.Store.Root); startErr != nil {
			a.status = "未启动管理员授权：" + startErr.Error()
		} else {
			a.status = "请在 UAC 中确认更新开机自动应用任务"
			a.quit()
		}
		return
	}
	current, readErr := a.startup.Enabled()
	a.startupEnabled = current
	if readErr == nil {
		a.autoApply = current
	}
	if a.startupItem != nil {
		a.startupItem.SetChecked(current)
	}
	schemeSaved := true
	if err == nil && readErr == nil && current == enabled && a.scheme != nil {
		scheme := *a.scheme
		scheme.StartOnLogin = enabled
		if saveErr := a.schemeStore.Save(scheme); saveErr != nil {
			schemeSaved = false
			a.startupNote = "开机任务已更新，但方案保存失败：" + saveErr.Error()
		} else {
			a.scheme = &scheme
			a.autoApply = enabled
			a.startupNote = ""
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
	if a.win != nil {
		a.win.Invalidate()
	}
}
