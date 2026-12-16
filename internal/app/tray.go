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
	a.windowHidden.Store(false)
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
	tray, err := mygo.NewTray(mygo.TrayOptions{ID: "net-router-main", Icon: trayPNG, ToolTip: "Net Router", Menu: menu})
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
			a.windowHidden.Store(true)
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
	items := []*mygo.MenuItem{
		{Label: "显示 Net Router", Click: func(*mygo.MenuItem, *mygo.Window) { a.showWindow() }},
		{Label: "刷新网络状态", Click: func(*mygo.MenuItem, *mygo.Window) { a.refresh() }},
		{Type: mygo.MenuItemSeparator},
	}
	if a.proxyCoreDisabled {
		items = append(items,
			&mygo.MenuItem{Label: "应用当前路由方案", Click: func(*mygo.MenuItem, *mygo.Window) { a.applySettingsNICOrder() }},
			&mygo.MenuItem{Label: "快速配置向导", Click: func(*mygo.MenuItem, *mygo.Window) {
				a.openOnboardingWizard(true)
				a.showWindow()
			}},
		)
	} else {
		items = append(items,
			&mygo.MenuItem{Label: "切换为智能分流", Click: func(*mygo.MenuItem, *mygo.Window) { a.applyAndSaveScheme() }},
			&mygo.MenuItem{Label: "主线路直连", Click: func(*mygo.MenuItem, *mygo.Window) { a.applyWiredMode() }},
		)
	}
	items = append(items, &mygo.MenuItem{Type: mygo.MenuItemSeparator}, a.startupItem)
	if !a.proxyCoreDisabled {
		items = append(items, a.ipv6GuardItem)
	}
	items = append(items,
		&mygo.MenuItem{Type: mygo.MenuItemSeparator},
		&mygo.MenuItem{Label: "退出", Click: func(*mygo.MenuItem, *mygo.Window) { a.quit() }},
	)
	menu := mygo.NewMenu(items)
	a.trayMenu = menu
	a.trayMenuProxyDisabled = a.proxyCoreDisabled
	return menu
}

func (a *App) syncStartupMenu() {
	if a.tray != nil && a.trayMenuProxyDisabled != a.proxyCoreDisabled {
		a.tray.SetMenu(a.newTrayMenu())
		return
	}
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
	// Pre-build a fallback candidate on the UI thread (read-only snapshot) so
	// the background goroutine never mutates UI fields outside postUI and only
	// persists the scheme AFTER startup.SetEnabled(true) succeeds.
	var fallbackCandidate *DesktopScheme
	if schemeCopy == nil || !schemeCopy.Enabled {
		candidate := a.baselineSchemeFromSnapshot(a.snapshot)
		if candidate.WiredID != "" || candidate.WifiID != "" {
			fallbackCandidate = &candidate
		}
	}
	formSnap := a.captureSchemeFormSnapshot()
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
		targetEnabled := !current
		autoCreate := false
		if targetEnabled && (schemeCopy == nil || !schemeCopy.Enabled) {
			if fallbackCandidate == nil && a.engine.Net != nil {
				if fresh, snapErr := a.engine.Net.Snapshot(); snapErr == nil {
					order := RecommendedPhysicalOrder(fresh)
					if len(order) > 0 {
						s := buildSchemeFromOrderWithInputs(fresh, order, false, formSnap)
						fallbackCandidate = &s
					}
				}
			}
			if fallbackCandidate == nil {
				a.postUI(func() {
					a.startupEnabled = false
					if a.startupItem != nil {
						a.startupItem.SetChecked(false)
					}
					a.status = "未检测到可用物理网卡，请先连接网络或运行配置向导"
					a.syncStartupMenu()
					if a.win != nil {
						a.win.Invalidate()
					}
				})
				return
			}
			schemeCopy = fallbackCandidate
			autoCreate = true
		}
		a.applyStartupLocked(startup, targetEnabled, schemeCopy, dataRoot, releaseStartupLock, autoCreate)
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
	if !a.startupMu.TryLock() {
		a.status = "后台正在同步网络，请稍后设置开机启动"
		a.syncStartupMenu()
		if a.win != nil {
			a.win.Invalidate()
		}
		return
	}
	var schemeCopy *DesktopScheme
	autoCreateScheme := false
	if a.scheme != nil && a.scheme.Enabled {
		s := *a.scheme
		schemeCopy = &s
	} else if enabled {
		candidate := a.baselineSchemeFromSnapshot(a.snapshot)
		if candidate.WiredID != "" || candidate.WifiID != "" {
			schemeCopy = &candidate
			autoCreateScheme = true
		}
	}
	formSnap := a.captureSchemeFormSnapshot()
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
		if enabled && schemeCopy == nil && a.engine.Net != nil {
			if fresh, snapErr := a.engine.Net.Snapshot(); snapErr == nil {
				order := RecommendedPhysicalOrder(fresh)
				if len(order) > 0 {
					s := buildSchemeFromOrderWithInputs(fresh, order, false, formSnap)
					schemeCopy = &s
					autoCreateScheme = true
				}
			}
		}
		a.applyStartupLocked(startup, enabled, schemeCopy, dataRoot, releaseStartupLock, autoCreateScheme)
	}
	if a.win == nil {
		run()
		return
	}
	go run()
}

func (a *App) applyStartupLocked(startup Startup, enabled bool, schemeCopy *DesktopScheme, dataRoot string, releaseStartupLock func(), autoCreateScheme bool) {
	if enabled && (schemeCopy == nil || !schemeCopy.Enabled) {
		a.postUI(func() {
			a.startupEnabled = false
			if a.startupItem != nil {
				a.startupItem.SetChecked(false)
			}
			a.status = "未检测到可用物理网卡，请先连接网络或运行配置向导"
			a.syncStartupMenu()
			if a.win != nil {
				a.win.Invalidate()
			}
		})
		return
	}
	err := startup.SetEnabled(enabled)
	if errors.Is(err, ErrElevationRequired) {
		if releaseStartupLock != nil {
			releaseStartupLock()
		}
		args := []string{"--elevated", "--data-dir", dataRoot}
		if enabled {
			if autoCreateScheme && schemeCopy != nil {
				candidate := *schemeCopy
				candidate.StartOnLogin = false
				if a.networkRunner != nil {
					_ = a.networkRunner.Do("保存基础网络方案", func() error { return a.schemeStore.Save(candidate) })
				} else {
					_ = a.schemeStore.Save(candidate)
				}
				args = append(args, "--force-apply", "--install-startup")
			} else {
				args = append(args, "--install-startup")
			}
		} else {
			args = append(args, "--remove-startup")
		}
		startErr := requestElevationArgs(args...)
		a.postUI(func() {
			if startErr != nil {
				a.startupEnabled = !enabled
				a.status = "未启动管理员授权：" + startErr.Error()
			} else {
				a.status = "请在 UAC 中确认更新开机自启任务"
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
			if autoCreateScheme {
				_, _ = a.appSettingsStore.Update(func(s *AppSettings) error {
					s.SetupCompleted = true
					return nil
				})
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
		if a.startupItem != nil {
			a.startupItem.SetChecked(current)
		}
		if hasNoteUpdate {
			a.startupNote = startupNote
			if updatedScheme != nil {
				a.scheme = updatedScheme
				if autoCreateScheme {
					a.wired = updatedScheme.WiredName
					a.wifi = updatedScheme.WifiName
					a.manualSingleNIC = updatedScheme.WifiID == ""
					a.autoApply = true
					a.appSettings.SetupCompleted = true
					if a.settingsBaselineSet {
						a.settingsBaseline.SetupCompleted = true
					}
					if ed := a.ensureEgressEditor(); ed != nil {
						_ = ed.AdoptApplied(updatedScheme.DefaultEgress)
					}
					a.syncAdapterChoices()
				}
			}
		}
		switch {
		case err != nil:
			a.status = "开机自启设置失败：" + err.Error()
		case readErr != nil:
			a.status = "开机自启状态读取失败：" + readErr.Error()
		case current != enabled:
			a.status = "开机自启读回不一致，请检查 Windows 启动应用设置"
		case !schemeSaved:
			a.status = "开机自启任务已更新，但保存网络方案失败"
		case enabled:
			if autoCreateScheme {
				a.status = "已自动保存当前网络方案并开启开机自启"
			} else {
				a.status = "已开启开机自启"
			}
		default:
			a.status = "已关闭开机自启"
		}
		a.syncStartupMenu()
		if a.win != nil {
			a.win.Invalidate()
		}
	})
}
