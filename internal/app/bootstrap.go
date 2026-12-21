package app

import (
	"encoding/json"
	"flag"
	"fmt"
	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
	"net-router/internal/logging"
	"net-router/internal/network"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"
)

func Run() {
	snapshotPath := flag.String("snapshot", "", "只读导出 IPv4 网络状态 JSON")
	dataDir := flag.String("data-dir", "", "备份目录")
	trayOnly := flag.Bool("tray", false, "启动到系统托盘")
	autoApply := flag.Bool("auto-apply", false, "启动后自动应用已保存方案（兼容旧开机任务参数）")
	forceApply := flag.Bool("force-apply", false, "内部使用：提权后立即应用刚保存的网络方案")
	applyScheme := flag.Bool("apply-scheme", false, "以管理员权限应用已保存方案")
	saveScheme := flag.Bool("save-scheme", false, "保存网络方案")
	wiredName := flag.String("wired", "", "主线路网卡名称")
	wifiName := flag.String("wifi", "", "备用线路网卡名称")
	profileSource := flag.String("profile", "", "展开节点后的代理 YAML 文件")
	companyDNS := flag.String("company-dns", "", "回退 DNS")
	exclusions := flag.String("exclusions", "", "每行一个排除网段")
	installStartup := flag.Bool("install-startup", false, "安装最高权限开机任务")
	removeStartup := flag.Bool("remove-startup", false, "删除最高权限开机任务")
	elevated := flag.Bool("elevated", false, "由 UAC 启动的窗口")
	enableLocation := flag.Bool("enable-desktop-location", false, "允许桌面程序访问位置信息")
	desktopLocationMarker := flag.String("desktop-location-marker", "", "内部使用：位置权限修复完成标记")
	allowExisting := flag.Bool("allow-existing", false, "替换正在退出的普通权限实例")
	cleanup := flag.Bool("cleanup", false, "撤销 Net Router 创建的网络状态后退出")
	cleanupMarker := flag.String("cleanup-marker", "", "内部使用：管理员清理完成标记")
	applyUpdate := flag.Bool("apply-update", false, "内部使用：静默应用已下载的更新")
	updatePID := flag.Int("update-pid", 0, "内部使用：待退出的旧版本进程 PID")
	updateFile := flag.String("update-file", "", "内部使用：已校验的更新文件路径")
	updateTarget := flag.String("update-target", "", "内部使用：待替换或重启的程序路径")
	updateInstaller := flag.Bool("update-installer", true, "内部使用：更新文件是否为安装程序")
	gatewayWatchdog := flag.Bool("gateway-watchdog", false, "内部使用：透明网关异常退出自动还原看门狗")
	watchdogParentPID := flag.Int("parent-pid", 0, "内部使用：看门狗监视的主进程 PID")
	watchdogStopEvent := flag.String("stop-event", "", "内部使用：看门狗正常退出事件名")
	cleanupGateway := flag.Bool("cleanup-gateway", false, "内部使用：清理异常退出遗留的透明网关网络状态")
	flag.Parse()
	if *gatewayWatchdog {
		runGatewayCrashWatchdog(*watchdogParentPID, *watchdogStopEvent, *dataDir)
		return
	}
	if *cleanupGateway {
		// If a live Net Router instance already owns the singleton guard (e.g.
		// logon Scheduled Task raced with RunOnce after a BSOD), exit without
		// touching its active NRPT or egress guards.
		root := *dataDir
		if root == "" {
			exePath, _ := os.Executable()
			root = defaultDataDir(exePath)
		}
		guard, acquired, _ := acquireInstanceGuard(root)
		if !acquired {
			return
		}
		if guard != nil {
			defer guard.Close()
		}
		restoreNetworkAfterGatewayCrash(root, "开机/启动应急清理")
		return
	}
	if *applyUpdate {
		runApplyUpdateHelper(*updatePID, *updateFile, *updateTarget, *updateInstaller)
		return
	}
	if *enableLocation {
		if err := enableDesktopLocationAccess(*dataDir); err != nil {
			writeCleanupMarker(*desktopLocationMarker, "error: "+err.Error())
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		writeCleanupMarker(*desktopLocationMarker, "desktop location access enabled")
		if *desktopLocationMarker == "" {
			fmt.Println("desktop location access enabled")
		}
		return
	}
	if *snapshotPath != "" {
		s, err := (network.DefaultNetwork()).Snapshot()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		raw, err := json.MarshalIndent(s, "", "  ")
		if err == nil {
			err = os.WriteFile(*snapshotPath, raw, 0600)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("adapters=%d routes=%d elevated=%t\n", len(s.Adapters), len(s.Routes), s.Elevated)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *dataDir == "" {
		*dataDir = defaultDataDir(exe)
	}
	go cleanupUpdateArtifacts(*dataDir)
	if *cleanup {
		snapshot, snapErr := (network.DefaultNetwork()).Snapshot()
		if snapErr != nil {
			// Tell a waiting uninstaller right away instead of letting it time out.
			writeCleanupMarker(*cleanupMarker, "error: "+snapErr.Error())
			fmt.Fprintln(os.Stderr, snapErr)
			os.Exit(1)
		}
		marker := *cleanupMarker
		if !snapshot.Elevated {
			if marker == "" {
				marker = filepath.Join(os.TempDir(), fmt.Sprintf("net-router-cleanup-%d.done", time.Now().UnixNano()))
			}
			_ = os.Remove(marker)
			if elevErr := requestElevationArgs("--cleanup", "--data-dir", *dataDir, "--cleanup-marker", marker); elevErr != nil {
				fmt.Fprintln(os.Stderr, elevErr)
				os.Exit(1)
			}
			waitForCleanupMarker(marker)
			return
		}
		guard, acquired, guardErr := acquireInstanceGuard(*dataDir)
		if guardErr != nil || !acquired {
			message := "请先退出正在运行的 Net Router"
			if guardErr != nil {
				message = "无法确认 Net Router 是否正在运行：" + guardErr.Error()
			}
			writeCleanupMarker(marker, "error: "+message)
			fmt.Fprintln(os.Stderr, message)
			os.Exit(1)
		}
		defer guard.Close()
		report, cleanupErr := CleanupNetworkState(*dataDir, exe, snapshot)
		text := fmt.Sprintf("ipv6=%t forwarding=%t guards=%t routes=%d startup=%t", report.IPv6GuardRestored, report.ForwardingRestored, report.TargetGuardsRemoved, report.RoutesRemoved, report.StartupRemoved)
		if cleanupErr != nil {
			writeCleanupMarker(marker, "error: "+cleanupErr.Error())
			fmt.Fprintln(os.Stderr, text)
			fmt.Fprintln(os.Stderr, cleanupErr)
			os.Exit(1)
		}
		writeCleanupMarker(marker, text)
		fmt.Println(text)
		return
	}
	logging.AppendRuntimeLog(*dataDir, fmt.Sprintf("程序启动：tray=%t autoApply=%t dataDir=%s", *trayOnly, *autoApply, *dataDir))
	if entries, listErr := os.ReadDir(*dataDir); listErr == nil {
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		logging.AppendRuntimeLog(*dataDir, "数据目录内容："+strings.Join(names, ","))
	} else {
		logging.AppendRuntimeLog(*dataDir, "数据目录读取失败："+listErr.Error())
	}
	if probe, probeErr := (SchemeStore{Root: *dataDir}).Load(); probeErr != nil || probe == nil {
		logging.AppendRuntimeLog(*dataDir, fmt.Sprintf("启动方案预检失败：schemeNil=%t err=%v", probe == nil, probeErr))
	} else {
		logging.AppendRuntimeLog(*dataDir, fmt.Sprintf("启动方案预检：enabled=%t mode=%s", probe.Enabled, probe.Mode))
	}
	startup := newPlatformStartup(exe, *dataDir)
	if *saveScheme {
		s, err := (network.DefaultNetwork()).Snapshot()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		// Connection names are case-insensitive on Windows, and duplicate
		// names make the choice ambiguous, so count matches instead of
		// letting the last adapter win by iteration order.
		var wired, wifi *network.Adapter
		wiredMatches, wifiMatches := 0, 0
		for i := range s.Adapters {
			if *wiredName != "" && strings.EqualFold(s.Adapters[i].Name, *wiredName) {
				wired, wiredMatches = &s.Adapters[i], wiredMatches+1
			}
			if *wifiName != "" && strings.EqualFold(s.Adapters[i].Name, *wifiName) {
				wifi, wifiMatches = &s.Adapters[i], wifiMatches+1
			}
		}
		if wiredMatches > 1 || wifiMatches > 1 {
			fmt.Fprintln(os.Stderr, "同名网卡不止一块，请先在网络连接中重命名后重试")
			os.Exit(1)
		}
		isPhysical := func(a *network.Adapter) bool {
			return a != nil && a.Kind != "Virtual" && !network.IsTunnel(*a)
		}
		if (*wiredName != "" && !isPhysical(wired)) || (*wifiName != "" && !isPhysical(wifi)) || (wired == nil && wifi == nil) {
			fmt.Fprintln(os.Stderr, "未找到所选的物理网卡（支持单网卡或多网卡）")
			os.Exit(1)
		}
		if wired != nil && wifi != nil && wired.ID == wifi.ID {
			fmt.Fprintln(os.Stderr, "主线路和备用线路不能选择同一块网卡")
			os.Exit(1)
		}
		scheme := DesktopScheme{
			ID: "default", Name: "智能分流", Mode: "split", Enabled: true,
			ProfileSource: *profileSource, CompanyDNS: *companyDNS, ProfileExclusions: *exclusions,
			FailoverToWired: true, StartOnLogin: true,
		}
		if wired != nil {
			scheme.WiredID, scheme.WiredName = wired.ID, wired.Name
		}
		if wifi != nil {
			scheme.WifiID, scheme.WifiName = wifi.ID, wifi.Name
		}
		if scheme.CompanyDNS == "" {
			primary := wired
			if primary == nil {
				primary = wifi
			}
			for _, address := range primary.DNS {
				if address != "" && !strings.HasPrefix(address, "fe80:") {
					scheme.CompanyDNS = address
					break
				}
			}
		}
		if err = (SchemeStore{Root: *dataDir}).Save(scheme); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("saved scheme: wired=%s wifi=%s profile=%s\n", scheme.WiredName, scheme.WifiName, scheme.ProfileSource)
		return
	}
	if *applyScheme {
		// Hold the instance guard like the GUI does: two processes must never
		// reconcile routes and guards at once, and the GUI's crash recovery
		// relies on no sync running while it holds the guard.
		applyGuard, acquired, guardErr := acquireInstanceGuard(*dataDir)
		if guardErr != nil || !acquired {
			fmt.Fprintln(os.Stderr, "Net Router 正在运行，请在程序窗口中应用方案")
			os.Exit(1)
		}
		// os.Exit skips deferred calls; the OS releases the mutex and the lock
		// file handle when the process exits, so the guard cannot leak.
		defer applyGuard.Close()
		// Short-lived CLI apply must never start an in-process Gateway (which
		// installs HKLM NRPT pointing to a loopback DNS that dies on exit).
		gatewaySuppressRuntime.Store(true)
		defer func() {
			gatewaySuppressRuntime.Store(false)
			stopGatewayRuntime(*dataDir)
			cleanupGatewayOrphanState()
		}()
		if recovered, recoverErr := recoverInterruptedApply(*dataDir); recoverErr != nil {
			logging.AppendRuntimeLog(*dataDir, "应用前恢复未完成的事务失败："+recoverErr.Error())
		} else if recovered {
			logging.AppendRuntimeLog(*dataDir, "应用前已恢复上次中途退出的事务记录")
		}
		scheme, err := (SchemeStore{Root: *dataDir}).Load()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if scheme == nil || !scheme.Enabled {
			fmt.Fprintln(os.Stderr, "没有已启用的网络方案")
			os.Exit(1)
		}
		engine := Engine{Net: network.DefaultNetwork(), Store: Store{Root: *dataDir}}
		s, err := engine.Net.Snapshot()
		effective := *scheme
		if err == nil && !hasUsableLine(s, *scheme) {
			fmt.Fprintln(os.Stderr, "暂无可用网络：请连接有线或 Wi-Fi 后重试")
			os.Exit(1)
		}
		if err == nil {
			effective = resolveSchemeAdapters(*scheme, s)
			var appliedMode string
			appliedMode, err = startupApplyMode(*dataDir, effective, s)
			if err == nil {
				effective.Mode = appliedMode
				// 跃点变更与同步放在同一回滚范围内：同步失败时恢复原跃点，
				// 避免命令行路径留下半应用状态。
				original, adapterErr := s.Adapter(effective.WiredID)
				apply := func() error {
					fresh, snapErr := engine.Net.Snapshot()
					if snapErr != nil {
						return snapErr
					}
					_, syncErr := SyncConfiguration(*dataDir, effective, fresh, true, scheme.Mode)
					return syncErr
				}
				setMetric := engine.Net.SetMetric
				switch appliedMode {
				case "wifi":
					if len(effective.DefaultEgress) > 0 {
						_, err = ApplyDefaultEgressWithEngine(engine, s, effective.DefaultEgress, apply)
					} else {
						// Wireless-only mode: leave NIC metrics untouched.
						err = apply()
					}
				case "wired":
					if len(effective.DefaultEgress) > 0 {
						if order := EgressOrderWithFirst(effective.DefaultEgress, effective.WiredID); len(order) > 0 {
							_, err = ApplyDefaultEgressWithEngine(engine, s, order, apply)
							break
						}
					}
					if adapterErr != nil {
						err = adapterErr
						break
					}
					err = applyWithMetricRollback(original, setMetric, func() error {
						if metricErr := engine.ApplyAdapterMetric(effective.WiredID, 1); metricErr != nil {
							return metricErr
						}
						return apply()
					})
				default:
					if len(effective.DefaultEgress) > 0 {
						_, err = ApplyDefaultEgressWithEngine(engine, s, effective.DefaultEgress, apply)
						break
					}
					if _, _, dualNIC := splitProxyAdapter(effective, s); !dualNIC {
						err = apply()
						break
					}
					plan, planErr := network.MakePriorityPlan(s, effective.WiredID, effective.WifiID)
					if planErr != nil {
						err = planErr
						break
					}
					if adapterErr != nil {
						err = adapterErr
						break
					}
					err = applyWithMetricRollback(original, setMetric, func() error {
						if metricErr := engine.ApplyPriority(plan); metricErr != nil {
							return metricErr
						}
						return apply()
					})
				}
			}
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if *installStartup {
			if err = startup.SetEnabled(true); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
		}
		return
	}
	if (*installStartup || *removeStartup) && !*elevated && !*forceApply {
		if err = startup.SetEnabled(*installStartup); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if scheme, loadErr := (SchemeStore{Root: *dataDir}).Load(); loadErr == nil && scheme != nil {
			scheme.StartOnLogin = *installStartup
			if err = (SchemeStore{Root: *dataDir}).Save(*scheme); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
		}
		return
	}
	if (*installStartup || *removeStartup) && (*elevated || *forceApply) {
		if startupErr := startup.SetEnabled(*installStartup); startupErr != nil {
			logging.AppendRuntimeLog(*dataDir, "提权启动同步开机自启失败："+startupErr.Error())
		} else if scheme, loadErr := (SchemeStore{Root: *dataDir}).Load(); loadErr == nil && scheme != nil {
			scheme.StartOnLogin = *installStartup
			_ = (SchemeStore{Root: *dataDir}).Save(*scheme)
		}
	}
	var guard *instanceGuard
	deadline := time.Now().Add(15 * time.Second)
	for {
		var acquired bool
		var guardErr error
		guard, acquired, guardErr = acquireInstanceGuard(*dataDir)
		if guardErr != nil {
			logging.AppendRuntimeLog(*dataDir, "单实例锁创建失败："+guardErr.Error())
			fmt.Fprintln(os.Stderr, "无法取得单实例锁：", guardErr)
			return
		}
		if acquired {
			break
		}
		if !*allowExisting {
			if *trayOnly {
				return
			}
			response, handshakeErr := notifyExistingInstance(*dataDir, "show")
			if handshakeErr == nil {
				fmt.Printf("Net Router %s 已在运行（PID %d），已请求显示现有窗口\n", response.Version, response.PID)
			} else {
				_ = requestShowExistingWindow(*dataDir)
				fmt.Fprintln(os.Stderr, handshakeErr)
			}
			return
		}
		if time.Now().After(deadline) {
			fmt.Fprintln(os.Stderr, "等待旧实例退出并释放单实例锁超时")
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	defer guard.Close()
	if crashErr := installCrashOutput(*dataDir); crashErr != nil {
		logging.AppendRuntimeLog(*dataDir, "崩溃日志初始化失败："+crashErr.Error())
	}
	// Holding the instance guard, no other sync can be running: an unfinished
	// journal means the previous process died mid-apply.
	if recovered, recoverErr := recoverInterruptedApply(*dataDir); recoverErr != nil {
		logging.AppendRuntimeLog(*dataDir, "启动恢复：未完成的应用事务恢复失败："+recoverErr.Error())
	} else if recovered {
		logging.AppendRuntimeLog(*dataDir, "启动恢复：上次应用中途退出，已恢复状态记录，巡检将重新协调网络")
	}
	cleanupGatewayOrphanState()
	recoverOrphanedNetworkState(*dataDir)
	app := newApp(Engine{Net: network.DefaultNetwork(), Store: Store{Root: *dataDir}})
	app.startup = startup
	// Use the saved skin and contrast mode immediately, before refresh loads
	// settings, so first paint and Acrylic edges match the saved appearance.
	savedSettings, settingsErr := (AppSettingsStore{Root: *dataDir}).Load()
	if settingsErr == nil {
		app.applyAppSettings(savedSettings)
		setHighContrastRendering(savedSettings.HighContrastBackground)
	}
	startHidden := shouldStartHidden(*trayOnly, *elevated, savedSettings)
	app.windowHidden.Store(startHidden)
	logging.AppendRuntimeLog(*dataDir, fmt.Sprintf("窗口启动模式：tray=%t elevated=%t silentStart=%t startHidden=%t", *trayOnly, *elevated, savedSettings.SilentStart, startHidden))
	savedWindow := WindowState{
		X: savedSettings.WindowX, Y: savedSettings.WindowY,
		Width: savedSettings.WindowWidth, Height: savedSettings.WindowHeight,
	}
	name := "Net Router"
	if isElevated() {
		name += " (管理员)"
	}
	mygo.App.SetName(name)
	if !mygo.App.RequestSingleInstanceLock() {
		return
	}
	mygo.App.OnSecondInstance(func(_ []string, _ string) { app.showWindow() })
	mygo.App.WhenReady(func() {
		mygo.Theme.SetSource(mygo.ThemeDark)
		work := mygo.Screen.PrimaryDisplay().WorkArea
		bounds := initialWindowBounds(work)
		restored := false
		if saved, ok := restoredWindowBounds(savedWindow, work); ok {
			bounds, restored = saved, true
		}
		minWidth, minHeight := minimumWindowSize(work)
		app.win = mygo.NewWindow(mygo.WindowOptions{
			Title:     "Net Router",
			X:         bounds.X,
			Y:         bounds.Y,
			Width:     bounds.Width,
			Height:    bounds.Height,
			MinWidth:  minWidth,
			MinHeight: minHeight,
			Hidden:    startHidden,
			// 隐藏系统标题栏，由视图绘制带科技感的自定义顶栏；
			// Acrylic 让窗口背景透出毛玻璃，内容区以半透明渐变覆盖。
			TitleBarStyle:   mygo.TitleBarHidden,
			TitleBarHeight:  barHeight,
			Vibrancy:        platformWindowVibrancy(),
			BackgroundColor: colorHex(skinByID(app.uiTheme).Deep),
			Content:         ui.View(app.view),
		})
		// mygo centers a window whose X and Y are both zero. A genuinely saved
		// top-left position of (0,0) needs an explicit bounds call.
		if restored && bounds.X == 0 && bounds.Y == 0 {
			app.win.SetBounds(bounds)
		}
		app.win.SetActiveAppearance(true)
		installPersistentWindowVibrancy(app.win)
		installDisplayAdaptation(app.win)
		installWindowStatePersistence(app.win, app.saveWindowState, bounds)
		app.win.SetWindowButtonsTheme(mygo.ThemeDark)
		if err := app.win.SetIcon(iconPNG); err != nil {
			app.status = "窗口图标加载失败：" + err.Error()
		}
		mygo.App.OnBeforeQuit(func(event *mygo.QuitEvent) {
			if app.busy {
				event.PreventDefault()
				app.status = "正在处理任务，请完成后再退出"
				app.showWindow()
				if app.win != nil {
					app.win.Invalidate()
				}
				return
			}
			app.autoRetry.mu.Lock()
			app.quitting = true
			app.autoRetry.mu.Unlock()
			app.stopAutoApplyRetry()
			app.stopBackground()
			app.restoreTempFailoverMetric()
			if app.tray != nil {
				app.tray.Destroy()
				app.tray = nil
			}
		})
		if err := app.startTray(); err != nil {
			app.status = "托盘初始化失败：" + err.Error()
			app.windowHidden.Store(false)
			app.win.Show()
		}
		app.startInstanceSignalMonitor()
		app.startTrafficMonitor()
		app.startNetMonitor()
		app.refresh()
		// The login task is only one way to open the application. A manual
		// launch must also reconcile an enabled scheme and keep its network
		// watcher alive; otherwise a Wi-Fi disconnect leaves the proxy nodes
		// bound to the old interface until the next explicit apply.
		scheme, schemeErr := (SchemeStore{Root: *dataDir}).Load()
		if schemeErr != nil {
			logging.AppendRuntimeLog(*dataDir, "启动读取网络方案失败："+schemeErr.Error())
		}
		if shouldReconcileOnLaunch(*forceApply || (*autoApply && !*trayOnly), savedSettings, scheme) {
			// waitAndApplyScheme starts startRouteWatch() once initial apply finishes,
			// avoiding a duplicate startup sync race between routeWatch and waitAndApplyScheme.
			go app.waitAndApplyScheme()
		} else {
			app.startRouteWatch()
		}
	})
	// Guarantee network cleanup on SIGINT/SIGTERM or unhandled Go panic.
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		logging.AppendRuntimeLog(*dataDir, fmt.Sprintf("收到系统终止信号(%v)，正在清理透明网关并还原网络", sig))
		app.stopBackground()
		app.restoreTempFailoverMetric()
		os.Exit(0)
	}()
	defer func() {
		if r := recover(); r != nil {
			appendCrashStack(*dataDir, fmt.Sprintf("主进程未捕获异常(%v)", r), debug.Stack())
			logging.AppendRuntimeLog(*dataDir, fmt.Sprintf("主进程发生未捕获异常(%v)，正在紧急还原网络", r))
			app.stopBackground()
			app.restoreTempFailoverMetric()
			restoreNetworkAfterGatewayCrash(*dataDir, fmt.Sprintf("主进程异常崩溃(%v)", r))
			os.Exit(2)
		}
	}()
	if err = mygo.App.Run(); err != nil {
		app.stopBackground()
		app.restoreTempFailoverMetric()
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// shouldStartHidden reports whether the main window should start hidden in the
// system tray. Explicit --tray always starts hidden; explicit --elevated (from
// UAC relaunch inside the UI) opens the window; otherwise SilentStart applies.
func shouldStartHidden(trayOnly, elevated bool, settings AppSettings) bool {
	if trayOnly {
		return true
	}
	if elevated {
		return false
	}
	return settings.SilentStart
}

// shouldReconcileOnLaunch reports whether launch should immediately reconcile
// the saved network scheme. Explicit --force-apply (after UAC relaunch) always
// applies; otherwise it follows AppSettings.AutoApplyOnStart independently of
// the Windows logon task ("开机自启").
func shouldReconcileOnLaunch(forceApply bool, settings AppSettings, scheme *DesktopScheme) bool {
	if forceApply {
		return true
	}
	return settings.AutoApplyOnStart && scheme != nil && scheme.Enabled
}

// startupApplyMode chooses the mode the elevated startup path applies. It
// mirrors resolveEffectiveMode: when the wired adapter is unavailable and the
// wireless adapter is up, the wireless line temporarily carries traffic while
// the persisted scheme mode stays unchanged. It reads the saved AutoFallback
// setting so a disabled fallback is not re-enabled by the login task.
func startupApplyMode(dataRoot string, scheme DesktopScheme, snapshot network.Snapshot) (string, error) {
	if scheme.Mode == "wifi" {
		return "wifi", nil
	}
	scheme = resolveSchemeAdapters(scheme, snapshot)
	wiredUsable := adapterCarriesTraffic(snapshot, scheme.WiredID)
	wifiUsable := scheme.WifiID != "" && scheme.WifiID != scheme.WiredID && adapterCarriesTraffic(snapshot, scheme.WifiID)
	if !wiredUsable && wifiUsable {
		return "wifi", nil
	}
	if scheme.Mode == "wired" {
		return "wired", nil
	}
	// Single-NIC wired split is a first-class operating mode, not a fallback.
	if wiredUsable {
		return "split", nil
	}
	return "", fmt.Errorf("暂无可用网络")
}

func defaultDataDir(executable string) string {
	exeDir := filepath.Dir(executable)
	// Release artifacts under build/release-* are shipped user binaries and
	// must read the real user config directory instead of an empty checkout data/.
	if !strings.HasPrefix(strings.ToLower(filepath.Base(exeDir)), "release-") {
		probe := exeDir
		for depth := 0; depth < 5; depth++ {
			if _, err := os.Stat(filepath.Join(probe, "mygo.json")); err == nil {
				return filepath.Join(probe, "data")
			}
			parent := filepath.Dir(probe)
			if parent == probe {
				break
			}
			probe = parent
		}
	}
	if configRoot, err := os.UserConfigDir(); err == nil {
		return filepath.Join(configRoot, "Net Router")
	}
	return filepath.Join(exeDir, "data")
}
