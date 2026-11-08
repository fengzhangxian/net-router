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
	"path/filepath"
	"strings"
)

func Run() {
	snapshotPath := flag.String("snapshot", "", "只读导出 IPv4 网络状态 JSON")
	dataDir := flag.String("data-dir", "", "备份目录")
	trayOnly := flag.Bool("tray", false, "启动到系统托盘")
	autoApply := flag.Bool("auto-apply", false, "启动后自动应用已保存方案")
	applyScheme := flag.Bool("apply-scheme", false, "以管理员权限应用已保存方案")
	saveScheme := flag.Bool("save-scheme", false, "保存双网卡分流方案")
	wiredName := flag.String("wired", "", "主有线网卡名称")
	wifiName := flag.String("wifi", "", "备用无线网卡名称")
	profileSource := flag.String("profile", "", "展开节点后的代理 YAML 文件")
	companyDNS := flag.String("company-dns", "", "回退 DNS")
	exclusions := flag.String("exclusions", defaultExclusions, "每行一个排除网段")
	installStartup := flag.Bool("install-startup", false, "安装最高权限开机任务")
	removeStartup := flag.Bool("remove-startup", false, "删除最高权限开机任务")
	_ = flag.Bool("elevated", false, "由 UAC 启动的窗口")
	enableLocation := flag.Bool("enable-desktop-location", false, "允许桌面程序访问位置信息")
	allowExisting := flag.Bool("allow-existing", false, "替换正在退出的普通权限实例")
	flag.Parse()
	if *enableLocation {
		if err := enableDesktopLocationAccess(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("desktop location access enabled")
		return
	}
	if *snapshotPath != "" {
		s, err := (network.WindowsNetwork{}).Snapshot()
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
	startup := WindowsStartup{Executable: exe, DataDir: *dataDir}
	if *saveScheme {
		s, err := (network.WindowsNetwork{}).Snapshot()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		var wired, wifi *network.Adapter
		for i := range s.Adapters {
			if s.Adapters[i].Name == *wiredName {
				wired = &s.Adapters[i]
			}
			if s.Adapters[i].Name == *wifiName {
				wifi = &s.Adapters[i]
			}
		}
		if wired == nil || wifi == nil || wired.Kind != "Ethernet" || wifi.Kind != "Wi-Fi" {
			fmt.Fprintln(os.Stderr, "未找到选择的有线或 Wi-Fi 物理网卡")
			os.Exit(1)
		}
		scheme := DesktopScheme{
			ID: "default", Name: "智能分流", Mode: "split", Enabled: true,
			WiredID: wired.ID, WiredName: wired.Name, WifiID: wifi.ID, WifiName: wifi.Name,
			ProfileSource: *profileSource, CompanyDNS: *companyDNS, ProfileExclusions: *exclusions,
			FailoverToWired: true, StartOnLogin: true,
		}
		if scheme.CompanyDNS == "" {
			for _, address := range wired.DNS {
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
		fmt.Printf("saved scheme: wired=%s wifi=%s profile=%s\n", wired.Name, wifi.Name, scheme.ProfileSource)
		return
	}
	if *applyScheme {
		scheme, err := (SchemeStore{Root: *dataDir}).Load()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if scheme == nil || !scheme.Enabled {
			fmt.Fprintln(os.Stderr, "没有已启用的双网卡方案")
			os.Exit(1)
		}
		engine := Engine{Net: network.WindowsNetwork{}, Store: Store{Root: *dataDir}}
		s, err := engine.Net.Snapshot()
		effective := *scheme
		if err == nil {
			if scheme.Mode == "wired" {
				err = engine.ApplyAdapterMetric(scheme.WiredID, 1)
			} else {
				wifi, readErr := s.Adapter(scheme.WifiID)
				if readErr == nil && wifi.Up {
					var plan network.PriorityPlan
					plan, err = network.MakePriorityPlan(s, scheme.WiredID, scheme.WifiID)
					if err == nil {
						err = engine.ApplyPriority(plan)
					}
				} else if scheme.FailoverToWired {
					effective.Mode = "wired"
					err = engine.ApplyAdapterMetric(scheme.WiredID, 1)
				} else if readErr != nil {
					err = readErr
				} else {
					err = fmt.Errorf("备用无线网卡未连接")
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
		if s, err = engine.Net.Snapshot(); err == nil {
			_, err = SyncConfiguration(*dataDir, effective, s, true, scheme.Mode)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *installStartup || *removeStartup {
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
	app := newApp(Engine{Net: network.WindowsNetwork{}, Store: Store{Root: *dataDir}})
	app.startup = startup
	name := "Net Router"
	if isElevated() {
		name += " (管理员)"
	}
	mygo.App.SetName(name)
	if !*allowExisting && anotherNetRouterRunning() {
		_ = requestShowExistingWindow(*dataDir)
		return
	}
	if !mygo.App.RequestSingleInstanceLock() {
		return
	}
	mygo.App.OnSecondInstance(func(_ []string, _ string) { app.showWindow() })
	mygo.App.WhenReady(func() {
		mygo.Theme.SetSource(mygo.ThemeDark)
		app.win = mygo.NewWindow(mygo.WindowOptions{Title: "Net Router · 网络与路由管理", Width: 1180, Height: 820, MinWidth: 1040, MinHeight: 740, Hidden: *trayOnly, Content: ui.View(app.view)})
		app.win.SetWindowButtonsTheme(mygo.ThemeDark)
		if err := app.win.SetIcon(iconPNG); err != nil {
			app.status = "窗口图标加载失败：" + err.Error()
		}
		if err := app.startTray(); err != nil {
			app.status = "托盘初始化失败：" + err.Error()
			app.win.Show()
		}
		app.startInstanceSignalMonitor()
		app.startTopologyWatch()
		app.refresh()
		if *autoApply {
			go app.waitAndApplyScheme()
		}
	})
	if err = mygo.App.Run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func defaultDataDir(executable string) string {
	exeDir := filepath.Dir(executable)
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
	if configRoot, err := os.UserConfigDir(); err == nil {
		return filepath.Join(configRoot, "Net Router")
	}
	return filepath.Join(exeDir, "data")
}
