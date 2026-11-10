package app

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/egoist/mygo/ui"
	"net-router/internal/network"
)

func (a *App) view(c *ui.Context) {
	c.SetTheme(appTheme())
	a.bindShortcuts(c)
	if c.Vibrancy() {
		// 窗口启用了系统材质：根节点不画背景，让毛玻璃透出。
		c.Root().Background(ui.Transparent)
	} else {
		c.Root().Background(deep)
	}
	bar := c.TitleBar()
	ui.Row(c).Fill().AlignItems(ui.Stretch).Children(func() {
		a.sidebar(c, bar)
		a.workspace(c, bar)
	})
}

// sidebar 绘制左侧导航：品牌区、页面导航、当前模式与托盘操作。
func (a *App) sidebar(c *ui.Context, bar ui.TitleBar) {
	side := ui.Column(c).Width(sideWidth).FillHeight().Shrink(0)
	alpha := a.overlayAlpha()
	if c.Vibrancy() {
		side.LinearGradient(ui.LinearGradient{Angle: 180, Stops: []ui.GradientStop{
			{Color: ui.RGBA(9, 17, 24, alpha*0.98), At: 0},
			{Color: ui.RGBA(6, 12, 17, alpha*0.92), At: 1},
		}})
	} else {
		side.Background(ui.RGBA(10, 20, 27, alpha))
	}
	side.Draw(func(p *ui.Painter, r ui.Rect) {
		p.Line(r.X+r.W-1, r.Y, r.X+r.W-1, r.Y+r.H, 1, line)
		p.FillRadialGradient(ui.Rect{X: r.X - 140, Y: r.Y + r.H - 400, W: 420, H: 420},
			ui.RadialGradient{Stops: []ui.GradientStop{{Color: ui.RGBA(63, 232, 180, 0.08), At: 0}, {Color: ui.Transparent, At: 1}}}, 0)
	})
	side.Children(func() {
		ui.Row(c).Height(barHeight).Shrink(0).Padding(0, 16, 0, 16+bar.Left).Gap(11).
			AlignItems(ui.Center).DragWindow().Children(func() {
			ui.Box(c).Size(32, 32).Radius(10).Center().
				LinearGradient(ui.LinearGradient{Angle: 135, From: teal, To: blue}).
				Shadow(0, 4, 18, 0, ui.RGBA(63, 232, 180, 0.35)).Children(func() {
				ui.Image(c, logo).Width(22).Height(22)
			})
			ui.Column(c).Gap(0).Children(func() {
				ui.Text(c, "Net Router").FontSize(15).Bold()
				ui.Text(c, "双线路智能管理").FontSize(10).TextColor(muted)
			})
		})
		ui.Column(c).Shrink(0).Padding(14, 12, 10).Gap(3).Children(func() {
			for index, title := range pageTitles {
				index, title := index, title
				a.navItem(c, index, title)
			}
		})
		ui.Column(c).Grow(1)
		ui.Column(c).Shrink(0).Padding(0, 14, 0, 14).Gap(8).Children(func() {
			a.modeCard(c)
			ui.Button(c, "收起到托盘").FillWidth().Height(34).Radius(9).
				Disabled(a.tray == nil).OnClick(func() { a.win.Hide() })
			ui.Text(c, "Net Router "+Version).FontSize(10).TextColor(muted)
		})
	})
}

// workspace 绘制右侧工作区：顶栏、页面标题、页面内容与状态栏。
func (a *App) workspace(c *ui.Context, bar ui.TitleBar) {
	vibrant := c.Vibrancy()
	main := ui.Column(c).Grow(1).MinWidth(0).FillHeight()
	main.Draw(func(p *ui.Painter, r ui.Rect) { drawAmbient(p, r, vibrant, a.overlayAlpha()) })
	main.Children(func() {
		a.topBar(c, bar)
		ui.Row(c).FillWidth().Shrink(0).Padding(18, pagePadding, 0).Gap(12).
			AlignItems(ui.Center).Children(func() {
			ui.Box(c).Width(3).Height(24).Radius(2).
				LinearGradient(ui.LinearGradient{Angle: 90, From: teal, To: cyan}).
				Shadow(0, 0, 12, 0, ui.RGBA(63, 232, 180, 0.45))
			ui.Column(c).Gap(2).Grow(1).Children(func() {
				ui.Text(c, pageTitles[a.page]).FontSize(23).Bold()
				ui.Text(c, pageSubtitle(a.page)).FontSize(12).TextColor(muted).SingleLine()
			})
		})
		ui.Column(c).Grow(1).FillWidth().Padding(16, pagePadding, 0).Children(func() {
			switch a.page {
			case pageOverview:
				a.overview(c)
			case pageDualNetwork:
				a.dualNetwork(c)
			case pagePrograms:
				a.programsPage(c)
			case pageDomainRouting:
				a.domainRulesPage(c)
			case pageRules:
				a.rulesPage(c)
			case pageDiagnostics:
				a.diagnostics(c)
			case pageNetworkDiagnostics:
				a.networkDiagnostics(c)
			case pageDNS:
				a.dnsPage(c)
			case pageSettings:
				a.settings(c)
			}
		})
		a.statusBar(c)
	})
}

// topBar 是可拖动的标题栏：面包屑、线路状态灯、管理员与刷新操作。
func (a *App) topBar(c *ui.Context, bar ui.TitleBar) {
	ui.Row(c).Height(barHeight).Shrink(0).AlignItems(ui.Center).
		Padding(0, 12+bar.Right, 0, pagePadding).Gap(8).Children(func() {
		ui.Row(c).Gap(6).AlignItems(ui.Center).DragWindow().Children(func() {
			ui.Text(c, "NET ROUTER").FontSize(9.5).Bold().LetterSpacing(1.8).
				TextColor(ui.RGBA(120, 220, 210, 0.75))
			ui.Text(c, "/").FontSize(10).TextColor(ui.RGBA(140, 170, 185, 0.6))
			ui.Text(c, pageTitles[a.page]).FontSize(11).TextColor(muted)
		})
		ui.Box(c).Grow(1).Height(barHeight).DragWindow()
		connectionPill(c, "主线路", a.adapterUp(a.wired))
		connectionPill(c, "无线", a.adapterUp(a.wifi))
		if a.snapshot.Elevated {
			ui.Row(c).Shrink(0).Gap(6).Padding(5, 10).Radius(10).AlignItems(ui.Center).
				Background(ui.RGBA(63, 232, 180, 0.10)).Border(1, ui.RGBA(63, 232, 180, 0.28)).Children(func() {
				statusLed(c, teal, 5)
				ui.Text(c, "管理员").FontSize(11).TextColor(teal)
			})
		} else {
			ui.Button(c, "启用管理员功能").Height(30).Radius(8).OnClick(func() {
				if err := requestElevation(a.engine.Store.Root); err != nil {
					a.status = err.Error()
				} else {
					a.quit()
				}
			})
		}
		ui.Button(c, "刷新").Height(30).Radius(8).Disabled(a.busy).Tooltip("F5").OnClick(a.refresh)
	})
}

// statusBar 是底部状态条：状态灯、状态文字、快捷键提示与更新时间。
func (a *App) statusBar(c *ui.Context) {
	ui.Row(c).FillWidth().Shrink(0).Padding(10, pagePadding, 14, pagePadding).Children(func() {
		ui.Row(c).FillWidth().Padding(9, 14).Gap(10).Radius(10).AlignItems(ui.Center).
			Background(ui.RGBA(9, 18, 24, 0.72)).Border(1, ui.RGBA(120, 190, 214, 0.12)).Children(func() {
			color := teal
			text := strings.TrimSpace(a.status)
			switch {
			case a.busy:
				color = warning
				if text == "" {
					text = "正在处理，请稍候…"
				}
			case text == "":
				color = muted
				text = "就绪 · 变更后自动同步"
			}
			statusLed(c, color, 6)
			ui.Text(c, text).FontSize(11.5).TextColor(ink).Grow(1).SingleLine()
			ui.Text(c, "Ctrl+1–9 切换 · F5 刷新").FontSize(10).TextColor(muted)
			ui.Text(c, "更新 "+fallbackText(a.lastRefresh, "--:--:--")).FontSize(10).TextColor(muted)
		})
	})
}

// card 是页面中的玻璃面板：半透明底、渐变描边与柔和投影。
func card(c *ui.Context, title, subtitle string, body func()) ui.Element {
	panelCard := ui.Column(c).FillWidth().Padding(18).Gap(12).Radius(14).
		Background(panel).Border(1, line).
		Shadow(0, 18, 44, -16, ui.RGBA(0, 0, 0, 0.55))
	panelCard.BorderLinearGradient(ui.LinearGradient{Angle: 135, Stops: []ui.GradientStop{
		{Color: ui.RGBA(120, 232, 220, 0.24), At: 0},
		{Color: ui.RGBA(120, 190, 220, 0.08), At: 0.5},
		{Color: ui.RGBA(80, 140, 220, 0.18), At: 1},
	}})
	panelCard.Children(func() {
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Box(c).Width(3).Height(14).Radius(2).Background(teal)
			ui.Text(c, title).Bold().FontSize(16).SingleLine()
		})
		if subtitle != "" {
			ui.Text(c, subtitle).FontSize(12).TextColor(muted)
		}
		body()
	})
	return panelCard
}

// metric 是指标卡：顶部强调线、状态灯、数值与说明。
func metric(c *ui.Context, title, value, detail string, color ui.Color) {
	ui.Column(c).Grow(1).Padding(14).Gap(5).Radius(12).
		Background(ui.RGBA(18, 32, 42, 0.70)).Border(1, ui.RGBA(120, 190, 214, 0.12)).
		Draw(func(p *ui.Painter, r ui.Rect) {
			p.FillGradient(ui.Rect{X: r.X + 14, Y: r.Y, W: 46, H: 2},
				ui.LinearGradient{Angle: 90, From: color, To: ui.Transparent}, 1)
			p.FillRadialGradient(ui.Rect{X: r.X + r.W - 90, Y: r.Y - 40, W: 180, H: 140},
				ui.RadialGradient{Stops: []ui.GradientStop{{Color: color.Alpha(0.10), At: 0}, {Color: ui.Transparent, At: 1}}}, 0)
		}).Children(func() {
		ui.Row(c).Gap(7).AlignItems(ui.Center).Children(func() {
			statusLed(c, color, 5)
			ui.Text(c, title).FontSize(11).TextColor(muted).SingleLine()
		})
		ui.Text(c, value).FontSize(20).Bold().TextColor(color).SingleLine()
		ui.Text(c, detail).FontSize(11).TextColor(muted).SingleLine()
	})
}

func (a *App) overview(c *ui.Context) {
	ui.Scroll(c).Fill().Children(func() {
		ui.Column(c).FillWidth().Gap(14).Children(func() {
			upWired := a.adapterUp(a.wired)
			upWifi := a.adapterUp(a.wifi)
			ui.Row(c).FillWidth().Gap(10).Children(func() {
				metric(c, a.displayWiredName(), connectionText(upWired), a.wired, statusColor(upWired))
				metric(c, a.displayWifiName(), connectionText(upWifi), a.wifi, statusColor(upWifi))
				metric(c, "活动路由", fmt.Sprintf("%d", len(a.snapshot.Routes)), "Windows IPv4", blue)
				metric(c, "IPv6 出口", a.ipv6GuardValue(), a.ipv6GuardDetail(), teal)
			})
			card(c, "一键切换", "切换会在数秒内保存方案并自动恢复专用路由。", func() {
				ui.Row(c).FillWidth().Gap(10).Children(func() {
					primaryButton(c, "智能分流").Grow(1).Disabled(a.busy).OnClick(a.applyAndSaveScheme)
					ui.Button(c, "主线路优先").Grow(1).Disabled(a.busy).OnClick(a.applyWiredMode)
				})
				if a.currentEffectiveMode() == "wifi" {
					ui.Text(c, "当前为仅无线临时模式：主有线不可用，直连与代理流量全部通过"+a.displayWifiName()+"。").FontSize(12).TextColor(blue)
				}
				if ui.Checkbox(c, &a.autoApply, "开机自动应用当前方案").Changed() {
					a.setStartup(a.autoApply)
				}
			})
			card(c, "使用状态", "", func() {
				ui.Text(c, a.usageSummary()).FontSize(14)
				if ui.Checkbox(c, &a.autoFallback, "实验性：自动探测并回退到主线路").Changed() {
					a.saveAppSettings()
				}
				ui.Text(c, "开启后，无线或代理隧道异常时临时由主线路承载；恢复后自动回到智能分流。").FontSize(11).TextColor(muted)
				if len(a.syncWarnings) > 0 {
					ui.Text(c, "待处理："+strings.Join(a.syncWarnings, "；")).FontSize(12).TextColor(warning)
				}
				if a.profileInfo != "" {
					ui.Text(c, a.profileInfo).FontSize(12).TextColor(muted)
				}
			})
			card(c, "快速开始", "", func() {
				steps := []string{
					"1. 在“双线路”选择主有线和备用无线，确认当前模式。",
					"2. 粘贴订阅地址并检查，自动生成并加载 FlClash 运行配置。",
					"3. 在“访问规则”添加新域名或 IP，选择它应走的网卡。",
					"4. 用“线路诊断”输入目标，确认实际出口后再访问。",
				}
				for _, step := range steps {
					ui.Text(c, step).FontSize(13)
				}
			})
		})
	})
}

func (a *App) dualNetwork(c *ui.Context) {
	ui.Scroll(c).Fill().Children(func() {
		ui.Column(c).FillWidth().Gap(14).Children(func() {
			card(c, "01  选择双网卡", "代理节点绑定无线网卡，直连和默认流量使用主有线。", func() {
				a.nicSelectors(c)
			})
			card(c, "02  连接订阅", "可添加多个订阅源，按优先级合并节点、代理组和规则；单源失败时使用其本地缓存。", func() {
				for index := range a.subscriptions {
					source := &a.subscriptions[index]
					kind, detail := "本地 YAML", source.ProfileSource
					if source.URL != "" {
						kind, detail = "动态订阅", source.URL
					}
					ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
						if ui.Checkbox(c, &source.Enabled, source.Name).Changed() {
							a.persistSubscriptionSources("订阅源启用状态已保存")
						}
						ui.Text(c, kind).FontSize(11).TextColor(muted)
						ui.Button(c, "编辑").Disabled(a.busy).OnClick(func() { a.editSubscriptionSource(index) })
						ui.Button(c, "上移").Disabled(a.busy || index == 0).OnClick(func() { a.moveSubscriptionSource(index, -1) })
						ui.Button(c, "下移").Disabled(a.busy || index == len(a.subscriptions)-1).OnClick(func() { a.moveSubscriptionSource(index, 1) })
						ui.Button(c, "删除").Disabled(a.busy).OnClick(func() { a.removeSubscriptionSource(index) })
					})
					ui.Text(c, detail).FontSize(10).TextColor(muted).SingleLine()
				}
				ui.Row(c).FillWidth().Gap(8).AlignItems(ui.End).Children(func() {
					ui.TextInput(c, &a.subscriptionFormName).Label("名称").Placeholder("可选").Width(130)
					ui.TextInput(c, &a.subscriptionFormURL).Label("订阅地址").Placeholder("https://…").Grow(1)
					ui.TextInput(c, &a.subscriptionFormSource).Label("本地 YAML").Placeholder("D:\\proxy.yaml").Grow(1)
					label := "添加"
					if a.subscriptionEditing >= 0 {
						label = "保存修改"
					}
					ui.Button(c, label).Disabled(a.busy).OnClick(a.addSubscriptionSource)
					if a.subscriptionEditing >= 0 {
						ui.Button(c, "取消编辑").OnClick(a.cancelSubscriptionEdit)
					}
				})
				ui.Text(c, "订阅地址默认隐藏敏感参数时不便核对，现已直接显示；点击“编辑”可修改现有订阅源。").FontSize(11).TextColor(muted)
				ui.Row(c).FillWidth().Gap(8).AlignItems(ui.End).Children(func() {
					ui.Button(c, "检查订阅").Disabled(a.busy).OnClick(a.validateProfile)
					ui.Button(c, "回滚上一版").Disabled(a.busy).OnClick(a.rollbackSubscription)
				})
				if a.subscriptionInfo != "" {
					ui.Text(c, a.subscriptionInfo).TextColor(teal).FontSize(12)
				}
				if a.subscriptionDiff != "" {
					ui.Text(c, a.subscriptionDiff).FontSize(11).TextColor(muted)
				}
				ui.Row(c).Gap(8).Children(func() {
					primaryButton(c, "生成并自动应用").Disabled(a.busy).OnClick(a.generateProfileNow)
					ui.Button(c, "导出 YAML").Disabled(a.busy).OnClick(a.exportProfile)
				})
				ui.Text(c, "智能分流文件  "+filepath.Join(a.engine.Store.Root, "flclash-split-runtime.yaml")).FontSize(10).TextColor(muted)
				ui.Text(c, "有线应急文件  "+filepath.Join(a.engine.Store.Root, "flclash-wired-runtime.yaml")).FontSize(10).TextColor(muted)
				ui.Text(c, "只加载 Net Router 动态运行配置，不修改 FlClash 的程序、订阅或节点文件。").FontSize(11).TextColor(muted)
			})
			a.renderApplyPlan(c)
			card(c, "03  应用", "备用线路不可用时可启用实验性自动回退；FlClash 退出后流量回落到主有线。", func() {
				if ui.Checkbox(c, &a.autoApply, "开机后自动应用当前方案").Changed() {
					a.setStartup(a.autoApply)
				}
				if ui.Checkbox(c, &a.autoFallback, "实验性：自动探测并回退到主线路").Changed() {
					a.saveAppSettings()
				}
				ui.Row(c).Gap(10).Children(func() {
					primaryButton(c, "应用智能分流").Disabled(a.busy).OnClick(a.applyAndSaveScheme)
					ui.Button(c, "主线路优先").Disabled(a.busy).OnClick(a.applyWiredMode)
				})
				if a.currentEffectiveMode() == "wifi" {
					ui.Text(c, "当前仅无线可用：应用会生成 Wi-Fi 运行配置、清除旧专用路由并继续保护 IPv6 出口。").FontSize(12).TextColor(blue)
				}
				if a.preview != "" && a.showAdvanced {
					ui.Text(c, a.preview).FontSize(12).TextColor(muted)
				}
			})
		})
	})
}

func (a *App) nicSelectors(c *ui.Context) {
	if a.wiredChoice == "" {
		a.wiredChoice = a.displayWiredName()
	}
	if a.wifiChoice == "" {
		a.wifiChoice = a.displayWifiName()
	}
	ui.Row(c).FillWidth().Gap(16).Children(func() {
		wiredSelect := ui.Select(c, &a.wiredChoice, a.adapterDisplayNames("Ethernet")).Label("主线路网卡").Width(270)
		wifiSelect := ui.Select(c, &a.wifiChoice, a.adapterDisplayNames("Wi-Fi")).Label("无线线路网卡").Width(270)
		if wiredSelect.Changed() {
			if adapter, err := a.named(a.wiredChoice); err == nil {
				a.wired = adapter.Name
			}
		}
		if wifiSelect.Changed() {
			if adapter, err := a.named(a.wifiChoice); err == nil {
				a.wifi = adapter.Name
			}
		}
	})
}

func (a *App) programsPage(c *ui.Context) {
	ui.Column(c).Fill().Gap(12).Children(func() {
		card(c, "应用程序分流", "程序名精确匹配进程；选择“proxy”时使用指定代理组，选择“direct”时绕过代理。同名规则会自动更新。", func() {
			ui.Row(c).FillWidth().Gap(8).AlignItems(ui.End).Children(func() {
				ui.TextInput(c, &a.programProcess).Label("程序名").Placeholder("例如 app.exe").Width(230)
				ui.Select(c, &a.programMode, []string{"direct", "proxy"}).Label("线路").Width(150)
				if a.programMode == "proxy" {
					ui.Select(c, &a.programProxyGroup, a.proxyGroups).Label("代理组").Width(220)
				}
				primaryButton(c, "添加并应用").Disabled(a.busy || a.programProcess == "" || (a.programMode == "proxy" && a.programProxyGroup == "")).OnClick(a.addProgramRule)
			})
			ui.Row(c).FillWidth().Gap(8).AlignItems(ui.End).Children(func() {
				ui.TextInput(c, &a.programPath).Label("完整路径（可选）").Placeholder(`C:\Program Files\App\app.exe`).Grow(1)
				ui.TextInput(c, &a.programSHA256).Label("SHA-256（可选）").Width(280)
				ui.TextInput(c, &a.programPublisher).Label("发布者（可选）").Width(200)
			})
			ui.Text(c, "完整路径按 PROCESS-PATH 匹配。SHA-256 与签名发布者在保存和生成配置时校验；发布者需填写证书 CN 或组织全名，如 Microsoft Corporation。").FontSize(11).TextColor(muted)
			ui.Row(c).FillWidth().Gap(8).AlignItems(ui.End).Children(func() {
				ui.Select(c, &a.windowChoice, a.windowChoices).Label("从运行窗口识别").Grow(1)
				ui.Button(c, "使用所选窗口").Disabled(a.windowChoice == "").OnClick(a.useSelectedWindowProgram)
				ui.Button(c, "刷新窗口").OnClick(a.refreshWindowPrograms)
				ui.Button(c, "3 秒后捕获").Disabled(a.busy || a.capturingWindow).OnClick(a.captureForegroundProgram)
			})
			ui.Text(c, "“3 秒后捕获”会隐藏本窗口；请在倒计时内切换到目标程序。").FontSize(11).TextColor(muted)
		})
		ui.Row(c).FillWidth().Gap(8).Children(func() {
			ui.TextInput(c, &a.programFilter).Placeholder("筛选程序、线路或代理组…").Grow(1)
			ui.Button(c, "启用 / 停用").Disabled(a.busy).OnClick(a.toggleSelectedProgramRule)
			ui.Button(c, "删除所选").Disabled(a.busy).OnClick(a.deleteSelectedProgramRule)
		})
		programs := a.filteredPrograms()
		a.programState.Selected = &a.programSelected
		a.programState.Key = func(row int) any {
			if row >= 0 && row < len(programs) {
				return programs[row].ID
			}
			return row
		}
		columns := []ui.TableColumn{
			{Title: "程序", Width: 190},
			{Title: "路径", Width: 300},
			{Title: "线路", Width: 140},
			{Title: "代理组", Width: 190},
			{Title: "状态", Width: 80},
		}
		table := ui.Table(c, &a.programState, columns, len(programs), func(row, column int) {
			program := programs[row]
			line := "直连"
			if program.Mode == "proxy" {
				line = "FlClash 代理"
			}
			values := []string{program.Process, fallbackText(program.Path, "按进程名"), line, program.ProxyGroup, enabledText(program.Enabled)}
			ui.Text(c, values[column]).SingleLine()
		}).FillWidth()
		if len(programs) == 0 {
			table.Height(120)
			emptyState(c, "还没有程序分流规则", "填写程序名并选择线路，点击“添加并应用”即可创建。")
		} else {
			table.Grow(1)
		}
	})
}

func (a *App) domainRulesPage(c *ui.Context) {
	ui.Column(c).Fill().Gap(12).Children(func() {
		card(c, "域名分流", "输入域名、单个 IPv4 或 CIDR，选择直连或指定 FlClash 代理组。域名规则会同时覆盖其子域名。", func() {
			ui.Row(c).FillWidth().Gap(8).AlignItems(ui.End).Children(func() {
				ui.TextInput(c, &a.domainTarget).Label("域名或 IP").Placeholder("例如 api.example.com 或 47.0.0.0/9").Width(330)
				ui.Select(c, &a.domainMode, []string{"direct", "proxy"}).Label("线路").Width(150)
				if a.domainMode == "proxy" {
					ui.Select(c, &a.domainProxyGroup, a.proxyGroups).Label("代理组").Width(220)
				}
				primaryButton(c, "添加并应用").
					Disabled(a.busy || a.domainTarget == "" || (a.domainMode == "proxy" && a.domainProxyGroup == "")).
					OnClick(a.addDomainRule)
			})
			ui.Text(c, "单个 IP 会按 /32 匹配；CIDR 必须填写网络地址。保存后立即同步路由与代理配置。").
				FontSize(11).TextColor(muted)
		})
		ui.Row(c).FillWidth().Gap(8).Children(func() {
			ui.TextInput(c, &a.domainFilter).Placeholder("筛选域名、IP、线路或代理组…").Grow(1)
			ui.Button(c, "启用 / 停用").Disabled(a.busy).OnClick(a.toggleSelectedDomainRule)
			ui.Button(c, "删除所选").Disabled(a.busy).OnClick(a.deleteSelectedDomainRule)
		})
		rules := a.filteredDomainRules()
		a.domainState.Selected = &a.domainSelected
		a.domainState.Key = func(row int) any {
			if row >= 0 && row < len(rules) {
				return rules[row].ID
			}
			return row
		}
		columns := []ui.TableColumn{
			{Title: "目标", Width: 330},
			{Title: "类型", Width: 90},
			{Title: "线路", Width: 150},
			{Title: "代理组", Width: 230},
			{Title: "状态", Width: 90},
		}
		table := ui.Table(c, &a.domainState, columns, len(rules), func(row, column int) {
			rule := rules[row]
			line := "直连"
			if rule.Mode == "proxy" {
				line = "FlClash 代理"
			}
			values := []string{rule.Target, rule.Kind, line, rule.ProxyGroup, enabledText(rule.Enabled)}
			ui.Text(c, values[column]).SingleLine()
		}).FillWidth()
		if len(rules) == 0 {
			table.Height(120)
			emptyState(c, "还没有域名分流规则", "输入域名或 IP，选择线路后点击“添加并应用”。")
		} else {
			table.Grow(1)
		}
	})
}

func (a *App) rulesPage(c *ui.Context) {
	ui.Column(c).Fill().Gap(12).Children(func() {
		card(c, "新增访问目标", "域名会包含所有子域名；IPv4 可自动补全为已配置网段或按地址边界计算 CIDR。保存后立即同步路由和代理配置。", func() {
			ui.Row(c).FillWidth().Gap(8).Children(func() {
				ui.TextInput(c, &a.ruleMatch).Label("域名或 IP").Placeholder("输入域名、单个 IP 或 CIDR").Width(310)
				ui.Select(c, &a.ruleTarget, a.routeTargetNames()).Label("走哪张网卡").Width(210)
				ui.TextInput(c, &a.ruleDNS).Label("解析 DNS").Placeholder("留空自动选择").Width(160)
				primaryButton(c, "添加并应用").Disabled(a.busy).OnClick(a.addAccessRule)
			})
			ui.Checkbox(c, &a.ruleAutoNetwork, "输入单个 IPv4 时自动补全网络位")
		})
		ui.Row(c).FillWidth().Gap(8).Children(func() {
			ui.TextInput(c, &a.ruleFilter).Placeholder("筛选域名、IP 或网卡…").Grow(1)
			ui.Button(c, "启用 / 停用").Disabled(a.busy).OnClick(a.toggleSelectedRule)
			ui.Button(c, "删除所选").Disabled(a.busy).OnClick(a.deleteSelectedRule)
		})
		rules := a.filteredRules()
		a.ruleState.Selected = &a.ruleSelected
		a.ruleState.Key = func(row int) any {
			if row >= 0 && row < len(rules) {
				return rules[row].ID
			}
			return row
		}
		columns := []ui.TableColumn{
			{Title: "目标", Width: 250},
			{Title: "类型", Width: 90},
			{Title: "出口网卡", Width: 150},
			{Title: "线路", Width: 170},
			{Title: "状态", Width: 82},
		}
		table := ui.Table(c, &a.ruleState, columns, len(rules), func(row, column int) {
			rule := rules[row]
			values := []string{rule.Match, rule.Kind, a.displayAdapterName(rule.TargetName), ruleLine(rule), enabledText(rule.Enabled)}
			ui.Text(c, values[column]).SingleLine()
		}).FillWidth()
		if len(rules) == 0 {
			table.Height(120)
			emptyState(c, "还没有访问规则", "输入域名或 IP，选择出口网卡后点击“添加并应用”。")
		} else {
			table.Grow(1)
		}
		ui.Text(c, "预置网段可停用；OpenVPN 入口由软件自动发现。").FontSize(11).TextColor(muted)
	})
}

func (a *App) diagnostics(c *ui.Context) {
	ui.Column(c).Fill().Gap(12).Children(func() {
		topology := card(c, "实时分流拓扑", "拓扑区域独立滚动，底部线路查询始终可见。筛选只影响看板显示。", func() {
			ui.Row(c).FillWidth().Gap(8).Children(func() {
				ui.TextInput(c, &a.topologyFilter).Placeholder("筛选程序、域名、规则或代理链…").Grow(1)
				ui.Button(c, "刷新拓扑").Disabled(a.busy).OnClick(a.refreshTopology)
				ui.Text(c, "更新 "+fallbackText(a.topologyUpdated, "尚未刷新")).FontSize(11).TextColor(muted)
			})
			ui.Row(c).FillWidth().Gap(8).Children(func() {
				physical := a.displayWiredName()
				if a.scheme != nil && a.currentEffectiveMode() == "wired" {
					physical += " · 保底出口"
				}
				metric(c, "主线路", physical, a.wired, teal)
				metric(c, "无线线路", a.displayWifiName(), a.wifi, blue)
				metric(c, "当前出口", a.effectiveModeLabel(), "FlClash / Windows", warning)
			})
			allRows := a.filteredTopologyRows()
			rows, currentPage, totalPages := pageTopologyRows(allRows, a.topologyPage, 100)
			a.topologyPage = currentPage
			ui.Row(c).FillWidth().Gap(16).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "● 活动流向").FontSize(11).TextColor(teal)
				ui.Text(c, "→").FontSize(11).TextColor(muted)
				ui.Text(c, "程序").FontSize(11).TextColor(muted)
				ui.Text(c, "→").FontSize(11).TextColor(muted)
				ui.Text(c, "分流策略").FontSize(11).TextColor(muted)
				ui.Text(c, "→").FontSize(11).TextColor(muted)
				ui.Text(c, "线路 / 出口").FontSize(11).TextColor(muted)
				ui.Text(c, "→").FontSize(11).TextColor(muted)
				ui.Text(c, "请求目标").FontSize(11).TextColor(muted)
				ui.Column(c).Grow(1)
				ui.Text(c, fmt.Sprintf("共 %d 条 · 第 %d/%d 页 · 动态刷新", len(allRows), currentPage+1, totalPages)).FontSize(11).TextColor(blue)
			})
			ui.Scroll(c).Grow(1).FillWidth().MinHeight(190).TrackScroll(&a.topologyScroll).Children(func() {
				ui.Column(c).FillWidth().Gap(10).Children(func() {
					if len(rows) == 0 {
						ui.Text(c, "暂无活动代理连接。点击“刷新拓扑”读取当前连接。").TextColor(muted)
					}
					for index, row := range rows {
						row := row
						c.Key(fmt.Sprintf("flow-%d-%s", index, row.Destination))
						ui.Box(c).FillWidth().Height(84).Draw(func(p *ui.Painter, rect ui.Rect) {
							drawTopologyLane(p, rect, row, currentPage*100+index)
						})
					}
				})
			})
			if totalPages > 1 {
				ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
					ui.Button(c, "上一页").Disabled(currentPage <= 0).OnClick(func() {
						a.topologyPage = currentPage - 1
					})
					ui.Text(c, fmt.Sprintf("第 %d / %d 页", currentPage+1, totalPages)).FontSize(11).TextColor(muted)
					ui.Button(c, "下一页").Disabled(currentPage >= totalPages-1).OnClick(func() {
						a.topologyPage = currentPage + 1
					})
				})
			}
		})
		topology.Grow(1).MinHeight(330)

		query := card(c, "查询实际线路", "输入域名或 IPv4，解析后按访问地址匹配规则并使用当前 Windows 最长前缀路由。", func() {
			ui.Row(c).FillWidth().Gap(8).Children(func() {
				ui.TextInput(c, &a.queryTarget).Label("目标").Placeholder("输入要查询的域名或 IP").Grow(1)
				primaryButton(c, "查询").Disabled(a.busy).OnClick(a.queryRoute)
			})
			if a.querySummary != "" {
				ui.Text(c, a.querySummary).TextColor(teal)
			}
			if len(a.queryResults) == 0 {
				ui.Text(c, "查询只读，不会修改任何网络设置。域名有多个 IPv4 时会逐项展示。").FontSize(11).TextColor(muted)
				return
			}
			ui.Scroll(c).Height(130).FillWidth().Children(func() {
				ui.Column(c).FillWidth().Gap(8).Children(func() {
					for index, decision := range a.queryResults {
						decision := decision
						c.Key(fmt.Sprintf("query-%d", index))
						ui.Row(c).FillWidth().Gap(8).Children(func() {
							metric(c, "出口网卡", a.displayAdapterName(decision.Adapter), decision.Line, teal)
							metric(c, "下一跳", decision.Gateway, decision.Prefix, blue)
							metric(c, "跃点总成本", strconv.Itoa(int(decision.Metric)), fallbackText(decision.MatchedRule, "未自动匹配"), warning)
						})
						ui.Text(c, decision.Reason).FontSize(11).TextColor(muted)
					}
				})
			})
		})
		query.MaxHeight(250)
	})
}

func (a *App) settings(c *ui.Context) {

	ui.Scroll(c).Fill().Children(func() {
		ui.Column(c).FillWidth().Gap(14).Children(func() {
			a.appearanceCard(c)
			card(c, "启动与网卡名称", "显示名称只影响界面和图板，不改变 Windows 网卡名称或代理配置。", func() {
				if ui.Checkbox(c, &a.startupEnabled, "登录 Windows 后自动应用 Net Router 方案").Disabled(a.busy || a.startup == nil).Changed() {
					a.setStartup(a.startupEnabled)
				}
				var wiredInput, wifiInput ui.Element
				ui.Row(c).FillWidth().Gap(10).Children(func() {
					wiredInput = ui.TextInput(c, &a.wiredDisplayName).Label("主有线显示名称").Placeholder(a.wired).Width(260)
					wifiInput = ui.TextInput(c, &a.wifiDisplayName).Label("无线线路显示名称").Placeholder(a.wifi).Width(260)
				})
				if wiredInput.Changed() || wifiInput.Changed() {
					a.onAdapterLabelsChanged()
				}
				ui.Checkbox(c, &a.autoConnectWifi, "自动连接指定的无线网络")
				wifiNameInput := ui.TextInput(c, &a.wifiAutoConnectSSID).Label("开机自动连接的无线网络").Placeholder("留空则不自动连接").Grow(1)
				if wifiNameInput.Changed() && strings.TrimSpace(a.wifiAutoConnectSSID) != "" {
					a.autoConnectWifi = true
				}
				if a.autoConnectWifi && strings.TrimSpace(a.wifiAutoConnectSSID) != "" && !a.wifiLocationAllowed {
					ui.Text(c, "Windows 未开启位置服务，命令行方式连接无线网络会被系统拦截。").FontSize(11).TextColor(warning)
					ui.Button(c, "开启位置服务并修复").OnClick(a.fixWifiLocationAccess)
				}
				if a.startupNote != "" {
					ui.Text(c, a.startupNote).TextColor(warning)
				}
			})
			card(c, "FlClash 控制接口", "填写网页管理后台或控制器地址。保留空值时会自动读取本机 FlClash 设置。", func() {
				ui.Row(c).FillWidth().Gap(10).AlignItems(ui.End).Children(func() {
					ui.TextInput(c, &a.controllerURL).Label("控制器地址").Placeholder("http://127.0.0.1:9090").Grow(1)
					ui.TextInput(c, &a.controllerSecret).Label("访问密钥").Password().Width(240)
					ui.Button(c, "测试连接").OnClick(a.testControllerConnection)
					ui.Button(c, "读取代理组").OnClick(a.refreshProxyGroups)
				})
				ui.Select(c, &a.defaultProxyGroup, a.proxyGroups).Label("默认程序代理组").Width(320)
				if a.controllerTest != "" {
					ui.Text(c, a.controllerTest).FontSize(11).TextColor(muted)
				}
				ui.TextInput(c, &a.flClashExePath).Label("FlClash 程序路径").Placeholder("留空自动检测本机 FlClash").Grow(1)
				ui.Checkbox(c, &a.autoStartFlClash, "自动应用时若 FlClash 未运行则自动启动")
			})
			card(c, "订阅与配置覆盖", "定时拉取订阅后，使用当前界面中的规则和下方覆盖内容重新生成运行配置。覆盖采用 YAML 合并：写入值可新增/修改，写入 null 可删除。", func() {
				ui.Row(c).FillWidth().Gap(12).AlignItems(ui.End).Children(func() {
					ui.Checkbox(c, &a.autoUpdateSubscription, "定时自动更新订阅")
					ui.TextInput(c, &a.subscriptionInterval).Label("更新间隔（分钟）").Width(180)
				})
				ui.Checkbox(c, &a.forceReloadUnchanged, "配置内容无变化时也强制重新加载 FlClash")
				ui.Button(c, "高级配置覆盖").OnClick(func() { a.showConfigOverrides = !a.showConfigOverrides })
				if a.showConfigOverrides {
					ui.TextArea(c, &a.profileOverrides).Placeholder("仅在需要高级修改时填写 YAML").Height(180).FillWidth()
				}
			})
			card(c, "自动回退（实验性）", "备用无线或代理隧道不可用时，自动使用主有线承载全部流量；恢复后回到已保存方案。", func() {
				ui.Checkbox(c, &a.autoFallback, "启用自动探测与回退")
			})
			card(c, "网络参数", "域名规则优先使用目标网卡 DNS，失败时使用下方回退 DNS。回退 DNS 默认跟随当前承载流量的线路，更换网络无需手工修改。", func() {
				ui.Checkbox(c, &a.protectProxyEgress, "保护有线代理出口：关闭该网卡 IPv4 转发")
				ui.Text(c, "避免内核出站再次进入 TUN；关闭选项并保存会恢复原状态，不修改 VPN 或组网网卡。").FontSize(11).TextColor(muted)
				ui.Checkbox(c, &a.blockIPv6Egress, "IPv6 出口保护：分流时关闭物理网卡的 IPv6 路由发现")
				ui.Text(c, "避免支持 IPv6 的程序绕过代理直连无线线路；关闭选项并保存会恢复原默认路由和网卡设置。").FontSize(11).TextColor(muted)
				ui.Checkbox(c, &a.companyDNSManual, "手动指定回退 DNS")
				if a.companyDNSManual {
					ui.TextInput(c, &a.companyDNS).Label("回退 DNS").Placeholder("例如 192.168.1.1").Width(220)
					ui.Text(c, "手动地址在外出或更换网络后可能不可达，届时需要重新填写。").FontSize(11).TextColor(warning)
				} else {
					detected := a.detectCompanyDNS()
					ui.Text(c, "回退 DNS  "+fallbackText(detected, "自动检测中")+"（跟随当前线路，网络变化后自动更新）").
						FontSize(12).TextColor(muted)
				}
				ui.Row(c).Gap(8).Children(func() {
					ui.Button(c, "高级设置").OnClick(func() { a.showAdvanced = !a.showAdvanced })
					primaryButton(c, "保存应用设置").Disabled(a.busy).OnClick(a.saveAppSettings)
				})
				if a.showAdvanced {
					ui.Text(c, "FlClash / Mihomo TUN 排除网段").FontSize(12).TextColor(muted)
					ui.TextArea(c, &a.exclusions).Height(150).FillWidth()
				}
			})
			card(c, "配置备份与恢复", "包含应用设置、网卡方案和全部分流规则，不含代理节点 YAML与日志；备份中的订阅和控制设置可能含凭据，请妥善保管。", func() {
				ui.Row(c).FillWidth().Gap(8).Children(func() {
					primaryButton(c, "立即备份").Disabled(a.busy).OnClick(a.createConfigurationBackupNow)
					ui.Button(c, "导出配置").Disabled(a.busy).OnClick(a.exportConfigurationBackup)
					ui.Button(c, "导入并恢复").Disabled(a.busy).OnClick(a.importConfigurationBackup)
				})
				ui.Text(c, "本地备份目录："+filepath.Join(a.engine.Store.Root, "backups")).FontSize(11).TextColor(muted)
				if a.configBackupInfo != "" {
					ui.Text(c, a.configBackupInfo).FontSize(11).TextColor(teal)
				}
			})
			if a.showAdvanced {
				a.advancedSettings(c)
			}
			card(c, "程序与数据", "", func() {
				ui.Text(c, "版本 "+Version+" · MyGo 原生桌面应用").FontSize(13)
				ui.Text(c, "数据目录："+a.engine.Store.Root).FontSize(11).TextColor(muted)
				ui.Text(c, "关闭窗口会收起到托盘；从托盘菜单可以完全退出。").FontSize(11).TextColor(muted)
			})
		})
	})
}

func (a *App) networkDiagnostics(c *ui.Context) {
	ui.Scroll(c).Fill().Children(func() {
		ui.Column(c).FillWidth().Gap(14).Children(func() {
			card(c, "一键网络诊断", "检查网卡、IPv6 泄漏、DNS、专用路由、FlClash 控制器和 VPN/TUN 冲突。", func() {
				ui.Row(c).Gap(10).Children(func() {
					primaryButton(c, "运行诊断").Disabled(a.diagnosticRunning).OnClick(a.runNetworkDiagnostics)
					if a.diagnosticReport.GeneratedAt != "" {
						ui.Text(c, "生成于 "+a.diagnosticReport.GeneratedAt).FontSize(11).TextColor(muted)
					}
				})
				for _, item := range a.diagnosticReport.Items {
					color := muted
					switch item.Status {
					case "ok":
						color = teal
					case "warn":
						color = warning
					case "error":
						color = danger
					}
					ui.Row(c).FillWidth().Gap(10).Padding(8, 0).Children(func() {
						ui.Text(c, item.Name).Width(150).Bold()
						ui.Text(c, item.Status).Width(60).TextColor(color)
						ui.Text(c, item.Detail).FontSize(12).TextColor(muted).Grow(1)
					})
				}
			})
			card(c, "规则模拟器", "输入域名、IP 或程序路径，查看 Net Router 规则会把它送到哪条线路。", func() {
				ui.Row(c).FillWidth().Gap(8).AlignItems(ui.End).Children(func() {
					ui.TextInput(c, &a.simulationInput).Label("目标").Placeholder("api.example.com / 1.1.1.0/24 / C:\\App\\app.exe").Grow(1)
					ui.Select(c, &a.simulationKind, []string{"自动", "域名", "IP", "程序"}).Label("类型").Width(130)
					ui.Button(c, "模拟").Disabled(a.simulationRunning).OnClick(a.runSimulation)
				})
				if a.simulationResult.Input != "" {
					ui.Text(c, simulationSummary(a.simulationResult)).TextColor(teal)
					ui.Text(c, "出口："+fallbackText(a.simulationResult.Adapter, "默认线路")).FontSize(12).TextColor(muted)
					if a.simulationResult.Note != "" {
						ui.Text(c, a.simulationResult.Note).FontSize(11).TextColor(warning)
					}
					for _, step := range a.simulationResult.Steps {
						ui.Text(c, "· "+step).FontSize(11).TextColor(muted)
					}
				}
			})
			card(c, "路径测速", "分别通过系统路由和显式 HTTP 代理下载最多 5 MB；系统路由可能经过 TUN，两条结果显示在诊断列表。", func() {
				ui.Row(c).FillWidth().Gap(8).Children(func() {
					ui.TextInput(c, &a.speedURL).Label("测速地址").Grow(1)
					ui.Button(c, "开始测速").Disabled(a.diagnosticRunning).OnClick(a.runSpeedProbe)
				})
				if a.speedProbe.URL != "" {
					if a.speedProbe.Error != "" {
						ui.Text(c, "失败："+a.speedProbe.Error).TextColor(danger)
					} else {
						ui.Text(c, fmt.Sprintf("%.2f MB/s · %d 字节 · %s", a.speedProbe.BytesPerS/1024/1024, a.speedProbe.Bytes, a.speedProbe.Elapsed)).TextColor(teal)
					}
				}
			})
			card(c, "路径 MTU 探测", "使用 ping -f 二分探测目标的最大不分片包大小。", func() {
				ui.Row(c).FillWidth().Gap(8).Children(func() {
					ui.TextInput(c, &a.mtuHost).Label("目标主机").Width(260)
					ui.Button(c, "开始探测").Disabled(a.diagnosticRunning).OnClick(a.runPathMTU)
				})
				if a.mtuResult != "" {
					ui.Text(c, a.mtuResult).FontSize(12).TextColor(muted)
				}
			})
		})
	})
}

func (a *App) advancedSettings(c *ui.Context) {
	card(c, "TUN 参数", "留空沿用源配置；保存并应用后生效。MTU 建议 1400–1500，过大可能出现大流量卡顿。", func() {
		ui.Row(c).FillWidth().Gap(10).Children(func() {
			ui.TextInput(c, &a.tunMTU).Label("TUN MTU").Placeholder("1452").Width(180)
			ui.TextInput(c, &a.tunStack).Label("TUN 栈").Placeholder("system / gvisor / mixed").Width(260)
		})
	})
	card(c, "Windows 路由表", "只读预览；日常新增目标请使用“访问规则”。", func() {
		routes := a.filteredRoutes()
		columns := []ui.TableColumn{{Title: "目标", Width: 200}, {Title: "下一跳", Width: 150}, {Title: "网卡", Width: 190}, {Title: "跃点", Width: 70}}
		ui.Table(c, &a.routeState, columns, len(routes), func(row, column int) {
			item := routes[row]
			values := []string{item.Prefix, item.NextHop, a.displayAdapterName(item.InterfaceName), strconv.Itoa(int(item.Metric))}
			ui.Text(c, values[column]).SingleLine()
		}).Height(230).FillWidth()
	})
	card(c, "临时静态路由", "高级操作，仅添加到当前会话。", func() {
		ui.Row(c).FillWidth().Gap(8).Children(func() {
			ui.TextInput(c, &a.prefix).Placeholder("目标 IPv4 网段").Width(150)
			ui.TextInput(c, &a.gateway).Placeholder("下一跳 IPv4").Width(145)
			ui.Select(c, &a.routeNIC, a.routeTargetNames()).Width(150)
			ui.TextInput(c, &a.routeMetric).Placeholder("跃点").Width(60)
			ui.Button(c, "预览").Disabled(a.busy).OnClick(a.previewTemporaryRoute)
			primaryButton(c, "添加").Disabled(a.busy || a.routePlan == nil || !a.snapshot.Elevated).OnClick(func() {
				if a.routePlan == nil {
					return
				}
				route := *a.routePlan
				a.operation("添加临时路由", func() error { return a.engine.AddRoute(route) })
			})
		})
	})
	card(c, "备份恢复", "仅在需要撤销本软件过去的网络变更时使用。", func() {
		choices := []string{}
		for _, backup := range a.backups {
			if backup.State != "restored" && backup.State != "failed" {
				choices = append(choices, backup.ID+" · "+backup.Kind+" · "+backup.State)
			}
		}
		if len(choices) == 0 {
			ui.Text(c, "暂无可恢复项目").TextColor(muted)
			return
		}
		if ui.Select(c, &a.backupChoice, choices).FillWidth().Changed() {
			a.restorePreview = ""
			a.agreed = false
		}
		ui.Button(c, "检查所选备份").Disabled(a.busy || a.backupChoice == "").OnClick(func() {
			for _, backup := range a.backups {
				if strings.HasPrefix(a.backupChoice, backup.ID) {
					if backup.Route != nil {
						a.restorePreview = "将删除本软件创建的 " + backup.Route.Prefix + " 路由"
					} else {
						a.restorePreview = "将恢复 " + a.displayAdapterName(backup.Adapter.Name) + " 的原 IPv4 跃点设置"
					}
					a.agreed = false
					return
				}
			}
			a.restorePreview = "未找到所选备份"
		})
		if a.restorePreview != "" {
			ui.Text(c, a.restorePreview).TextColor(warning)
			ui.Checkbox(c, &a.agreed, "确认执行以上恢复操作")
			primaryButton(c, "确认恢复").Disabled(a.busy || !a.snapshot.Elevated || !a.agreed).OnClick(func() {
				id := strings.Split(a.backupChoice, " · ")[0]
				a.operation("恢复备份", func() error { return a.engine.Restore(id) })
			})
		}
	})
}

func (a *App) previewTemporaryRoute() {
	adapter, err := a.named(a.routeNIC)
	if err != nil {
		a.status = err.Error()
		return
	}
	metric, err := strconv.ParseUint(a.routeMetric, 10, 32)
	if err != nil {
		a.status = "请输入有效跃点数"
		return
	}
	route := network.Route{InterfaceID: adapter.ID, InterfaceName: adapter.Name, Prefix: strings.TrimSpace(a.prefix), NextHop: strings.TrimSpace(a.gateway), Metric: uint32(metric)}
	if err = network.ValidateRoute(a.snapshot, route); err != nil {
		a.routePlan = nil
		a.status = err.Error()
		return
	}
	a.routePlan = &route
	a.status = "临时路由检查通过，尚未添加"
}

func (a *App) filteredRoutes() []network.Route {
	query := strings.ToLower(strings.TrimSpace(a.routeFilter))
	routes := []network.Route{}
	for _, route := range a.snapshot.Routes {
		label := strings.ToLower(route.Prefix + " " + route.NextHop + " " + a.displayAdapterName(route.InterfaceName))
		if query == "" || strings.Contains(label, query) {
			routes = append(routes, route)
		}
	}
	return routes
}

func (a *App) routeTargetNames() []string {
	names := []string{}
	for _, adapter := range a.snapshot.Adapters {
		if adapter.Kind != "Virtual" && adapter.Up {
			names = append(names, a.displayAdapterName(adapter.Name))
		}
	}
	if len(names) == 0 {
		return a.adapterDisplayNames("")
	}
	return names
}

func (a *App) adapterUp(name string) bool {
	for _, adapter := range a.snapshot.Adapters {
		if adapter.Name == name {
			return adapter.Up
		}
	}
	return false
}

func (a *App) modeStatus() (string, ui.Color) {
	if a.scheme == nil || !a.scheme.Enabled {
		return "未启用", muted
	}
	if a.scheme.Mode == "wifi" || a.currentEffectiveMode() == "wifi" {
		if effectiveModeDirect(a.scheme.Mode, "wifi") {
			return "仅无线（直连）", blue
		}
		return "仅无线", blue
	}
	if a.scheme.Mode == "wired" {
		return "主线路优先", warning
	}
	return "智能分流", teal
}

func (a *App) effectiveModeLabel() string {
	if a.scheme == nil || !a.scheme.Enabled {
		return "未启用"
	}
	mode := a.scheme.Mode
	if a.currentEffectiveMode() == "wifi" {
		mode = "wifi"
	}
	switch mode {
	case "split":
		return "智能分流"
	case "wired":
		return "主线路优先"
	case "wifi":
		if effectiveModeDirect(a.scheme.Mode, "wifi") {
			return "仅无线（直连）"
		}
		return "仅无线"
	default:
		return "智能分流"
	}
}

func (a *App) usageSummary() string {
	if a.scheme == nil {
		return "尚未保存网络方案。请选择网卡并应用智能分流，或切换到主线路优先。"
	}
	if a.scheme.Mode == "wifi" || a.currentEffectiveMode() == "wifi" {
		if effectiveModeDirect(a.scheme.Mode, "wifi") {
			return "当前为仅无线直连临时模式：主有线不可用，所有流量通过" + a.displayWifiName() + "直连，不启用订阅代理规则；有线恢复后会自动回到主线路优先。"
		}
		return "当前为仅无线临时模式：主有线不可用，直连和代理流量全部通过" + a.displayWifiName() + "；有线恢复后会自动回到已保存方案。若 Wi-Fi 需要网页登录，请先暂时退出 FlClash 完成登录。"
	}
	if a.scheme.Mode == "wired" {
		return "当前方案为主线路优先，所有普通网络请求优先使用" + a.displayWiredName() + "；无线和 FlClash 不参与默认选路。"
	}
	if !a.proxyTunnelUp() {
		return "智能分流已启用。FlClash 代理隧道当前暂不可用，" + a.displayWiredName() + "正在临时承载默认流量；恢复后会自动回到智能分流。"
	}
	if !a.adapterUp(a.wifi) {
		return "智能分流已启用。无线线路当前未连接，软件会维持主线路和直连规则，并按实验性回退设置加载应急运行配置。"
	}
	return "当前方案为智能分流。" + a.displayWiredName() + "承载直连和默认流量；FlClash 代理节点通过" + a.displayWifiName() + "。"
}

func (a *App) proxyTunnelUp() bool {
	for _, adapter := range a.snapshot.Adapters {
		if strings.Contains(strings.ToLower(adapter.Name+" "+adapter.Description), "flclash") {
			return adapter.Up
		}
	}
	return false
}

func statusColor(up bool) ui.Color {
	if up {
		return teal
	}
	return danger
}

func connectionText(up bool) string {
	if up {
		return "已连接"
	}
	return "未连接"
}

func ruleLine(rule RouteRule) string {
	if rule.DNS != "" {
		return "DNS " + rule.DNS
	}
	if rule.Kind == "ip" {
		return "IPv4 直连"
	}
	return "域名分流"
}

func enabledText(enabled bool) string {
	if enabled {
		return "已启用"
	}
	return "已停用"
}

func fallbackText(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}
