package app

import (
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/egoist/mygo/ui"
	"net-router/internal/network"
)

func (a *App) view(c *ui.Context) {
	applySkin(skinByID(a.uiTheme))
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
	sidebarWidth, _ := pageLayout(c)
	side := ui.Column(c).Width(sidebarWidth).FillHeight().Shrink(0)
	alpha := a.overlayAlpha()
	if c.Vibrancy() {
		side.LinearGradient(ui.LinearGradient{Angle: 180, Stops: []ui.GradientStop{
			{Color: sidebarTop.Alpha(alpha * 0.98), At: 0},
			{Color: sidebarBottom.Alpha(alpha * 0.92), At: 1},
		}})
	} else {
		side.Background(sidebarBottom.Alpha(alpha))
	}
	side.Draw(func(p *ui.Painter, r ui.Rect) {
		p.Line(r.X+r.W-1, r.Y, r.X+r.W-1, r.Y+r.H, 1, line)
		p.FillRadialGradient(ui.Rect{X: r.X - 140, Y: r.Y + r.H - 400, W: 420, H: 420},
			ui.RadialGradient{Stops: []ui.GradientStop{{Color: teal.Alpha(0.08), At: 0}, {Color: ui.Transparent, At: 1}}}, 0)
	})
	side.Children(func() {
		ui.Row(c).Height(barHeight).Shrink(0).Padding(0, 16, 0, 16+bar.Left).Gap(11).
			AlignItems(ui.Center).DragWindow().Children(func() {
			ui.Box(c).Size(32, 32).Radius(10).Center().
				LinearGradient(ui.LinearGradient{Angle: 135, From: teal, To: blue}).
				Shadow(0, 4, 18, 0, teal.Alpha(0.35)).Children(func() {
				ui.Image(c, logo).Width(22).Height(22)
			})
			ui.Column(c).Gap(0).Children(func() {
				ui.Text(c, "Net Router").FontSize(15).Bold()
				ui.Text(c, "双线路智能管理").FontSize(10).TextColor(muted)
			})
		})
		_, height := c.Size()
		ui.Scroll(c).FillWidth().Grow(1).MinHeight(0).Label("侧边栏滚动区").Children(func() {
			// Fill the viewport on tall windows, and let the natural content
			// height overflow this single scroller on short windows.
			ui.Column(c).FillWidth().MinHeight(max(0, height-barHeight)).Children(func() {
				ui.Column(c).Shrink(0).Padding(14, 12, 10).Gap(3).Children(func() {
					for index, title := range pageTitles {
						index, title := index, title
						if caption, ok := navCaptions[index]; ok {
							ui.Text(c, caption).FontSize(10).TextColor(muted.Alpha(0.9)).
								Padding(8, 8, 4, 8).LetterSpacing(1)
						}
						a.navItem(c, index, title)
					}
				})
				ui.Box(c).Grow(1)
				ui.Column(c).Shrink(0).Padding(0, 14, 0, 14).Gap(8).Children(func() {
					a.modeCard(c)
					ui.Text(c, "Net Router "+Version).FontSize(10).TextColor(muted)
				})
			})
		})
	})
}

// workspace 绘制右侧工作区：顶栏、页面标题、页面内容与状态栏。
func (a *App) workspace(c *ui.Context, bar ui.TitleBar) {
	vibrant := c.Vibrancy()
	_, padding := pageLayout(c)
	main := ui.Column(c).Grow(1).MinWidth(0).FillHeight()
	main.Draw(func(p *ui.Painter, r ui.Rect) { drawAmbient(p, r, vibrant, a.overlayAlpha()) })
	main.Children(func() {
		a.topBar(c, bar)
		var settingsIssues []settingsIssue
		if a.page == pageSettings {
			settingsIssues = a.settingsValidation()
		}
		ui.Row(c).FillWidth().Shrink(0).Padding(18, padding, 0).Gap(12).
			AlignItems(ui.Center).Children(func() {
			ui.Box(c).Width(3).Height(24).Radius(2).
				LinearGradient(ui.LinearGradient{Angle: 90, From: teal, To: cyan}).
				Shadow(0, 0, 12, 0, teal.Alpha(0.45))
			ui.Column(c).Gap(2).Grow(1).MinWidth(0).Children(func() {
				ui.Text(c, pageTitles[a.page]).FontSize(23).Bold().SingleLine()
				ui.Text(c, pageSubtitle(a.page)).FontSize(12).TextColor(muted).SingleLine()
			})
			if a.page == pageSettings {
				issues := settingsIssues
				dirty := a.settingsDirtyGiven(issues)
				if dirty {
					label, color := "未保存更改", warning
					if len(issues) > 0 {
						label = fmt.Sprintf("需修正 %d 项", len(issues))
						color = danger
					}
					ui.Row(c).Shrink(0).Gap(6).Padding(5, 10).Radius(9).
						Background(color.Alpha(0.10)).Border(1, color.Alpha(0.35)).
						AlignItems(ui.Center).Children(func() {
						ui.Box(c).Size(6, 6).Radius(3).Background(color)
						ui.Text(c, label).FontSize(11).TextColor(color)
					})
				}
				tooltip := "保存并应用 · Ctrl+S"
				disabled := a.busy || !dirty || len(issues) > 0
				switch {
				case len(issues) > 0:
					tooltip = fmt.Sprintf("请先修正 %d 项设置", len(issues))
				case !dirty:
					tooltip = "没有未保存的更改"
				}
				primaryButton(c, "保存设置").Tooltip(tooltip).Disabled(disabled).OnClick(a.saveAppSettings)
			}
		})
		a.applyStatusBar(c)
		if fixedListPage(a.page) {
			// 规则列表页固定占满剩余高度，由表格内部滚动；页面本身不滚动。
			ui.Column(c).Grow(1).FillWidth().MinHeight(0).Padding(16, padding, 0).Children(func() { a.pageBody(c, settingsIssues) })
		} else {
			adaptivePageBody(c, func() { a.pageBody(c, settingsIssues) })
		}
		a.statusBar(c)
	})
}

func fixedListPage(page int) bool {
	return page == pagePrograms || page == pageDomainRouting || page == pageRules || page == pageDiagnostics
}

func (a *App) pageBody(c *ui.Context, settingsIssues []settingsIssue) {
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
		a.adapterRulesPage(c)
	case pageDiagnostics:
		a.diagnostics(c)
	case pageNetworkDiagnostics:
		a.networkDiagnostics(c)
	case pageDNS:
		a.dnsPage(c)
	case pageSettings:
		a.settingsWithIssues(c, settingsIssues)
	}
}

// topBar 是可拖动的标题栏：面包屑、线路状态灯、管理员与刷新操作。
func (a *App) topBar(c *ui.Context, bar ui.TitleBar) {
	ui.Row(c).Height(barHeight).Shrink(0).AlignItems(ui.Center).
		Padding(0, 12+bar.Right, 0, pagePadding).Gap(8).Children(func() {
		if compactChrome(c) {
			ui.Box(c).Width(24).Height(barHeight).DragWindow()
		} else {
			ui.Row(c).Gap(6).AlignItems(ui.Center).DragWindow().Children(func() {
				ui.Text(c, "NET ROUTER").FontSize(9.5).Bold().LetterSpacing(1.8).
					TextColor(teal.Alpha(0.78))
				ui.Text(c, "/").FontSize(10).TextColor(ui.RGBA(140, 170, 185, 0.6))
				ui.Text(c, pageTitles[a.page]).FontSize(11).TextColor(muted)
			})
		}
		ui.Box(c).Grow(1).Height(barHeight).DragWindow()
		connectionPill(c, "主线路", a.adapterUp(a.wired))
		connectionPill(c, "无线", a.adapterUp(a.wifi))
		if a.snapshot.Elevated {
			ui.Row(c).Shrink(0).Gap(6).Padding(5, 10).Radius(10).AlignItems(ui.Center).
				Background(teal.Alpha(0.10)).Border(1, teal.Alpha(0.28)).Children(func() {
				statusLed(c, teal, 5)
				ui.Text(c, "管理员").FontSize(11).TextColor(teal)
			})
		} else {
			iconButton(c, iconShield, "启用管理员功能").OnClick(func() {
				if err := requestElevation(a.engine.Store.Root); err != nil {
					a.status = err.Error()
				} else {
					a.quit()
				}
			})
		}
		iconButton(c, iconRefresh, "刷新 · F5").Disabled(a.busy).OnClick(a.refresh)
	})
}

// statusBar 是底部状态条：状态灯、状态文字、快捷键提示与更新时间。
func (a *App) statusBar(c *ui.Context) {
	ui.Row(c).FillWidth().Shrink(0).Padding(10, pagePadding, 14, pagePadding).Children(func() {
		ui.Row(c).FillWidth().Padding(9, 14).Gap(10).Radius(10).AlignItems(ui.Center).
			Background(panel).Border(1, line).Children(func() {
			color := teal
			text := strings.TrimSpace(a.status)
			switch {
			case a.busy:
				color = warning
				if text == "" {
					text = "正在处理，请稍候…"
				}
			case text == "":
				if notice := sharedNetworkResourceNotice(); notice != "" {
					color = warning
					text = notice
				} else {
					color = muted
					text = "就绪 · 变更后自动同步"
				}
			}
			statusLed(c, color, 6)
			ui.Text(c, text).FontSize(11.5).TextColor(ink).Grow(1).MinWidth(0).SingleLine().Tooltip(text)
			if strings.TrimSpace(a.status) != "" && !a.busy {
				iconButton(c, iconClose, "关闭状态提示").OnClick(func() { a.status = "" })
			}
			if !compactChrome(c) {
				ui.Text(c, "Ctrl+1–9 · F5 刷新").FontSize(10).TextColor(muted).SingleLine().Shrink(0)
			}
			ui.Text(c, "更新 "+fallbackText(a.lastRefresh, "--:--:--")).FontSize(10).TextColor(muted).SingleLine().Shrink(0)
		})
	})
}

// cardPanel 是玻璃面板的外观，供普通卡片和紧凑表单卡片共用。
func cardPanel(c *ui.Context, padding, gap float32) ui.Element {
	panelCard := ui.Column(c).FillWidth().Shrink(0).Padding(padding).Gap(gap).Radius(14).
		Background(panel).Border(1, line).
		Shadow(0, 18, 44, -16, ui.RGBA(0, 0, 0, 0.55))
	panelCard.BorderLinearGradient(ui.LinearGradient{Angle: 135, Stops: []ui.GradientStop{
		{Color: teal.Alpha(0.24), At: 0},
		{Color: line, At: 0.5},
		{Color: blue.Alpha(0.18), At: 1},
	}})
	return panelCard
}

// card 是页面中的玻璃面板：半透明底、渐变描边与柔和投影。
func card(c *ui.Context, title, subtitle string, body func()) ui.Element {
	panelCard := cardPanel(c, 16, 10)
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

// cardIcon 与 card 相同，但标题前使用统一的 SVG 线性图标。
func cardIcon(c *ui.Context, icon *ui.SVG, title, subtitle string, body func()) ui.Element {
	panelCard := cardPanel(c, 16, 10)
	panelCard.Children(func() {
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Icon(c, icon).Size(17, 17).TextColor(teal)
			ui.Text(c, title).Bold().FontSize(16).SingleLine()
		})
		if subtitle != "" {
			ui.Text(c, subtitle).FontSize(12).TextColor(muted)
		}
		body()
	})
	return panelCard
}

// iconButton 是统一尺寸的图标按钮：固定 32×30，提示文字承载语义。
func iconButton(c *ui.Context, icon *ui.SVG, tooltip string) ui.Element {
	return ui.Button(c, "").Width(32).Height(30).Shrink(0).Radius(8).Padding(0).
		Label(tooltip).Tooltip(tooltip).Children(func() {
		ui.Icon(c, icon).Size(15, 15)
	})
}

// metric 是指标卡：顶部强调线、状态灯、数值与说明。
func metric(c *ui.Context, title, value, detail string, color ui.Color) {
	ui.Column(c).Grow(1).Padding(14).Gap(5).Radius(12).
		Background(raised).Border(1, line).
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
			card(c, "一键切换", "保存方案 · 自动恢复路由", func() {
				ui.Row(c).FillWidth().Gap(10).Children(func() {
					primaryButton(c, "智能分流").Grow(1).Disabled(a.busy).OnClick(a.applyAndSaveScheme)
					ui.Button(c, "主线路优先").Grow(1).Disabled(a.busy).OnClick(a.applyWiredMode)
				})
				if a.currentEffectiveMode() == "wifi" {
					ui.Text(c, "仅无线临时模式：全部流量经 "+a.displayWifiName()).FontSize(12).TextColor(blue).
						SingleLine().Tooltip("主有线不可用，直连与代理流量全部通过 " + a.displayWifiName())
				}
				if ui.Checkbox(c, &a.autoApply, "开机自动应用当前方案").
					Tooltip("登录 Windows 后由计划任务应用已保存的方案").
					Changed() {
					a.setStartup(a.autoApply)
				}
			})
			card(c, "使用状态", "", func() {
				ui.Text(c, a.usageSummary()).FontSize(13).SingleLine().Tooltip(a.usageSummary())
				if ui.Checkbox(c, &a.autoFallback, "实验性：自动探测并回退到主线路").
					Tooltip("无线或代理隧道异常时临时由主线路承载，恢复后自动回到智能分流").
					Changed() {
					a.saveAppSettings()
				}
				if len(a.syncWarnings) > 0 {
					ui.Text(c, "待处理："+strings.Join(a.syncWarnings, "；")).FontSize(12).TextColor(warning).
						SingleLine().Tooltip(strings.Join(a.syncWarnings, "\n"))
				}
				if a.profileInfo != "" {
					ui.Text(c, a.profileInfo).FontSize(12).TextColor(muted).SingleLine().Tooltip(a.profileInfo)
				}
			})
			a.networkTimelineCard(c)
			card(c, "快速开始", "按顺序完成一次设置", func() {
				steps := []struct {
					label string
					page  int
					hint  string
				}{
					{"1 双线路", pageDualNetwork, "选择主有线和无线，确认当前模式"},
					{"2 订阅", pageDualNetwork, "粘贴订阅地址并检查，生成 FlClash 运行配置"},
					{"3 访问规则", pageRules, "把域名或 IP 拖到它应走的网卡分组"},
					{"4 线路诊断", pageDiagnostics, "输入目标，确认实际出口后再访问"},
				}
				ui.Row(c).FillWidth().Gap(8).Children(func() {
					for _, step := range steps {
						step := step
						ui.Button(c, step.label).Grow(1).Tooltip(step.hint).OnClick(func() { a.page = step.page })
					}
				})
			})
		})
	})
}

func (a *App) dualNetwork(c *ui.Context) {
	ui.Scroll(c).Fill().Children(func() {
		ui.Column(c).FillWidth().Gap(14).Children(func() {
			card(c, "01  选择双网卡", "代理节点绑定无线，直连与默认流量走主有线。", func() {
				a.nicSelectors(c)
			})
			defaultEgressCard(c, a.egressEdit, a.snapshot, a.busy, func(s string) { a.status = s })
			card(c, "02  连接订阅", "多源合并 · 失败时使用缓存", func() {
				for index := range a.subscriptions {
					source := &a.subscriptions[index]
					kind, detail := "本地 YAML", source.ProfileSource
					if source.URL != "" {
						kind, detail = "动态订阅", redactedSubscriptionURL(source.URL)
					}
					ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
						a.ruleCheck(c, RuleKindSubscription, source.ID)
						enabled := source.Enabled
						if ui.Checkbox(c, &enabled, source.Name).Disabled(a.busy).Tooltip(kind + " · " + detail).Changed() {
							a.ruleActionResult(a.BatchSetSubscriptionEnabled([]string{source.ID}, enabled))
						}
						iconButton(c, iconEdit, "编辑订阅").Disabled(a.busy).OnClick(func() { a.editSubscriptionSource(index) })
						iconButton(c, iconUp, "上移").Disabled(a.busy || index == 0).OnClick(func() { a.moveSubscriptionSource(index, -1) })
						iconButton(c, iconDown, "下移").Disabled(a.busy || index == len(a.subscriptions)-1).OnClick(func() { a.moveSubscriptionSource(index, 1) })
						iconButton(c, iconClose, "删除订阅").TextColor(danger).Disabled(a.busy).OnClick(func() { a.removeSubscriptionSource(index) })
					})
					ui.Text(c, detail).FontSize(10).TextColor(muted).SingleLine().Tooltip(detail).Selectable()
				}
				var nameInput, urlInput, localInput ui.Element
				ui.Row(c).FillWidth().Gap(8).AlignItems(ui.End).Children(func() {
					nameInput = formInput(c, &a.subscriptionFormName, "名称", "可选", 130)
					urlInput = formInput(c, &a.subscriptionFormURL, "订阅地址", "https://…", 0)
					localInput = formInput(c, &a.subscriptionFormSource, "本地 YAML", "D:\\proxy.yaml", 0)
					label, icon := "添加订阅", iconPlus
					if a.subscriptionEditing >= 0 {
						label, icon = "保存修改", iconSave
					}
					iconButton(c, icon, label).Disabled(a.busy).OnClick(a.addSubscriptionSource)
					if a.subscriptionEditing >= 0 {
						iconButton(c, iconClose, "取消编辑").OnClick(a.cancelSubscriptionEdit)
					}
				})
				if !a.busy && (nameInput.Submitted() || urlInput.Submitted() || localInput.Submitted()) {
					a.addSubscriptionSource()
				}
				ids := make([]string, len(a.subscriptions))
				for i, source := range a.subscriptions {
					ids[i] = source.ID
				}
				a.ruleBatchBar(c, RuleKindSubscription, ids)
				a.ruleDraftBar(c)
				ui.Row(c).FillWidth().Gap(8).AlignItems(ui.End).Children(func() {
					iconButton(c, iconCheck, "检查订阅配置").Disabled(a.busy).OnClick(a.validateProfile)
					iconButton(c, iconUndo, "回滚到上一版").Disabled(a.busy).OnClick(a.rollbackSubscription)
				})
				if a.subscriptionInfo != "" {
					ui.Text(c, a.subscriptionInfo).TextColor(teal).FontSize(12).SingleLine().Tooltip(a.subscriptionInfo)
				}
				if a.subscriptionDiff != "" {
					ui.Text(c, a.subscriptionDiff).FontSize(11).TextColor(muted).SingleLine().Tooltip(a.subscriptionDiff)
				}
				ui.Row(c).Gap(8).Children(func() {
					primaryButton(c, "生成并应用").Disabled(a.busy).OnClick(a.generateProfileNow)
					iconButton(c, iconDownload, "导出 YAML").Disabled(a.busy).OnClick(a.exportProfile)
				})
				ui.Text(c, strings.Join(flClashRuntimeNames(), " · ")).FontSize(10).TextColor(muted).SingleLine().
					Tooltip("智能分流  " + filepath.Join(a.engine.Store.Root, flClashRuntimeName("split")) +
						"\n有线应急  " + filepath.Join(a.engine.Store.Root, flClashRuntimeName("wired")) +
						"\n仅无线    " + filepath.Join(a.engine.Store.Root, flClashRuntimeName("wifi")) +
						"\n只加载动态运行配置，不修改 FlClash 的程序、订阅或节点文件。")
			})
			a.renderApplyPlan(c)
			card(c, "03  应用", "FlClash 退出后流量回落主有线。", func() {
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

func (a *App) diagnostics(c *ui.Context) {
	width, height := c.Size()
	compact := width < 1180 || height < 700
	ui.Column(c).Fill().Gap(12).Children(func() {
		topology := cardPanel(c, 16, 10)
		topology.Children(func() {
			ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Icon(c, iconRoute).Size(17, 17).TextColor(teal)
				ui.Text(c, "分流拓扑").Bold().FontSize(16).SingleLine().Grow(1).MinWidth(0).
					Tooltip("实时查看程序、规则、出口与目标；筛选只影响显示。更新 " + fallbackText(a.topologyUpdated, "尚未刷新"))
				iconButton(c, iconSearch, "查询实际线路").OnClick(func() { a.page = pageNetworkDiagnostics })
				iconButton(c, iconRefresh, "刷新拓扑").Disabled(a.busy).OnClick(a.refreshTopology)
			})
			ui.TextInput(c, &a.topologyFilter).Placeholder("筛选程序、域名、规则或代理链…").FillWidth().
				Tooltip("筛选只影响显示，不改变分流规则")
			if !compact {
				ui.Row(c).FillWidth().Gap(8).Children(func() {
					physical := a.displayWiredName()
					if a.scheme != nil && a.currentEffectiveMode() == "wired" {
						physical += " · 保底出口"
					}
					metric(c, "主线路", physical, a.wired, teal)
					metric(c, "无线线路", a.displayWifiName(), a.wifi, blue)
					metric(c, "当前出口", a.effectiveModeLabel(), "FlClash / Windows", warning)
				})
			}
			allRows := a.filteredTopologyRows()
			rows, currentPage, totalPages := pageTopologyRows(allRows, a.topologyPage, 100)
			a.topologyPage = currentPage
			topologyLegend(c, len(allRows), currentPage+1, totalPages)
			ui.Scroll(c).Grow(1).FillWidth().MinHeight(90).TrackScroll(&a.topologyScroll).Children(func() {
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
		topology.Grow(1).Shrink(1).MinHeight(200)
	})
}

func (a *App) settings(c *ui.Context) {
	a.settingsWithIssues(c, a.settingsValidation())
}

func (a *App) settingsWithIssues(c *ui.Context, issues []settingsIssue) {
	ui.Scroll(c).Fill().Children(func() {
		ui.Column(c).FillWidth().Gap(14).Children(func() {
			a.settingsSummary(c, issues)
			a.appearanceCard(c)
			a.configurationHistoryCard(c)
			left := []func(*ui.Context){
				func(c *ui.Context) { a.settingsStartupCard(c, issues) },
				func(c *ui.Context) { a.settingsNetworkCardWithIssues(c, issues) },
				a.settingsBackupCard,
			}
			right := []func(*ui.Context){
				func(c *ui.Context) { a.settingsFlClashCard(c, issues) },
				func(c *ui.Context) { a.settingsSubscriptionCard(c, issues) },
				a.settingsFallbackCard,
				a.settingsAboutCard,
			}
			width, _ := c.Size()
			render := func(items []func(*ui.Context)) {
				for _, item := range items {
					item(c)
				}
			}
			if width >= 1180 {
				ui.Row(c).FillWidth().Gap(14).AlignItems(ui.Start).Children(func() {
					ui.Column(c).Grow(1).MinWidth(0).Gap(14).Children(func() { render(left) })
					ui.Column(c).Grow(1).MinWidth(0).Gap(14).Children(func() { render(right) })
				})
			} else {
				render(left[:2])
				render(right[:3])
				render(left[2:])
				render(right[3:])
			}
			if a.showAdvanced {
				a.advancedSettings(c, issues)
			}
		})
	})
}

func (a *App) settingsStartupCard(c *ui.Context, issues []settingsIssue) {
	cardIcon(c, iconPower, "启动与网卡名称", "开机应用、界面显示名与无线自动连接", func() {
		if ui.Checkbox(c, &a.startupEnabled, "登录 Windows 后自动应用 Net Router 方案").
			Tooltip("通过计划任务在登录时应用当前已保存的方案").
			Disabled(a.busy || a.startup == nil).Changed() {
			a.setStartup(a.startupEnabled)
		}
		var wiredInput, wifiInput ui.Element
		ui.Row(c).FillWidth().Gap(10).Children(func() {
			wiredInput = settingsInput(c, &a.wiredDisplayName, "主有线显示名称", a.wired, 0, settingsIssueFor(issues, "wiredName"))
			wifiInput = settingsInput(c, &a.wifiDisplayName, "无线显示名称", a.wifi, 0, settingsIssueFor(issues, "wifiName"))
		})
		if wiredInput.Changed() || wifiInput.Changed() {
			a.onAdapterLabelsChanged()
		}
		ui.Checkbox(c, &a.autoConnectWifi, "自动连接指定的无线网络").
			Tooltip("开机后按 SSID 连接无线网络，需要 Windows 位置服务")
		wifiNameInput := settingsInput(c, &a.wifiAutoConnectSSID, "开机自动连接的无线网络", "留空则不自动连接", 0, settingsIssueFor(issues, "wifiSSID"))
		if wifiNameInput.Changed() && strings.TrimSpace(a.wifiAutoConnectSSID) != "" {
			a.autoConnectWifi = true
		}
		if a.autoConnectWifi && strings.TrimSpace(a.wifiAutoConnectSSID) != "" && !a.wifiLocationAllowed {
			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "位置服务未开启").FontSize(11).TextColor(warning)
				ui.Button(c, "修复").Tooltip("开启位置服务，允许连接无线网络").OnClick(a.fixWifiLocationAccess)
			})
		}
		if a.startupNote != "" {
			ui.Text(c, a.startupNote).FontSize(11).TextColor(warning).SingleLine().Tooltip(a.startupNote)
		}
	})
}

func (a *App) settingsFlClashCard(c *ui.Context, issues []settingsIssue) {
	cardIcon(c, iconPlug, "FlClash 控制接口", "留空自动检测本机设置", func() {
		ui.Row(c).FillWidth().Gap(10).AlignItems(ui.End).Children(func() {
			settingsInput(c, &a.controllerURL, "控制器地址", "http://127.0.0.1:9090", 0, settingsIssueFor(issues, "controllerURL"))
			settingsInput(c, &a.controllerSecret, "访问密钥", "", 0, "").Password()
			iconButton(c, iconBolt, "测试控制器连接").OnClick(a.testControllerConnection)
			iconButton(c, iconRefresh, "读取代理组").OnClick(a.refreshProxyGroups)
		})
		settingsSelect(c, &a.defaultProxyGroup, "默认程序代理组", a.proxyGroups, 320, settingsIssueFor(issues, "proxyGroup"))
		if a.controllerTest != "" {
			ui.Text(c, a.controllerTest).FontSize(11).TextColor(muted).SingleLine().Tooltip(a.controllerTest)
		}
		settingsInput(c, &a.flClashExePath, "FlClash 程序路径", "留空自动检测", 0, settingsIssueFor(issues, "flclashPath"))
		ui.Checkbox(c, &a.autoStartFlClash, "自动应用时若 FlClash 未运行则自动启动")
	})
}

func (a *App) settingsSubscriptionCard(c *ui.Context, issues []settingsIssue) {
	cardIcon(c, iconCloud, "订阅与配置覆盖", "定时拉取并用界面规则重新生成运行配置", func() {
		ui.Row(c).FillWidth().Gap(12).AlignItems(ui.End).Children(func() {
			ui.Checkbox(c, &a.autoUpdateSubscription, "定时更新订阅")
			settingsInput(c, &a.subscriptionInterval, "间隔（分钟）", "", 140, settingsIssueFor(issues, "subscriptionInterval"))
		})
		ui.Checkbox(c, &a.forceReloadUnchanged, "未变化也强制重载").
			Tooltip("配置内容没有变化时也重新加载 FlClash")
		ui.Button(c, "高级覆盖").Tooltip("按 YAML 合并覆盖运行配置；null 表示删除").
			OnClick(func() { a.showConfigOverrides = !a.showConfigOverrides })
		if a.showConfigOverrides {
			ui.TextArea(c, &a.profileOverrides).Placeholder("name: value   # null 删除").Height(150).FillWidth()
			if message := settingsIssueFor(issues, "profileOverrides"); message != "" {
				ui.Text(c, message).FontSize(10).TextColor(danger)
			}
		}
	})
}

func (a *App) settingsFallbackCard(c *ui.Context) {
	cardIcon(c, iconUndo, "自动回退（实验性）", "备用不可用时由主有线承载", func() {
		ui.Checkbox(c, &a.autoFallback, "启用自动探测与回退").
			Tooltip("无线或代理隧道异常时临时切到主有线，恢复后回到已保存方案")
	})
}

func (a *App) settingsNetworkCard(c *ui.Context) {
	a.settingsNetworkCardWithIssues(c, a.settingsValidation())
}

func (a *App) settingsNetworkCardWithIssues(c *ui.Context, issues []settingsIssue) {
	cardIcon(c, iconShield, "网络参数", "DNS、转发与 IPv6 保护", func() {
		ui.Checkbox(c, &a.protectProxyEgress, "关闭有线网卡 IPv4 转发").
			Tooltip("保护代理出口，避免内核出站再次进入 TUN")
		ui.Checkbox(c, &a.blockIPv6Egress, "分流时关闭物理网卡 IPv6 路由发现").
			Tooltip("避免支持 IPv6 的程序绕过代理直连无线")
		ui.Checkbox(c, &a.targetGuard, "目标断线保护（实验性）").
			Tooltip("为访问规则安装持久防火墙拦截；默认关闭，保存后应用。网卡重建后仍可能影响连通性。")
		ui.Text(c, "目标线路断开时拦截对应流量").FontSize(11).TextColor(muted)
		ui.Checkbox(c, &a.managedDNS, "域名解析先装路由再返回（实验性）").
			Tooltip("开启后，命中规则的域名 A 查询先确认目标地址的专用路由与保护已就绪，再应答客户端；未就绪或上游失败会直接返回 SERVFAIL，相关域名可能暂时无法解析。仅支持 IPv4 回环地址监听，改监听地址需要重启程序。")
		if a.managedDNS {
			settingsInput(c, &a.managedDNSListen, "监听地址", "例如 127.0.0.1:5359", 0, settingsIssueFor(issues, "managedDNSListen"))
			a.settingsManagedDNSStatus(c)
		}
		ui.Checkbox(c, &a.companyDNSManual, "手动指定回退 DNS")
		if a.companyDNSManual {
			settingsInput(c, &a.companyDNS, "回退 DNS", "例如 192.168.1.1", 0, settingsIssueFor(issues, "companyDNS"))
			ui.Text(c, "换网络后可能不可达").FontSize(11).TextColor(warning)
		} else {
			detected := a.detectCompanyDNS()
			ui.Text(c, "回退 DNS  "+fallbackText(detected, "检测中")+" · 跟随当前线路").FontSize(12).TextColor(muted)
		}
		ui.Text(c, "额外直连排除").FontSize(11).TextColor(muted)
		ui.TextArea(c, &a.additionalDirectExclusions).Height(80).FillWidth().
			Tooltip("一行一个 IP、CIDR 或域名；与当前网络的网关和虚拟网卡本机网段合并。留空仅使用自动推导；域名在应用时解析，失败只告警。保存后应用。")
		if message := settingsIssueFor(issues, "additionalDirectExclusions"); message != "" {
			ui.Text(c, message).FontSize(10).TextColor(danger)
		}
		ui.Button(c, "高级").Tooltip("TUN 排除网段、路由表与代理程序发现").OnClick(func() { a.showAdvanced = !a.showAdvanced })
		if a.showAdvanced {
			ui.Text(c, "代理隧道与程序").FontSize(11).TextColor(muted)
			settingsInput(c, &a.proxyTunnelInterface, "隧道接口", "留空自动识别（GUID / LUID / 连接名）", 0, "")
			settingsInput(c, &a.proxyExecutablePath, "程序路径", "留空按运行进程与系统应用路径查找", 0, "")
			settingsInput(c, &a.proxyExecutableName, "程序文件名", "例如 Proxy.exe；留空用内置默认", 0, "")
			settingsInput(c, &a.proxyDataDirectory, "程序数据目录", "订阅内 proxy-providers 的相对路径优先在这里找", 0, "")
			ui.Text(c, "诊断目标").FontSize(11).TextColor(muted)
			settingsInput(c, &a.diagnosticsDNSHost, "解析诊断域名", "留空用内置默认", 0, settingsIssueFor(issues, "diagnosticsTargets"))
			settingsInput(c, &a.diagnosticsDelayURL, "延迟测试地址", "留空用内置默认", 0, "")
			if message := settingsIssueFor(issues, "proxyDiscovery"); message != "" {
				ui.Text(c, message).FontSize(10).TextColor(danger)
			}
			ui.Text(c, "TUN 排除网段").FontSize(11).TextColor(muted)
			ui.TextArea(c, &a.exclusions).Height(120).FillWidth()
		}
	})
}

// managedDNSStatus is the runtime picture the settings page can show without
// touching the app loop: whether the listener is up, where, how many addresses
// the publication ledger holds, and why the most recent answer failed.
type managedDNSStatus struct {
	Enabled        bool
	Listening      bool
	ActiveAddress  string
	DesiredAddress string
	Published      int
	Limit          int
	Failure        string
}

func (a *App) managedDNSStatus() managedDNSStatus {
	status := managedDNSStatus{Enabled: a.managedDNS, DesiredAddress: strings.TrimSpace(a.managedDNSListen)}
	if !status.Enabled {
		return status
	}
	if active, _, _, ok := activeManagedDNSPolicy(a.engine.Store.Root); ok {
		status.Listening = true
		status.ActiveAddress = active.ManagedDNS.ListenAddress
		status.Limit = active.ManagedDNS.MaxPublishedAddresses
	}
	if status.Limit <= 0 {
		status.Limit = a.settingsDraft().ManagedDNS.MaxPublishedAddresses
	}
	status.Published, status.Failure = managedDNSRuntimeMetrics(a.engine.Store.Root)
	return status
}

func (a *App) settingsManagedDNSStatus(c *ui.Context) {
	status := a.managedDNSStatus()
	color, summary := warning, "未在监听"
	if status.Listening {
		color = teal
		summary = "监听中 " + fallbackText(status.ActiveAddress, status.DesiredAddress)
	}
	detail := summary
	if status.Listening && status.DesiredAddress != "" && !strings.EqualFold(status.DesiredAddress, status.ActiveAddress) {
		detail += "\n保存并应用后切换到 " + status.DesiredAddress
	}
	if status.Limit > 0 {
		detail += fmt.Sprintf("\n已发布地址 %d 条，上限 %d 条", status.Published, status.Limit)
	} else {
		detail += fmt.Sprintf("\n已发布地址 %d 条", status.Published)
	}
	if status.Failure != "" {
		detail += "\n最近失败：" + status.Failure
	}
	ui.Row(c).FillWidth().Gap(7).AlignItems(ui.Center).Children(func() {
		statusLed(c, color, 6)
		ui.Text(c, summary).FontSize(11).TextColor(color).SingleLine().Tooltip(detail)
		if status.Limit > 0 {
			ui.Text(c, fmt.Sprintf("已发布 %d/%d", status.Published, status.Limit)).FontSize(10).TextColor(muted).
				SingleLine().Tooltip(fmt.Sprintf("已发布地址 %d 条，上限 %d 条", status.Published, status.Limit))
		}
	})
	ui.Text(c, "仅 IPv4 回环 · 失败返回 SERVFAIL · 改地址或关闭需重启").FontSize(10).TextColor(muted)
	if status.Failure != "" {
		ui.Text(c, "最近失败："+status.Failure).FontSize(10).TextColor(warning).SingleLine().
			Tooltip("最近一次本地 DNS 应答失败：\n" + status.Failure)
	}
	if !status.Listening || status.Failure != "" {
		a.managedDNSWarning(c, status)
	}
}

// managedDNSWarning keeps the danger state visible but calm: one warning row,
// one sentence, and a direct way out of the feature.
func (a *App) managedDNSWarning(c *ui.Context, status managedDNSStatus) {
	message := "本地 DNS 未在监听，规则域名可能暂时无法解析"
	if status.Listening {
		message = "本地 DNS 最近有解析失败，相关域名可能暂时无法解析"
	}
	ui.Column(c).FillWidth().Padding(8, 10).Gap(6).Radius(8).
		Background(warning.Alpha(0.08)).Border(1, warning.Alpha(0.30)).Children(func() {
		ui.Row(c).FillWidth().Gap(7).AlignItems(ui.Center).Children(func() {
			ui.Icon(c, iconWarning).Size(14, 14).TextColor(warning)
			ui.Text(c, message).FontSize(11).TextColor(warning).Grow(1).MinWidth(0).SingleLine().Tooltip(message)
		})
		ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Text(c, "可先关闭此功能恢复系统解析").FontSize(10).TextColor(muted).Grow(1).MinWidth(0).SingleLine()
			ui.Button(c, "关闭此功能").Tooltip("取消勾选并保存应用，停止本地 DNS 监听").Disabled(a.busy).OnClick(func() {
				a.managedDNS = false
				a.saveAppSettings()
			})
		})
	})
}

const (
	managedDNSMetricsTTL = 2 * time.Second
	managedDNSLogTail    = 64 << 10
)

// appProcessStart scopes the failure summary to this run so a fixed incident
// from yesterday does not keep the page in a warning state.
var appProcessStart = time.Now()

type managedDNSMetrics struct {
	at        time.Time
	published int
	failure   string
}

var managedDNSMetricsCache = struct {
	sync.Mutex
	items map[string]managedDNSMetrics
}{items: map[string]managedDNSMetrics{}}

func managedDNSRuntimeMetrics(root string) (int, string) {
	if strings.TrimSpace(root) == "" {
		return 0, ""
	}
	managedDNSMetricsCache.Lock()
	cached, ok := managedDNSMetricsCache.items[root]
	managedDNSMetricsCache.Unlock()
	if ok && time.Since(cached.at) < managedDNSMetricsTTL {
		return cached.published, cached.failure
	}
	published := 0
	if state, err := loadManagedDNSPublications(root); err == nil {
		published = len(state.Entries)
	}
	failure := managedDNSLastFailure(root)
	managedDNSMetricsCache.Lock()
	managedDNSMetricsCache.items[root] = managedDNSMetrics{at: time.Now(), published: published, failure: failure}
	managedDNSMetricsCache.Unlock()
	return published, failure
}

func resetManagedDNSViewCaches() {
	resetManagedDNSPortProbeCache()
	managedDNSMetricsCache.Lock()
	managedDNSMetricsCache.items = map[string]managedDNSMetrics{}
	managedDNSMetricsCache.Unlock()
}

var managedDNSFailureLine = regexp.MustCompile(`managed DNS failure domain=(\S*) phase=(\S*) error=(.+)$`)

// managedDNSLastFailure tails net-router.log for the newest failure written by
// this process. Failure lines are rate-limited by the runtime, so the tail is
// enough and avoids holding the log in memory.
func managedDNSLastFailure(root string) string {
	file, err := os.Open(filepath.Join(root, "net-router.log"))
	if err != nil {
		return ""
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return ""
	}
	start := info.Size() - managedDNSLogTail
	if start < 0 {
		start = 0
	}
	if _, err := file.Seek(start, io.SeekStart); err != nil {
		return ""
	}
	raw, err := io.ReadAll(file)
	if err != nil {
		return ""
	}
	lines := strings.Split(string(raw), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimRight(lines[i], "\r")
		match := managedDNSFailureLine.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		if !managedDNSFailureRecent(line) {
			return ""
		}
		return summarizeManagedDNSFailure(match)
	}
	return ""
}

func managedDNSFailureRecent(line string) bool {
	field, _, _ := strings.Cut(line, " ")
	stamp, err := time.Parse(time.RFC3339, field)
	if err != nil {
		return true
	}
	return !stamp.Before(appProcessStart.Add(-2 * time.Second))
}

func summarizeManagedDNSFailure(match []string) string {
	domain, phase, detail := match[1], managedDNSPhaseLabel(match[2]), strings.TrimSpace(match[3])
	summary := phase + "：" + detail
	if domain != "" && !strings.HasPrefix(domain, "<") {
		summary = domain + " " + summary
	}
	return truncateRunes(summary, 160)
}

func managedDNSPhaseLabel(phase string) string {
	switch phase {
	case "exchange":
		return "上游应答失败"
	case "prepare", "prepare-root":
		return "预装路由失败"
	case "admission", "limit":
		return "并发已满"
	case "shutdown":
		return "服务已停止"
	case "request", "question", "rrtype", "config":
		return "请求无效"
	default:
		return phase
	}
}

func truncateRunes(value string, limit int) string {
	runes := []rune(strings.TrimSpace(value))
	if len(runes) <= limit {
		return string(runes)
	}
	return string(runes[:limit]) + "…"
}

func (a *App) settingsBackupCard(c *ui.Context) {
	cardIcon(c, iconArchive, "配置备份与恢复", "含设置、方案与规则，不含节点 YAML", func() {
		ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
			primaryButton(c, "备份").Tooltip("立即创建本地备份").Disabled(a.busy).OnClick(a.createConfigurationBackupNow)
			iconButton(c, iconDownload, "导出配置到文件").Disabled(a.busy).OnClick(a.exportConfigurationBackup)
			iconButton(c, iconUpload, "从文件导入并恢复").Disabled(a.busy).OnClick(a.importConfigurationBackup)
		})
		if a.configBackupInfo != "" {
			ui.Text(c, a.configBackupInfo).FontSize(11).TextColor(teal).SingleLine().Tooltip(a.configBackupInfo)
		}
		ui.Text(c, "备份目录 "+filepath.Join(a.engine.Store.Root, "backups")).FontSize(10).TextColor(muted).
			SingleLine().Tooltip(filepath.Join(a.engine.Store.Root, "backups"))
	})
}

func (a *App) settingsAboutCard(c *ui.Context) {
	cardIcon(c, iconInfo, "程序与数据", "关闭窗口收起到托盘，从托盘菜单退出", func() {
		ui.Text(c, "版本 "+Version+" · MyGo 原生桌面应用").FontSize(12)
		ui.Text(c, "数据目录 "+a.engine.Store.Root).FontSize(10).TextColor(muted).SingleLine().
			Tooltip(a.engine.Store.Root)
	})
}

// diagnosticColumns keeps the query beside the tools on wide windows.
func diagnosticColumns(c *ui.Context, left, right func()) {
	width, _ := c.Size()
	if width < 1180 {
		ui.Column(c).FillWidth().Gap(14).Children(func() { left(); right() })
		return
	}
	ui.Row(c).FillWidth().Gap(14).AlignItems(ui.Start).Children(func() {
		ui.Column(c).Grow(1).MinWidth(0).Gap(14).Children(left)
		ui.Column(c).Grow(1).MinWidth(0).Gap(14).Children(right)
	})
}

func (a *App) routeQueryCard(c *ui.Context) {
	card(c, "查询实际线路", "按当前 Windows 路由匹配 IPv4 出口", func() {
		ui.Row(c).FillWidth().Gap(8).AlignItems(ui.End).Children(func() {
			target := formInput(c, &a.queryTarget, "目标", "域名或 IPv4", 0)
			iconButton(c, iconSearch, "查询线路").Disabled(a.busy).OnClick(a.queryRoute)
			if target.Submitted() && !a.busy {
				a.queryRoute()
			}
		})
		if a.querySummary != "" {
			ui.Text(c, a.querySummary).TextColor(teal).SingleLine().Tooltip(a.querySummary)
		}
		if len(a.queryResults) == 0 {
			ui.Text(c, "只读查询 · 多地址逐项展示").FontSize(11).TextColor(muted).
				Tooltip("解析域名后按访问地址匹配规则，并读取 Windows 最长前缀路由；不会修改网络设置。")
		}
		for index, decision := range a.queryResults {
			c.Key(fmt.Sprintf("query-%d", index))
			ui.Column(c).FillWidth().Gap(8).Padding(10).Radius(8).Background(raised).Children(func() {
				diagnosticColumns(c, func() {
					ui.Text(c, "规则 / 目标").FontSize(11).TextColor(muted)
					ui.Text(c, decision.Target).Bold().SingleLine().Tooltip(decision.Target)
					ui.Text(c, strings.Join(decision.Addresses, " · ")).FontSize(11).SingleLine().Tooltip(strings.Join(decision.Addresses, "\n"))
					ui.Text(c, fallbackText(decision.MatchedRule, "未自动匹配")).FontSize(11).SingleLine().Tooltip(decision.MatchedRule)
				}, func() {
					ui.Text(c, "当前出口 / 命中说明").FontSize(11).TextColor(muted)
					ui.Text(c, a.displayAdapterName(decision.Adapter)).Bold().TextColor(teal).SingleLine().Tooltip(decision.Line)
					ui.Text(c, decision.Gateway+" · "+decision.Prefix).FontSize(11).SingleLine().Tooltip("下一跳 / 匹配前缀")
					ui.Text(c, "跃点 "+strconv.Itoa(int(decision.Metric))).FontSize(11).TextColor(muted)
					ui.Text(c, decision.Reason).FontSize(11).TextColor(muted)
				})
			})
		}
	})
}

func (a *App) networkDiagnostics(c *ui.Context) {
	ui.Scroll(c).Fill().Children(func() {
		diagnosticColumns(c, func() {
			card(c, "一键网络诊断", "网卡、IPv6、DNS、路由、FlClash 与 VPN 冲突", func() {
				ui.Row(c).Gap(10).Children(func() {
					primaryButton(c, "运行诊断").Disabled(a.diagnosticRunning).OnClick(a.runNetworkDiagnostics)
					if a.diagnosticReport.GeneratedAt != "" {
						ui.Text(c, "生成于 "+a.diagnosticReport.GeneratedAt).FontSize(11).TextColor(muted)
						iconButton(c, iconCollapse, "关闭诊断结果").Disabled(a.diagnosticRunning).OnClick(func() { a.diagnosticReport = DiagnosticReport{} })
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
			card(c, "规则模拟器", "查看域名、IP 或程序会走哪条线路", func() {
				ui.Row(c).FillWidth().Gap(8).AlignItems(ui.End).Children(func() {
					target := formInput(c, &a.simulationInput, "目标", "api.example.com / 1.1.1.0/24 / C:\\App\\app.exe", 0)
					ui.Select(c, &a.simulationKind, []string{"自动", "域名", "IP", "程序"}).Label("类型").Width(130)
					ui.Button(c, "模拟").Disabled(a.simulationRunning).OnClick(a.runSimulation)
					if target.Submitted() && !a.simulationRunning {
						a.runSimulation()
					}
				})
				if a.simulationResult.Input != "" {
					iconButton(c, iconCollapse, "关闭模拟结果").Disabled(a.simulationRunning).OnClick(func() { a.simulationResult = SimulationResult{} })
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
			card(c, "路径测速", "系统路由与 HTTP 代理各下载最多 5 MB", func() {
				ui.Row(c).FillWidth().Gap(8).Children(func() {
					url := formInput(c, &a.speedURL, "测速地址", "", 0)
					ui.Button(c, "开始测速").Disabled(a.diagnosticRunning).OnClick(a.runSpeedProbe)
					if url.Submitted() && !a.diagnosticRunning {
						a.runSpeedProbe()
					}
				})
				if a.speedProbe.URL != "" {
					iconButton(c, iconCollapse, "关闭测速结果").Disabled(a.diagnosticRunning).OnClick(func() { a.speedProbe = SpeedProbe{} })
					if a.speedProbe.Error != "" {
						ui.Text(c, "失败："+a.speedProbe.Error).TextColor(danger)
					} else {
						ui.Text(c, fmt.Sprintf("%.2f MB/s · %d 字节 · %s", a.speedProbe.BytesPerS/1024/1024, a.speedProbe.Bytes, a.speedProbe.Elapsed)).TextColor(teal)
					}
				}
			})
			card(c, "路径 MTU 探测", "二分探测最大不分片包", func() {
				ui.Row(c).FillWidth().Gap(8).Children(func() {
					host := formInput(c, &a.mtuHost, "目标主机", "", 0)
					ui.Button(c, "开始探测").Disabled(a.diagnosticRunning).OnClick(a.runPathMTU)
					if host.Submitted() && !a.diagnosticRunning {
						a.runPathMTU()
					}
				})
				if a.mtuResult != "" {
					iconButton(c, iconCollapse, "关闭探测结果").Disabled(a.diagnosticRunning).OnClick(func() { a.mtuResult = "" })
					ui.Text(c, a.mtuResult).FontSize(12).TextColor(muted)
				}
			})
		}, func() { a.routeQueryCard(c) })
	})
}

func (a *App) advancedSettings(c *ui.Context, issues []settingsIssue) {
	cardIcon(c, iconSliders, "TUN 参数", "留空沿用源配置，保存并应用后生效", func() {
		ui.Row(c).FillWidth().Gap(10).Children(func() {
			settingsInput(c, &a.tunMTU, "TUN MTU", "1452", 180, settingsIssueFor(issues, "tunMTU"))
			settingsInput(c, &a.tunStack, "TUN 栈", "system / gvisor / mixed", 260, settingsIssueFor(issues, "tunStack"))
		})
	})
	cardIcon(c, iconTable, "Windows 路由表", "只读；新增目标请用访问规则", func() {
		routes := a.filteredRoutes()
		columns := []ui.TableColumn{{Title: "目标", Width: 200}, {Title: "下一跳", Width: 150}, {Title: "网卡", Width: 190}, {Title: "跃点", Width: 70, Align: ui.End}}
		ui.Table(c, &a.routeState, columns, len(routes), func(row, column int) {
			item := routes[row]
			values := []string{item.Prefix, item.NextHop, a.displayAdapterName(item.InterfaceName), strconv.Itoa(int(item.Metric))}
			a.tableCell(c, values[column])
		}).Height(230).FillWidth()
	})
	cardIcon(c, iconRoute, "临时静态路由", "仅添加到当前会话", func() {
		ui.Row(c).FillWidth().Gap(8).Children(func() {
			ui.TextInput(c, &a.prefix).Placeholder("目标 IPv4 网段").Width(150)
			ui.TextInput(c, &a.gateway).Placeholder("下一跳 IPv4").Width(145)
			ui.Select(c, &a.routeNIC, a.routeTargetNames()).Width(150)
			ui.TextInput(c, &a.routeMetric).Placeholder("跃点").Width(60)
			ui.Button(c, "预览").Disabled(a.busy).OnClick(a.previewTemporaryRoute)
			if a.routePlan != nil {
				ui.Button(c, "取消添加").OnClick(func() {
					a.routePlan = nil
					if a.status == "临时路由检查通过，尚未添加" {
						a.status = ""
					}
				})
			}
			primaryButton(c, "添加").Disabled(a.busy || a.routePlan == nil || !a.snapshot.Elevated).OnClick(func() {
				if a.routePlan == nil {
					return
				}
				route := *a.routePlan
				a.operation(operationSettings, "添加临时路由", func() error { return a.engine.AddRoute(route) })
			})
		})
	})
	cardIcon(c, iconRestore, "备份恢复", "撤销本软件过去的网络变更", func() {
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
			ui.Button(c, "取消恢复").OnClick(func() {
				a.restorePreview = ""
				a.agreed = false
			})
			ui.Text(c, a.restorePreview).TextColor(warning)
			ui.Checkbox(c, &a.agreed, "确认执行以上恢复操作")
			primaryButton(c, "确认恢复").Disabled(a.busy || !a.snapshot.Elevated || !a.agreed).OnClick(func() {
				id := strings.Split(a.backupChoice, " · ")[0]
				a.operation(operationSettings, "恢复备份", func() error { return a.engine.Restore(id) })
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
	return ResolveProxyTunnel(a.engine.Store.Root, a.snapshot, a.appSettings).Online()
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

// redactedSubscriptionURL keeps a subscription source recognizable in a
// tooltip without ever printing its credentials: userinfo and query string are
// dropped and long path segments (typical subscription tokens) are masked.
func redactedSubscriptionURL(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" {
		return "已配置订阅地址"
	}
	path := ""
	for _, segment := range strings.Split(parsed.Path, "/") {
		if segment == "" {
			continue
		}
		if utf8.RuneCountInString(segment) > 10 {
			segment = "…"
		}
		path += "/" + segment
	}
	detail := parsed.Host + path
	if parsed.Scheme != "" {
		detail = parsed.Scheme + "://" + detail
	}
	return detail
}

func fallbackText(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}
