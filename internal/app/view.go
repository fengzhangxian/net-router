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
)

func (a *App) view(c *ui.Context) {
	applySkin(skinByID(a.uiTheme))
	applyUIFont(a.uiFont)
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
		topChromeH := float32(barHeight)
		if bar.Left > 0 {
			// On macOS, reserve a dedicated draggable strip above the brand row
			// so the red/yellow/green traffic lights never crowd the logo.
			trafficStripH := max(bar.Height, float32(34))
			ui.Box(c).FillWidth().Height(trafficStripH).Shrink(0).DragWindow()
			topChromeH += trafficStripH
		}
		ui.Row(c).Height(barHeight).Shrink(0).Padding(0, 16).Gap(11).
			AlignItems(ui.Center).DragWindow().Children(func() {
			ui.Box(c).Size(32, 32).Radius(10).Center().
				LinearGradient(ui.LinearGradient{Angle: 135, From: teal, To: blue}).
				Shadow(0, 4, 18, 0, teal.Alpha(0.35)).Children(func() {
				ui.Image(c, logo).Width(22).Height(22)
			})
			ui.Text(c, "Net Router").FontSize(fontHeading).Bold().SingleLine()
		})
		_, height := c.Size()
		ui.Scroll(c).FillWidth().Grow(1).MinHeight(0).Label("侧边栏滚动区").Children(func() {
			// Fill the viewport on tall windows, and let the natural content
			// height overflow this single scroller on short windows.
			ui.Column(c).FillWidth().MinHeight(max(0, height-topChromeH)).Children(func() {
				ui.Column(c).Shrink(0).Padding(14, 12, 10).Gap(3).Children(func() {
					for index, title := range pageTitles {
						index, title := index, title
						if caption, ok := navCaptions[index]; ok {
							ui.Text(c, caption).FontSize(fontCaption).TextColor(muted.Alpha(0.9)).
								Padding(8, 8, 4, 8).LetterSpacing(1)
						}
						a.navItem(c, index, title)
					}
				})
				ui.Box(c).Grow(1)
				ui.Column(c).Shrink(0).Padding(0, 14, 10, 14).Gap(8).Children(func() {
					a.modeCard(c)
					ui.Text(c, "Net Router "+Version).FontSize(fontCaption).TextColor(muted)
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
		ui.Row(c).FillWidth().Shrink(0).Padding(14, padding, 0).Gap(12).
			AlignItems(ui.Center).Children(func() {
			ui.Box(c).Width(3).Height(22).Radius(2).
				LinearGradient(ui.LinearGradient{Angle: 90, From: teal, To: cyan}).
				Shadow(0, 0, 12, 0, teal.Alpha(0.45))
			ui.Text(c, pageTitles[a.page]).FontSize(fontTitle).Bold().SingleLine().Grow(1).MinWidth(0)
			if a.page == pageSettings {
				issues := settingsIssues
				dirty := a.settingsDirtyGiven(issues)
				if dirty {
					label, color := "未保存更改", warning
					if len(issues) > 0 {
						label = fmt.Sprintf("需修正 %d 项", len(issues))
						color = danger
					}
					pill := ui.Row(c).Shrink(0).Gap(6).Padding(5, 10).Radius(9).
						Background(color.Alpha(0.10)).Border(1, color.Alpha(0.35)).
						AlignItems(ui.Center)
					if len(issues) > 0 {
						firstTab := settingsIssueTab(issues[0].Key)
						pill.Cursor(ui.CursorPointer).Tooltip(issues[0].Label + "：" + issues[0].Message).OnClick(func() {
							a.settingsTab = firstTab
							a.pageScroll.Y = 0
						})
					}
					pill.Children(func() {
						ui.Box(c).Size(6, 6).Radius(3).Background(color)
						ui.Text(c, label).FontSize(fontCaption).TextColor(color)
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
		if a.page == pageSettings {
			a.settingsPinnedHeader(c, settingsIssues, padding)
		}
		a.applyStatusBar(c)
		if fixedListPage(a.page) {
			// 规则列表页固定占满剩余高度，由表格内部滚动；页面本身不滚动。
			ui.Column(c).Grow(1).FillWidth().MinHeight(0).Padding(16, padding, 0).Children(func() { a.pageBody(c, settingsIssues) })
		} else {
			adaptivePageBodyWithScroll(c, &a.pageScroll, func() { a.pageBody(c, settingsIssues) })
		}
		a.statusBar(c)
	})
}

func fixedListPage(page int) bool {
	return page == pageTopology || page == pageDiagnostics
}

func (a *App) pageBody(c *ui.Context, settingsIssues []settingsIssue) {
	switch a.page {
	case pageTopology:
		a.topologyWorkbenchPage(c)
	case pageDiagnostics:
		a.unifiedDiagnosticsPage(c)
	case pageSettings:
		a.settingsBodyWithIssues(c, settingsIssues)
	case pageAbout:
		a.aboutPage(c)
	}
}

const (
	diagTabCheck    = 0
	diagTabTimeline = 1
)

var diagTabTitles = []string{"网络诊断", "恢复时间线"}

// unifiedDiagnosticsPage combines active diagnostics and the full-height
// auto-recovery event timeline under one clean header.
func (a *App) unifiedDiagnosticsPage(c *ui.Context) {
	if a.diagTab < 0 || a.diagTab >= len(diagTabTitles) {
		a.diagTab = diagTabCheck
	}
	ui.Column(c).Fill().Gap(12).Children(func() {
		ui.Row(c).FillWidth().Shrink(0).Wrap().Gap(6).AlignItems(ui.Center).Children(func() {
			for idx, title := range diagTabTitles {
				idx, title := idx, title
				active := a.diagTab == idx
				btn := ui.Button(c, title).Height(32).Radius(9).Shrink(0)
				if active {
					btn.Background(teal.Alpha(0.16)).Border(1, teal.Alpha(0.45)).TextColor(teal)
				}
				btn.OnClick(func() {
					a.diagTab = idx
				})
			}
		})
		switch a.diagTab {
		case diagTabCheck:
			ui.Scroll(c).FillWidth().Grow(1).MinHeight(0).Label("网络诊断滚动区").Children(func() {
				a.networkDiagnostics(c)
			})
		case diagTabTimeline:
			a.networkTimelinePanel(c)
		}
	})
}

// topBar 是可拖动的标题栏：面包屑、线路状态灯、管理员与刷新操作。
func (a *App) topBar(c *ui.Context, bar ui.TitleBar) {
	ui.Row(c).Height(barHeight).Shrink(0).AlignItems(ui.Center).
		Padding(0, 12+bar.Right, 0, pagePadding).Gap(8).Children(func() {
		if compactChrome(c) {
			ui.Box(c).Width(24).Height(barHeight).DragWindow()
		} else {
			ui.Row(c).Gap(6).AlignItems(ui.Center).DragWindow().Children(func() {
				ui.Text(c, "NET ROUTER").FontSize(fontCaption).Bold().LetterSpacing(1.8).
					TextColor(teal.Alpha(0.78))
				ui.Text(c, "/").FontSize(fontCaption).TextColor(ui.RGBA(140, 170, 185, 0.6))
				ui.Text(c, pageTitles[a.page]).FontSize(fontCaption).TextColor(muted)
			})
		}
		ui.Box(c).Grow(1).Height(barHeight).DragWindow()
		var wiredDown, wifiDown bool
		if a.scheme != nil {
			wiredDown, wifiDown = a.lineGateways.unavailable(a.snapshot, *a.scheme)
		}
		connectionPillWithHealth(c, "主线路", a.adapterUp(a.wired), wiredDown)
		if a.hasSecondaryWifi() {
			connectionPillWithHealth(c, "无线", a.adapterUp(a.wifi), wifiDown)
		}
		if !a.snapshot.Elevated {
			iconButton(c, iconShield, "启用管理员功能").OnClick(func() {
				if err := requestElevation(a.engine.Store.Root); err != nil {
					a.status = err.Error()
				} else {
					a.quit()
				}
			})
		}
		iconButton(c, iconRefresh, "刷新 · F5").OnClick(a.refresh)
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
					text = "就绪"
				}
			}
			statusLed(c, color, 6)
			ui.Text(c, text).FontSize(fontSmall).TextColor(ink).Grow(1).MinWidth(0).SingleLine().Tooltip(text)
			if strings.TrimSpace(a.status) != "" && !a.busy {
				iconButton(c, iconClose, "关闭状态提示").OnClick(func() { a.status = "" })
			}
			ui.Text(c, "更新 "+fallbackText(a.lastRefresh, "--:--:--")).FontSize(fontCaption).TextColor(muted).SingleLine().Shrink(0)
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
			ui.Text(c, title).Bold().FontSize(fontHeading).SingleLine()
		})
		if subtitle != "" {
			ui.Text(c, subtitle).FontSize(fontSmall).TextColor(muted)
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
			ui.Text(c, title).Bold().FontSize(fontHeading).SingleLine()
		})
		if subtitle != "" {
			ui.Text(c, subtitle).FontSize(fontSmall).TextColor(muted)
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
			ui.Text(c, title).FontSize(fontCaption).TextColor(muted).SingleLine()
		})
		ui.Text(c, value).FontSize(fontTitle).Bold().TextColor(color).SingleLine()
		ui.Text(c, detail).FontSize(fontCaption).TextColor(muted).SingleLine()
	})
}

func envBadge(c *ui.Context, text string, color ui.Color) {
	ui.Row(c).Shrink(0).Padding(3, 9).Radius(7).Gap(5).AlignItems(ui.Center).
		Background(color.Alpha(0.11)).Border(1, color.Alpha(0.28)).Children(func() {
		statusLed(c, color, 5)
		ui.Text(c, text).FontSize(fontCaption).TextColor(color).SingleLine()
	})
}

func proxyStateColor(state EnvironmentProxyState) ui.Color {
	switch state {
	case EnvProxyTunnelOnline:
		return teal
	case EnvProxyControllerReady, EnvProxyInstalled:
		return blue
	default:
		return muted
	}
}

func (a *App) overview(c *ui.Context) {
	width, _ := c.Size()
	env := a.detectedEnvironment()
	ui.Column(c).FillWidth().Gap(14).Children(func() {
		upWired := a.adapterUp(a.wired)
		hasWifi := a.hasSecondaryWifi()
		upWifi := hasWifi && a.adapterUp(a.wifi)
		secondMetric := func() {
			if hasWifi {
				metric(c, a.displayWifiName(), connectionText(upWifi), a.wifi, statusColor(upWifi))
				return
			}
			metric(c, "代理环境", env.ProxyLabel, env.ProxyDetail, proxyStateColor(env.ProxyState))
		}
		fourthMetric := func() {
			if env.UseProxyCore {
				metric(c, "IPv6 出口", a.ipv6GuardValue(), a.ipv6GuardDetail(), teal)
				return
			}
			metric(c, "当前策略", env.StrategyTitle, env.TopologyLabel+" · "+env.ProxyLabel, teal)
		}
		if width < 960 {
			ui.Row(c).FillWidth().Gap(10).Children(func() {
				metric(c, a.displayWiredName(), connectionText(upWired), a.wired, statusColor(upWired))
				secondMetric()
			})
			ui.Row(c).FillWidth().Gap(10).Children(func() {
				metric(c, "活动路由", fmt.Sprintf("%d", len(a.snapshot.Routes)), platformOSDisplayName()+" IPv4", blue)
				fourthMetric()
			})
		} else {
			ui.Row(c).FillWidth().Gap(10).Children(func() {
				metric(c, a.displayWiredName(), connectionText(upWired), a.wired, statusColor(upWired))
				secondMetric()
				metric(c, "活动路由", fmt.Sprintf("%d", len(a.snapshot.Routes)), platformOSDisplayName()+" IPv4", blue)
				fourthMetric()
			})
		}
		activeMode := a.currentEffectiveMode()
		card(c, "一键切换", "", func() {
			ui.Row(c).FillWidth().Gap(10).AlignItems(ui.Center).Children(func() {
				if activeMode == "wired" {
					ui.Button(c, "智能分流").Grow(1).Disabled(a.busy).OnClick(a.applyAndSaveScheme)
					primaryButton(c, "主线路优先").Grow(1).Disabled(a.busy).OnClick(a.applyWiredMode)
				} else {
					primaryButton(c, "智能分流").Grow(1).Disabled(a.busy).OnClick(a.applyAndSaveScheme)
					ui.Button(c, "主线路优先").Grow(1).Disabled(a.busy).OnClick(a.applyWiredMode)
				}
			})
			if activeMode == "wifi" {
				ui.Text(c, "当前仅无线 · "+a.displayWifiName()).FontSize(fontSmall).TextColor(blue).SingleLine()
			}
			if a.lastSwitchDuration > 0 {
				ui.Text(c, fmt.Sprintf("上次切换耗时 %d ms", max(int64(1), a.lastSwitchDuration.Milliseconds()))).FontSize(fontCaption).TextColor(muted).SingleLine()
			}
		})
		summary := a.usageSummary()
		card(c, "运行状态", "", func() {
			ui.Row(c).FillWidth().Wrap().Gap(8).AlignItems(ui.Center).Children(func() {
				topoColor := teal
				if env.Topology == EnvTopologyOffline {
					topoColor = danger
				}
				envBadge(c, env.TopologyLabel, topoColor)
				envBadge(c, "代理："+env.ProxyLabel, proxyStateColor(env.ProxyState))
				if env.VPNCount > 0 {
					envBadge(c, fmt.Sprintf("VPN ×%d", env.VPNCount), blue)
				}
			})
			ui.Text(c, summary).FontSize(fontBody).SingleLine().Tooltip(summary)
			if len(a.syncWarnings) > 0 {
				ui.Text(c, "待处理："+strings.Join(a.syncWarnings, "；")).FontSize(fontSmall).TextColor(warning).
					SingleLine().Tooltip(strings.Join(a.syncWarnings, "\n"))
			}
			if a.profileInfo != "" {
				ui.Text(c, a.profileInfo).FontSize(fontSmall).TextColor(muted).SingleLine().Tooltip(a.profileInfo)
			}
		})
		a.networkTimelineCard(c)
		if a.scheme == nil {
			card(c, "快速开始", "", func() {
				steps := []struct {
					label string
					page  int
				}{
					{"网络拓扑", pageTopology},
					{"诊断与日志", pageDiagnostics},
					{"设置", pageSettings},
				}
				ui.Row(c).FillWidth().Gap(8).Children(func() {
					for _, step := range steps {
						step := step
						ui.Button(c, step.label).Grow(1).OnClick(func() { a.switchPage(step.page) })
					}
				})
			})
		}
	})
}

func (a *App) dualNetwork(c *ui.Context) {
	env := a.detectedEnvironment()
	ui.Column(c).FillWidth().Gap(14).Children(func() {
		cardPanel(c, 16, 10).Children(func() {
			ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Box(c).Width(3).Height(14).Radius(2).Background(teal)
				ui.Text(c, "网络线路").Bold().FontSize(fontHeading).SingleLine().Grow(1)
				envBadge(c, env.TopologyLabel, teal)
				ui.Button(c, "自动识别").Height(28).Radius(8).Disabled(a.busy).OnClick(a.autoDetectNICs)
			})
			a.nicSelectors(c)
		})
		defaultEgressCard(c, a.egressEdit, a.snapshot, a.busy, func(s string) { a.status = s })
		if !a.proxyCoreDisabled {
			a.subscriptionCard(c)
		}
		a.renderApplyPlan(c)
		card(c, "应用方案", "", func() {
			ui.Row(c).Wrap().Gap(10).Children(func() {
				ui.Button(c, "应用智能分流").Disabled(a.busy).OnClick(a.applyAndSaveScheme)
				ui.Button(c, "主线路优先").Disabled(a.busy).OnClick(a.applyWiredMode)
			})
			if a.currentEffectiveMode() == "wifi" {
				ui.Text(c, "当前仅无线 · "+a.displayWifiName()).FontSize(fontSmall).TextColor(blue)
			}
			if a.preview != "" && a.showAdvanced {
				ui.Text(c, a.preview).FontSize(fontSmall).TextColor(muted)
			}
		})
	})
}

const singleNICWifiOption = "无（单网卡）"

func (a *App) subscriptionFormPanel(c *ui.Context) {
	ui.Column(c).FillWidth().Padding(12).Gap(10).Radius(10).
		Background(raised.Alpha(0.75)).Children(func() {
		ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
			remoteBtn := ui.Button(c, "远程订阅").Height(28).Radius(8).OnClick(func() {
				a.subscriptionFormIsLocal = false
			})
			localBtn := ui.Button(c, "本地 YAML").Height(28).Radius(8).OnClick(func() {
				a.subscriptionFormIsLocal = true
			})
			if !a.subscriptionFormIsLocal {
				remoteBtn.Background(teal.Alpha(0.16)).Border(1, teal.Alpha(0.45)).TextColor(teal)
			} else {
				localBtn.Background(teal.Alpha(0.16)).Border(1, teal.Alpha(0.45)).TextColor(teal)
			}
		})
		var nameInput, targetInput ui.Element
		ui.Row(c).FillWidth().Wrap().Gap(10).AlignItems(ui.End).Children(func() {
			nameInput = formInput(c, &a.subscriptionFormName, "名称", "可选", 150)
			if a.subscriptionFormIsLocal {
				targetInput = formInput(c, &a.subscriptionFormSource, "本地 YAML 路径", "D:\\proxy.yaml", 0)
			} else {
				targetInput = formInput(c, &a.subscriptionFormURL, "订阅地址", "https://…", 0)
			}
		})
		ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
			submitLabel := "添加到列表"
			if a.subscriptionEditingID != "" {
				submitLabel = "保存修改"
			}
			ui.Button(c, submitLabel).Disabled(a.busy).OnClick(a.addSubscriptionSource)
			if len(a.subscriptions) > 0 || a.subscriptionEditingID != "" {
				ui.Button(c, "取消").OnClick(a.cancelSubscriptionEdit)
			}
		})
		if !a.busy && (nameInput.Submitted() || targetInput.Submitted()) {
			a.addSubscriptionSource()
		}
	})
}

func (a *App) subscriptionCard(c *ui.Context) {
	env := a.detectedEnvironment()
	if !a.envProbe.ProbedAt.IsZero() && env.ProxyState == EnvProxyNotInstalled &&
		len(a.subscriptions) == 0 && !a.subscriptionCardExpanded && !a.subscriptionFormOpen &&
		a.ruleFormError == "" && a.ruleFormNotice == "" && a.RulePendingChanges() == 0 {
		cardPanel(c, 16, 10).Children(func() {
			ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Box(c).Width(3).Height(14).Radius(2).Background(muted)
				ui.Text(c, "订阅源").Bold().FontSize(fontHeading).SingleLine().Grow(1)
				envBadge(c, "未检测到代理内核", muted)
				ui.Button(c, "展开").Height(28).Radius(8).OnClick(func() {
					a.subscriptionCardExpanded = true
				})
			})
		})
		return
	}
	if a.subscriptionEditingID != "" && a.subscriptionIndexByID(a.subscriptionEditingID) < 0 {
		a.cancelSubscriptionEdit()
	}
	addingNew := (a.subscriptionFormOpen && a.subscriptionEditingID == "") || len(a.subscriptions) == 0
	cardPanel(c, 16, 12).Children(func() {
		ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Box(c).Width(3).Height(14).Radius(2).Background(teal)
			ui.Text(c, "订阅源").Bold().FontSize(fontHeading).SingleLine().Grow(1)
			if len(a.subscriptions) > 0 {
				toggleLabel := "添加订阅"
				if addingNew || a.subscriptionEditingID != "" {
					toggleLabel = "取消编辑"
					if addingNew {
						toggleLabel = "收起"
					}
				}
				ui.Button(c, toggleLabel).Height(30).Radius(8).Disabled(a.busy).OnClick(func() {
					if addingNew || a.subscriptionEditingID != "" {
						a.cancelSubscriptionEdit()
						return
					}
					a.subscriptionEditingID = ""
					a.subscriptionFormIsLocal = false
					a.subscriptionFormName, a.subscriptionFormURL, a.subscriptionFormSource = "", "", ""
					a.subscriptionFormOpen = true
				})
			}
		})
		if len(a.subscriptions) == 0 {
			ui.Text(c, "暂无订阅源").FontSize(fontSmall).TextColor(muted)
		}
		for index := range a.subscriptions {
			index := index
			source := a.subscriptions[index]
			if a.subscriptionEditingID != "" && a.subscriptionEditingID == source.ID {
				a.subscriptionFormPanel(c)
				continue
			}
			kind, kindColor, detail := "本地", blue, source.ProfileSource
			if source.URL != "" {
				kind, kindColor, detail = "远程", teal, redactedSubscriptionURL(source.URL)
			}
			ui.Column(c).FillWidth().Padding(10, 12).Gap(4).Radius(10).
				Background(raised.Alpha(0.55)).Children(func() {
				ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
					enabled := source.Enabled
					if ui.Checkbox(c, &enabled, source.Name).Disabled(a.busy).Tooltip(kind + " · " + detail).Changed() {
						a.ruleActionResult(a.BatchSetSubscriptionEnabled([]string{source.ID}, enabled))
					}
					ui.Row(c).Shrink(0).Padding(2, 7).Radius(6).Background(kindColor.Alpha(0.12)).Children(func() {
						ui.Text(c, kind).FontSize(fontCaption).TextColor(kindColor).SingleLine()
					})
					ui.Box(c).Grow(1)
					iconButton(c, iconEdit, "编辑订阅").Disabled(a.busy).OnClick(func() { a.editSubscriptionSource(index) })
					if len(a.subscriptions) > 1 {
						iconButton(c, iconUp, "上移").Disabled(a.busy || index == 0).OnClick(func() { a.moveSubscriptionSource(index, -1) })
						iconButton(c, iconDown, "下移").Disabled(a.busy || index == len(a.subscriptions)-1).OnClick(func() { a.moveSubscriptionSource(index, 1) })
					}
					iconButton(c, iconClose, "删除订阅").TextColor(danger).Disabled(a.busy).OnClick(func() { a.removeSubscriptionSource(index) })
				})
				ui.Row(c).FillWidth().Padding(0, 0, 0, 24).Children(func() {
					ui.Text(c, detail).FontSize(fontSmall).TextColor(muted.Mix(ink, 0.18)).SingleLine().Tooltip(detail).Selectable()
				})
			})
		}
		if addingNew {
			a.subscriptionFormPanel(c)
		}
		if a.RulePendingChanges() > 0 || a.rulePreviewOpen || a.ruleFormError != "" || a.ruleFormNotice != "" {
			a.ruleDraftBar(c)
		}
		if a.subscriptionInfo != "" {
			ui.Text(c, a.subscriptionInfo).TextColor(teal).FontSize(fontSmall).SingleLine().Tooltip(a.subscriptionInfo)
		}
		if a.subscriptionDiff != "" {
			ui.Text(c, a.subscriptionDiff).FontSize(fontCaption).TextColor(muted).SingleLine().Tooltip(a.subscriptionDiff)
		}
		ui.Box(c).FillWidth().Height(1).Background(line)
		ui.Row(c).FillWidth().Wrap().Gap(8).AlignItems(ui.Center).Children(func() {
			primaryButton(c, "生成并应用").Tooltip(strings.Join(flClashRuntimeNames(), " · ")).Disabled(a.busy).OnClick(a.generateProfileNow)
			ui.Button(c, "检查配置").Disabled(a.busy).OnClick(a.validateProfile)
			ui.Button(c, "回滚上一版").Disabled(a.busy).OnClick(a.rollbackSubscription)
			ui.Button(c, "导出 YAML").Disabled(a.busy).OnClick(a.exportProfile)
		})
	})
}

func (a *App) nicSelectors(c *ui.Context) {
	if a.wiredChoice == "" {
		a.wiredChoice = a.displayWiredName()
	}
	wiredOptions := a.adapterDisplayNames("Ethernet")
	if len(wiredOptions) == 0 || (a.wiredChoice != "" && !containsString(wiredOptions, a.wiredChoice)) {
		wiredOptions = a.physicalAdapterDisplayNames()
	}
	wifiOptions := []string{singleNICWifiOption}
	for _, name := range a.adapterDisplayNames("Wi-Fi") {
		if name != a.wiredChoice && !containsString(wifiOptions, name) {
			wifiOptions = append(wifiOptions, name)
		}
	}
	for _, name := range a.physicalAdapterDisplayNames() {
		if name != a.wiredChoice && !containsString(wifiOptions, name) {
			wifiOptions = append(wifiOptions, name)
		}
	}
	if a.wifiChoice == "" || !a.hasSecondaryWifi() {
		a.wifiChoice = singleNICWifiOption
	}
	ui.Row(c).FillWidth().Wrap().Gap(14).Children(func() {
		ui.Column(c).Gap(4).Width(260).Children(func() {
			ui.Text(c, "主线路网卡").FontSize(fontCaption).TextColor(muted)
			if ui.Select(c, &a.wiredChoice, wiredOptions).Label("主线路网卡").FillWidth().Changed() {
				if adapter, err := a.named(a.wiredChoice); err == nil {
					a.wired = adapter.Name
					if strings.EqualFold(a.wifi, a.wired) {
						a.wifi = ""
					}
					a.syncAdapterChoices()
				}
			}
		})
		ui.Column(c).Gap(4).Width(260).Children(func() {
			ui.Text(c, "无线线路网卡（可选）").FontSize(fontCaption).TextColor(muted)
			if ui.Select(c, &a.wifiChoice, wifiOptions).Label("无线线路网卡（可选）").FillWidth().Changed() {
				if a.wifiChoice == singleNICWifiOption {
					a.wifi = ""
					a.manualSingleNIC = len(wifiOptions) > 1
					a.syncAdapterChoices()
				} else if adapter, err := a.named(a.wifiChoice); err == nil {
					a.wifi = adapter.Name
					a.manualSingleNIC = false
					a.syncAdapterChoices()
				}
			}
		})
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
				ui.Text(c, "分流拓扑").Bold().FontSize(fontHeading).SingleLine().Grow(1).MinWidth(0).
					Tooltip("实时查看程序、规则、出口与目标；筛选只影响显示。更新 " + fallbackText(a.topologyUpdated, "尚未刷新"))
				iconButton(c, iconSearch, "查询实际线路").OnClick(func() {
					a.diagTab = diagTabCheck
					a.switchPage(pageDiagnostics)
				})
				if !a.proxyCoreDisabled {
					iconButton(c, iconRefresh, "刷新拓扑").Disabled(a.busy).OnClick(a.refreshTopology)
				}
			})
			ui.TextInput(c, &a.topologyFilter).Placeholder("筛选程序、域名、规则或代理链…").FillWidth()
			if !compact {
				ui.Row(c).FillWidth().Gap(8).Children(func() {
					physical := a.displayWiredName()
					if a.scheme != nil && a.currentEffectiveMode() == "wired" {
						physical += " · 保底出口"
					}
					metric(c, "主线路", physical, a.wired, teal)
					if a.hasSecondaryWifi() {
						metric(c, "无线线路", a.displayWifiName(), a.wifi, blue)
					}
					egressDetail := "代理内核 / 系统路由"
					if a.proxyCoreDisabled {
						egressDetail = "系统路由"
					}
					metric(c, "当前出口", a.effectiveModeLabel(), egressDetail, warning)
				})
			}
			allRows := a.filteredTopologyRows()
			rows, currentPage, totalPages := pageTopologyRows(allRows, a.topologyPage, 100)
			a.topologyPage = currentPage
			topologyLegend(c, len(allRows), currentPage+1, totalPages)
			ui.Scroll(c).Grow(1).FillWidth().MinHeight(90).TrackScroll(&a.topologyScroll).Children(func() {
				ui.Column(c).FillWidth().Gap(10).Children(func() {
					if len(rows) == 0 {
						if a.proxyCoreDisabled {
							ui.Text(c, "纯路由模式未采集代理内核实时连接，可使用「查询实际线路」排查目标走向").TextColor(muted)
						} else {
							ui.Text(c, "暂无活动连接").TextColor(muted)
						}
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
					ui.Text(c, fmt.Sprintf("第 %d / %d 页", currentPage+1, totalPages)).FontSize(fontCaption).TextColor(muted)
					ui.Button(c, "下一页").Disabled(currentPage >= totalPages-1).OnClick(func() {
						a.topologyPage = currentPage + 1
					})
				})
			}
		})
		topology.Grow(1).Shrink(1).MinHeight(200)
	})
}

const (
	settingsTabGeneral = 0
	settingsTabProxy   = 1
	settingsTabNetwork = 2
)

var settingsTabTitles = []string{"常规", "代理与订阅", "网络与备份"}

func settingsIssueTab(key string) int {
	switch key {
	case "wiredName", "wifiName", "wifiSSID":
		return settingsTabGeneral
	case "controllerURL", "proxyGroup", "flclashPath", "subscriptionInterval", "profileOverrides":
		return settingsTabProxy
	default:
		return settingsTabNetwork
	}
}

func (a *App) settings(c *ui.Context) {
	issues := a.settingsValidation()
	a.settingsWithIssues(c, issues)
}

func (a *App) settingsWithIssues(c *ui.Context, issues []settingsIssue) {
	ui.Column(c).FillWidth().Gap(14).Children(func() {
		a.settingsTabStrip(c, issues)
		a.settingsBodyWithIssues(c, issues)
	})
}

// settingsPinnedHeader stays fixed above the scroll viewport so scrolling any
// settings tab never scrolls the category tabs out of sight.
func (a *App) settingsPinnedHeader(c *ui.Context, issues []settingsIssue, padding float32) {
	ui.Column(c).FillWidth().Shrink(0).Padding(10, padding, 8, padding).Gap(8).Children(func() {
		a.settingsTabStrip(c, issues)
		a.settingsSummary(c, issues)
		ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.75))
	})
}

func (a *App) settingsTabStrip(c *ui.Context, issues []settingsIssue) {
	tabErrors := [3]int{}
	for _, issue := range issues {
		tabErrors[settingsIssueTab(issue.Key)]++
	}
	if a.settingsTab < 0 || a.settingsTab >= len(settingsTabTitles) {
		a.settingsTab = settingsTabGeneral
	}
	ui.Row(c).FillWidth().Wrap().Gap(6).AlignItems(ui.Center).Children(func() {
		for idx, title := range settingsTabTitles {
			idx, title := idx, title
			active := a.settingsTab == idx
			label := title
			if tabErrors[idx] > 0 {
				label = fmt.Sprintf("%s (%d)", title, tabErrors[idx])
			}
			btn := ui.Button(c, label).Height(32).Radius(9).Shrink(0)
			if active {
				btn.Background(teal.Alpha(0.16)).Border(1, teal.Alpha(0.45)).TextColor(teal)
			} else if tabErrors[idx] > 0 {
				btn.Border(1, danger.Alpha(0.45)).TextColor(danger)
			}
			btn.OnClick(func() {
				if a.settingsTab != idx {
					a.settingsTab = idx
					a.pageScroll.Y = 0
				}
			})
		}
	})
}

func (a *App) settingsBodyWithIssues(c *ui.Context, issues []settingsIssue) {
	if a.settingsTab < 0 || a.settingsTab >= len(settingsTabTitles) {
		a.settingsTab = settingsTabGeneral
	}
	width, _ := c.Size()
	twoCol := width >= 1120
	ui.Column(c).FillWidth().Gap(14).Children(func() {
		switch a.settingsTab {
		case settingsTabGeneral:
			if twoCol {
				ui.Row(c).FillWidth().Gap(14).AlignItems(ui.Start).Children(func() {
					ui.Column(c).Grow(1).MinWidth(0).Gap(14).Children(func() {
						a.settingsStartupCard(c, issues)
					})
					ui.Column(c).Grow(1).MinWidth(0).Gap(14).Children(func() {
						a.appearanceCard(c)
					})
				})
			} else {
				a.settingsStartupCard(c, issues)
				a.appearanceCard(c)
			}
		case settingsTabProxy:
			a.settingsFlClashCard(c, issues)
			if !a.proxyCoreDisabled {
				a.subscriptionCard(c)
				a.settingsSubscriptionCard(c, issues)
			}
		case settingsTabNetwork:
			a.settingsNetworkCardWithIssues(c, issues)
			a.settingsBackupAndHistoryCard(c, issues)
		}
	})
}

func (a *App) settingsStartupCard(c *ui.Context, issues []settingsIssue) {
	cardIcon(c, iconPower, "启动与线路", "", func() {
		if ui.Checkbox(c, &a.startupEnabled, "开机自启（登录系统后自动启动）").
			Disabled(a.busy || a.startup == nil).Changed() {
			a.setStartup(a.startupEnabled)
		}
		if ui.Checkbox(c, &a.autoApplyOnStart, "启动时自动应用已保存的网络方案").Changed() {
			a.setAutoApplyOnStart(a.autoApplyOnStart)
		}
		if ui.Checkbox(c, &a.silentStart, "静默启动（启动时隐藏到系统托盘）").Changed() {
			a.setSilentStart(a.silentStart)
		}
		var wiredInput, wifiInput ui.Element
		ui.Row(c).FillWidth().Wrap().Gap(10).Children(func() {
			wiredInput = settingsInput(c, &a.wiredDisplayName, "主线路名称", a.wired, 0, settingsIssueFor(issues, "wiredName"))
			wifiInput = settingsInput(c, &a.wifiDisplayName, "无线线路名称", a.wifi, 0, settingsIssueFor(issues, "wifiName"))
		})
		if wiredInput.Changed() || wifiInput.Changed() {
			a.onAdapterLabelsChanged()
		}
		ui.Checkbox(c, &a.autoConnectWifi, "自动连接指定的无线网络")
		if a.autoConnectWifi {
			settingsInput(c, &a.wifiAutoConnectSSID, "开机自动连接的无线网络", "无线网络名称 (SSID)", 0, settingsIssueFor(issues, "wifiSSID"))
			if strings.TrimSpace(a.wifiAutoConnectSSID) != "" && !a.wifiLocationAllowed {
				ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
					ui.Text(c, "位置服务未开启").FontSize(fontCaption).TextColor(warning)
					ui.Button(c, "修复").OnClick(a.fixWifiLocationAccess)
				})
			}
		}
	})
}

func (a *App) settingsFlClashCard(c *ui.Context, issues []settingsIssue) {
	cardIcon(c, iconPlug, "代理内核联动", "", func() {
		enabled := !a.proxyCoreDisabled
		if ui.Checkbox(c, &enabled, "自动识别并联动本地代理内核（FlClash / Mihomo）").Changed() {
			a.proxyCoreDisabled = !enabled
		}
		if a.proxyCoreDisabled {
			return
		}
		ui.Checkbox(c, &a.autoStartFlClash, "应用方案时若代理程序未运行则自动启动")
		ui.Row(c).FillWidth().Wrap().Gap(8).AlignItems(ui.End).Children(func() {
			settingsSelect(c, &a.defaultProxyGroup, "默认代理组", a.proxyGroups, 0, settingsIssueFor(issues, "proxyGroup"))
			iconButton(c, iconRefresh, "读取代理组").OnClick(a.refreshProxyGroups)
		})
		if settingsIssueFor(issues, "controllerURL") != "" || settingsIssueFor(issues, "flclashPath") != "" || settingsIssueFor(issues, "profileOverrides") != "" {
			a.showCustomProxyParams = true
		}
		ui.Collapsible(c, "高级连接与 YAML 覆盖", &a.showCustomProxyParams, func() {
			ui.Column(c).FillWidth().Gap(8).Padding(6, 0, 0, 0).Children(func() {
				ui.Row(c).FillWidth().Wrap().Gap(10).AlignItems(ui.End).Children(func() {
					settingsInput(c, &a.controllerURL, "控制器地址", "http://127.0.0.1:9090", 0, settingsIssueFor(issues, "controllerURL"))
					settingsInput(c, &a.controllerSecret, "访问密钥", "留空自动检测", 0, "").Password()
					iconButton(c, iconBolt, "测试控制器连接").OnClick(a.testControllerConnection)
				})
				if a.controllerTest != "" {
					ui.Text(c, a.controllerTest).FontSize(fontCaption).TextColor(muted).SingleLine().Tooltip(a.controllerTest)
				}
				settingsInput(c, &a.flClashExePath, "代理程序路径", "留空自动检测", 0, settingsIssueFor(issues, "flclashPath"))
				ui.Text(c, "YAML 配置覆盖").FontSize(fontCaption).TextColor(muted)
				ui.TextArea(c, &a.profileOverrides).Placeholder("name: value   # null 删除").Height(120).FillWidth()
				if message := settingsIssueFor(issues, "profileOverrides"); message != "" {
					ui.Text(c, message).FontSize(fontCaption).TextColor(danger)
				}
			})
		})
	})
}

func (a *App) settingsSubscriptionCard(c *ui.Context, issues []settingsIssue) {
	cardIcon(c, iconCloud, "订阅更新策略", "", func() {
		ui.Row(c).FillWidth().Wrap().Gap(12).AlignItems(ui.End).Children(func() {
			ui.Checkbox(c, &a.autoUpdateSubscription, "定时自动更新订阅")
			if a.autoUpdateSubscription {
				settingsInput(c, &a.subscriptionInterval, "更新间隔（分钟）", "30", 140, settingsIssueFor(issues, "subscriptionInterval"))
			}
		})
	})
}

func (a *App) settingsFallbackCard(c *ui.Context) {
	cardIcon(c, iconUndo, "自动回退", "", func() {
		ui.Checkbox(c, &a.autoFallback, "启用自动探测与回退")
	})
}

func (a *App) settingsNetworkCard(c *ui.Context) {
	a.settingsNetworkCardWithIssues(c, a.settingsValidation())
}

func (a *App) settingsNetworkCardWithIssues(c *ui.Context, issues []settingsIssue) {
	cardIcon(c, iconShield, "保护与 DNS", "", func() {
		ui.Checkbox(c, &a.autoFallback, "线路故障自动切换（假在线自动绕开）")
		if !a.proxyCoreDisabled {
			ui.Checkbox(c, &a.protectProxyEgress, "防回环出口保护（关闭物理网卡 IPv4 转发）")
			ui.Checkbox(c, &a.blockIPv6Egress, "拦截 IPv6 默认出口绕行")
			ui.Checkbox(c, &a.managedDNS, "域名解析先装路由再返回（受管 DNS）")
			if a.managedDNS {
				settingsInput(c, &a.managedDNSListen, "监听地址", "127.0.0.1:5359", 240, settingsIssueFor(issues, "managedDNSListen"))
				a.settingsManagedDNSStatus(c)
			}
		}
		if settingsIssueFor(issues, "companyDNS") != "" || settingsIssueFor(issues, "additionalDirectExclusions") != "" {
			a.showNetworkDNSAdvanced = true
		}
		ui.Collapsible(c, "DNS 接管与自定义直连排除", &a.showNetworkDNSAdvanced, func() {
			ui.Column(c).FillWidth().Gap(10).Padding(8, 0, 0, 0).Children(func() {
				ui.Row(c).FillWidth().Wrap().Gap(10).AlignItems(ui.Center).Children(func() {
					ui.Checkbox(c, &a.companyDNSManual, "手动指定回退 DNS")
					if !a.companyDNSManual {
						detected := a.detectCompanyDNS()
						ui.Text(c, "自动 · "+fallbackText(detected, "检测中")).FontSize(fontSmall).TextColor(muted)
					}
				})
				if a.companyDNSManual {
					settingsInput(c, &a.companyDNS, "回退 DNS", "192.168.1.1", 240, settingsIssueFor(issues, "companyDNS"))
				}
				ui.Text(c, "额外直连排除").FontSize(fontCaption).TextColor(muted)
				ui.TextArea(c, &a.additionalDirectExclusions).Placeholder("每行一个 IP、CIDR 或域名").Height(76).FillWidth()
				if message := settingsIssueFor(issues, "additionalDirectExclusions"); message != "" {
					ui.Text(c, message).FontSize(fontCaption).TextColor(danger)
				}
				if !a.proxyCoreDisabled {
					a.dnsPage(c)
					ui.Row(c).FillWidth().Children(func() {
						ui.Box(c).Grow(1)
						primaryButton(c, "保存并应用 DNS").Disabled(a.busy).OnClick(a.saveDNSSettings)
					})
				}
			})
		})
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
	ui.Row(c).FillWidth().Wrap().Gap(8).AlignItems(ui.Center).Children(func() {
		statusLed(c, color, 6)
		ui.Text(c, summary).FontSize(fontCaption).TextColor(color).SingleLine().Tooltip(detail)
		if status.Limit > 0 {
			ui.Text(c, fmt.Sprintf("已发布 %d/%d", status.Published, status.Limit)).FontSize(fontCaption).TextColor(muted).
				SingleLine().Tooltip(fmt.Sprintf("已发布地址 %d 条，上限 %d 条", status.Published, status.Limit))
		}
		if !status.Listening || status.Failure != "" {
			ui.Box(c).Grow(1)
			ui.Button(c, "关闭此功能").Height(26).Radius(7).Disabled(a.busy).OnClick(func() {
				a.managedDNS = false
				a.saveAppSettings()
			})
		}
	})
	if status.Failure != "" {
		ui.Text(c, "最近失败："+status.Failure).FontSize(fontCaption).TextColor(warning).SingleLine().
			Tooltip("最近一次本地 DNS 应答失败：\n" + status.Failure)
	}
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
	backupDir := filepath.Join(a.engine.Store.Root, "backups")
	secondaryCard(c, iconArchive, "配置备份与恢复", "备份目录："+backupDir, func() {
		ui.Button(c, "立即备份").Disabled(a.busy).OnClick(a.createConfigurationBackupNow)
		iconButton(c, iconDownload, "导出配置到文件").Disabled(a.busy).OnClick(a.exportConfigurationBackup)
		iconButton(c, iconUpload, "从文件导入并恢复").Disabled(a.busy).OnClick(a.importConfigurationBackup)
	}, func() {
		if a.configBackupInfo != "" && a.configBackupInfo != "尚未创建本地备份" {
			ui.Text(c, a.configBackupInfo).FontSize(fontCaption).TextColor(teal).SingleLine().Tooltip(a.configBackupInfo)
		}
	})
}

func (a *App) settingsBackupAndHistoryCard(c *ui.Context, issues []settingsIssue) {
	a.settingsBackupCard(c)
	a.configurationHistoryCardWithIssues(c, issues)
}

func (a *App) settingsAboutCard(c *ui.Context) {
	cardIcon(c, iconInfo, "关于与更新", "", func() {
		ui.Row(c).FillWidth().Wrap().Gap(10).AlignItems(ui.Center).Children(func() {
			ui.Text(c, "版本 v"+Version+" · MyGo · "+OpenSourceLicense).FontSize(fontSmall).SingleLine().Shrink(0)
			ui.Text(c, a.engine.Store.Root).FontSize(fontSmall).TextColor(muted).Grow(1).MinWidth(0).SingleLine().Tooltip(a.engine.Store.Root).Selectable()
			ui.Button(c, "检查更新").Radius(9).OnClick(func() {
				a.switchPage(pageAbout)
				a.checkForUpdates(false)
			})
		})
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
	cardIcon(c, iconSearch, "查询实际线路", "", func() {
		ui.Row(c).FillWidth().Gap(8).AlignItems(ui.End).Children(func() {
			target := formInput(c, &a.queryTarget, "目标", "输入域名或 IPv4（如 github.com、10.80.0.18）", 0)
			ui.Button(c, "查询").Height(34).Radius(9).Shrink(0).Disabled(a.busy).OnClick(a.queryRoute)
			if target.Submitted() && !a.busy {
				a.queryRoute()
			}
		})
		if a.querySummary != "" {
			ui.Text(c, a.querySummary).FontSize(fontSmall).TextColor(teal).SingleLine().Tooltip(a.querySummary)
		}
		for index, decision := range a.queryResults {
			c.Key(fmt.Sprintf("query-%d", index))
			ui.Column(c).FillWidth().Gap(6).Padding(10, 12).Radius(9).Background(raised).Border(1, line).Children(func() {
				ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
					ui.Text(c, "规则 / 目标").FontSize(fontCaption).TextColor(muted).Shrink(0)
					ui.Text(c, decision.Target).FontSize(fontSmall).Bold().Grow(1).MinWidth(0).SingleLine().Tooltip(decision.Target)
					ui.Row(c).Shrink(0).Padding(2, 8).Radius(6).Background(teal.Alpha(0.14)).Children(func() {
						ui.Text(c, a.displayAdapterName(decision.Adapter)).FontSize(fontCaption).Bold().TextColor(teal).SingleLine().Tooltip(decision.Line)
					})
				})
				if len(decision.Addresses) > 0 {
					ui.Text(c, strings.Join(decision.Addresses, " · ")).FontSize(fontCaption).TextColor(ink).SingleLine().Tooltip(strings.Join(decision.Addresses, "\n"))
				}
				ui.Text(c, "当前出口 / 命中说明 · "+fallbackText(decision.MatchedRule, "未自动匹配")).FontSize(fontCaption).TextColor(muted).SingleLine().Tooltip(decision.MatchedRule)
				ui.Text(c, decision.Gateway+" · "+decision.Prefix+" · 跃点 "+strconv.Itoa(int(decision.Metric))).FontSize(fontCaption).TextColor(muted).SingleLine()
				if decision.Reason != "" {
					ui.Text(c, decision.Reason).FontSize(fontCaption).TextColor(muted)
				}
			})
		}
	})
}

func diagnosticStatusLabel(status string) (string, ui.Color) {
	switch status {
	case "ok":
		return "正常", teal
	case "warn":
		return "警告", warning
	case "error":
		return "异常", danger
	default:
		return status, muted
	}
}

func (a *App) networkDiagnostics(c *ui.Context) {
	ui.Column(c).FillWidth().Gap(14).Children(func() {
		a.diagnosticOverviewCard(c)
		diagnosticColumns(c, func() {
			a.routeQueryCard(c)
			a.ruleSimulatorCard(c)
		}, func() {
			a.speedProbeCard(c)
			a.pathMTUCard(c)
		})
	})
}

func (a *App) diagnosticOverviewCard(c *ui.Context) {
	cardIcon(c, iconPulse, "一键网络诊断", "", func() {
		okCount, warnCount, errCount := 0, 0, 0
		for _, item := range a.diagnosticReport.Items {
			switch item.Status {
			case "ok":
				okCount++
			case "warn":
				warnCount++
			case "error":
				errCount++
			}
		}
		ui.Row(c).FillWidth().Wrap().Gap(10).AlignItems(ui.Center).Children(func() {
			ui.Row(c).Grow(1).MinWidth(200).Wrap().Gap(8).AlignItems(ui.Center).Children(func() {
				if len(a.diagnosticReport.Items) > 0 {
					diagStatPill(c, fmt.Sprintf("正常 %d", okCount), teal)
					if warnCount > 0 {
						diagStatPill(c, fmt.Sprintf("警告 %d", warnCount), warning)
					}
					if errCount > 0 {
						diagStatPill(c, fmt.Sprintf("异常 %d", errCount), danger)
					}
					if a.diagnosticReport.GeneratedAt != "" {
						ui.Text(c, "检测时间 "+a.diagnosticReport.GeneratedAt).FontSize(fontCaption).TextColor(muted).SingleLine()
					}
				} else {
					env := EvaluateNetworkEnvironmentWithTunnel(a.snapshot, a.appSettings, a.cachedProxyTunnel(), a.envProbe)
					diagStatPill(c, fallbackText(env.StrategyTitle, "自动识别"), teal)
					if a.wired != "" {
						col := danger
						txt := a.displayWiredName() + " 断开"
						if a.adapterUp(a.wired) {
							col = blue
							txt = a.displayWiredName() + " 在线"
						}
						diagStatPill(c, txt, col)
					}
					if a.wifi != "" && a.wifi != a.wired {
						col := danger
						txt := a.displayWifiName() + " 断开"
						if a.adapterUp(a.wifi) {
							col = teal
							txt = a.displayWifiName() + " 在线"
						}
						diagStatPill(c, txt, col)
					}
				}
			})
			ui.Row(c).Shrink(0).Gap(8).AlignItems(ui.Center).Children(func() {
				if a.diagnosticReport.GeneratedAt != "" {
					iconButton(c, iconCollapse, "关闭诊断结果").Disabled(a.diagnosticRunning).OnClick(func() { a.diagnosticReport = DiagnosticReport{} })
				}
				btnLabel := "运行诊断"
				if a.diagnosticRunning {
					btnLabel = "诊断中…"
				}
				primaryButton(c, btnLabel).Disabled(a.diagnosticRunning).OnClick(a.runNetworkDiagnostics)
			})
		})
		if len(a.diagnosticReport.Items) > 0 {
			ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.65))
			w, _ := c.Size()
			wide := w >= 1040
			if wide {
				half := (len(a.diagnosticReport.Items) + 1) / 2
				ui.Row(c).FillWidth().Gap(12).AlignItems(ui.Start).Children(func() {
					ui.Column(c).Grow(1).MinWidth(0).Gap(6).Children(func() {
						for _, item := range a.diagnosticReport.Items[:half] {
							diagnosticResultRow(c, item)
						}
					})
					ui.Column(c).Grow(1).MinWidth(0).Gap(6).Children(func() {
						for _, item := range a.diagnosticReport.Items[half:] {
							diagnosticResultRow(c, item)
						}
					})
				})
			} else {
				ui.Column(c).FillWidth().Gap(6).Children(func() {
					for _, item := range a.diagnosticReport.Items {
						diagnosticResultRow(c, item)
					}
				})
			}
		}
	})
}

func diagStatPill(c *ui.Context, text string, color ui.Color) {
	ui.Row(c).Shrink(0).Gap(6).Padding(4, 10).Radius(8).
		Background(color.Alpha(0.11)).Border(1, color.Alpha(0.32)).AlignItems(ui.Center).Children(func() {
		statusLed(c, color, 6)
		ui.Text(c, text).FontSize(fontCaption).TextColor(color).SingleLine()
	})
}

func diagnosticResultRow(c *ui.Context, item DiagnosticItem) {
	label, color := diagnosticStatusLabel(item.Status)
	ui.Row(c).FillWidth().Shrink(0).Gap(10).Padding(8, 12).Radius(9).Background(raised).Border(1, line).AlignItems(ui.Center).Children(func() {
		ui.Text(c, item.Name).Width(120).FontSize(fontSmall).Bold().SingleLine().Shrink(0)
		ui.Row(c).Shrink(0).Padding(2, 7).Radius(6).Background(color.Alpha(0.14)).Children(func() {
			ui.Text(c, label).FontSize(fontCaption).Bold().TextColor(color).SingleLine()
		})
		ui.Text(c, item.Detail).FontSize(fontSmall).TextColor(muted).Grow(1).MinWidth(0).Tooltip(item.Detail)
	})
}

func (a *App) ruleSimulatorCard(c *ui.Context) {
	cardIcon(c, iconRoute, "规则模拟器", "", func() {
		ui.Row(c).FillWidth().Wrap().Gap(8).AlignItems(ui.End).Children(func() {
			target := formInput(c, &a.simulationInput, "目标", "域名 / IP / 程序路径", 0)
			ui.Select(c, &a.simulationKind, []string{"自动", "域名", "IP", "程序"}).Label("类型").Width(96)
			ui.Button(c, "模拟").Height(34).Radius(9).Shrink(0).Disabled(a.simulationRunning).OnClick(a.runSimulation)
			if target.Submitted() && !a.simulationRunning {
				a.runSimulation()
			}
		})
		if a.simulationResult.Input != "" {
			ui.Column(c).FillWidth().Gap(6).Padding(10, 12).Radius(9).Background(raised).Border(1, line).Children(func() {
				ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
					ui.Text(c, simulationSummary(a.simulationResult)).FontSize(fontSmall).Bold().TextColor(teal).Grow(1).MinWidth(0)
					iconButton(c, iconCollapse, "关闭模拟结果").Disabled(a.simulationRunning).OnClick(func() { a.simulationResult = SimulationResult{} })
				})
				ui.Text(c, "出口："+fallbackText(a.simulationResult.Adapter, "默认线路")).FontSize(fontCaption).TextColor(muted)
				if a.simulationResult.Note != "" {
					ui.Text(c, a.simulationResult.Note).FontSize(fontCaption).TextColor(warning)
				}
				for _, step := range a.simulationResult.Steps {
					ui.Text(c, "· "+step).FontSize(fontCaption).TextColor(muted)
				}
			})
		}
	})
}

func (a *App) speedProbeCard(c *ui.Context) {
	cardIcon(c, iconBolt, "路径测速", "", func() {
		ui.Row(c).FillWidth().Gap(8).AlignItems(ui.End).Children(func() {
			url := formInput(c, &a.speedURL, "测速地址", "留空使用默认节点测速", 0)
			ui.Button(c, "开始测速").Height(34).Radius(9).Shrink(0).Disabled(a.diagnosticRunning).OnClick(a.runSpeedProbe)
			if url.Submitted() && !a.diagnosticRunning {
				a.runSpeedProbe()
			}
		})
		if a.speedProbe.URL != "" {
			ui.Row(c).FillWidth().Gap(8).Padding(9, 12).Radius(9).Background(raised).Border(1, line).AlignItems(ui.Center).Children(func() {
				if a.speedProbe.Error != "" {
					ui.Text(c, "失败："+a.speedProbe.Error).FontSize(fontSmall).TextColor(danger).Grow(1).MinWidth(0)
				} else {
					ui.Text(c, fmt.Sprintf("%.2f MB/s · %s · %s", a.speedProbe.BytesPerS/1024/1024, formatByteSize(a.speedProbe.Bytes), a.speedProbe.Elapsed)).FontSize(fontSmall).Bold().TextColor(teal).Grow(1).MinWidth(0)
				}
				iconButton(c, iconCollapse, "关闭测速结果").Disabled(a.diagnosticRunning).OnClick(func() { a.speedProbe = SpeedProbe{} })
			})
		}
	})
}

func (a *App) pathMTUCard(c *ui.Context) {
	cardIcon(c, iconShield, "路径 MTU 探测", "", func() {
		ui.Row(c).FillWidth().Gap(8).AlignItems(ui.End).Children(func() {
			host := formInput(c, &a.mtuHost, "目标主机", "留空使用默认探测目标", 0)
			ui.Button(c, "开始探测").Height(34).Radius(9).Shrink(0).Disabled(a.diagnosticRunning).OnClick(a.runPathMTU)
			if host.Submitted() && !a.diagnosticRunning {
				a.runPathMTU()
			}
		})
		if a.mtuResult != "" {
			ui.Row(c).FillWidth().Gap(8).Padding(9, 12).Radius(9).Background(raised).Border(1, line).AlignItems(ui.Center).Children(func() {
				ui.Text(c, a.mtuResult).FontSize(fontSmall).TextColor(ink).Grow(1).MinWidth(0)
				iconButton(c, iconCollapse, "关闭探测结果").Disabled(a.diagnosticRunning).OnClick(func() { a.mtuResult = "" })
			})
		}
	})
}

func (a *App) settingsAdvancedNetworkCard(c *ui.Context, issues []settingsIssue) {
	cardIcon(c, iconSliders, "高级网络参数", "", func() {
		if !a.proxyCoreDisabled {
			ui.Row(c).FillWidth().Wrap().Gap(10).Children(func() {
				settingsInput(c, &a.tunMTU, "TUN MTU", "1452", 160, settingsIssueFor(issues, "tunMTU"))
				settingsInput(c, &a.tunStack, "TUN 栈", "system / gvisor / mixed", 220, settingsIssueFor(issues, "tunStack"))
			})
			ui.Text(c, "TUN 排除网段").FontSize(fontCaption).TextColor(muted)
			ui.TextArea(c, &a.exclusions).Height(100).FillWidth()
		}
		hasExtraIssue := settingsIssueFor(issues, "proxyDiscovery") != "" || settingsIssueFor(issues, "diagnosticsTargets") != ""
		if hasExtraIssue {
			a.showCustomProxyParams = true
		}
		sectionTitle := "自定义代理内核与诊断参数"
		if a.proxyCoreDisabled {
			sectionTitle = "自定义诊断参数"
		}
		ui.Collapsible(c, sectionTitle, &a.showCustomProxyParams, func() {
			ui.Column(c).FillWidth().Gap(8).Padding(6, 0, 0, 0).Children(func() {
				if !a.proxyCoreDisabled {
					ui.Row(c).FillWidth().Wrap().Gap(10).Children(func() {
						settingsInput(c, &a.proxyTunnelInterface, "隧道接口", "留空自动识别", 0, "")
						settingsInput(c, &a.proxyExecutableName, "程序文件名", "留空用默认", 0, "")
					})
					ui.Row(c).FillWidth().Wrap().Gap(10).Children(func() {
						settingsInput(c, &a.proxyExecutablePath, "程序路径覆盖", "留空自动查找", 0, "")
						settingsInput(c, &a.proxyDataDirectory, "程序数据目录", "留空自动查找", 0, "")
					})
				}
				ui.Row(c).FillWidth().Wrap().Gap(10).Children(func() {
					settingsInput(c, &a.diagnosticsDNSHost, "解析诊断域名", "留空用默认", 0, settingsIssueFor(issues, "diagnosticsTargets"))
					settingsInput(c, &a.diagnosticsDelayURL, "延迟测试地址", "留空用默认", 0, "")
				})
				if !a.proxyCoreDisabled {
					if message := settingsIssueFor(issues, "proxyDiscovery"); message != "" {
						ui.Text(c, message).FontSize(fontCaption).TextColor(danger)
					}
				}
			})
		})
	})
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

func (a *App) hasSecondaryWifi() bool {
	if strings.TrimSpace(a.wifi) == "" {
		return false
	}
	for _, adapter := range a.snapshot.Adapters {
		if strings.EqualFold(adapter.Name, a.wifi) && !strings.EqualFold(adapter.Name, a.wired) {
			return true
		}
	}
	return false
}

func (a *App) usageSummary() string {
	env := a.detectedEnvironment()
	if a.scheme == nil {
		return "已识别" + env.TopologyLabel + " · 推荐" + env.StrategyTitle
	}
	effective := a.currentEffectiveMode()
	if a.scheme.Mode == "wifi" || effective == "wifi" {
		if effectiveModeDirect(a.scheme.Mode, "wifi") {
			return "仅无线直连 · " + a.displayWifiName()
		}
		return "仅无线 · " + a.displayWifiName()
	}
	if a.scheme.Mode == "wired" || effective == "wired" {
		if a.scheme.Mode == "split" && effective == "wired" {
			return "主线路临时承载 · " + a.displayWiredName()
		}
		return "主线路优先 · " + a.displayWiredName()
	}
	dualActive := a.hasSecondaryWifi() && a.adapterUp(a.wifi)
	if a.proxyCoreDisabled || !a.proxyTunnelUp() {
		if dualActive {
			return "智能分流 · " + a.displayWiredName() + " / " + a.displayWifiName() + "（系统路由）"
		}
		return "智能分流 · " + a.displayWiredName() + "（系统路由）"
	}
	if dualActive {
		return "智能分流 · 直连 " + a.displayWiredName() + " / 代理 " + a.displayWifiName()
	}
	return "智能分流 · " + a.displayWiredName() + "（代理隧道联动）"
}

func (a *App) proxyTunnelUp() bool {
	return a.cachedProxyTunnel().Online()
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
