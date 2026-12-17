package app

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/egoist/mygo/ui"
)

// topologyWorkbenchPage renders the unified primary workbench:
// Top control/tracer strip + 3-column interactive flow topology + right inspector drawer.
func (a *App) topologyWorkbenchPage(c *ui.Context) {
	graph := a.BuildFlowGraph()
	width, height := c.Size()
	compact := width < 1040
	tall := height >= 760

	ui.Column(c).Fill().Gap(12).Children(func() {
		a.topologyToolbar(c, graph)
		if a.scheme == nil {
			a.topologyFirstSetupStrip(c)
		}
		if graph.FallbackReason != "" || graph.ProxySyncWarning != "" || (graph.Environment.Topology == EnvTopologyOffline) {
			a.topologyNoticeStrip(c, graph)
		}
		// Full-width topology canvas container; inspector drawer slides over the
		// right edge as an elevated overlay so the 3-column diagram NEVER gets
		// crushed or clipped at any window size (including 1040×720).
		ui.Box(c).FillWidth().Grow(1).MinHeight(0).Children(func() {
			ui.Column(c).Fill().Radius(16).
				Background(glassWell).Border(1, line).
				InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.10)).Children(func() {
				if graph.TraceActive && graph.TraceSummary != "" {
					stripColor := topoColTrace
					badgeText := "流向命中"
					badgeIcon := iconSearch
					if graph.TraceLiveChecked {
						badgeText = "实测流向"
					}
					if graph.TraceDiverged {
						stripColor = danger
						badgeText = "实际流向异常"
						badgeIcon = iconWarning
					}
					ui.Column(c).FillWidth().Shrink(0).Padding(8, 14).Gap(4).
						Background(stripColor.Alpha(0.12)).Children(func() {
						ui.Row(c).FillWidth().Shrink(0).Gap(8).AlignItems(ui.Center).Children(func() {
							ui.Icon(c, badgeIcon).Size(14, 14).TextColor(stripColor).Shrink(0)
							ui.Text(c, badgeText).FontSize(fontCaption).Bold().TextColor(stripColor).Shrink(0)
							ui.Text(c, graph.TraceSummary).FontSize(fontSmall).Bold().TextColor(ink).Grow(1).MinWidth(0).SingleLine().Tooltip(graph.TraceSummary)
							rightDetail := graph.TraceLiveDetail
							if rightDetail == "" && a.topo.TraceResult != nil {
								rightDetail = a.topo.TraceResult.Matched
							}
							if rightDetail != "" {
								ui.Text(c, rightDetail).FontSize(fontCaption).TextColor(muted).SingleLine().Shrink(0).Tooltip(rightDetail)
							}
						})
						if graph.TraceDiverged {
							reason := graph.TraceDivergeReason
							if graph.TraceExpectedSummary != "" {
								reason = "配置预期：" + graph.TraceExpectedSummary + " · " + reason
							}
							ui.Text(c, reason).FontSize(fontCaption).TextColor(warning).SingleLine().Tooltip(reason)
						}
						if graph.TraceDuplicateRule != "" {
							ui.Text(c, "重复规则："+graph.TraceDuplicateRule).FontSize(fontCaption).TextColor(warning).SingleLine().Tooltip(graph.TraceDuplicateRule)
						}
					})
					ui.Box(c).FillWidth().Height(1).Background(stripColor.Alpha(0.32))
				}
				ui.Scroll(c).FillWidth().Grow(1).MinHeight(0).Label("网络拓扑画布").Children(func() {
					a.topologyFlowCanvas(c, graph, compact, tall)
				})
				ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.65))
				a.topologyCanvasFooter(c, graph, compact)
			})
			if a.topo.DrawerOpen && a.topo.SelectedNodeID != "" {
				sidebarW, pad := pageLayout(c)
				minW, maxW, drawerWidth := a.topologyDrawerWidthBounds(width, sidebarW, pad)
				// Dimmed clickable backdrop scrim prevents underlying canvas text
				// from distracting and lets clicking outside dismiss the drawer.
				ui.Box(c).Absolute().Fill().Radius(16).
					Background(deep.Alpha(0.56)).
					OnClick(func() { a.topo.DrawerOpen = false })
				ui.Box(c).Absolute().Right(0).Top(0).Bottom(0).Width(drawerWidth).Children(func() {
					a.topologyInspectorDrawer(c, graph, drawerWidth, minW, maxW)
				})
			}
		})
	})
}

func (a *App) topologyDrawerWidthBounds(winW, sidebarW, pad float32) (minW, maxW, drawerWidth float32) {
	canvasW := winW - sidebarW - 2*pad
	if canvasW <= 0 {
		canvasW = winW
	}
	minW = float32(340)
	maxW = canvasW * 0.78
	if maxW > 760 {
		maxW = 760
	}
	if maxW > canvasW-24 {
		maxW = max(260, canvasW-24)
	}
	if maxW < minW {
		minW = maxW
	}
	drawerWidth = a.topo.DrawerWidth
	if drawerWidth <= 0 {
		drawerWidth = 440
		if winW < 1180 {
			drawerWidth = 390
		}
	}
	if drawerWidth < minW {
		drawerWidth = minW
	}
	if drawerWidth > maxW {
		drawerWidth = maxW
	}
	return minW, maxW, drawerWidth
}

func (a *App) effectiveTopologyDrawerWidth(winW, sidebarW, pad float32) float32 {
	_, _, w := a.topologyDrawerWidthBounds(winW, sidebarW, pad)
	return w
}

// topologyToolbar shows the environment summary, one-click mode switch,
// live path tracer input, and staged draft apply/undo actions.
func (a *App) topologyToolbar(c *ui.Context, graph FlowGraph) {
	ui.Column(c).FillWidth().Shrink(0).Gap(8).Children(func() {
		ui.Row(c).FillWidth().Wrap().Gap(10).AlignItems(ui.Center).Children(func() {
			// Always-visible primary Transparent Gateway (WinTUN) switch on the
			// workbench toolbar so enabling/disabling never requires digging into Settings.
			a.topologyGatewayToggleBtn(c, graph)

			// Mode switch: show proxy-vs-direct toggle only when proxy linkage is enabled;
			// in pure routing mode keep the toolbar clean and focused on universal routing.
			if graph.ProxyFeatureEnabled {
				splitActive := graph.PersistedMode != "wired"
				ui.Row(c).Shrink(0).Padding(3).Gap(3).Radius(11).Background(glassPillBg).Border(1, glassPillBorder).
					InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.12)).Children(func() {
					a.modeSegmentBtn(c, "智能分流", splitActive, func() {
						if a.topo.Draft.Dirty() {
							a.topo.Draft.SetModeOverride("split")
						} else {
							a.applyAndSaveScheme()
						}
					})
					a.modeSegmentBtn(c, "主线路直连", !splitActive, func() {
						if a.topo.Draft.Dirty() {
							a.topo.Draft.SetModeOverride("wired")
						} else {
							a.applyWiredMode()
						}
					})
				})
			} else {
				ui.Row(c).Shrink(0).Gap(6).Padding(6, 12).Radius(10).
					Background(glassPillBg).Border(1, glassPillBorder).AlignItems(ui.Center).
					Tooltip("仅保留系统路由与 VPN 规则，不接管代理与 DNS").
					Children(func() {
						statusLed(c, muted, 6)
						ui.Text(c, "仅系统路由").FontSize(fontCaption).TextColor(muted).SingleLine()
					})
			}

			// Environment chip (frosted neutral pill so it never competes with mode pill)
			envColor := ink.Alpha(0.78)
			envBg := glassPillBg
			envBorder := glassPillBorder
			if graph.Environment.Topology == EnvTopologyOffline {
				envColor = danger
				envBg = danger.Alpha(0.14)
				envBorder = danger.Alpha(0.34)
			} else if graph.WifiAutoFailover {
				envColor = warning
				envBg = warning.Alpha(0.14)
				envBorder = warning.Alpha(0.34)
			}
			envLabel := fallbackText(graph.Environment.TopologyLabel, graph.Environment.StrategyTitle)
			if graph.ProxyFeatureEnabled {
				if graph.EffectiveMode == "wired" {
					envLabel = fallbackText(graph.Environment.TopologyLabel, "网络") + " · 主线路直连"
				} else {
					envLabel = graph.Environment.StrategyTitle
				}
			}
			ui.Row(c).Shrink(0).Gap(6).Padding(6, 11).Radius(10).
				Background(envBg).Border(1, envBorder).AlignItems(ui.Center).Children(func() {
				statusLed(c, envColor, 5)
				ui.Text(c, envLabel).FontSize(fontCaption).TextColor(envColor).SingleLine()
			})

			ui.Box(c).Width(1).Height(18).Background(line).Shrink(0)

			// Recessed frosted glass path tracer search input with integrated clear button
			ui.Row(c).Grow(1).MinWidth(220).Padding(0, 8, 0, 11).Gap(7).Radius(11).
				Background(glassWell).Border(1, glassPillBorder).
				InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.08)).AlignItems(ui.Center).Children(func() {
				ui.Icon(c, iconSearch).Size(14, 14).TextColor(muted).Shrink(0)
				tracer := ui.TextInput(c, &a.topo.TraceInput).
					Label("流向探测").
					Placeholder("输入域名、IP 或程序名查看流向（如 github.com）").
					Border(0, ui.Transparent).Background(ui.Transparent).
					Grow(1).MinWidth(140)
				if tracer.Changed() {
					a.topo.TraceLastInput = ""
					if strings.TrimSpace(a.topo.TraceInput) != "" && a.topo.DrawerOpen {
						a.topo.DrawerOpen = false
					}
				}
				if strings.TrimSpace(a.topo.TraceInput) != "" {
					iconButton(c, iconRefresh, "重新实测当前流向").Width(24).Height(24).OnClick(func() {
						a.topo.stopTraceTimer()
						invalidateProxyEnvProbeCache()
						a.topo.TraceLastInput = ""
						a.topo.TracePendingInput = ""
						a.topo.TraceResult = nil
						a.topo.cachedGraphValid = false
					})
					iconButton(c, iconClose, "清除流向探测").Width(24).Height(24).OnClick(func() {
						a.topo.stopTraceTimer()
						a.topo.TraceInput = ""
						a.topo.TraceLastInput = ""
						a.topo.TracePendingInput = ""
						a.topo.TraceResult = nil
					})
				}
			})

			// Staged draft apply/undo controls
			if a.topo.Draft.Dirty() {
				count := a.topo.Draft.ChangeCount()
				ui.Row(c).Shrink(0).Gap(6).AlignItems(ui.Center).Children(func() {
					ui.Row(c).Shrink(0).Gap(5).Padding(4, 9).Radius(8).
						Background(warning.Alpha(0.12)).Border(1, warning.Alpha(0.38)).AlignItems(ui.Center).Children(func() {
						ui.Box(c).Size(6, 6).Radius(3).Background(warning)
						ui.Text(c, "待应用 "+strconv.Itoa(count)+" 项").FontSize(fontCaption).TextColor(warning).SingleLine()
					})
					primaryButtonState(c, "应用变更", a.busy).OnClick(a.applyTopologyDraft)
					ui.Button(c, "撤销").Disabled(a.busy).OnClick(func() {
						a.topo.Draft.Reset()
						a.status = "已撤销未应用的拓扑变更"
					})
				})
			}
		})
	})
}

func (a *App) topologyGatewayToggleBtn(c *ui.Context, graph FlowGraph) {
	on := graph.GatewayEnabled
	label := "透明网关 · 关"
	tip := "透明网关（NetRouter TUN）已关闭，点击开启"
	dotCol := muted.Alpha(0.6)
	textCol := muted
	bg := glassPillBg
	border := glassPillBorder

	if on {
		if graph.GatewayRunning {
			label = "透明网关 · 开"
			tip = "透明网关（NetRouter TUN）运行中，点击关闭并干净还原虚拟网卡与系统 DNS"
			dotCol = teal
			textCol = teal
			bg = teal.Alpha(0.16)
			border = teal.Alpha(0.42)
		} else if graph.GatewayStats.LastError != "" {
			label = "透明网关 · 异常"
			tip = "透明网关启动异常：" + graph.GatewayStats.LastError + "（点击关闭并还原）"
			dotCol = danger
			textCol = danger
			bg = danger.Alpha(0.14)
			border = danger.Alpha(0.40)
		} else {
			label = "透明网关 · 开"
			tip = "已开启透明网关，点击关闭并还原虚拟网卡与系统 DNS"
			dotCol = warning
			textCol = warning
			bg = warning.Alpha(0.14)
			border = warning.Alpha(0.38)
		}
	}

	ui.Row(c).Shrink(0).Height(32).Padding(0, 11).Gap(6).Radius(10).
		Background(bg).Border(1, border).AlignItems(ui.Center).
		Cursor(ui.CursorPointer).
		Tooltip(tip).Disabled(a.busy).
		OnClick(func() {
			a.setGatewayEnabled(!on)
		}).Children(func() {
		statusLed(c, dotCol, 6)
		ui.Text(c, label).FontSize(fontCaption).Bold().TextColor(textCol).SingleLine()
	})
}

func (a *App) modeSegmentBtn(c *ui.Context, label string, active bool, onClick func()) {
	btn := ui.Button(c, label).Height(30).Radius(8).Disabled(a.busy).Shrink(0)
	if active {
		btn.Background(teal.Alpha(0.20)).Border(1, teal.Alpha(0.48)).TextColor(teal)
	} else {
		btn.Background(ui.Transparent).Border(0, ui.Transparent).TextColor(muted)
	}
	btn.OnClick(onClick)
}

func (a *App) topologyFirstSetupStrip(c *ui.Context) {
	ui.Row(c).FillWidth().Wrap().Shrink(0).Padding(9, 14).Gap(10).Radius(10).
		Background(teal.Alpha(0.10)).Border(1, teal.Alpha(0.36)).AlignItems(ui.Center).Children(func() {
		ui.Row(c).Grow(1).MinWidth(220).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Icon(c, iconBolt).Size(15, 15).TextColor(teal).Shrink(0)
			ui.Text(c, "尚未保存网络路由方案：可使用快速向导确认主线路与开机自启，或直接一键启用当前线路。").
				FontSize(fontSmall).TextColor(ink).Grow(1).MinWidth(0)
		})
		ui.Row(c).Shrink(0).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Button(c, "快速配置向导").Height(28).Radius(8).Shrink(0).Disabled(a.busy).OnClick(func() {
				a.openOnboardingWizard(true)
			})
			primaryButton(c, "一键启用").Height(28).Shrink(0).Disabled(a.busy).OnClick(func() {
				a.markSetupCompleted()
				a.applySettingsNICOrder()
			})
		})
	})
}

func (a *App) topologyNoticeStrip(c *ui.Context, graph FlowGraph) {
	color := warning
	text := graph.FallbackReason
	isProxySync := false
	if graph.Environment.Topology == EnvTopologyOffline {
		color = danger
		text = "未检测到可用网络连接，接入网线或 Wi-Fi 后会自动恢复"
	} else if graph.ProxySyncWarning != "" {
		color = warning
		text = graph.ProxySyncWarning
		isProxySync = true
	}
	if text == "" {
		return
	}
	ui.Row(c).FillWidth().Shrink(0).Padding(8, 12).Gap(8).Radius(10).
		Background(color.Alpha(0.10)).Border(1, color.Alpha(0.32)).AlignItems(ui.Center).Children(func() {
		ui.Icon(c, iconWarning).Size(15, 15).TextColor(color).Shrink(0)
		ui.Text(c, text).FontSize(fontSmall).TextColor(color).Grow(1).MinWidth(0).SingleLine().Tooltip(text)
		if isProxySync {
			if !graph.GatewayEnabled {
				ui.Button(c, "启用透明网关").Height(26).Radius(7).Shrink(0).
					Background(teal.Alpha(0.18)).Border(1, teal.Alpha(0.45)).TextColor(teal).
					Disabled(a.busy).OnClick(func() {
					a.setGatewayEnabled(true)
				})
			}
			ui.Button(c, "重试应用").Height(26).Radius(7).Shrink(0).Disabled(a.busy).OnClick(func() {
				invalidateProxyEnvProbeCache()
				if strings.TrimSpace(a.topo.TraceInput) != "" {
					a.topo.TraceLastInput = ""
					a.topo.TraceResult = nil
				}
				a.applyAndSaveScheme()
			})
		}
	})
}

// topologyFlowCanvas draws the 3-column visual topology with smooth bezier flow
// curves connecting Left (Sources) -> Middle (Handlers/Tunnels) -> Right (NICs).
func (a *App) topologyFlowCanvas(c *ui.Context, graph FlowGraph, compact, tall bool) {
	colGap := float32(58)
	colMinWidth := float32(180)
	cardGap := float32(13)
	padTop, padH := float32(28), float32(18)
	if compact {
		colGap = 40
		colMinWidth = 148
		cardGap = 10
		padTop, padH = 18, 12
	}
	chipLimit := 6
	if tall {
		chipLimit = 12
	}
	canvas := ui.Box(c).FillWidth().Padding(padTop, padH, 22, padH)
	canvas.Draw(func(p *ui.Painter, r ui.Rect) {
		a.topo.CanvasOriginX = r.X
		a.topo.CanvasOriginY = r.Y
		drawCanvasDotGrid(p, r, 36, glassDotGrid)
		a.drawTopologyEdges(p, r, graph)
	})
	canvas.DrawOver(func(p *ui.Painter, r ui.Rect) {
		a.drawTopologyPulses(p, r, graph)
	})
	canvas.Children(func() {
		ui.Row(c).FillWidth().Gap(colGap).AlignItems(ui.Start).Children(func() {
			// Column 1: Traffic Sources
			ui.Column(c).Grow(1).MinWidth(colMinWidth).Gap(cardGap).Children(func() {
				topoColumnHeader(c, "流量来源", "拖拽卡片到右侧节点即可改分流")
				a.topoDefaultSourceCard(c, graph)
				a.topoProgramsSourceCard(c, graph, chipLimit, compact)
				a.topoRulesSourceCard(c, graph, chipLimit, compact)
			})

			// Column 2: Processing & Tunnels
			ui.Column(c).Grow(1).MinWidth(colMinWidth).Gap(cardGap).Children(func() {
				col2Tip := "点击节点查看系统直连与 VPN 路由策略"
				if graph.ProxyFeatureEnabled {
					col2Tip = "拖拽代理内核可指定出站网卡"
				}
				topoColumnHeader(c, "分流与隧道", col2Tip)
				if graph.ProxyFeatureEnabled {
					a.topoProxyHandlerCard(c, graph)
				}
				a.topoDirectHandlerCard(c, graph, compact)
				for _, vpn := range graph.VPNs {
					a.topoVPNHandlerCard(c, graph, vpn, compact)
				}
			})

			// Column 3: Physical Exit NICs
			ui.Column(c).Grow(1).MinWidth(colMinWidth).Gap(cardGap).Children(func() {
				topoColumnHeader(c, "物理出口网卡", "拖拽网卡可调整默认出口优先级")
				if len(graph.NICs) == 0 {
					ui.Column(c).FillWidth().Padding(16).Radius(12).Background(panel).Border(1, line).Children(func() {
						ui.Text(c, "未检测到物理网卡").FontSize(fontSmall).TextColor(muted)
					})
				} else {
					var onlineNICs []FlowNICNode
					var offlineNICs []FlowNICNode
					for _, nic := range graph.NICs {
						if nic.Up || nic.CarriesDirect || nic.CarriesProxy || a.topo.SelectedNodeID == nic.NodeID {
							onlineNICs = append(onlineNICs, nic)
						} else {
							offlineNICs = append(offlineNICs, nic)
						}
					}
					collapseOffline := len(onlineNICs) > 0 && len(offlineNICs) >= 2
					if !collapseOffline {
						for _, nic := range graph.NICs {
							a.topoNICCard(c, graph, nic, compact)
						}
					} else {
						for _, nic := range onlineNICs {
							a.topoNICCard(c, graph, nic, compact)
						}
						if a.topo.ShowOfflineNICs {
							for _, nic := range offlineNICs {
								a.topoNICCard(c, graph, nic, compact)
							}
						}
						offlineCountText := strconv.Itoa(len(offlineNICs))
						toggleText := "已断开网卡 (" + offlineCountText + ") · 点击展开"
						if compact {
							toggleText = "已断开网卡 (" + offlineCountText + ")"
						}
						toggleIcon := iconDown
						if a.topo.ShowOfflineNICs {
							toggleText = "收起已断开网卡 (" + offlineCountText + ")"
							if compact {
								toggleText = "收起 (" + offlineCountText + ")"
							}
							toggleIcon = iconUp
						}
						ui.Row(c).FillWidth().Padding(9, 12).Gap(8).Radius(12).
							Background(glassPillBg).Border(1, line).
							AlignItems(ui.Center).Cursor(ui.CursorPointer).
							OnClick(func() { a.topo.ShowOfflineNICs = !a.topo.ShowOfflineNICs }).
							Children(func() {
								ui.Box(c).Size(6, 6).Radius(3).Background(muted.Alpha(0.7)).Shrink(0)
								ui.Text(c, toggleText).FontSize(fontCaption).TextColor(muted).Grow(1).MinWidth(0).SingleLine()
								ui.Icon(c, toggleIcon).Size(13, 13).TextColor(muted).Shrink(0)
							})
					}
				}
			})
		})
	})
}

var (
	topoColProxy  = ui.Hex("#34d399") // 青绿：代理
	topoColDirect = ui.Hex("#60a5fa") // 天蓝：系统直连
	topoColVPN    = ui.Hex("#c084fc") // 紫罗兰：VPN 隧道
	topoColTrace  = ui.Hex("#fbbf24") // 琥珀金：流向探测高亮（与直连/代理/VPN 完全区分）
	topoColWhite  = ui.Hex("#ffffff")
)

// topoFlowColor provides skin-independent, high-contrast semantic colors for the
// 4 flow types so Proxy, Direct, VPN, and Failover/Draft never visually collide.
func topoFlowColor(kind string) ui.Color {
	switch kind {
	case "proxy":
		return topoColProxy
	case "vpn":
		return topoColVPN
	case "failover", "draft":
		return warning // 琥珀：自动切回/草稿
	default:
		return topoColDirect
	}
}

func (a *App) topologyCanvasFooter(c *ui.Context, graph FlowGraph, compact bool) {
	ui.Row(c).FillWidth().Shrink(0).Padding(8, 14).Gap(12).AlignItems(ui.Center).Children(func() {
		if graph.ProxyFeatureEnabled {
			topoLegendDot(c, topoFlowColor("proxy"), "代理")
		}
		topoLegendDot(c, topoFlowColor("direct"), "直连")
		if len(graph.VPNs) > 0 {
			topoLegendDot(c, topoFlowColor("vpn"), "VPN 隧道")
		}
		if graph.TraceActive {
			topoLegendDot(c, topoColTrace, "追踪路径")
		} else if graph.WifiAutoFailover || a.topo.Draft.Dirty() {
			topoLegendDot(c, topoFlowColor("draft"), "自动切回 / 待应用")
		}
		ui.Box(c).Grow(1)
		if compact {
			summary := strconv.Itoa(len(a.snapshot.Routes)) + " 路由 · " + strconv.Itoa(graph.TotalPrograms) + " 程序 · " + strconv.Itoa(graph.TotalRules) + " 规则"
			ui.Text(c, summary).FontSize(fontCaption).Font(activeMonoFontStack()).TextColor(muted.Alpha(0.88)).SingleLine().Shrink(0)
		} else {
			summary := strconv.Itoa(len(a.snapshot.Routes)) + " 条 IPv4 路由 · " + strconv.Itoa(graph.TotalPrograms) + " 程序 · " + strconv.Itoa(graph.TotalRules) + " 规则"
			ui.Text(c, summary).FontSize(fontCaption).Font(activeMonoFontStack()).TextColor(muted.Alpha(0.92)).SingleLine().Shrink(0)
		}
	})
}

func topoLegendDot(c *ui.Context, color ui.Color, label string) {
	ui.Row(c).Shrink(0).Gap(5).AlignItems(ui.Center).Children(func() {
		ui.Box(c).Size(12, 3).Radius(1.5).Background(color)
		ui.Text(c, label).FontSize(fontCaption).TextColor(muted).SingleLine()
	})
}

func topoColumnHeader(c *ui.Context, title, tooltip string) {
	ui.Row(c).FillWidth().Padding(0, 4, 2, 4).Gap(6).AlignItems(ui.Center).Tooltip(tooltip).Children(func() {
		ui.Text(c, title).FontSize(fontCaption).Bold().LetterSpacing(1.0).TextColor(muted.Alpha(0.82)).SingleLine()
	})
}

func (a *App) recordTopoAnchor(nodeID string, r ui.Rect) {
	if a.topo.Anchors == nil {
		a.topo.Anchors = make(map[string]topoAnchor, 16)
	}
	// Store coordinates relative to the canvas origin so scrolling the canvas
	// never mutates anchors or triggers cascading double-frame repaints.
	next := topoAnchor{
		LeftX:   r.X - a.topo.CanvasOriginX,
		RightX:  r.X + r.W - a.topo.CanvasOriginX,
		CenterY: r.Y + r.H/2 - a.topo.CanvasOriginY,
	}
	prev, exists := a.topo.Anchors[nodeID]
	if !exists || math.Abs(float64(prev.LeftX-next.LeftX)) > 1 || math.Abs(float64(prev.RightX-next.RightX)) > 1 || math.Abs(float64(prev.CenterY-next.CenterY)) > 1 {
		a.topo.Anchors[nodeID] = next
		a.topo.AnchorsVersion++
		if a.win != nil {
			a.win.Invalidate()
		}
	}
}

func (a *App) topoNodeBorder(nodeID string, graph FlowGraph, dropHighlight bool, accent ui.Color) (float32, ui.Color) {
	if dropHighlight {
		return 2, teal
	}
	if _, qrActive, _ := a.activeNetMonQuickRoutePayload(); qrActive && a.isQuickRouteTargetNode(nodeID) {
		return 1.5, accent.Alpha(0.62)
	}
	if graph.TraceActive && graph.TraceHighlightNode[nodeID] {
		return 2.0, topoColTrace
	}
	if a.topo.DrawerOpen && a.topo.SelectedNodeID == nodeID && !graph.TraceActive {
		return 1.5, accent.Alpha(0.85)
	}
	return 1, line
}

func (a *App) isQuickRouteTargetNode(nodeID string) bool {
	return nodeID == topoNodeProxy ||
		nodeID == topoNodeDirect ||
		strings.HasPrefix(nodeID, topoNodeVPNPref) ||
		strings.HasPrefix(nodeID, topoNodeNICPref)
}

func (a *App) selectTopoNode(nodeID string) {
	a.quickRoute.pendingPick = nil
	a.ruleFormError = ""
	if a.topo.DrawerOpen && a.topo.SelectedNodeID == nodeID && a.topo.SelectedGroupKey == "" {
		a.topo.DrawerOpen = false
		return
	}
	a.topo.SelectedNodeID = nodeID
	a.topo.SelectedGroupKey = ""
	a.topo.DrawerGroupTarget = ""
	a.topo.DrawerGroupLabel = ""
	a.topo.DrawerOpen = true
	a.topo.DrawerFilter = ""
	if nodeID == topoNodeProxy {
		a.topo.DrawerUpstreamInput = a.appSettings.GatewayUpstreamProxy
	}
}

func (a *App) selectTopoRuleGroup(parentNodeID string, grp FlowRuleGroup) {
	a.quickRoute.pendingPick = nil
	a.ruleFormError = ""
	if a.topo.DrawerOpen && a.topo.SelectedGroupKey == grp.Key {
		a.topo.SelectedGroupKey = ""
		a.topo.DrawerGroupTarget = ""
		a.topo.DrawerGroupLabel = ""
		a.topo.DrawerOpen = false
		return
	}
	a.topo.SelectedNodeID = parentNodeID
	a.topo.SelectedGroupKey = grp.Key
	a.topo.DrawerGroupTarget = grp.TargetNode
	a.topo.DrawerGroupLabel = grp.TargetName
	a.topo.DrawerOpen = true
	a.topo.DrawerFilter = ""
}

// --- Column 1 Cards ---

func (a *App) topoDefaultSourceCard(c *ui.Context, graph FlowGraph) {
	proxyActive := graph.ProxyEnabled && graph.ProxyOnline && graph.EffectiveMode != "wired"
	accent := topoFlowColor("direct")
	targetText := "系统直连"
	noteText := ""
	if proxyActive {
		accent = topoFlowColor("proxy")
		if graph.ProxyNodeTitle != "" {
			targetText = graph.ProxyNodeTitle
		} else {
			targetText = a.activeProxyNodeTitle()
		}
	} else if graph.ProxyEnabled && !graph.ProxyOnline && graph.EffectiveMode != "wired" {
		if graph.GatewayRunning {
			noteText = "未检测到代理"
		} else if graph.GatewayEnabled {
			noteText = "透明网关未运行"
		} else {
			noteText = "未检测到代理"
		}
	}
	bw, bc := a.topoNodeBorder(topoNodeDefault, graph, false, accent)
	defaultTip := "点击查看路由策略与主线路状态"
	if graph.ProxyFeatureEnabled {
		defaultTip = "点击查看模式策略；也可拖到「代理内核」或「系统直连」切换默认流向"
	}
	cardBox := ui.Column(c).FillWidth().Padding(13, 14).Gap(7).Radius(15).
		Border(bw, bc).
		InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.22)).
		Shadow(0, 10, 26, -8, ui.RGBA(4, 9, 20, 0.36)).
		Cursor(ui.CursorPointer).
		Tooltip(defaultTip).
		OnClick(func() { a.selectTopoNode(topoNodeDefault) })
	if bw <= 1 {
		cardBox.BorderLinearGradient(glassBorderGradient())
	}
	cardBox.LinearGradient(glassCardGradient(cardBox.Hovered()))
	if !a.busy && graph.ProxyFeatureEnabled {
		cardBox.Drag(topoDragPayload{Kind: topoDragDefault, ID: topoNodeDefault, Label: "默认全部流量"})
	}
	cardBox.Draw(func(p *ui.Painter, r ui.Rect) {
		a.recordTopoAnchor(topoNodeDefault, r)
	})
	cardBox.DrawOver(func(p *ui.Painter, r ui.Rect) {
		p.Fill(ui.Rect{X: r.X + 1, Y: r.Y + 14, W: 2.5, H: max(12, r.H-28)}, accent, 1.5)
	})
	cardBox.Children(func() {
		ui.Row(c).FillWidth().Shrink(0).Gap(8).AlignItems(ui.Center).Children(func() {
			glassIconWell(c, iconGlobe, accent, 24)
			ui.Text(c, "默认全部流量").FontSize(fontBody).Bold().Grow(1).MinWidth(0).SingleLine()
			if graph.ProxyFeatureEnabled {
				ui.Icon(c, iconDrag).Size(14, 14).TextColor(muted.Alpha(0.7)).Shrink(0)
			}
		})
		ui.Row(c).FillWidth().Shrink(0).Wrap().Gap(6).AlignItems(ui.Center).Children(func() {
			ui.Text(c, "当前流向").FontSize(fontCaption).TextColor(muted).Shrink(0)
			ui.Row(c).Shrink(0).Padding(2, 8).Radius(7).Background(accent.Alpha(0.18)).Border(1, accent.Alpha(0.36)).Children(func() {
				ui.Text(c, targetText).FontSize(fontCaption).Bold().TextColor(accent).SingleLine()
			})
			if noteText != "" {
				ui.Text(c, noteText).FontSize(fontCaption).TextColor(warning).SingleLine()
			}
		})
	})
}

func (a *App) topoProgramsSourceCard(c *ui.Context, graph FlowGraph, maxChips int, compact bool) {
	bw, bc := a.topoNodeBorder(topoNodePrograms, graph, false, topoFlowColor("direct"))
	padV, padH := float32(12), float32(13)
	if compact {
		padV, padH = 10, 10
	}
	cardBox := ui.Column(c).FillWidth().Padding(padV, padH).Gap(8).Radius(15).
		Border(bw, bc).
		InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.20)).
		Shadow(0, 10, 26, -8, ui.RGBA(4, 9, 20, 0.34)).
		Label("程序分流")
	if bw <= 1 {
		cardBox.BorderLinearGradient(glassBorderGradient())
	}
	cardBox.LinearGradient(glassCardGradient(cardBox.Hovered()))
	cardBox.Draw(func(p *ui.Painter, r ui.Rect) {
		a.recordTopoAnchor(topoNodePrograms, r)
	})
	cardBox.Children(func() {
		titleSize := fontBody
		if compact {
			titleSize = fontSmall
		}
		ui.Row(c).FillWidth().Shrink(0).Gap(6).AlignItems(ui.Center).Cursor(ui.CursorPointer).
			Tooltip("点击查看全部程序分流规则").
			OnClick(func() { a.selectTopoNode(topoNodePrograms) }).Children(func() {
			if compact {
				ui.Icon(c, iconApp).Size(14, 14).TextColor(topoFlowColor("direct")).Shrink(0)
			} else {
				glassIconWell(c, iconApp, topoFlowColor("direct"), 22)
			}
			ui.Text(c, "程序分流 ("+strconv.Itoa(graph.TotalPrograms)+")").FontSize(titleSize).Bold().Grow(1).MinWidth(0).SingleLine()
			if compact {
				ui.Button(c, "+").Width(22).Height(22).Padding(0).Radius(6).Shrink(0).
					Background(glassPillBg).Border(1, glassPillBorder).
					Label("+ 添加").Tooltip("添加程序分流规则").OnClick(func() {
					a.selectTopoNode(topoNodePrograms)
				})
			} else {
				ui.Button(c, "+ 添加").Height(23).Padding(0, 8).Radius(7).FontSize(fontCaption).Shrink(0).
					Background(glassPillBg).Border(1, glassPillBorder).
					Label("+ 添加").Tooltip("添加程序分流规则").OnClick(func() {
					a.selectTopoNode(topoNodePrograms)
				})
			}
		})
		if len(graph.ProgramGroups) == 0 {
			ui.Text(c, "暂无程序规则，点击添加").FontSize(fontCaption).TextColor(muted)
			return
		}
		perGroup := maxChips
		if len(graph.ProgramGroups) > 1 {
			perGroup = max(4, maxChips/len(graph.ProgramGroups))
		}
		for _, grp := range graph.ProgramGroups {
			a.topoRuleGroupBox(c, topoNodePrograms, grp, perGroup)
		}
	})
}

func (a *App) topoRulesSourceCard(c *ui.Context, graph FlowGraph, maxChips int, compact bool) {
	bw, bc := a.topoNodeBorder(topoNodeRules, graph, false, topoFlowColor("direct"))
	padV, padH := float32(12), float32(13)
	if compact {
		padV, padH = 10, 10
	}
	cardBox := ui.Column(c).FillWidth().Padding(padV, padH).Gap(8).Radius(15).
		Border(bw, bc).
		InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.20)).
		Shadow(0, 10, 26, -8, ui.RGBA(4, 9, 20, 0.34)).
		Label("域名与网段")
	if bw <= 1 {
		cardBox.BorderLinearGradient(glassBorderGradient())
	}
	cardBox.LinearGradient(glassCardGradient(cardBox.Hovered()))
	cardBox.Draw(func(p *ui.Painter, r ui.Rect) {
		a.recordTopoAnchor(topoNodeRules, r)
	})
	cardBox.Children(func() {
		titleSize := fontBody
		if compact {
			titleSize = fontSmall
		}
		ui.Row(c).FillWidth().Shrink(0).Gap(6).AlignItems(ui.Center).Cursor(ui.CursorPointer).
			Tooltip("点击管理全部域名与网段规则").
			OnClick(func() { a.selectTopoNode(topoNodeRules) }).Children(func() {
			if compact {
				ui.Icon(c, iconShield).Size(14, 14).TextColor(topoFlowColor("direct")).Shrink(0)
			} else {
				glassIconWell(c, iconShield, topoFlowColor("direct"), 22)
			}
			ui.Text(c, "域名与网段 ("+strconv.Itoa(graph.TotalRules)+")").FontSize(titleSize).Bold().Grow(1).MinWidth(0).SingleLine()
			if compact {
				ui.Button(c, "+").Width(22).Height(22).Padding(0).Radius(6).Shrink(0).
					Background(glassPillBg).Border(1, glassPillBorder).
					Label("+ 添加").Tooltip("添加域名或网段规则").OnClick(func() {
					a.selectTopoNode(topoNodeRules)
				})
			} else {
				ui.Button(c, "+ 添加").Height(23).Padding(0, 8).Radius(7).FontSize(fontCaption).Shrink(0).
					Background(glassPillBg).Border(1, glassPillBorder).
					Label("+ 添加").Tooltip("添加域名或网段规则").OnClick(func() {
					a.selectTopoNode(topoNodeRules)
				})
			}
		})
		if len(graph.RuleGroups) == 0 {
			ui.Text(c, "点击管理自定义域名与网段").FontSize(fontCaption).TextColor(muted)
			return
		}
		perGroup := maxChips
		if len(graph.RuleGroups) > 1 {
			perGroup = max(4, maxChips/len(graph.RuleGroups))
		}
		for _, grp := range graph.RuleGroups {
			a.topoRuleGroupBox(c, topoNodeRules, grp, perGroup)
		}
	})
}

// topoRuleGroupBox renders one destination-grouped sub-lane inside a source card
// (e.g. "→ 系统直连 (35)" or "→ OpenVPN Data Channel Offload (7)"), recording its
// own anchor so its curve shoots straight to its actual target node.
func (a *App) topoRuleGroupBox(c *ui.Context, parentNodeID string, grp FlowRuleGroup, maxChips int) {
	accent := topoFlowColor(grp.Kind)
	selected := a.topo.DrawerOpen && a.topo.SelectedGroupKey == grp.Key
	borderW := float32(1)
	borderColor := accent.Alpha(0.26)
	bg := accent.Alpha(0.055)
	if selected {
		borderW = 1.5
		borderColor = accent.Alpha(0.75)
		bg = accent.Alpha(0.11)
	}
	if grp.Modified {
		borderColor = warning.Alpha(0.75)
	}
	chipCountText := strconv.Itoa(len(grp.Chips))
	lane := ui.Column(c).FillWidth().Shrink(0).Padding(8, 10).Gap(6).Radius(9).
		Background(bg).Border(borderW, borderColor).Cursor(ui.CursorPointer).
		Label("分流分组：" + grp.TargetName).
		Tooltip("点击高亮并筛选走「" + grp.TargetName + "」的 " + chipCountText + " 条规则；下方单条卡片可拖拽改去向").
		OnClick(func() { a.selectTopoRuleGroup(parentNodeID, grp) })
	lane.Draw(func(p *ui.Painter, r ui.Rect) {
		a.recordTopoAnchor(grp.Key, r)
		p.Fill(ui.Rect{X: r.X, Y: r.Y + 7, W: 2.5, H: max(10, r.H-14)}, accent.Alpha(0.85), 1.5)
	})
	lane.Children(func() {
		ui.Row(c).FillWidth().Shrink(0).Gap(6).AlignItems(ui.Center).Children(func() {
			ui.Box(c).Size(6, 6).Radius(3).Background(accent).Shrink(0)
			ui.Text(c, "→ "+grp.TargetName).FontSize(fontCaption).Bold().TextColor(accent).Grow(1).MinWidth(0).SingleLine().Tooltip(grp.TargetName)
			ui.Row(c).Shrink(0).Padding(1, 6).Radius(6).Background(accent.Alpha(0.15)).Children(func() {
				ui.Text(c, chipCountText+" 条").FontSize(fontCaption).TextColor(accent).SingleLine()
			})
		})
		ui.Row(c).FillWidth().Shrink(0).Wrap().Gap(5).Children(func() {
			limit := min(len(grp.Chips), maxChips)
			for _, chip := range grp.Chips[:limit] {
				a.topoDraggableChip(c, chip, accent)
			}
			if len(grp.Chips) > limit {
				ui.Row(c).Shrink(0).Padding(3, 8).Radius(7).Background(raised).Border(1, accent.Alpha(0.25)).Children(func() {
					ui.Text(c, "+"+strconv.Itoa(len(grp.Chips)-limit)+" 更多").FontSize(fontCaption).TextColor(muted).SingleLine()
				})
			}
		})
	})
}

func (a *App) topoDraggableChip(c *ui.Context, chip FlowChip, dotColor ui.Color) {
	borderColor := line
	chipTipSuffix := "（拖拽到右侧「直连」「VPN」或网卡即可修改）"
	if !a.proxyCoreDisabled {
		chipTipSuffix = "（拖拽到右侧「代理」「直连」「VPN」或网卡即可修改）"
	}
	if chip.Modified {
		borderColor = warning
	} else if chip.Duplicate {
		borderColor = warning.Alpha(0.75)
		chipTipSuffix = "（与访问规则重复，已被更具体的规则覆盖）"
	}
	chipTip := chip.Label + " → " + chip.TargetText + chipTipSuffix
	pill := ui.Row(c).Shrink(0).Padding(3, 8).Gap(5).Radius(7).
		Background(raised).Border(1, borderColor).AlignItems(ui.Center).
		Cursor(ui.CursorPointer).
		Tooltip(chipTip)
	if !a.busy {
		pill.Drag(topoDragPayload{Kind: chip.Kind, ID: chip.ID, Label: chip.Label})
	}
	pill.Children(func() {
		ui.Box(c).Size(6, 6).Radius(3).Background(dotColor).Shrink(0)
		label := chip.Label
		if utf8.RuneCountInString(label) > 18 {
			label = string([]rune(label)[:17]) + "…"
		}
		ui.Text(c, label).FontSize(fontCaption).TextColor(ink).SingleLine()
	})
}

// --- Column 2 Cards ---

func (a *App) topoProxyHandlerCard(c *ui.Context, graph FlowGraph) {
	accent := topoFlowColor("proxy")
	if !graph.ProxyEnabled || graph.EffectiveMode == "wired" {
		accent = muted
	} else if graph.GatewayEnabled && !graph.GatewayRunning && graph.GatewayStats.LastError != "" {
		accent = danger
	} else if !graph.ProxyOnline || graph.ProxySyncWarning != "" {
		accent = warning
	}

	proxyTitle := graph.ProxyNodeTitle
	if proxyTitle == "" {
		proxyTitle = a.activeProxyNodeTitle()
	}
	dropOver := false
	dropHint := "松手即可将流量指向代理"
	cardBox := ui.Column(c).FillWidth().Padding(13, 14).Gap(7).Radius(15).
		InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.18)).
		Shadow(0, 10, 26, -8, ui.RGBA(4, 9, 20, 0.30)).
		Cursor(ui.CursorPointer).
		Tooltip("拖动此卡片到右侧物理网卡可指定代理出口；也可把程序/域名卡片拖放至此").
		OnClick(func() {
			if p, ok, isPick := a.activeNetMonQuickRoutePayload(); ok && isPick {
				a.applyQuickRouteFromNetMon(p, quickRouteTarget{Kind: quickTargetProxy, DisplayName: proxyTitle}, graph)
				return
			}
			a.selectTopoNode(topoNodeProxy)
		})
	cardBox.LinearGradient(glassCardGradient(cardBox.Hovered()))

	if !a.busy {
		if payload, ok := ui.Drop[topoDragPayload](cardBox); ok {
			switch {
			case payload.FromNetMon():
				a.applyQuickRouteFromNetMon(payload, quickRouteTarget{Kind: quickTargetProxy, DisplayName: proxyTitle}, graph)
			case payload.Kind == topoDragDefault:
				a.topo.Draft.SetModeOverride("split")
				if a.proxyCoreDisabled {
					a.topo.Draft.SetProxyCoreDisabled(false)
				}
				a.status = "草稿：默认流量切至智能分流（代理），点击「应用变更」生效"
			case payload.Kind == topoDragProgram:
				a.topo.Draft.SetProgramMode(payload.ID, "proxy")
				a.status = fmt.Sprintf("草稿：%s → 代理，点击「应用变更」生效", payload.Label)
			case payload.Kind == topoDragDomain:
				a.topo.Draft.SetDomainMode(payload.ID, "proxy")
				a.status = fmt.Sprintf("草稿：%s → 代理，点击「应用变更」生效", payload.Label)
			}
		}
		if payload, over := ui.DragOver[topoDragPayload](cardBox); over {
			if payload.FromNetMon() {
				a.noteNetMonDragActive(payload)
				dropOver = true
				dropHint = "松手将 " + truncateQuickRouteLabel(payload.Label, 24) + " 指向 " + proxyTitle
				a.quickRoute.hoverHint = dropHint
			} else if payload.Kind == topoDragDefault || payload.Kind == topoDragProgram || payload.Kind == topoDragDomain {
				dropOver = true
			}
		}
		if graph.ProxyEnabled {
			cardBox.Drag(topoDragPayload{Kind: topoDragProxy, ID: topoNodeProxy, Label: proxyTitle})
		}
	}

	bw, bc := a.topoNodeBorder(topoNodeProxy, graph, dropOver, accent)
	cardBox.Border(bw, bc)
	if bw <= 1 {
		cardBox.BorderLinearGradient(glassBorderGradient())
	}
	cardBox.Draw(func(p *ui.Painter, r ui.Rect) {
		a.recordTopoAnchor(topoNodeProxy, r)
	})
	cardBox.DrawOver(func(p *ui.Painter, r ui.Rect) {
		if graph.ProxyEnabled && graph.EffectiveMode != "wired" {
			p.Fill(ui.Rect{X: r.X + 1, Y: r.Y + 14, W: 2.5, H: max(12, r.H-28)}, accent, 1.5)
		}
	})
	cardBox.Children(func() {
		ui.Row(c).FillWidth().Shrink(0).Gap(8).AlignItems(ui.Center).Children(func() {
			glassIconWell(c, iconBolt, accent, 24)
			ui.Text(c, proxyTitle).FontSize(fontBody).Bold().Grow(1).MinWidth(0).SingleLine()
			if graph.ProxyEnabled {
				ui.Icon(c, iconDrag).Size(14, 14).TextColor(muted.Alpha(0.7)).Shrink(0)
			}
		})
		ui.Row(c).FillWidth().Shrink(0).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Row(c).Grow(1).MinWidth(0).Wrap().Gap(6).AlignItems(ui.Center).Children(func() {
				ui.Row(c).Shrink(0).Padding(2, 7).Radius(6).Background(accent.Alpha(0.18)).Border(1, accent.Alpha(0.32)).Children(func() {
					statusBadge := fallbackText(graph.ProxyStatusLabel, "自动识别")
					if graph.EffectiveMode == "wired" && graph.ProxyEnabled {
						statusBadge = "已暂停（主线路直连）"
					}
					ui.Text(c, statusBadge).FontSize(fontCaption).TextColor(accent).SingleLine()
				})
				if graph.ProxyEnabled && graph.EffectiveMode != "wired" {
					if graph.GatewayRunning {
						gwDetail := "出口：" + fallbackText(graph.ProxyUplinkName, "自动")
						if graph.GatewayStats.UpstreamProxy != "" {
							if strings.HasPrefix(graph.GatewayStats.UpstreamProxy, "TUN:") {
								tunName := strings.TrimPrefix(graph.GatewayStats.UpstreamProxy, "TUN:")
								gwDetail = "经 " + tunName + " TUN 转发 · " + gwDetail
							} else {
								gwDetail = "上游 " + graph.GatewayStats.UpstreamProxy + " · " + gwDetail
							}
						} else {
							gwDetail = "当前直连出站（请启动代理或配置上游地址）"
						}
						if graph.MultiProxyTUNCount > 1 && strings.TrimSpace(a.appSettings.ProxyTunnelInterface) == "" {
							gwDetail += " · 检测到多个代理 TUN"
						}
						ui.Text(c, gwDetail).FontSize(fontCaption).TextColor(muted).MinWidth(0).SingleLine().Tooltip(gwDetail)
					} else if !graph.ProxyOnline {
						if graph.GatewayEnabled && graph.GatewayStats.LastError != "" {
							ui.Text(c, graph.GatewayStats.LastError).FontSize(fontCaption).TextColor(danger).MinWidth(0).SingleLine().Tooltip(graph.GatewayStats.LastError)
						} else {
							ui.Text(c, "待启动透明网关").FontSize(fontCaption).TextColor(muted).MinWidth(0).SingleLine()
						}
					} else if graph.ProxySyncWarning != "" {
						liveOut := a.displayAdapterName(fallbackText(graph.ProxyLiveInterface, graph.ProxyUplinkName))
						detail := fmt.Sprintf("实际出口：%s · 规则 %d/%d", liveOut, graph.ProxyLiveRules, graph.ProxyExpectedRules)
						ui.Text(c, detail).FontSize(fontCaption).TextColor(warning).MinWidth(0).SingleLine().Tooltip(graph.ProxySyncWarning)
					} else if graph.ProxyUplinkName != "" {
						uplinkText := "出口：" + graph.ProxyUplinkName
						if graph.WifiAutoFailover {
							uplinkText += "（自动切回）"
						}
						ui.Text(c, uplinkText).FontSize(fontCaption).TextColor(muted).MinWidth(0).SingleLine().Tooltip(uplinkText)
					}
				}
			})
			if rate := formatByteRate(graph.ProxyTrafficBPS); graph.ProxyTrafficBPS >= trafficMinBPSTunnel && rate != "" {
				ui.Text(c, rate).FontSize(fontCaption).Bold().Font(activeMonoFontStack()).TextColor(accent).SingleLine().Shrink(0)
			}
		})
		if dropOver && a.quickRoute.hoverHint == "" {
			ui.Text(c, dropHint).FontSize(fontCaption).Bold().TextColor(accent)
		}
	})
}

func (a *App) topoDirectHandlerCard(c *ui.Context, graph FlowGraph, compact bool) {
	dropOver := false
	dropHint := "松手即可改为系统直连"
	directTip := "把网段或域名规则拖放至此即可走系统直连"
	if graph.ProxyFeatureEnabled {
		directTip = "把程序、域名或默认流量拖放至此即可走系统直连"
	}
	padV, padH := float32(13), float32(14)
	iconSz := float32(24)
	if compact {
		padV, padH = 10, 11
		iconSz = 20
	}
	cardBox := ui.Column(c).FillWidth().Padding(padV, padH).Gap(7).Radius(15).
		InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.18)).
		Shadow(0, 10, 26, -8, ui.RGBA(4, 9, 20, 0.30)).
		Cursor(ui.CursorPointer).
		Tooltip(directTip).
		OnClick(func() {
			if p, ok, isPick := a.activeNetMonQuickRoutePayload(); ok && isPick {
				a.applyQuickRouteFromNetMon(p, quickRouteTarget{Kind: quickTargetDirect, DisplayName: "系统直连"}, graph)
				return
			}
			a.selectTopoNode(topoNodeDirect)
		})
	cardBox.LinearGradient(glassCardGradient(cardBox.Hovered()))

	if !a.busy {
		if payload, ok := ui.Drop[topoDragPayload](cardBox); ok {
			switch {
			case payload.FromNetMon():
				a.applyQuickRouteFromNetMon(payload, quickRouteTarget{Kind: quickTargetDirect, DisplayName: "系统直连"}, graph)
			case payload.Kind == topoDragDefault:
				a.topo.Draft.SetModeOverride("wired")
				a.status = "草稿：默认流量切至主线路直连，点击「应用变更」生效"
			case payload.Kind == topoDragProgram:
				a.topo.Draft.SetProgramMode(payload.ID, "direct")
				a.status = fmt.Sprintf("草稿：%s → 直连，点击「应用变更」生效", payload.Label)
			case payload.Kind == topoDragDomain:
				a.topo.Draft.SetDomainMode(payload.ID, "direct")
				a.status = fmt.Sprintf("草稿：%s → 直连，点击「应用变更」生效", payload.Label)
			case payload.Kind == topoDragRoute:
				if graph.DirectNICID != "" {
					if ad, err := a.snapshot.Adapter(graph.DirectNICID); err == nil {
						a.topo.Draft.SetRouteRuleTarget(payload.ID, ad.ID, ad.Name)
						a.status = fmt.Sprintf("草稿：%s → %s，点击「应用变更」生效", payload.Label, a.displayAdapterName(ad.Name))
					}
				}
			}
		}
		if payload, over := ui.DragOver[topoDragPayload](cardBox); over {
			if payload.FromNetMon() {
				a.noteNetMonDragActive(payload)
				dropOver = true
				dropHint = "松手将 " + truncateQuickRouteLabel(payload.Label, 24) + " 改为系统直连"
				a.quickRoute.hoverHint = dropHint
			} else if payload.Kind == topoDragDefault || payload.Kind == topoDragProgram || payload.Kind == topoDragDomain || payload.Kind == topoDragRoute {
				dropOver = true
			}
		}
	}

	directColor := topoFlowColor("direct")
	bw, bc := a.topoNodeBorder(topoNodeDirect, graph, dropOver, directColor)
	cardBox.Border(bw, bc)
	if bw <= 1 {
		cardBox.BorderLinearGradient(glassBorderGradient())
	}
	cardBox.Draw(func(p *ui.Painter, r ui.Rect) {
		a.recordTopoAnchor(topoNodeDirect, r)
	})
	cardBox.DrawOver(func(p *ui.Painter, r ui.Rect) {
		p.Fill(ui.Rect{X: r.X + 1, Y: r.Y + 14, W: 2.5, H: max(12, r.H-28)}, directColor, 1.5)
	})
	cardBox.Children(func() {
		ui.Row(c).FillWidth().Shrink(0).Gap(8).AlignItems(ui.Center).Children(func() {
			glassIconWell(c, iconRoute, directColor, iconSz)
			ui.Text(c, "系统直连").FontSize(fontBody).Bold().Grow(1).MinWidth(0).SingleLine()
		})
		ui.Row(c).FillWidth().Shrink(0).Gap(6).AlignItems(ui.Center).Children(func() {
			sub := "经 " + fallbackText(graph.DirectNICName, "主出口") + " 直接出站"
			if compact {
				sub = "经 " + fallbackText(graph.DirectNICName, "主出口")
			}
			ui.Text(c, sub).FontSize(fontCaption).TextColor(muted).Grow(1).MinWidth(0).SingleLine()
			if rate := formatByteRate(graph.DirectTrafficBPS); graph.DirectTrafficBPS >= trafficMinBPSPhysical && rate != "" {
				ui.Text(c, rate).FontSize(fontCaption).Bold().Font(activeMonoFontStack()).TextColor(directColor).SingleLine().Shrink(0)
			}
		})
		if dropOver && a.quickRoute.hoverHint == "" {
			ui.Text(c, dropHint).FontSize(fontCaption).Bold().TextColor(directColor)
		}
	})
}

func (a *App) topoVPNHandlerCard(c *ui.Context, graph FlowGraph, vpn FlowVPNNode, compact bool) {
	dropOver := false
	vpnDisplay := fallbackText(vpn.DisplayName, vpn.Name)
	dropHint := "松手指向 " + vpnDisplay
	vpnColor := topoFlowColor("vpn")
	badgeLabel := "VPN"
	vpnTip := "拖入程序、域名或网段规则可指定走此隧道"
	if vpn.IsProxyTUN {
		vpnColor = teal
		badgeLabel = "代理 TUN"
		vpnTip = "备用代理 TUN；拖入程序、域名或网段规则可指定走此代理"
	}
	padV, padH := float32(12), float32(14)
	iconSz := float32(22)
	if compact {
		padV, padH = 10, 10
		iconSz = 19
	}
	cardBox := ui.Column(c).FillWidth().Padding(padV, padH).Gap(6).Radius(15).
		InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.18)).
		Shadow(0, 10, 26, -8, ui.RGBA(4, 9, 20, 0.30)).
		Cursor(ui.CursorPointer).
		Tooltip(vpnTip).
		OnClick(func() {
			if p, ok, isPick := a.activeNetMonQuickRoutePayload(); ok && isPick {
				a.applyQuickRouteFromNetMon(p, quickRouteTarget{
					Kind:        quickTargetVPN,
					AdapterID:   vpn.ID,
					AdapterName: vpn.Name,
					DisplayName: vpnDisplay,
				}, graph)
				return
			}
			a.selectTopoNode(vpn.NodeID)
		})
	cardBox.LinearGradient(glassCardGradient(cardBox.Hovered()))

	if !a.busy {
		if payload, ok := ui.Drop[topoDragPayload](cardBox); ok {
			switch {
			case payload.FromNetMon():
				a.applyQuickRouteFromNetMon(payload, quickRouteTarget{
					Kind:        quickTargetVPN,
					AdapterID:   vpn.ID,
					AdapterName: vpn.Name,
					DisplayName: vpnDisplay,
				}, graph)
			case payload.Kind == topoDragRoute:
				a.topo.Draft.SetRouteRuleTarget(payload.ID, vpn.ID, vpn.Name)
				a.status = fmt.Sprintf("草稿：%s → %s，点击「应用变更」生效", payload.Label, vpnDisplay)
			case payload.Kind == topoDragProgram:
				a.topo.Draft.SetProgramTarget(payload.ID, vpn.ID, vpn.Name)
				a.status = fmt.Sprintf("草稿：%s → %s，点击「应用变更」生效", payload.Label, vpnDisplay)
			case payload.Kind == topoDragDomain:
				a.topo.Draft.SetDomainTarget(payload.ID, vpn.ID, vpn.Name)
				a.status = fmt.Sprintf("草稿：%s → %s，点击「应用变更」生效", payload.Label, vpnDisplay)
			}
		}
		if payload, over := ui.DragOver[topoDragPayload](cardBox); over {
			if payload.FromNetMon() {
				a.noteNetMonDragActive(payload)
				dropOver = true
				dropHint = "松手将 " + truncateQuickRouteLabel(payload.Label, 24) + " 指向 " + vpnDisplay
				a.quickRoute.hoverHint = dropHint
			} else if payload.Kind == topoDragRoute || payload.Kind == topoDragProgram || payload.Kind == topoDragDomain {
				dropOver = true
			}
		}
	}

	bw, bc := a.topoNodeBorder(vpn.NodeID, graph, dropOver, vpnColor)
	cardBox.Border(bw, bc)
	if bw <= 1 {
		cardBox.BorderLinearGradient(glassBorderGradient())
	}
	cardBox.Draw(func(p *ui.Painter, r ui.Rect) {
		a.recordTopoAnchor(vpn.NodeID, r)
	})
	cardBox.DrawOver(func(p *ui.Painter, r ui.Rect) {
		p.Fill(ui.Rect{X: r.X + 1, Y: r.Y + 14, W: 2.5, H: max(12, r.H-28)}, vpnColor, 1.5)
	})
	cardBox.Children(func() {
		ui.Row(c).FillWidth().Shrink(0).Gap(6).AlignItems(ui.Center).Children(func() {
			glassIconWell(c, iconShield, vpnColor, iconSz)
			vpnLabel := fallbackText(vpn.DisplayName, vpn.Name)
			vpnTitleSize := fontSmall
			if compact {
				vpnTitleSize = fontCaption
			}
			ui.Text(c, vpnLabel).FontSize(vpnTitleSize).Bold().Grow(1).MinWidth(0).SingleLine().Tooltip(vpn.Name)
			ui.Row(c).Shrink(0).Padding(1, 6).Radius(6).Background(vpnColor.Alpha(0.18)).Border(1, vpnColor.Alpha(0.32)).Children(func() {
				ui.Text(c, badgeLabel).FontSize(fontCaption).TextColor(vpnColor).SingleLine()
			})
		})
		routeCountText := strconv.Itoa(vpn.RouteCount)
		detail := "接管 " + routeCountText + " 段"
		if vpn.IPv4 != "" {
			if compact {
				detail = vpn.IPv4
			} else {
				detail = vpn.IPv4 + " · " + routeCountText + " 段"
			}
		}
		ui.Row(c).FillWidth().Shrink(0).Gap(6).AlignItems(ui.Center).Children(func() {
			ui.Text(c, detail).FontSize(fontCaption).Font(activeMonoFontStack()).TextColor(muted).Grow(1).MinWidth(0).SingleLine().Tooltip(detail)
			if rate := formatByteRate(vpn.TrafficBPS); vpn.TrafficBPS >= trafficMinBPSTunnel && rate != "" {
				ui.Text(c, rate).FontSize(fontCaption).Bold().Font(activeMonoFontStack()).TextColor(vpnColor).SingleLine().Shrink(0)
			}
		})
		if len(vpn.SampleCIDRs) > 0 {
			ui.Row(c).FillWidth().Shrink(0).Wrap().Gap(4).Children(func() {
				limit := min(len(vpn.SampleCIDRs), 2)
				if compact {
					limit = min(len(vpn.SampleCIDRs), 1)
				}
				for _, cidr := range vpn.SampleCIDRs[:limit] {
					ui.Row(c).Shrink(0).Padding(2, 6).Radius(6).Background(glassPillBg).Border(1, glassPillBorder).Children(func() {
						ui.Text(c, cidr).FontSize(fontCaption).Font(activeMonoFontStack()).TextColor(ink.Alpha(0.84)).SingleLine()
					})
				}
				if vpn.RouteCount > limit {
					ui.Row(c).Shrink(0).Padding(2, 6).Radius(6).Background(glassPillBg).Border(1, line).Children(func() {
						ui.Text(c, "+"+strconv.Itoa(vpn.RouteCount-limit)+" 段").FontSize(fontCaption).TextColor(muted).SingleLine()
					})
				}
			})
		}
		if dropOver && a.quickRoute.hoverHint == "" {
			ui.Text(c, dropHint).FontSize(fontCaption).Bold().TextColor(vpnColor)
		}
	})
}

// --- Column 3 Cards (Physical NICs) ---

func (a *App) topoNICCard(c *ui.Context, graph FlowGraph, nic FlowNICNode, compact bool) {
	healthColor := healthyGreen
	switch nic.Health {
	case nicHealthDegraded:
		healthColor = warning
	case nicHealthDown:
		healthColor = danger
	case nicHealthOffline:
		healthColor = muted
	}

	dropOver := false
	dropHint := ""
	nicTip := "拖拽到其他网卡可调换默认主出口；可把网段规则拖放至此"
	if graph.ProxyFeatureEnabled {
		nicTip = "拖拽到其他网卡可调换默认主出口；可把「代理内核」或网段规则拖放至此"
	}
	padV, padH := float32(13), float32(14)
	iconSz := float32(24)
	if compact {
		padV, padH = 10, 11
		iconSz = 20
	}
	cardBox := ui.Column(c).FillWidth().Padding(padV, padH).Gap(7).Radius(15).
		InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.18)).
		Shadow(0, 10, 26, -8, ui.RGBA(4, 9, 20, 0.30)).
		Cursor(ui.CursorPointer).
		Tooltip(nicTip).
		OnClick(func() {
			if p, ok, isPick := a.activeNetMonQuickRoutePayload(); ok && isPick {
				a.applyQuickRouteFromNetMon(p, quickRouteTarget{
					Kind:        quickTargetNIC,
					AdapterID:   nic.ID,
					AdapterName: nic.Name,
					DisplayName: nic.DisplayName,
					Online:      nic.Up,
				}, graph)
				return
			}
			a.selectTopoNode(nic.NodeID)
		})
	cardBox.LinearGradient(glassCardGradient(cardBox.Hovered()))

	if !a.busy {
		if payload, ok := ui.Drop[topoDragPayload](cardBox); ok {
			switch {
			case payload.FromNetMon():
				a.applyQuickRouteFromNetMon(payload, quickRouteTarget{
					Kind:        quickTargetNIC,
					AdapterID:   nic.ID,
					AdapterName: nic.Name,
					DisplayName: nic.DisplayName,
					Online:      nic.Up,
				}, graph)
			case payload.Kind == topoDragNIC:
				if payload.ID != nic.ID {
					draggedIsPrimary := false
					for _, item := range graph.NICs {
						if item.ID == payload.ID && item.Priority == 1 {
							draggedIsPrimary = true
							break
						}
					}
					if draggedIsPrimary {
						if !nic.Up {
							a.status = nic.DisplayName + " 已断开，请选择在线网卡设为主出口"
							break
						}
						// Dragging #1 onto another online NIC promotes that target NIC to #1.
						a.topo.Draft.SetPrimaryNIC(nic.ID)
						a.status = fmt.Sprintf("草稿：将 %s 设为主出口，点击「应用变更」生效", nic.DisplayName)
					} else {
						// Dragging any secondary/backup NIC (#2, #3, ...) promotes the dragged NIC.
						a.topo.Draft.SetPrimaryNIC(payload.ID)
						a.status = fmt.Sprintf("草稿：将 %s 设为主出口，点击「应用变更」生效", payload.Label)
					}
				}
			case payload.Kind == topoDragProxy:
				if !nic.Up {
					a.status = nic.DisplayName + " 已断开，请选择在线网卡作为代理出口"
					break
				}
				a.topo.Draft.SetProxyUplinkNIC(nic.ID)
				a.status = fmt.Sprintf("草稿：代理出站改为 %s，点击「应用变更」生效", nic.DisplayName)
			case payload.Kind == topoDragProgram:
				a.topo.Draft.SetProgramTarget(payload.ID, nic.ID, nic.Name)
				a.status = fmt.Sprintf("草稿：%s → %s，点击「应用变更」生效", payload.Label, nic.DisplayName)
			case payload.Kind == topoDragDomain:
				a.topo.Draft.SetDomainTarget(payload.ID, nic.ID, nic.Name)
				a.status = fmt.Sprintf("草稿：%s → %s，点击「应用变更」生效", payload.Label, nic.DisplayName)
			case payload.Kind == topoDragRoute:
				a.topo.Draft.SetRouteRuleTarget(payload.ID, nic.ID, nic.Name)
				a.status = fmt.Sprintf("草稿：%s → %s，点击「应用变更」生效", payload.Label, nic.DisplayName)
			}
		}
		if payload, over := ui.DragOver[topoDragPayload](cardBox); over {
			switch {
			case payload.FromNetMon():
				a.noteNetMonDragActive(payload)
				if nic.Up {
					dropOver = true
					dropHint = "松手将 " + truncateQuickRouteLabel(payload.Label, 24) + " 指向 " + nic.DisplayName
					a.quickRoute.hoverHint = dropHint
				} else {
					a.quickRoute.hoverHint = nic.DisplayName + " 已断开，请选择在线出口"
				}
			case payload.Kind == topoDragNIC:
				if payload.ID != nic.ID {
					draggedIsPrimary := false
					for _, item := range graph.NICs {
						if item.ID == payload.ID && item.Priority == 1 {
							draggedIsPrimary = true
							break
						}
					}
					if !draggedIsPrimary || nic.Up {
						dropOver = true
						dropHint = "松手设为优先主出口"
					}
				}
			case payload.Kind == topoDragProxy:
				if nic.Up {
					dropOver = true
					dropHint = "松手将代理出口绑定到此网卡"
				}
			case payload.Kind == topoDragProgram:
				dropOver = true
				dropHint = "松手将该程序定向到此网卡"
			case payload.Kind == topoDragDomain:
				dropOver = true
				dropHint = "松手将该域名定向到此网卡"
			case payload.Kind == topoDragRoute:
				dropOver = true
				dropHint = "松手将该规则路由到此网卡"
			}
		}
		if nic.Up {
			cardBox.Drag(topoDragPayload{Kind: topoDragNIC, ID: nic.ID, Label: nic.DisplayName})
		}
	}

	bw, bc := a.topoNodeBorder(nic.NodeID, graph, dropOver, healthColor)
	cardBox.Border(bw, bc)
	if bw <= 1 {
		cardBox.BorderLinearGradient(glassBorderGradient())
	}
	cardBox.Draw(func(p *ui.Painter, r ui.Rect) {
		a.recordTopoAnchor(nic.NodeID, r)
	})
	cardBox.DrawOver(func(p *ui.Painter, r ui.Rect) {
		barColor := healthColor
		if nic.Health == nicHealthOffline {
			barColor = muted.Alpha(0.45)
		}
		p.Fill(ui.Rect{X: r.X + 1, Y: r.Y + 14, W: 2.5, H: max(12, r.H-28)}, barColor, 1.5)
	})
	cardBox.Children(func() {
		ui.Row(c).FillWidth().Shrink(0).Gap(7).AlignItems(ui.Center).Children(func() {
			glassIconWell(c, iconServer, topoFlowColor("direct"), iconSz)
			ui.Text(c, nic.DisplayName).FontSize(fontBody).Bold().Grow(1).MinWidth(0).SingleLine().Tooltip(nic.Name)
			ui.Row(c).Shrink(0).Padding(2, 7).Radius(6).Background(glassPillBg).Border(1, glassPillBorder).Children(func() {
				ui.Text(c, "#"+strconv.Itoa(nic.Priority)+" "+nic.KindLabel).FontSize(fontCaption).TextColor(ink.Alpha(0.75)).SingleLine()
			})
		})
		ui.Row(c).FillWidth().Shrink(0).Gap(6).AlignItems(ui.Center).Children(func() {
			ui.Row(c).Grow(1).MinWidth(0).Gap(5).AlignItems(ui.Center).Children(func() {
				statusLed(c, healthColor, 5)
				ui.Text(c, nic.HealthLabel).FontSize(fontCaption).TextColor(healthColor).SingleLine()
			})
			if rate := formatByteRate(nic.TrafficBPS); nic.TrafficBPS >= trafficMinBPSPhysical && rate != "" {
				speedCol := topoFlowColor("direct")
				if nic.CarriesProxy && !nic.CarriesDirect {
					speedCol = topoFlowColor("proxy")
				}
				ui.Text(c, rate).FontSize(fontCaption).Bold().Font(activeMonoFontStack()).TextColor(speedCol).SingleLine().Shrink(0)
			}
		})
		if compact {
			if nic.IPv4 != "" {
				ui.Text(c, nic.IPv4).FontSize(fontCaption).Font(activeMonoFontStack()).TextColor(muted).SingleLine()
			}
			if nic.CarriesDirect || nic.CarriesProxy {
				directColor := topoFlowColor("direct")
				proxyColor := topoFlowColor("proxy")
				ui.Row(c).FillWidth().Shrink(0).Wrap().Gap(6).AlignItems(ui.Center).Children(func() {
					if nic.CarriesDirect {
						ui.Row(c).Shrink(0).Padding(2, 7).Radius(6).Background(directColor.Alpha(0.18)).Border(1, directColor.Alpha(0.32)).Children(func() {
							ui.Text(c, "直连出口").FontSize(fontCaption).TextColor(directColor).SingleLine()
						})
					}
					if nic.CarriesProxy {
						ui.Row(c).Shrink(0).Padding(2, 7).Radius(6).Background(proxyColor.Alpha(0.18)).Border(1, proxyColor.Alpha(0.32)).Children(func() {
							ui.Text(c, "代理出口").FontSize(fontCaption).TextColor(proxyColor).SingleLine()
						})
					}
				})
			}
		} else if nic.IPv4 != "" || nic.CarriesDirect || nic.CarriesProxy {
			directColor := topoFlowColor("direct")
			proxyColor := topoFlowColor("proxy")
			ui.Row(c).FillWidth().Shrink(0).Wrap().Gap(6).AlignItems(ui.Center).Children(func() {
				if nic.IPv4 != "" {
					ui.Text(c, nic.IPv4).FontSize(fontCaption).Font(activeMonoFontStack()).TextColor(muted).Grow(1).MinWidth(0).SingleLine()
				}
				if nic.CarriesDirect {
					ui.Row(c).Shrink(0).Padding(2, 7).Radius(6).Background(directColor.Alpha(0.18)).Border(1, directColor.Alpha(0.32)).Children(func() {
						ui.Text(c, "直连出口").FontSize(fontCaption).TextColor(directColor).SingleLine()
					})
				}
				if nic.CarriesProxy {
					ui.Row(c).Shrink(0).Padding(2, 7).Radius(6).Background(proxyColor.Alpha(0.18)).Border(1, proxyColor.Alpha(0.32)).Children(func() {
						ui.Text(c, "代理出口").FontSize(fontCaption).TextColor(proxyColor).SingleLine()
					})
				}
			})
		}
		if dropOver && dropHint != "" && a.quickRoute.hoverHint == "" {
			ui.Text(c, dropHint).FontSize(fontCaption).Bold().TextColor(teal)
		}
	})
}

// ensureEdgeCurves caches pre-sampled cubic Bézier polyline geometry in
// canvas-local coordinates whenever anchors or edge structure changes, avoiding
// per-frame maps, sorts, and allocations.
func (a *App) ensureEdgeCurves(graph FlowGraph) []topoCachedEdge {
	if len(a.topo.Anchors) == 0 || len(graph.Edges) == 0 {
		a.topo.cachedEdgeCurves = a.topo.cachedEdgeCurves[:0]
		return nil
	}
	if a.topo.cachedEdgeVersion == a.topo.AnchorsVersion && a.topo.cachedEdgeVersion != 0 && a.topo.cachedEdgeCount == len(graph.Edges) && len(a.topo.cachedEdgeCurves) <= len(graph.Edges) {
		// Fast path: keep geometry intact, refresh only live TrafficBPS & highlight flags.
		j := 0
		for _, edge := range graph.Edges {
			from, ok1 := a.topo.Anchors[edge.FromID]
			to, ok2 := a.topo.Anchors[edge.ToID]
			if !ok1 || !ok2 {
				continue
			}
			sx := from.RightX
			if strings.HasPrefix(edge.FromID, topoGrpProgPref) {
				if outer, ok := a.topo.Anchors[topoNodePrograms]; ok && outer.RightX > sx {
					sx = outer.RightX
				}
			} else if strings.HasPrefix(edge.FromID, topoGrpRulePref) {
				if outer, ok := a.topo.Anchors[topoNodeRules]; ok && outer.RightX > sx {
					sx = outer.RightX
				}
			}
			if to.LeftX <= sx+4 || j >= len(a.topo.cachedEdgeCurves) {
				continue
			}
			a.topo.cachedEdgeCurves[j].trafficBPS = edge.TrafficBPS
			a.topo.cachedEdgeCurves[j].kind = edge.Kind
			a.topo.cachedEdgeCurves[j].dashed = edge.Dashed
			a.topo.cachedEdgeCurves[j].highlighted = edge.Highlighted
			a.topo.cachedEdgeCurves[j].dimmed = edge.Dimmed
			j++
		}
		if j == len(a.topo.cachedEdgeCurves) {
			return a.topo.cachedEdgeCurves
		}
	}

	edgeStartX := func(fromID string, from topoAnchor) float32 {
		if strings.HasPrefix(fromID, topoGrpProgPref) {
			if outer, ok := a.topo.Anchors[topoNodePrograms]; ok && outer.RightX > from.RightX {
				return outer.RightX
			}
		} else if strings.HasPrefix(fromID, topoGrpRulePref) {
			if outer, ok := a.topo.Anchors[topoNodeRules]; ok && outer.RightX > from.RightX {
				return outer.RightX
			}
		}
		return from.RightX
	}

	outByNode := make(map[string][]int, len(graph.Edges))
	inByNode := make(map[string][]int, len(graph.Edges))
	for i, edge := range graph.Edges {
		from, ok1 := a.topo.Anchors[edge.FromID]
		to, ok2 := a.topo.Anchors[edge.ToID]
		if !ok1 || !ok2 || to.LeftX <= edgeStartX(edge.FromID, from)+4 {
			continue
		}
		outByNode[edge.FromID] = append(outByNode[edge.FromID], i)
		inByNode[edge.ToID] = append(inByNode[edge.ToID], i)
	}

	outOffset := make([]float32, len(graph.Edges))
	inOffset := make([]float32, len(graph.Edges))
	fanOffsets := func(indices []int, sortBy func(int) float32, dst []float32) {
		if len(indices) <= 1 {
			return
		}
		sort.SliceStable(indices, func(aIdx, bIdx int) bool {
			return sortBy(indices[aIdx]) < sortBy(indices[bIdx])
		})
		step := float32(22)
		if float32(len(indices)-1)*step > 52 {
			step = 52 / float32(len(indices)-1)
		}
		mid := float32(len(indices)-1) / 2
		for pos, edgeIdx := range indices {
			dst[edgeIdx] = (float32(pos) - mid) * step
		}
	}
	for _, list := range outByNode {
		fanOffsets(list, func(idx int) float32 { return a.topo.Anchors[graph.Edges[idx].ToID].CenterY }, outOffset)
	}
	for _, list := range inByNode {
		fanOffsets(list, func(idx int) float32 { return a.topo.Anchors[graph.Edges[idx].FromID].CenterY }, inOffset)
	}

	curves := a.topo.cachedEdgeCurves[:0]
	for i, edge := range graph.Edges {
		from, ok1 := a.topo.Anchors[edge.FromID]
		to, ok2 := a.topo.Anchors[edge.ToID]
		if !ok1 || !ok2 {
			continue
		}
		x1, y1 := edgeStartX(edge.FromID, from), from.CenterY+outOffset[i]
		x2, y2 := to.LeftX, to.CenterY+inOffset[i]
		if x2 <= x1+4 {
			continue
		}
		dx := (x2 - x1) * 0.48
		sx, sy := x1+3, y1
		c1x, c1y := x1+dx, y1
		c2x, c2y := x2-dx, y2
		ex, ey := x2-6, y2
		ce := topoCachedEdge{
			sx: sx, sy: sy, c1x: c1x, c1y: c1y, c2x: c2x, c2y: c2y, ex: ex, ey: ey,
			kind: edge.Kind, dashed: edge.Dashed, highlighted: edge.Highlighted, dimmed: edge.Dimmed, trafficBPS: edge.TrafficBPS,
		}
		for s := range ce.pts {
			t := float32(s) / float32(len(ce.pts)-1)
			px, py := cubicBezierPoint(sx, sy, c1x, c1y, c2x, c2y, ex, ey, t)
			ce.pts[s] = [2]float32{px, py}
		}
		curves = append(curves, ce)
	}
	a.topo.cachedEdgeCurves = curves
	a.topo.cachedEdgeVersion = a.topo.AnchorsVersion
	a.topo.cachedEdgeCount = len(graph.Edges)
	return curves
}

// drawTopologyEdges renders smooth cubic Bézier curves via MyGo's GPU
// StrokePolyline fast-path when GPU-accelerated, and falls back to crisp
// axis-aligned orthogonal connectors via p.Line when on CPU/software rendering
// (including frame 1 before GPU init and headless tests) so CPU MaskAtlas
// never overflows.
func (a *App) drawTopologyEdges(p *ui.Painter, canvasRect ui.Rect, graph FlowGraph) {
	curves := a.ensureEdgeCurves(graph)
	if len(curves) == 0 {
		return
	}
	accel := p.Accelerated()
	ox, oy := canvasRect.X, canvasRect.Y
	backdrop := deep.Mix(ambientMid, 0.72).Alpha(1)
	var worldPts [topoBezierSamples][2]float32

	for i := range curves {
		ce := &curves[i]
		y1, y2 := oy+ce.sy, oy+ce.ey
		if y1 < canvasRect.Y-20 || y1 > canvasRect.Y+canvasRect.H+20 || y2 < canvasRect.Y-20 || y2 > canvasRect.Y+canvasRect.H+20 {
			continue
		}
		color := topoFlowColor(ce.kind)
		width := float32(1.9)
		alpha := float32(0.68)
		if ce.highlighted {
			// Unify all hops of an active Path Trace into one unmistakable trace color.
			color = topoColTrace
			width = 3.0
			alpha = 0.98
		} else if ce.dimmed {
			width = 1.2
			alpha = 0.16
		} else if ce.trafficBPS > 0 {
			width = 2.2
			alpha = 0.80
		}
		// Pre-blend against the canvas backdrop so A == 255 and StrokePolyline
		// executes purely on the GPU with zero CPU mask allocations.
		opaqueLine := backdrop.Mix(color, alpha).Alpha(1)
		x1 := ox + ce.sx
		x2 := ox + ce.ex + 2
		if accel {
			for s := range ce.pts {
				worldPts[s] = [2]float32{ox + ce.pts[s][0], oy + ce.pts[s][1]}
			}
			if ce.highlighted {
				glowCol := backdrop.Mix(color, 0.28).Alpha(1)
				p.StrokePolyline(worldPts[:], width+4, glowCol)
			}
			if ce.dashed {
				strokeUniformDashedPolyline(p, worldPts[:], width, opaqueLine, 7, 5)
			} else {
				p.StrokePolyline(worldPts[:], width, opaqueLine)
			}
			portColor := color.Alpha(min(1, alpha+0.30))
			p.Fill(ui.Rect{X: x1 - 3, Y: y1 - 3, W: 6, H: 6}, portColor.Alpha(0.28), 3)
			p.Fill(ui.Rect{X: x1 - 2, Y: y1 - 2, W: 4, H: 4}, portColor, 2)
			p.Fill(ui.Rect{X: x2 - 3, Y: y2 - 3, W: 6, H: 6}, portColor.Alpha(0.28), 3)
			p.Fill(ui.Rect{X: x2 - 2, Y: y2 - 2, W: 4, H: 4}, portColor, 2)
		} else {
			// Software / pre-GPU path: draw pure axis-aligned orthogonal segments
			// via p.Line (OpFill) with zero StrokePolyline / CPU mask atlas usage
			// and skip multi-pass glow halo strokes.
			ex := ox + ce.ex
			if ce.dashed {
				drawOrthogonalDashedEdge(p, x1, y1, ex, y2, width, opaqueLine, 7, 5)
			} else {
				midX := (x1 + ex) * 0.5
				p.Line(x1, y1, midX, y1, width, opaqueLine)
				if y2 > y1+0.5 {
					p.Line(midX, y1-width*0.5, midX, y2+width*0.5, width, opaqueLine)
				} else if y1 > y2+0.5 {
					p.Line(midX, y2-width*0.5, midX, y1+width*0.5, width, opaqueLine)
				}
				p.Line(midX, y2, ex, y2, width, opaqueLine)
			}
			portColor := color.Alpha(min(1, alpha+0.30))
			p.Fill(ui.Rect{X: x1 - 2, Y: y1 - 2, W: 4, H: 4}, portColor, 2)
			p.Fill(ui.Rect{X: x2 - 2, Y: y2 - 2, W: 4, H: 4}, portColor, 2)
		}
	}
}

func drawOrthogonalDashedEdge(p *ui.Painter, x1, y1, x2, y2, width float32, color ui.Color, dashLen, gapLen float32) {
	midX := (x1 + x2) * 0.5
	drawAxisDashedLine(p, x1, y1, midX, y1, width, color, dashLen, gapLen)
	if y2 > y1+0.5 || y1 > y2+0.5 {
		drawAxisDashedLine(p, midX, y1, midX, y2, width, color, dashLen, gapLen)
	}
	drawAxisDashedLine(p, midX, y2, x2, y2, width, color, dashLen, gapLen)
}

func drawAxisDashedLine(p *ui.Painter, ax, ay, bx, by, width float32, color ui.Color, dashLen, gapLen float32) {
	step := dashLen + gapLen
	if step <= 0 {
		return
	}
	if ay == by {
		dir := float32(1)
		dist := bx - ax
		if dist < 0 {
			dir = -1
			dist = -dist
		}
		for pos := float32(0); pos < dist; pos += step {
			end := min(pos+dashLen, dist)
			p.Line(ax+dir*pos, ay, ax+dir*end, ay, width, color)
		}
		return
	}
	dir := float32(1)
	dist := by - ay
	if dist < 0 {
		dir = -1
		dist = -dist
	}
	for pos := float32(0); pos < dist; pos += step {
		end := min(pos+dashLen, dist)
		p.Line(ax, ay+dir*pos, ax, ay+dir*end, width, color)
	}
}

// drawCanvasDotGrid paints a crisp, understated architectural grid on the
// topology canvas background using axis-aligned p.Line calls (~35-45 ops per
// frame instead of ~1,450 per-dot fills).
func drawCanvasDotGrid(p *ui.Painter, r ui.Rect, step float32, color ui.Color) {
	if step < 12 || r.W <= 0 || r.H <= 0 {
		return
	}
	lineColor := color.Alpha(0.45)
	xEnd := r.X + r.W
	yEnd := r.Y + r.H
	for x := r.X + step; x < xEnd-4; x += step {
		p.Line(x, r.Y, x, yEnd, 1, lineColor)
	}
	for y := r.Y + step; y < yEnd-4; y += step {
		p.Line(r.X, y, xEnd, y, 1, lineColor)
	}
}

// drawTopologyPulses runs inside DrawOver and uses MyGo's native partial repaint
// (`p.AnimationFrameRate(30)` + `p.Now()`), animating glowing dots at 30fps
// without rebuilding App.view or re-rasterizing curves.
func (a *App) drawTopologyPulses(p *ui.Painter, canvasRect ui.Rect, graph FlowGraph) {
	curves := a.topo.cachedEdgeCurves
	if len(curves) == 0 {
		return
	}
	accel := p.Accelerated()
	ox, oy := canvasRect.X, canvasRect.Y
	nowSec := float64(p.Now().UnixNano()) / 1e9
	anyPulse := false
	for i := range curves {
		ce := &curves[i]
		if ce.trafficBPS <= 0 || ce.dimmed {
			continue
		}
		yMin := min(oy+ce.sy, oy+ce.ey)
		yMax := max(oy+ce.sy, oy+ce.ey)
		if yMax < canvasRect.Y-24 || yMin > canvasRect.Y+canvasRect.H+24 {
			continue
		}
		anyPulse = true
		pulseColor := topoFlowColor(ce.kind)
		if ce.highlighted {
			pulseColor = topoColTrace
		}
		drawFlowTrafficPulses(p, accel, ox+ce.sx, oy+ce.sy, ox+ce.c1x, oy+ce.c1y, ox+ce.c2x, oy+ce.c2y, ox+ce.ex, oy+ce.ey, pulseColor, ce.trafficBPS, nowSec, i)
	}
	if anyPulse && a.win != nil && !a.windowHidden.Load() && a.activePage.Load() == pageTopology {
		p.AnimationFrameRate(30)
	}
}

// strokeUniformDashedPolyline walks a polyline by constant pixel arc length so
// dashed curves (drafts & failover) render with crisp, even dashes even along
// steep cubic Bézier segments where parametric t-spacing is highly non-uniform.
func strokeUniformDashedPolyline(p *ui.Painter, pts [][2]float32, width float32, color ui.Color, dashLen, gapLen float32) {
	if len(pts) < 2 || dashLen <= 0 {
		return
	}
	drawing := true
	rem := dashLen
	var seg [2][2]float32
	for i := 0; i+1 < len(pts); i++ {
		ax, ay := pts[i][0], pts[i][1]
		bx, by := pts[i+1][0], pts[i+1][1]
		dx, dy := bx-ax, by-ay
		segLen := float32(math.Hypot(float64(dx), float64(dy)))
		if segLen < 1e-3 {
			continue
		}
		consumed := float32(0)
		for consumed < segLen {
			step := min(rem, segLen-consumed)
			t0 := consumed / segLen
			t1 := (consumed + step) / segLen
			if drawing {
				seg[0] = [2]float32{ax + dx*t0, ay + dy*t0}
				seg[1] = [2]float32{ax + dx*t1, ay + dy*t1}
				p.StrokePolyline(seg[:], width, color)
			}
			consumed += step
			rem -= step
			if rem <= 1e-3 {
				drawing = !drawing
				if drawing {
					rem = dashLen
				} else {
					rem = gapLen
				}
			}
		}
	}
}

func cubicBezierPoint(x0, y0, x1, y1, x2, y2, x3, y3, t float32) (float32, float32) {
	u := 1 - t
	tt := t * t
	uu := u * u
	uuu := uu * u
	ttt := tt * t
	px := uuu*x0 + 3*uu*t*x1 + 3*u*tt*x2 + ttt*x3
	py := uuu*y0 + 3*uu*t*y1 + 3*u*tt*y2 + ttt*y3
	return px, py
}

func orthogonalEdgePoint(sx, sy, ex, ey, t float32) (float32, float32) {
	midX := (sx + ex) * 0.5
	d1 := float32(math.Abs(float64(midX - sx)))
	d2 := float32(math.Abs(float64(ey - sy)))
	d3 := float32(math.Abs(float64(ex - midX)))
	total := d1 + d2 + d3
	if total <= 1e-6 {
		return sx, sy
	}
	dist := t * total
	if dist <= d1 {
		if d1 <= 1e-6 {
			return midX, sy
		}
		return sx + (midX-sx)*(dist/d1), sy
	}
	if dist <= d1+d2 {
		if d2 <= 1e-6 {
			return midX, ey
		}
		return midX, sy + (ey-sy)*((dist-d1)/d2)
	}
	if d3 <= 1e-6 {
		return ex, ey
	}
	return midX + (ex-midX)*((dist-d1-d2)/d3), ey
}

func drawFlowTrafficPulses(p *ui.Painter, accel bool, x0, y0, x1, y1, x2, y2, x3, y3 float32, color ui.Color, bps, nowSec float64, edgeIdx int) {
	span := float32(math.Hypot(float64(x3-x0), float64(y3-y0)))
	dotCount := 1
	periodSec := 2.2
	switch {
	case bps >= 512*1024 && span >= 95:
		dotCount = 2
		periodSec = 1.45
	case bps >= 32*1024:
		dotCount = 1
		periodSec = 1.75
	}
	basePhase := math.Mod(nowSec/periodSec+float64(edgeIdx)*0.23, 1.0)
	coreColor := color.Mix(topoColWhite, 0.78)
	for d := 0; d < dotCount; d++ {
		rawT := float32(math.Mod(basePhase+float64(d)/float64(dotCount), 1.0))
		t := 0.08 + rawT*0.84
		fade := float32(1.0)
		if rawT < 0.14 {
			fade = rawT / 0.14
		} else if rawT > 0.86 {
			fade = (1 - rawT) / 0.14
		}
		var px, py float32
		if accel {
			px, py = cubicBezierPoint(x0, y0, x1, y1, x2, y2, x3, y3, t)
		} else {
			px, py = orthogonalEdgePoint(x0, y0, x3, y3, t)
		}
		// Sleek luminous light bead: subtle soft halo + bright pinpoint core (never a fat caterpillar).
		p.Fill(ui.Rect{X: px - 4.2, Y: py - 4.2, W: 8.4, H: 8.4}, color.Alpha(0.24*fade), 4.2)
		p.Fill(ui.Rect{X: px - 2.3, Y: py - 2.3, W: 4.6, H: 4.6}, color.Alpha(0.70*fade), 2.3)
		p.Fill(ui.Rect{X: px - 1.3, Y: py - 1.3, W: 2.6, H: 2.6}, coreColor.Alpha(0.98*fade), 1.3)
	}
}
