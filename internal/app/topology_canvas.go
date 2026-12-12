package app

import (
	"fmt"
	"math"
	"sort"
	"strings"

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
		if graph.FallbackReason != "" || (graph.Environment.Topology == EnvTopologyOffline) {
			a.topologyNoticeStrip(c, graph)
		}
		ui.Row(c).FillWidth().Grow(1).MinHeight(0).Gap(12).AlignItems(ui.Stretch).Children(func() {
			// Full-height bordered topology canvas frame that aligns bottom-to-bottom
			// with the right-hand inspector drawer and leaves zero dead void below.
			ui.Column(c).Grow(1).MinWidth(0).FillHeight().Radius(14).
				Background(panel.Alpha(0.38)).Border(1, line.Alpha(0.65)).Children(func() {
				ui.Scroll(c).FillWidth().Grow(1).MinHeight(0).Label("网络拓扑画布").Children(func() {
					a.topologyFlowCanvas(c, graph, compact, tall)
				})
				ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.55))
				a.topologyCanvasFooter(c, graph, compact)
			})
			// Contextual slide-in inspector drawer when a node is selected.
			if a.topo.DrawerOpen && a.topo.SelectedNodeID != "" {
				drawerWidth := float32(340)
				if width < 1180 {
					drawerWidth = 300
				}
				a.topologyInspectorDrawer(c, graph, drawerWidth)
			}
		})
	})
}

// topologyToolbar shows the environment summary, one-click mode switch,
// live path tracer input, and staged draft apply/undo actions.
func (a *App) topologyToolbar(c *ui.Context, graph FlowGraph) {
	ui.Column(c).FillWidth().Shrink(0).Gap(8).Children(func() {
		ui.Row(c).FillWidth().Wrap().Gap(10).AlignItems(ui.Center).Children(func() {
			// Mode switch: show proxy-vs-direct toggle only when proxy linkage is enabled;
			// in pure routing mode keep the toolbar clean and focused on universal routing.
			if graph.ProxyFeatureEnabled {
				splitActive := graph.PersistedMode != "wired"
				ui.Row(c).Shrink(0).Padding(3).Gap(3).Radius(10).Background(panel).Border(1, line).Children(func() {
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
				ui.Row(c).Shrink(0).Gap(6).Padding(5, 11).Radius(9).
					Background(blue.Alpha(0.10)).Border(1, blue.Alpha(0.32)).AlignItems(ui.Center).
					Tooltip("当前为通用网络路由模式（不依赖代理与订阅），可在「设置 → 代理与订阅」按需开启代理联动").
					Children(func() {
						statusLed(c, blue, 6)
						ui.Text(c, "通用网络路由").FontSize(fontCaption).Bold().TextColor(blue).SingleLine()
					})
			}

			// Environment pill
			envColor := teal
			if graph.Environment.Topology == EnvTopologyOffline {
				envColor = danger
			} else if graph.WifiAutoFailover {
				envColor = warning
			}
			ui.Row(c).Shrink(0).Gap(6).Padding(5, 10).Radius(9).
				Background(envColor.Alpha(0.10)).Border(1, envColor.Alpha(0.32)).AlignItems(ui.Center).Children(func() {
				statusLed(c, envColor, 6)
				ui.Text(c, graph.Environment.StrategyTitle).FontSize(fontCaption).TextColor(envColor).SingleLine()
			})

			// Live path tracer input
			ui.Row(c).Grow(1).MinWidth(220).Gap(6).AlignItems(ui.Center).Children(func() {
				tracer := ui.TextInput(c, &a.topo.TraceInput).
					Label("流向探测").
					Placeholder("输入域名、IP 或程序名查看流向（如 github.com）").
					Grow(1).MinWidth(160)
				if tracer.Changed() {
					a.topo.TraceLastInput = ""
				}
				if strings.TrimSpace(a.topo.TraceInput) != "" {
					iconButton(c, iconClose, "清除流向探测").OnClick(func() {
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
						ui.Text(c, fmt.Sprintf("待应用 %d 项", count)).FontSize(fontCaption).TextColor(warning).SingleLine()
					})
					primaryButton(c, "应用变更").Disabled(a.busy).OnClick(a.applyTopologyDraft)
					ui.Button(c, "撤销").Disabled(a.busy).OnClick(func() {
						a.topo.Draft.Reset()
						a.status = "已撤销未应用的拓扑变更"
					})
				})
			}
		})

		// Compact trace result strip when user typed a query
		if graph.TraceActive && graph.TraceSummary != "" {
			ui.Row(c).FillWidth().Shrink(0).Padding(7, 12).Gap(8).Radius(9).
				Background(teal.Alpha(0.10)).Border(1, teal.Alpha(0.35)).AlignItems(ui.Center).Children(func() {
				ui.Icon(c, iconSearch).Size(14, 14).TextColor(teal).Shrink(0)
				ui.Text(c, "流向命中").FontSize(fontCaption).Bold().TextColor(teal).Shrink(0)
				ui.Text(c, graph.TraceSummary).FontSize(fontSmall).Bold().TextColor(ink).Grow(1).MinWidth(0).SingleLine().Tooltip(graph.TraceSummary)
				if a.topo.TraceResult != nil && a.topo.TraceResult.Matched != "" {
					ui.Text(c, a.topo.TraceResult.Matched).FontSize(fontCaption).TextColor(muted).SingleLine().Shrink(0)
				}
			})
		}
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
	if graph.Environment.Topology == EnvTopologyOffline {
		color = danger
		text = "未检测到可用网络连接，接入网线或 Wi-Fi 后会自动恢复"
	}
	if text == "" {
		return
	}
	ui.Row(c).FillWidth().Shrink(0).Padding(8, 12).Gap(8).Radius(10).
		Background(color.Alpha(0.10)).Border(1, color.Alpha(0.32)).AlignItems(ui.Center).Children(func() {
		ui.Icon(c, iconWarning).Size(15, 15).TextColor(color).Shrink(0)
		ui.Text(c, text).FontSize(fontSmall).TextColor(color).Grow(1).MinWidth(0).SingleLine().Tooltip(text)
	})
}

// topologyFlowCanvas draws the 3-column visual topology with smooth bezier flow
// curves connecting Left (Sources) -> Middle (Handlers/Tunnels) -> Right (NICs).
func (a *App) topologyFlowCanvas(c *ui.Context, graph FlowGraph, compact, tall bool) {
	colGap := float32(56)
	colMinWidth := float32(180)
	cardGap := float32(12)
	if compact {
		colGap = 18
		colMinWidth = 140
		cardGap = 10
	}
	chipLimit := 6
	if tall {
		chipLimit = 12
	}
	canvas := ui.Box(c).FillWidth().Padding(14, 12, 16, 12)
	canvas.Draw(func(p *ui.Painter, r ui.Rect) {
		a.topo.CanvasOriginX = r.X
		a.topo.CanvasOriginY = r.Y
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
				a.topoProgramsSourceCard(c, graph, chipLimit)
				a.topoRulesSourceCard(c, graph, chipLimit)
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
				a.topoDirectHandlerCard(c, graph)
				for _, vpn := range graph.VPNs {
					a.topoVPNHandlerCard(c, graph, vpn)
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
					for _, nic := range graph.NICs {
						a.topoNICCard(c, graph, nic)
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
		topoLegendDot(c, topoFlowColor("draft"), "自动切回/草稿")
		ui.Box(c).Grow(1)
		if !compact {
			summary := fmt.Sprintf("%d 条 IPv4 路由 · %d 程序 · %d 规则", len(a.snapshot.Routes), graph.TotalPrograms, graph.TotalRules)
			ui.Text(c, summary).FontSize(fontCaption).TextColor(muted).SingleLine().Shrink(0)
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
		ui.Box(c).Size(6, 6).Radius(3).Background(teal.Alpha(0.75))
		ui.Text(c, title).FontSize(fontCaption).Bold().LetterSpacing(0.8).TextColor(muted).SingleLine()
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
	if graph.TraceActive && graph.TraceHighlightNode[nodeID] {
		return 1.8, accent
	}
	if a.topo.DrawerOpen && a.topo.SelectedNodeID == nodeID {
		return 1.5, accent.Alpha(0.85)
	}
	return 1, line
}

func (a *App) selectTopoNode(nodeID string) {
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
}

func (a *App) selectTopoRuleGroup(parentNodeID string, grp FlowRuleGroup) {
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
		targetText = "FlClash 代理"
	} else if graph.ProxyEnabled && !graph.ProxyOnline && graph.EffectiveMode != "wired" {
		noteText = "待开启代理 TUN"
	}
	bw, bc := a.topoNodeBorder(topoNodeDefault, graph, false, accent)
	defaultTip := "点击查看路由策略与主线路状态"
	if graph.ProxyFeatureEnabled {
		defaultTip = "点击查看模式策略；也可拖到「代理内核」或「系统直连」切换默认流向"
	}
	cardBox := ui.Column(c).FillWidth().Padding(12, 14).Gap(6).Radius(12).
		Background(panel).Border(bw, bc).Cursor(ui.CursorPointer).
		Tooltip(defaultTip).
		OnClick(func() { a.selectTopoNode(topoNodeDefault) })
	if !a.busy && graph.ProxyFeatureEnabled {
		cardBox.Drag(topoDragPayload{Kind: topoDragDefault, ID: topoNodeDefault, Label: "默认全部流量"})
	}
	cardBox.Draw(func(p *ui.Painter, r ui.Rect) {
		a.recordTopoAnchor(topoNodeDefault, r)
		p.Fill(ui.Rect{X: r.X, Y: r.Y + 12, W: 3, H: max(12, r.H-24)}, accent, 2)
	})
	cardBox.Children(func() {
		ui.Row(c).FillWidth().Shrink(0).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Icon(c, iconGlobe).Size(16, 16).TextColor(accent).Shrink(0)
			ui.Text(c, "默认全部流量").FontSize(fontBody).Bold().Grow(1).MinWidth(0).SingleLine()
			if graph.ProxyFeatureEnabled {
				ui.Icon(c, iconDrag).Size(14, 14).TextColor(muted.Alpha(0.7)).Shrink(0)
			}
		})
		ui.Row(c).FillWidth().Shrink(0).Wrap().Gap(6).AlignItems(ui.Center).Children(func() {
			ui.Text(c, "当前流向").FontSize(fontCaption).TextColor(muted).Shrink(0)
			ui.Row(c).Shrink(0).Padding(2, 8).Radius(7).Background(accent.Alpha(0.14)).Border(1, accent.Alpha(0.35)).Children(func() {
				ui.Text(c, targetText).FontSize(fontCaption).Bold().TextColor(accent).SingleLine()
			})
			if noteText != "" {
				ui.Text(c, noteText).FontSize(fontCaption).TextColor(warning).SingleLine()
			}
		})
	})
}

func (a *App) topoProgramsSourceCard(c *ui.Context, graph FlowGraph, maxChips int) {
	bw, bc := a.topoNodeBorder(topoNodePrograms, graph, false, topoFlowColor("direct"))
	cardBox := ui.Column(c).FillWidth().Padding(12, 14).Gap(8).Radius(12).
		Background(panel).Border(bw, bc).
		Label("程序分流")
	cardBox.Draw(func(p *ui.Painter, r ui.Rect) {
		a.recordTopoAnchor(topoNodePrograms, r)
	})
	cardBox.Children(func() {
		ui.Row(c).FillWidth().Shrink(0).Gap(8).AlignItems(ui.Center).Cursor(ui.CursorPointer).
			Tooltip("点击查看全部程序分流规则").
			OnClick(func() { a.selectTopoNode(topoNodePrograms) }).Children(func() {
			ui.Icon(c, iconApp).Size(16, 16).TextColor(topoFlowColor("direct")).Shrink(0)
			ui.Text(c, fmt.Sprintf("程序分流 (%d)", graph.TotalPrograms)).FontSize(fontBody).Bold().Grow(1).MinWidth(0).SingleLine()
			ui.Button(c, "+ 添加").Height(24).Radius(7).Shrink(0).OnClick(func() {
				a.selectTopoNode(topoNodePrograms)
			})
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

func (a *App) topoRulesSourceCard(c *ui.Context, graph FlowGraph, maxChips int) {
	bw, bc := a.topoNodeBorder(topoNodeRules, graph, false, topoFlowColor("direct"))
	cardBox := ui.Column(c).FillWidth().Padding(12, 14).Gap(8).Radius(12).
		Background(panel).Border(bw, bc).
		Label("域名与网段")
	cardBox.Draw(func(p *ui.Painter, r ui.Rect) {
		a.recordTopoAnchor(topoNodeRules, r)
	})
	cardBox.Children(func() {
		ui.Row(c).FillWidth().Shrink(0).Gap(8).AlignItems(ui.Center).Cursor(ui.CursorPointer).
			Tooltip("点击管理全部域名与网段规则").
			OnClick(func() { a.selectTopoNode(topoNodeRules) }).Children(func() {
			ui.Icon(c, iconShield).Size(16, 16).TextColor(topoFlowColor("direct")).Shrink(0)
			ui.Text(c, fmt.Sprintf("域名与网段 (%d)", graph.TotalRules)).FontSize(fontBody).Bold().Grow(1).MinWidth(0).SingleLine()
			ui.Button(c, "+ 添加").Height(24).Radius(7).Shrink(0).OnClick(func() {
				a.selectTopoNode(topoNodeRules)
			})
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
	lane := ui.Column(c).FillWidth().Shrink(0).Padding(8, 10).Gap(6).Radius(9).
		Background(bg).Border(borderW, borderColor).Cursor(ui.CursorPointer).
		Label("分流分组：" + grp.TargetName).
		Tooltip(fmt.Sprintf("点击高亮并筛选走「%s」的 %d 条规则；下方单条卡片可拖拽改去向", grp.TargetName, len(grp.Chips))).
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
				ui.Text(c, fmt.Sprintf("%d 条", len(grp.Chips))).FontSize(fontCaption).TextColor(accent).SingleLine()
			})
		})
		ui.Row(c).FillWidth().Shrink(0).Wrap().Gap(5).Children(func() {
			limit := min(len(grp.Chips), maxChips)
			for _, chip := range grp.Chips[:limit] {
				a.topoDraggableChip(c, chip, accent)
			}
			if len(grp.Chips) > limit {
				ui.Row(c).Shrink(0).Padding(3, 8).Radius(7).Background(raised).Border(1, accent.Alpha(0.25)).Children(func() {
					ui.Text(c, fmt.Sprintf("+%d 更多", len(grp.Chips)-limit)).FontSize(fontCaption).TextColor(muted).SingleLine()
				})
			}
		})
	})
}

func (a *App) topoDraggableChip(c *ui.Context, chip FlowChip, dotColor ui.Color) {
	borderColor := line
	if chip.Modified {
		borderColor = warning
	}
	chipTip := fmt.Sprintf("%s → %s（拖拽到右侧「直连」「VPN」或网卡即可修改）", chip.Label, chip.TargetText)
	if !a.proxyCoreDisabled {
		chipTip = fmt.Sprintf("%s → %s（拖拽到右侧「代理」「直连」「VPN」或网卡即可修改）", chip.Label, chip.TargetText)
	}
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
		if len([]rune(label)) > 18 {
			label = string([]rune(label)[:17]) + "…"
		}
		ui.Text(c, label).FontSize(fontCaption).TextColor(ink).SingleLine()
	})
}

// --- Column 2 Cards ---

func (a *App) topoProxyHandlerCard(c *ui.Context, graph FlowGraph) {
	accent := topoFlowColor("proxy")
	if !graph.ProxyEnabled {
		accent = muted
	} else if !graph.ProxyOnline {
		accent = warning
	}

	dropOver := false
	cardBox := ui.Column(c).FillWidth().Padding(12, 14).Gap(7).Radius(12).
		Background(panel).Cursor(ui.CursorPointer).
		Tooltip("拖动此卡片到右侧物理网卡可指定代理出口；也可把程序/域名卡片拖放至此").
		OnClick(func() { a.selectTopoNode(topoNodeProxy) })

	if !a.busy {
		if payload, ok := ui.Drop[topoDragPayload](cardBox); ok {
			switch payload.Kind {
			case topoDragDefault:
				a.topo.Draft.SetModeOverride("split")
				if a.proxyCoreDisabled {
					a.topo.Draft.SetProxyCoreDisabled(false)
				}
				a.status = "草稿：默认流量切至智能分流（代理），点击「应用变更」生效"
			case topoDragProgram:
				a.topo.Draft.SetProgramMode(payload.ID, "proxy")
				a.status = fmt.Sprintf("草稿：%s → 代理，点击「应用变更」生效", payload.Label)
			case topoDragDomain:
				a.topo.Draft.SetDomainMode(payload.ID, "proxy")
				a.status = fmt.Sprintf("草稿：%s → 代理，点击「应用变更」生效", payload.Label)
			}
		}
		if payload, over := ui.DragOver[topoDragPayload](cardBox); over {
			if payload.Kind == topoDragDefault || payload.Kind == topoDragProgram || payload.Kind == topoDragDomain {
				dropOver = true
			}
		}
		if graph.ProxyEnabled {
			cardBox.Drag(topoDragPayload{Kind: topoDragProxy, ID: topoNodeProxy, Label: "FlClash 代理内核"})
		}
	}

	bw, bc := a.topoNodeBorder(topoNodeProxy, graph, dropOver, accent)
	cardBox.Border(bw, bc)
	cardBox.Draw(func(p *ui.Painter, r ui.Rect) {
		a.recordTopoAnchor(topoNodeProxy, r)
		if graph.ProxyEnabled && graph.EffectiveMode != "wired" {
			p.Fill(ui.Rect{X: r.X, Y: r.Y + 12, W: 3, H: max(12, r.H-24)}, accent, 2)
		}
	})
	cardBox.Children(func() {
		ui.Row(c).FillWidth().Shrink(0).Gap(8).AlignItems(ui.Center).Children(func() {
			statusLed(c, accent, 7)
			ui.Text(c, "代理内核 (FlClash)").FontSize(fontBody).Bold().Grow(1).MinWidth(0).SingleLine()
			if graph.ProxyEnabled {
				ui.Icon(c, iconDrag).Size(14, 14).TextColor(muted.Alpha(0.7)).Shrink(0)
			}
		})
		ui.Row(c).FillWidth().Shrink(0).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Row(c).Grow(1).MinWidth(0).Wrap().Gap(6).AlignItems(ui.Center).Children(func() {
				ui.Row(c).Shrink(0).Padding(2, 7).Radius(6).Background(accent.Alpha(0.14)).Children(func() {
					ui.Text(c, fallbackText(graph.ProxyStatusLabel, "自动识别")).FontSize(fontCaption).TextColor(accent).SingleLine()
				})
				if graph.ProxyEnabled && graph.EffectiveMode != "wired" {
					if !graph.ProxyOnline {
						ui.Text(c, "开启虚拟网卡后自动接管").FontSize(fontCaption).TextColor(muted).SingleLine()
					} else if graph.ProxyUplinkName != "" {
						uplinkText := "出口：" + graph.ProxyUplinkName
						if graph.WifiAutoFailover {
							uplinkText += "（自动切回）"
						}
						ui.Text(c, uplinkText).FontSize(fontCaption).TextColor(muted).SingleLine()
					}
				}
			})
			if rate := formatByteRate(graph.ProxyTrafficBPS); graph.ProxyTrafficBPS >= trafficMinBPSTunnel && rate != "" {
				ui.Text(c, rate).FontSize(fontCaption).Bold().TextColor(accent).SingleLine().Shrink(0)
			}
		})
		if dropOver {
			ui.Text(c, "松手即可将流量指向代理").FontSize(fontCaption).Bold().TextColor(accent)
		}
	})
}

func (a *App) topoDirectHandlerCard(c *ui.Context, graph FlowGraph) {
	dropOver := false
	directTip := "把网段或域名规则拖放至此即可走系统直连"
	if graph.ProxyFeatureEnabled {
		directTip = "把程序、域名或默认流量拖放至此即可走系统直连"
	}
	cardBox := ui.Column(c).FillWidth().Padding(12, 14).Gap(6).Radius(12).
		Background(panel).Cursor(ui.CursorPointer).
		Tooltip(directTip).
		OnClick(func() { a.selectTopoNode(topoNodeDirect) })

	if !a.busy {
		if payload, ok := ui.Drop[topoDragPayload](cardBox); ok {
			switch payload.Kind {
			case topoDragDefault:
				a.topo.Draft.SetModeOverride("wired")
				a.status = "草稿：默认流量切至主线路直连，点击「应用变更」生效"
			case topoDragProgram:
				a.topo.Draft.SetProgramMode(payload.ID, "direct")
				a.status = fmt.Sprintf("草稿：%s → 直连，点击「应用变更」生效", payload.Label)
			case topoDragDomain:
				a.topo.Draft.SetDomainMode(payload.ID, "direct")
				a.status = fmt.Sprintf("草稿：%s → 直连，点击「应用变更」生效", payload.Label)
			case topoDragRoute:
				if graph.DirectNICID != "" {
					if ad, err := a.snapshot.Adapter(graph.DirectNICID); err == nil {
						a.topo.Draft.SetRouteRuleTarget(payload.ID, ad.ID, ad.Name)
						a.status = fmt.Sprintf("草稿：%s → %s，点击「应用变更」生效", payload.Label, a.displayAdapterName(ad.Name))
					}
				}
			}
		}
		if payload, over := ui.DragOver[topoDragPayload](cardBox); over {
			if payload.Kind == topoDragDefault || payload.Kind == topoDragProgram || payload.Kind == topoDragDomain || payload.Kind == topoDragRoute {
				dropOver = true
			}
		}
	}

	directColor := topoFlowColor("direct")
	bw, bc := a.topoNodeBorder(topoNodeDirect, graph, dropOver, directColor)
	cardBox.Border(bw, bc)
	cardBox.Draw(func(p *ui.Painter, r ui.Rect) {
		a.recordTopoAnchor(topoNodeDirect, r)
		p.Fill(ui.Rect{X: r.X, Y: r.Y + 12, W: 3, H: max(12, r.H-24)}, directColor, 2)
	})
	cardBox.Children(func() {
		ui.Row(c).FillWidth().Shrink(0).Gap(8).AlignItems(ui.Center).Children(func() {
			statusLed(c, directColor, 7)
			ui.Text(c, "系统直连").FontSize(fontBody).Bold().Grow(1).MinWidth(0).SingleLine()
		})
		ui.Row(c).FillWidth().Shrink(0).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Text(c, "经 "+fallbackText(graph.DirectNICName, "主出口")+" 直接出站").FontSize(fontCaption).TextColor(muted).Grow(1).MinWidth(0).SingleLine()
			if rate := formatByteRate(graph.DirectTrafficBPS); graph.DirectTrafficBPS >= trafficMinBPSPhysical && rate != "" {
				ui.Text(c, rate).FontSize(fontCaption).Bold().TextColor(directColor).SingleLine().Shrink(0)
			}
		})
		if dropOver {
			ui.Text(c, "松手即可改为系统直连").FontSize(fontCaption).Bold().TextColor(directColor)
		}
	})
}

func (a *App) topoVPNHandlerCard(c *ui.Context, graph FlowGraph, vpn FlowVPNNode) {
	dropOver := false
	vpnColor := topoFlowColor("vpn")
	vpnTip := "已自动识别该 VPN 专网段并保留直连路由；拖入网段规则可指定走此隧道"
	if graph.ProxyFeatureEnabled {
		vpnTip = "已自动识别并从代理 TUN 排除该 VPN 专网段；拖入网段规则可指定走此隧道"
	}
	cardBox := ui.Column(c).FillWidth().Padding(11, 14).Gap(6).Radius(12).
		Background(panel).Cursor(ui.CursorPointer).
		Tooltip(vpnTip).
		OnClick(func() { a.selectTopoNode(vpn.NodeID) })

	if !a.busy {
		if payload, ok := ui.Drop[topoDragPayload](cardBox); ok && payload.Kind == topoDragRoute {
			a.topo.Draft.SetRouteRuleTarget(payload.ID, vpn.ID, vpn.Name)
			a.status = fmt.Sprintf("草稿：%s → %s，点击「应用变更」生效", payload.Label, fallbackText(vpn.DisplayName, vpn.Name))
		}
		if payload, over := ui.DragOver[topoDragPayload](cardBox); over && payload.Kind == topoDragRoute {
			dropOver = true
		}
	}

	bw, bc := a.topoNodeBorder(vpn.NodeID, graph, dropOver, vpnColor)
	cardBox.Border(bw, bc)
	cardBox.Draw(func(p *ui.Painter, r ui.Rect) {
		a.recordTopoAnchor(vpn.NodeID, r)
		p.Fill(ui.Rect{X: r.X, Y: r.Y + 10, W: 3, H: max(10, r.H-20)}, vpnColor, 2)
	})
	cardBox.Children(func() {
		ui.Row(c).FillWidth().Shrink(0).Gap(8).AlignItems(ui.Center).Children(func() {
			statusLed(c, vpnColor, 6)
			vpnLabel := fallbackText(vpn.DisplayName, vpn.Name)
			ui.Text(c, vpnLabel).FontSize(fontSmall).Bold().Grow(1).MinWidth(0).SingleLine().Tooltip(vpn.Name)
			ui.Row(c).Shrink(0).Padding(2, 6).Radius(5).Background(vpnColor.Alpha(0.16)).Children(func() {
				ui.Text(c, "VPN").FontSize(fontCaption).TextColor(vpnColor).SingleLine()
			})
		})
		detail := fmt.Sprintf("自动接管 %d 条专网路由", vpn.RouteCount)
		if vpn.IPv4 != "" {
			detail = vpn.IPv4 + " · " + detail
		}
		ui.Row(c).FillWidth().Shrink(0).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Text(c, detail).FontSize(fontCaption).TextColor(muted).Grow(1).MinWidth(0).SingleLine().Tooltip(detail)
			if rate := formatByteRate(vpn.TrafficBPS); vpn.TrafficBPS >= trafficMinBPSTunnel && rate != "" {
				ui.Text(c, rate).FontSize(fontCaption).Bold().TextColor(vpnColor).SingleLine().Shrink(0)
			}
		})
		if len(vpn.SampleCIDRs) > 0 {
			ui.Row(c).FillWidth().Shrink(0).Wrap().Gap(4).Children(func() {
				limit := min(len(vpn.SampleCIDRs), 2)
				for _, cidr := range vpn.SampleCIDRs[:limit] {
					ui.Row(c).Shrink(0).Padding(1, 6).Radius(5).Background(raised).Border(1, vpnColor.Alpha(0.24)).Children(func() {
						ui.Text(c, cidr).FontSize(fontCaption).TextColor(muted).SingleLine()
					})
				}
				if vpn.RouteCount > limit {
					ui.Row(c).Shrink(0).Padding(1, 6).Radius(5).Background(raised).Children(func() {
						ui.Text(c, fmt.Sprintf("+%d 段", vpn.RouteCount-limit)).FontSize(fontCaption).TextColor(muted).SingleLine()
					})
				}
			})
		}
	})
}

// --- Column 3 Cards (Physical NICs) ---

func (a *App) topoNICCard(c *ui.Context, graph FlowGraph, nic FlowNICNode) {
	healthColor := teal
	switch nic.Health {
	case nicHealthDegraded:
		healthColor = warning
	case nicHealthDown, nicHealthOffline:
		healthColor = danger
	}

	dropOver := false
	dropHint := ""
	nicTip := "拖拽到其他网卡可调换默认主出口；可把网段规则拖放至此"
	if graph.ProxyFeatureEnabled {
		nicTip = "拖拽到其他网卡可调换默认主出口；可把「代理内核」或网段规则拖放至此"
	}
	cardBox := ui.Column(c).FillWidth().Padding(12, 14).Gap(6).Radius(12).
		Background(panel).Cursor(ui.CursorPointer).
		Tooltip(nicTip).
		OnClick(func() { a.selectTopoNode(nic.NodeID) })

	if !a.busy {
		if payload, ok := ui.Drop[topoDragPayload](cardBox); ok {
			switch payload.Kind {
			case topoDragNIC:
				if payload.ID != nic.ID {
					draggedIsPrimary := false
					for _, item := range graph.NICs {
						if item.ID == payload.ID && item.Priority == 1 {
							draggedIsPrimary = true
							break
						}
					}
					if draggedIsPrimary {
						// Dragging #1 onto another NIC promotes that target NIC to #1.
						a.topo.Draft.SetPrimaryNIC(nic.ID)
					} else {
						// Dragging any secondary/backup NIC (#2, #3, ...) promotes the dragged NIC.
						a.topo.Draft.SetPrimaryNIC(payload.ID)
					}
					a.status = fmt.Sprintf("草稿：调整主出口优先级，点击「应用变更」生效")
				}
			case topoDragProxy:
				a.topo.Draft.SetProxyUplinkNIC(nic.ID)
				a.status = fmt.Sprintf("草稿：代理出站改为 %s，点击「应用变更」生效", nic.DisplayName)
			case topoDragRoute:
				a.topo.Draft.SetRouteRuleTarget(payload.ID, nic.ID, nic.Name)
				a.status = fmt.Sprintf("草稿：%s → %s，点击「应用变更」生效", payload.Label, nic.DisplayName)
			}
		}
		if payload, over := ui.DragOver[topoDragPayload](cardBox); over {
			switch payload.Kind {
			case topoDragNIC:
				if payload.ID != nic.ID {
					dropOver = true
					dropHint = "松手设为优先主出口"
				}
			case topoDragProxy:
				dropOver = true
				dropHint = "松手将代理出口绑定到此网卡"
			case topoDragRoute:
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
	cardBox.Draw(func(p *ui.Painter, r ui.Rect) {
		a.recordTopoAnchor(nic.NodeID, r)
		p.Fill(ui.Rect{X: r.X + r.W - 3, Y: r.Y + 12, W: 3, H: max(12, r.H-24)}, healthColor, 2)
	})
	cardBox.Children(func() {
		ui.Row(c).FillWidth().Shrink(0).Gap(7).AlignItems(ui.Center).Children(func() {
			statusLed(c, healthColor, 7)
			ui.Text(c, nic.DisplayName).FontSize(fontBody).Bold().Grow(1).MinWidth(0).SingleLine().Tooltip(nic.Name)
			ui.Row(c).Shrink(0).Padding(2, 6).Radius(5).Background(raised).Border(1, line).Children(func() {
				ui.Text(c, fmt.Sprintf("#%d %s", nic.Priority, nic.KindLabel)).FontSize(fontCaption).TextColor(muted).SingleLine()
			})
			if nic.Up {
				ui.Icon(c, iconDrag).Size(14, 14).TextColor(muted.Alpha(0.7)).Shrink(0)
			}
		})
		ui.Row(c).FillWidth().Shrink(0).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Row(c).Grow(1).MinWidth(0).Wrap().Gap(6).AlignItems(ui.Center).Children(func() {
				ui.Text(c, nic.HealthLabel).FontSize(fontCaption).TextColor(healthColor).SingleLine()
				if nic.IPv4 != "" {
					ui.Text(c, nic.IPv4).FontSize(fontCaption).TextColor(muted).SingleLine()
				}
			})
			if rate := formatByteRate(nic.TrafficBPS); nic.TrafficBPS >= trafficMinBPSPhysical && rate != "" {
				ui.Text(c, rate).FontSize(fontCaption).Bold().TextColor(healthColor).SingleLine().Shrink(0)
			}
		})
		if nic.CarriesDirect || nic.CarriesProxy {
			directColor := topoFlowColor("direct")
			proxyColor := topoFlowColor("proxy")
			ui.Row(c).FillWidth().Shrink(0).Wrap().Gap(6).Children(func() {
				if nic.CarriesDirect {
					ui.Row(c).Shrink(0).Padding(2, 7).Radius(5).Background(directColor.Alpha(0.15)).Children(func() {
						ui.Text(c, "直连出口").FontSize(fontCaption).TextColor(directColor).SingleLine()
					})
				}
				if nic.CarriesProxy {
					ui.Row(c).Shrink(0).Padding(2, 7).Radius(5).Background(proxyColor.Alpha(0.15)).Children(func() {
						ui.Text(c, "代理出口").FontSize(fontCaption).TextColor(proxyColor).SingleLine()
					})
				}
			})
		}
		if dropOver && dropHint != "" {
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
		step := float32(8)
		if float32(len(indices)-1)*step > 36 {
			step = 36 / float32(len(indices)-1)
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
		sx, sy := x1+2, y1
		c1x, c1y := x1+dx, y1
		c2x, c2y := x2-dx, y2
		ex, ey := x2-4, y2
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
// StrokePolyline fast-path (opaque pre-blended colors & 2-point segments),
// completely avoiding CPU MaskAtlas rasterization.
func (a *App) drawTopologyEdges(p *ui.Painter, canvasRect ui.Rect, graph FlowGraph) {
	curves := a.ensureEdgeCurves(graph)
	if len(curves) == 0 {
		return
	}
	ox, oy := canvasRect.X, canvasRect.Y
	backdrop := deep.Mix(ambientMid, 0.72).Alpha(1)
	var worldPts [25][2]float32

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

		// Port dot at source and crisp 2-segment GPU arrowhead at destination.
		portColor := color.Alpha(min(1, alpha+0.28))
		x1 := ox + ce.sx - 2
		x2 := ox + ce.ex + 4
		p.Fill(ui.Rect{X: x1 - 1, Y: y1 - 2.5, W: 5, H: 5}, portColor, 2.5)
		arrowW := max(1.5, width*0.8)
		p.StrokePolyline([][2]float32{{x2 - 9, y2 - 3.5}, {x2 - 2, y2}}, arrowW, portColor)
		p.StrokePolyline([][2]float32{{x2 - 9, y2 + 3.5}, {x2 - 2, y2}}, arrowW, portColor)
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
	ox, oy := canvasRect.X, canvasRect.Y
	nowSec := float64(p.Now().UnixNano()) / 1e9
	anyPulse := false
	for i := range curves {
		ce := &curves[i]
		if ce.trafficBPS <= 0 || ce.dimmed {
			continue
		}
		anyPulse = true
		drawFlowTrafficPulses(p, ox+ce.sx, oy+ce.sy, ox+ce.c1x, oy+ce.c1y, ox+ce.c2x, oy+ce.c2y, ox+ce.ex, oy+ce.ey, topoFlowColor(ce.kind), ce.trafficBPS, nowSec, i)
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

func drawFlowTrafficPulses(p *ui.Painter, x0, y0, x1, y1, x2, y2, x3, y3 float32, color ui.Color, bps, nowSec float64, edgeIdx int) {
	dotCount := 1
	periodSec := 2.1
	switch {
	case bps >= 512*1024:
		dotCount = 3
		periodSec = 1.15
	case bps >= 32*1024:
		dotCount = 2
		periodSec = 1.55
	}
	basePhase := math.Mod(nowSec/periodSec+float64(edgeIdx)*0.19, 1.0)
	coreColor := color.Mix(topoColWhite, 0.72)
	for d := 0; d < dotCount; d++ {
		t := float32(math.Mod(basePhase+float64(d)/float64(dotCount), 1.0))
		fade := float32(1.0)
		if t < 0.08 {
			fade = t / 0.08
		} else if t > 0.92 {
			fade = (1 - t) / 0.08
		}
		px, py := cubicBezierPoint(x0, y0, x1, y1, x2, y2, x3, y3, t)
		// Soft outer halo -> luminous mid ring -> bright core (all GPU SDF fills)
		p.Fill(ui.Rect{X: px - 7.5, Y: py - 7.5, W: 15, H: 15}, color.Alpha(0.24*fade), 7.5)
		p.Fill(ui.Rect{X: px - 4.2, Y: py - 4.2, W: 8.4, H: 8.4}, color.Alpha(0.58*fade), 4.2)
		p.Fill(ui.Rect{X: px - 2.1, Y: py - 2.1, W: 4.2, H: 4.2}, coreColor.Alpha(0.96*fade), 2.1)
	}
}
