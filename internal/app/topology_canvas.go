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
			// Segmented mode switch
			splitActive := graph.PersistedMode != "wired"
			ui.Row(c).Shrink(0).Padding(3).Gap(3).Radius(10).Background(panel).Border(1, line).Children(func() {
				a.modeSegmentBtn(c, "智能分流", splitActive, func() {
					if a.topo.Draft.Dirty() {
						a.topo.Draft.ModeOverride = "split"
					} else {
						a.applyAndSaveScheme()
					}
				})
				a.modeSegmentBtn(c, "主线路直连", !splitActive, func() {
					if a.topo.Draft.Dirty() {
						a.topo.Draft.ModeOverride = "wired"
					} else {
						a.applyWiredMode()
					}
				})
			})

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
						a.topo.TraceInput = ""
						a.topo.TraceLastInput = ""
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
	colGap := float32(44)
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
		a.drawTopologyEdges(p, r, graph)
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
				topoColumnHeader(c, "分流与隧道", "拖拽代理内核可指定出站网卡")
				a.topoProxyHandlerCard(c, graph)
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

func (a *App) topologyCanvasFooter(c *ui.Context, graph FlowGraph, compact bool) {
	ui.Row(c).FillWidth().Shrink(0).Padding(8, 14).Gap(12).AlignItems(ui.Center).Children(func() {
		topoLegendDot(c, teal, "代理")
		topoLegendDot(c, blue, "直连")
		if len(graph.VPNs) > 0 {
			topoLegendDot(c, cyan, "VPN")
		}
		topoLegendDot(c, warning, "自动切回/草稿")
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
	next := topoAnchor{
		LeftX:   r.X,
		RightX:  r.X + r.W,
		CenterY: r.Y + r.H/2,
	}
	prev, exists := a.topo.Anchors[nodeID]
	if !exists || math.Abs(float64(prev.LeftX-next.LeftX)) > 1 || math.Abs(float64(prev.RightX-next.RightX)) > 1 || math.Abs(float64(prev.CenterY-next.CenterY)) > 1 {
		a.topo.Anchors[nodeID] = next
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
	if a.topo.DrawerOpen && a.topo.SelectedNodeID == nodeID {
		a.topo.DrawerOpen = false
		return
	}
	a.topo.SelectedNodeID = nodeID
	a.topo.DrawerOpen = true
	a.topo.DrawerFilter = ""
}

// --- Column 1 Cards ---

func (a *App) topoDefaultSourceCard(c *ui.Context, graph FlowGraph) {
	proxyActive := graph.ProxyEnabled && graph.ProxyOnline && graph.EffectiveMode != "wired"
	accent := blue
	targetText := "系统直连"
	noteText := ""
	if proxyActive {
		accent = teal
		targetText = "FlClash 代理"
	} else if graph.ProxyEnabled && !graph.ProxyOnline && graph.EffectiveMode != "wired" {
		noteText = "待开启代理 TUN"
	}
	bw, bc := a.topoNodeBorder(topoNodeDefault, graph, false, accent)
	cardBox := ui.Column(c).FillWidth().Padding(12, 14).Gap(6).Radius(12).
		Background(panel).Border(bw, bc).Cursor(ui.CursorPointer).
		Tooltip("点击查看模式策略；也可拖到「代理内核」或「系统直连」切换默认流向").
		OnClick(func() { a.selectTopoNode(topoNodeDefault) })
	if !a.busy {
		cardBox.Drag(topoDragPayload{Kind: topoDragDefault, ID: topoNodeDefault, Label: "默认全部流量"})
	}
	cardBox.Draw(func(p *ui.Painter, r ui.Rect) {
		a.recordTopoAnchor(topoNodeDefault, r)
		p.Fill(ui.Rect{X: r.X, Y: r.Y + 12, W: 3, H: max(12, r.H-24)}, accent, 2)
	})
	cardBox.Children(func() {
		ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Icon(c, iconGlobe).Size(16, 16).TextColor(accent).Shrink(0)
			ui.Text(c, "默认全部流量").FontSize(fontBody).Bold().Grow(1).MinWidth(0).SingleLine()
			ui.Icon(c, iconDrag).Size(14, 14).TextColor(muted.Alpha(0.7)).Shrink(0)
		})
		ui.Row(c).FillWidth().Wrap().Gap(6).AlignItems(ui.Center).Children(func() {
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
	bw, bc := a.topoNodeBorder(topoNodePrograms, graph, false, cyan)
	cardBox := ui.Column(c).FillWidth().Padding(12, 14).Gap(8).Radius(12).
		Background(panel).Border(bw, bc).Cursor(ui.CursorPointer).
		Label("程序分流").Tooltip("点击管理程序分流规则；拖拽下方程序卡片到右侧节点可改分流").
		OnClick(func() { a.selectTopoNode(topoNodePrograms) })
	cardBox.Draw(func(p *ui.Painter, r ui.Rect) {
		a.recordTopoAnchor(topoNodePrograms, r)
	})
	cardBox.Children(func() {
		ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Icon(c, iconApp).Size(16, 16).TextColor(cyan).Shrink(0)
			ui.Text(c, fmt.Sprintf("程序分流 (%d)", graph.TotalPrograms)).FontSize(fontBody).Bold().Grow(1).MinWidth(0).SingleLine()
			ui.Button(c, "+ 添加").Height(24).Radius(7).Shrink(0).OnClick(func() {
				a.topo.SelectedNodeID = topoNodePrograms
				a.topo.DrawerOpen = true
			})
		})
		if len(graph.ProgramChips) == 0 {
			ui.Text(c, "暂无程序规则，点击添加").FontSize(fontCaption).TextColor(muted)
			return
		}
		ui.Row(c).FillWidth().Wrap().Gap(6).Children(func() {
			limit := min(len(graph.ProgramChips), maxChips)
			for _, chip := range graph.ProgramChips[:limit] {
				a.topoDraggableChip(c, chip)
			}
			if len(graph.ProgramChips) > limit {
				ui.Row(c).Padding(3, 8).Radius(7).Background(raised).Border(1, line).Children(func() {
					ui.Text(c, fmt.Sprintf("+%d 更多", len(graph.ProgramChips)-limit)).FontSize(fontCaption).TextColor(muted)
				})
			}
		})
	})
}

func (a *App) topoRulesSourceCard(c *ui.Context, graph FlowGraph, maxChips int) {
	bw, bc := a.topoNodeBorder(topoNodeRules, graph, false, blue)
	cardBox := ui.Column(c).FillWidth().Padding(12, 14).Gap(8).Radius(12).
		Background(panel).Border(bw, bc).Cursor(ui.CursorPointer).
		Label("域名与网段").Tooltip("点击管理域名与网段规则；拖拽下方规则卡片到右侧节点可改出口").
		OnClick(func() { a.selectTopoNode(topoNodeRules) })
	cardBox.Draw(func(p *ui.Painter, r ui.Rect) {
		a.recordTopoAnchor(topoNodeRules, r)
	})
	cardBox.Children(func() {
		ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Icon(c, iconShield).Size(16, 16).TextColor(blue).Shrink(0)
			ui.Text(c, fmt.Sprintf("域名与网段 (%d)", graph.TotalRules)).FontSize(fontBody).Bold().Grow(1).MinWidth(0).SingleLine()
			ui.Button(c, "+ 添加").Height(24).Radius(7).Shrink(0).OnClick(func() {
				a.topo.SelectedNodeID = topoNodeRules
				a.topo.DrawerOpen = true
			})
		})
		if len(graph.DomainAndRuleChips) == 0 {
			ui.Text(c, "点击管理自定义域名与网段").FontSize(fontCaption).TextColor(muted)
			return
		}
		ui.Row(c).FillWidth().Wrap().Gap(6).Children(func() {
			limit := min(len(graph.DomainAndRuleChips), maxChips)
			for _, chip := range graph.DomainAndRuleChips[:limit] {
				a.topoDraggableChip(c, chip)
			}
			if len(graph.DomainAndRuleChips) > limit {
				ui.Row(c).Padding(3, 8).Radius(7).Background(raised).Border(1, line).Children(func() {
					ui.Text(c, fmt.Sprintf("+%d 更多", len(graph.DomainAndRuleChips)-limit)).FontSize(fontCaption).TextColor(muted)
				})
			}
		})
	})
}

func (a *App) topoDraggableChip(c *ui.Context, chip FlowChip) {
	dotColor := blue
	if chip.TargetNode == topoNodeProxy {
		dotColor = teal
	} else if strings.HasPrefix(chip.TargetNode, topoNodeVPNPref) {
		dotColor = cyan
	}
	borderColor := line
	if chip.Modified {
		borderColor = warning
	}
	pill := ui.Row(c).Shrink(0).Padding(3, 8).Gap(5).Radius(7).
		Background(raised).Border(1, borderColor).AlignItems(ui.Center).
		Cursor(ui.CursorPointer).
		Tooltip(fmt.Sprintf("%s → %s（拖拽到右侧「代理」「直连」或网卡即可修改）", chip.Label, chip.TargetText))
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
	accent := teal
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
				a.topo.Draft.ModeOverride = "split"
				enabled := false
				if a.proxyCoreDisabled {
					a.topo.Draft.ProxyCoreDisabled = &enabled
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
		ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
			statusLed(c, accent, 7)
			ui.Text(c, "代理内核 (FlClash)").FontSize(fontBody).Bold().Grow(1).MinWidth(0).SingleLine()
			if graph.ProxyEnabled {
				ui.Icon(c, iconDrag).Size(14, 14).TextColor(muted.Alpha(0.7)).Shrink(0)
			}
		})
		ui.Row(c).FillWidth().Wrap().Gap(6).AlignItems(ui.Center).Children(func() {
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
		if dropOver {
			ui.Text(c, "松手即可将流量指向代理").FontSize(fontCaption).Bold().TextColor(teal)
		}
	})
}

func (a *App) topoDirectHandlerCard(c *ui.Context, graph FlowGraph) {
	dropOver := false
	cardBox := ui.Column(c).FillWidth().Padding(12, 14).Gap(6).Radius(12).
		Background(panel).Cursor(ui.CursorPointer).
		Tooltip("把程序、域名或默认流量拖放至此即可走系统直连").
		OnClick(func() { a.selectTopoNode(topoNodeDirect) })

	if !a.busy {
		if payload, ok := ui.Drop[topoDragPayload](cardBox); ok {
			switch payload.Kind {
			case topoDragDefault:
				a.topo.Draft.ModeOverride = "wired"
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

	bw, bc := a.topoNodeBorder(topoNodeDirect, graph, dropOver, blue)
	cardBox.Border(bw, bc)
	cardBox.Draw(func(p *ui.Painter, r ui.Rect) {
		a.recordTopoAnchor(topoNodeDirect, r)
		p.Fill(ui.Rect{X: r.X, Y: r.Y + 12, W: 3, H: max(12, r.H-24)}, blue, 2)
	})
	cardBox.Children(func() {
		ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
			statusLed(c, blue, 7)
			ui.Text(c, "系统直连").FontSize(fontBody).Bold().Grow(1).MinWidth(0).SingleLine()
		})
		ui.Text(c, "经 "+fallbackText(graph.DirectNICName, "主出口")+" 直接出站").FontSize(fontCaption).TextColor(muted).SingleLine()
		if dropOver {
			ui.Text(c, "松手即可改为系统直连").FontSize(fontCaption).Bold().TextColor(teal)
		}
	})
}

func (a *App) topoVPNHandlerCard(c *ui.Context, graph FlowGraph, vpn FlowVPNNode) {
	dropOver := false
	cardBox := ui.Column(c).FillWidth().Padding(11, 14).Gap(5).Radius(12).
		Background(panel).Cursor(ui.CursorPointer).
		Tooltip("已自动识别并从代理 TUN 排除该 VPN 专网段；拖入网段规则可指定走此隧道").
		OnClick(func() { a.selectTopoNode(vpn.NodeID) })

	if !a.busy {
		if payload, ok := ui.Drop[topoDragPayload](cardBox); ok && payload.Kind == topoDragRoute {
			a.topo.Draft.SetRouteRuleTarget(payload.ID, vpn.ID, vpn.Name)
			a.status = fmt.Sprintf("草稿：%s → %s，点击「应用变更」生效", payload.Label, vpn.Name)
		}
		if payload, over := ui.DragOver[topoDragPayload](cardBox); over && payload.Kind == topoDragRoute {
			dropOver = true
		}
	}

	bw, bc := a.topoNodeBorder(vpn.NodeID, graph, dropOver, cyan)
	cardBox.Border(bw, bc)
	cardBox.Draw(func(p *ui.Painter, r ui.Rect) {
		a.recordTopoAnchor(vpn.NodeID, r)
		p.Fill(ui.Rect{X: r.X, Y: r.Y + 10, W: 3, H: max(10, r.H-20)}, cyan, 2)
	})
	cardBox.Children(func() {
		ui.Row(c).FillWidth().Gap(7).AlignItems(ui.Center).Children(func() {
			statusLed(c, cyan, 6)
			ui.Text(c, vpn.Name).FontSize(fontSmall).Bold().Grow(1).MinWidth(0).SingleLine().Tooltip(vpn.Name)
			ui.Row(c).Shrink(0).Padding(1, 6).Radius(5).Background(cyan.Alpha(0.14)).Children(func() {
				ui.Text(c, "VPN").FontSize(fontCaption).TextColor(cyan)
			})
		})
		detail := fmt.Sprintf("自动接管 %d 条专网路由", vpn.RouteCount)
		if vpn.IPv4 != "" {
			detail = vpn.IPv4 + " · " + detail
		}
		ui.Text(c, detail).FontSize(fontCaption).TextColor(muted).SingleLine()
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
	cardBox := ui.Column(c).FillWidth().Padding(12, 14).Gap(6).Radius(12).
		Background(panel).Cursor(ui.CursorPointer).
		Tooltip("拖拽到其他网卡可调换默认主出口；可把「代理内核」或网段规则拖放至此").
		OnClick(func() { a.selectTopoNode(nic.NodeID) })

	if !a.busy {
		if payload, ok := ui.Drop[topoDragPayload](cardBox); ok {
			switch payload.Kind {
			case topoDragNIC:
				if payload.ID != nic.ID {
					// Promote dragged NIC if dropped onto #1, or swap priority.
					if nic.Priority == 1 {
						a.topo.Draft.PrimaryNICID = payload.ID
					} else {
						a.topo.Draft.PrimaryNICID = nic.ID
					}
					a.status = fmt.Sprintf("草稿：调整主出口优先级，点击「应用变更」生效")
				}
			case topoDragProxy:
				a.topo.Draft.ProxyUplinkNICID = nic.ID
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
		ui.Row(c).FillWidth().Gap(7).AlignItems(ui.Center).Children(func() {
			statusLed(c, healthColor, 7)
			ui.Text(c, nic.DisplayName).FontSize(fontBody).Bold().Grow(1).MinWidth(0).SingleLine().Tooltip(nic.Name)
			ui.Row(c).Shrink(0).Padding(1, 6).Radius(5).Background(raised).Border(1, line).Children(func() {
				ui.Text(c, fmt.Sprintf("#%d %s", nic.Priority, nic.KindLabel)).FontSize(fontCaption).TextColor(muted).SingleLine()
			})
			if nic.Up {
				ui.Icon(c, iconDrag).Size(14, 14).TextColor(muted.Alpha(0.7)).Shrink(0)
			}
		})
		ui.Row(c).FillWidth().Wrap().Gap(6).AlignItems(ui.Center).Children(func() {
			ui.Text(c, nic.HealthLabel).FontSize(fontCaption).TextColor(healthColor).SingleLine()
			if nic.IPv4 != "" {
				ui.Text(c, nic.IPv4).FontSize(fontCaption).TextColor(muted).SingleLine()
			}
		})
		if nic.CarriesDirect || nic.CarriesProxy {
			ui.Row(c).FillWidth().Wrap().Gap(5).Children(func() {
				if nic.CarriesDirect {
					ui.Row(c).Shrink(0).Padding(1, 7).Radius(5).Background(blue.Alpha(0.14)).Children(func() {
						ui.Text(c, "直连出口").FontSize(fontCaption).TextColor(blue).SingleLine()
					})
				}
				if nic.CarriesProxy {
					ui.Row(c).Shrink(0).Padding(1, 7).Radius(5).Background(teal.Alpha(0.14)).Children(func() {
						ui.Text(c, "代理出口").FontSize(fontCaption).TextColor(teal).SingleLine()
					})
				}
			})
		}
		if dropOver && dropHint != "" {
			ui.Text(c, dropHint).FontSize(fontCaption).Bold().TextColor(teal)
		}
	})
}

// drawTopologyEdges renders smooth cubic Bézier curves connecting cards across
// the 3 columns, fanning multiple ports cleanly around each card's vertical center
// so converging flows never pinch into a single pixel knot.
func (a *App) drawTopologyEdges(p *ui.Painter, canvasRect ui.Rect, graph FlowGraph) {
	if len(a.topo.Anchors) == 0 || len(graph.Edges) == 0 {
		return
	}
	// Group visible edges by source and destination to compute clean port Y offsets.
	outByNode := make(map[string][]int)
	inByNode := make(map[string][]int)
	for i, edge := range graph.Edges {
		from, ok1 := a.topo.Anchors[edge.FromID]
		to, ok2 := a.topo.Anchors[edge.ToID]
		if !ok1 || !ok2 || to.LeftX <= from.RightX+4 {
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

	for i, edge := range graph.Edges {
		from, ok1 := a.topo.Anchors[edge.FromID]
		to, ok2 := a.topo.Anchors[edge.ToID]
		if !ok1 || !ok2 {
			continue
		}
		x1, y1 := from.RightX, from.CenterY+outOffset[i]
		x2, y2 := to.LeftX, to.CenterY+inOffset[i]
		if x2 <= x1+4 {
			continue
		}
		if y1 < canvasRect.Y || y1 > canvasRect.Y+canvasRect.H || y2 < canvasRect.Y || y2 > canvasRect.Y+canvasRect.H {
			continue
		}

		color := blue
		switch edge.Kind {
		case "proxy":
			color = teal
		case "vpn":
			color = cyan
		case "failover", "draft":
			color = warning
		}

		width := float32(1.8)
		alpha := float32(0.58)
		if edge.Highlighted {
			width = 3.0
			alpha = 0.98
		} else if edge.Dimmed {
			width = 1.2
			alpha = 0.14
		}

		dx := (x2 - x1) * 0.48
		var path ui.Path
		path.MoveTo(x1+2, y1).CubeTo(x1+dx, y1, x2-dx, y2, x2-4, y2)
		if edge.Dashed {
			path.Dash(0, 6, 4)
		}
		if edge.Highlighted {
			p.StrokePath(&path, width+4, color.Alpha(0.22))
		}
		p.StrokePath(&path, width, color.Alpha(alpha))

		// Port dot at source and crisp arrowhead at destination
		portColor := color.Alpha(min(1, alpha+0.28))
		p.Fill(ui.Rect{X: x1 - 1, Y: y1 - 2.5, W: 5, H: 5}, portColor, 2.5)
		var head ui.Path
		head.MoveTo(x2-9, y2-3.5).LineTo(x2-2, y2).LineTo(x2-9, y2+3.5)
		p.StrokePath(&head, max(1.5, width*0.8), portColor)
	}
}
