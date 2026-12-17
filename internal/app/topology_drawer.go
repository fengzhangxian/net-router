package app

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/egoist/mygo/ui"
)

// topologyInspectorDrawer renders the contextual right-side detail panel for the
// currently selected topology node. Clicking any card on the canvas opens it;
// clicking × or pressing Esc dismisses it.
func (a *App) topologyInspectorDrawer(c *ui.Context, graph FlowGraph, width, minWidth, maxWidth float32) {
	if a.topo.SelectedNodeID == topoNodeProxy && !graph.ProxyFeatureEnabled {
		a.topo.DrawerOpen = false
		a.topo.SelectedNodeID = ""
		return
	}
	title := a.topoDrawerTitle(graph, a.topo.SelectedNodeID)
	drawerBg := deep.Mix(ambientMid, 0.92).Alpha(0.97)
	ui.Column(c).Width(width).FillHeight().Shrink(0).Radius(16).
		Background(drawerBg).Border(1, glassNavBorder).
		BorderLinearGradient(glassBorderGradient()).
		InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.16)).
		Shadow(-16, 0, 42, -6, ui.RGBA(2, 6, 18, 0.62)).Children(func() {
		// Pinned drawer header
		ui.Row(c).FillWidth().Shrink(0).Padding(13, 15, 11, 15).Gap(8).AlignItems(ui.Center).Children(func() {
			statusLed(c, teal, 7)
			ui.Text(c, title).FontSize(fontHeading).Bold().Grow(1).MinWidth(0).SingleLine().Tooltip(title)
			iconButton(c, iconClose, "关闭详情面板").OnClick(func() {
				a.topo.DrawerOpen = false
			})
		})
		ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.75))

		id := a.topo.SelectedNodeID
		if id == topoNodePrograms || id == topoNodeRules {
			// Pin quick-add form and search bar at the top; only the rule list scrolls.
			ui.Column(c).FillWidth().Grow(1).MinHeight(0).Padding(12, 14, 14, 14).Gap(10).Children(func() {
				if id == topoNodePrograms {
					a.drawerProgramsNode(c, graph)
				} else {
					a.drawerRulesNode(c, graph)
				}
			})
		} else {
			// Scrollable drawer body for non-list detail panels
			ui.Scroll(c).FillWidth().Grow(1).MinHeight(0).Label("节点详情滚动区").Children(func() {
				ui.Column(c).FillWidth().Padding(12, 14, 16, 14).Gap(12).Children(func() {
					switch {
					case id == topoNodeDefault:
						a.drawerDefaultNode(c, graph)
					case id == topoNodeProxy:
						a.drawerProxyNode(c, graph)
					case id == topoNodeDirect:
						a.drawerDirectNode(c, graph)
					case strings.HasPrefix(id, topoNodeVPNPref):
						a.drawerVPNNode(c, graph, strings.TrimPrefix(id, topoNodeVPNPref))
					case strings.HasPrefix(id, topoNodeNICPref):
						a.drawerNICNode(c, graph, strings.TrimPrefix(id, topoNodeNICPref))
					default:
						ui.Text(c, "点击拓扑图中的任意节点查看或编辑策略").FontSize(fontSmall).TextColor(muted)
					}
				})
			})
		}

		// Left-edge drag-to-resize handle
		resizeHandle := ui.Box(c).Absolute().Left(0).Top(16).Bottom(16).Width(10).
			Cursor(ui.CursorResizeEW).Tooltip("拖拽调整宽度")
		if dx, _, ok := resizeHandle.Dragged(); ok && dx != 0 {
			next := width - dx
			if next < minWidth {
				next = minWidth
			}
			if next > maxWidth {
				next = maxWidth
			}
			a.topo.DrawerWidth = next
		}
		if resizeHandle.Hovered() || resizeHandle.Pressed() {
			barColor := teal.Alpha(0.55)
			if resizeHandle.Pressed() {
				barColor = teal.Alpha(0.90)
			}
			resizeHandle.Draw(func(p *ui.Painter, r ui.Rect) {
				barH := min(float32(56), max(float32(24), r.H*0.18))
				p.Fill(ui.Rect{X: r.X + 2, Y: r.Y + (r.H-barH)/2, W: 3, H: barH}, barColor, 1.5)
			})
		}
	})
}

func (a *App) topoDrawerTitle(graph FlowGraph, nodeID string) string {
	switch nodeID {
	case topoNodeDefault:
		return "默认全部流量"
	case topoNodePrograms:
		return fmt.Sprintf("程序分流 (%d)", graph.TotalPrograms)
	case topoNodeRules:
		return fmt.Sprintf("域名与网段 (%d)", graph.TotalRules)
	case topoNodeProxy:
		return a.activeProxyNodeTitle()
	case topoNodeDirect:
		return "系统直连"
	}
	if strings.HasPrefix(nodeID, topoNodeVPNPref) {
		id := strings.TrimPrefix(nodeID, topoNodeVPNPref)
		for _, v := range graph.VPNs {
			if v.ID == id {
				return fallbackText(v.DisplayName, v.Name)
			}
		}
		return "VPN 隧道"
	}
	if strings.HasPrefix(nodeID, topoNodeNICPref) {
		id := strings.TrimPrefix(nodeID, topoNodeNICPref)
		for _, n := range graph.NICs {
			if n.ID == id {
				return n.DisplayName
			}
		}
		return "物理出口网卡"
	}
	return "节点详情"
}

func drawerSectionLabel(c *ui.Context, text string) {
	ui.Text(c, text).FontSize(fontCaption).Bold().LetterSpacing(0.6).TextColor(muted).Shrink(0)
}

func (a *App) drawerDefaultNode(c *ui.Context, graph FlowGraph) {
	drawerSectionLabel(c, "运行模式")
	if graph.ProxyFeatureEnabled {
		splitActive := graph.PersistedMode != "wired"
		ui.Row(c).FillWidth().Gap(8).Children(func() {
			b1 := ui.Button(c, "智能分流").Grow(1).Height(34).Radius(9).Disabled(a.busy)
			if splitActive {
				b1.Background(teal.Alpha(0.18)).Border(1, teal.Alpha(0.45)).TextColor(teal)
			}
			b1.OnClick(func() { a.applyAndSaveScheme() })

			b2 := ui.Button(c, "主线路直连").Grow(1).Height(34).Radius(9).Disabled(a.busy)
			if !splitActive {
				b2.Background(blue.Alpha(0.18)).Border(1, blue.Alpha(0.45)).TextColor(blue)
			}
			b2.OnClick(func() { a.applyWiredMode() })
		})
	} else {
		ui.Column(c).FillWidth().Gap(8).Children(func() {
			primaryButton(c, "应用当前路由方案").FillWidth().Height(32).Disabled(a.busy).OnClick(func() {
				a.applySettingsNICOrder()
			})
		})
	}

	drawerSectionLabel(c, "当前自动识别")
	ui.Column(c).FillWidth().Padding(10, 12).Gap(6).Radius(10).Background(raised).Border(1, line).Children(func() {
		defaultStrategy := "通用网络路由"
		if graph.ProxyFeatureEnabled {
			defaultStrategy = "智能分流"
		}
		drawerKV(c, "环境拓扑", fallbackText(graph.Environment.TopologyLabel, "自动识别"))
		drawerKV(c, "当前策略", fallbackText(graph.Environment.StrategyTitle, defaultStrategy))
		drawerKV(c, "直连出口", fallbackText(graph.DirectNICName, "—"))
		if graph.ProxyEnabled {
			drawerKV(c, "代理出口", fallbackText(graph.ProxyUplinkName, "—"))
		}
		drawerKV(c, "活动路由", fmt.Sprintf("%d 条 IPv4", len(a.snapshot.Routes)))
		drawerKV(c, "最近应用", formatShortSyncTime(a.lastSync))
	})
}

func (a *App) drawerProgramsNode(c *ui.Context, graph FlowGraph) {
	if !graph.ProxyFeatureEnabled {
		ui.Row(c).FillWidth().Shrink(0).Padding(9, 12).Gap(8).Radius(10).
			Background(blue.Alpha(0.08)).Border(1, blue.Alpha(0.28)).AlignItems(ui.Center).Children(func() {
			ui.Text(c, "按程序分流需先开启透明网关").FontSize(fontCaption).TextColor(blue).Grow(1).MinWidth(0).SingleLine()
			ui.Button(c, "开启透明网关").Height(26).Padding(0, 10).Radius(7).FontSize(fontCaption).Shrink(0).Disabled(a.busy).OnClick(func() {
				a.setGatewayEnabled(true)
			})
		})
	}
	drawerSectionLabel(c, "快速添加程序规则")
	ui.Column(c).FillWidth().Shrink(0).Padding(10).Gap(8).Radius(10).Background(raised).Border(1, line).Children(func() {
		progInput := ui.TextInput(c, &a.programProcess).Label("程序名").Placeholder("如 chrome.exe 或 DingTalk.exe").FillWidth()
		if progInput.Changed() {
			a.ruleFormError = ""
		}
		modeOptions := []string{"直连"}
		if graph.ProxyFeatureEnabled {
			modeOptions = []string{"直连", "代理"}
		}
		for _, vpn := range graph.VPNs {
			prefix := "VPN:"
			if vpn.IsProxyTUN {
				prefix = "代理 TUN:"
			}
			modeOptions = append(modeOptions, prefix+fallbackText(vpn.DisplayName, vpn.Name))
		}
		for _, nic := range graph.NICs {
			modeOptions = append(modeOptions, "网卡:"+nic.DisplayName)
		}
		if progInput.Submitted() && !a.busy && strings.TrimSpace(a.programProcess) != "" {
			a.addTopologyProgramRule(graph)
		}
		if a.topo.QuickProgTarget == "" {
			if graph.ProxyFeatureEnabled && a.programMode == "proxy" {
				a.topo.QuickProgTarget = "代理"
			} else {
				a.topo.QuickProgTarget = "直连"
			}
		}
		validTarget := false
		for _, opt := range modeOptions {
			if opt == a.topo.QuickProgTarget {
				validTarget = true
				break
			}
		}
		if !validTarget {
			a.topo.QuickProgTarget = modeOptions[0]
		}
		ui.Row(c).FillWidth().Gap(6).AlignItems(ui.Center).Children(func() {
			if ui.Select(c, &a.topo.QuickProgTarget, modeOptions).Label("去向").Grow(1).MinWidth(100).Changed() {
				if graph.ProxyFeatureEnabled && a.topo.QuickProgTarget == "代理" {
					a.programMode = "proxy"
				} else {
					a.programMode = "direct"
				}
			}
			addDisabled := a.busy || strings.TrimSpace(a.programProcess) == ""
			primaryButtonState(c, "添加", addDisabled).Width(76).Height(32).Shrink(0).OnClick(func() {
				a.addTopologyProgramRule(graph)
			})
		})
		captureLabel := "捕获前台窗口"
		if a.capturingWindow {
			captureLabel = "3 秒内请切到目标窗口…"
		}
		ui.Button(c, captureLabel).FillWidth().Height(30).Radius(8).Disabled(a.busy || a.capturingWindow).OnClick(a.captureForegroundProgram)
		if a.ruleFormError != "" {
			ui.Text(c, a.ruleFormError).FontSize(fontCaption).TextColor(danger).FillWidth()
		}
	})

	drawerSectionLabel(c, "已有程序规则")
	if a.topo.DrawerGroupTarget != "" {
		a.drawerGroupFilterPill(c)
	}
	if len(a.programs) == 0 {
		emptyState(c, "暂无程序规则", "在上方输入程序名，或点击捕获窗口添加")
		return
	}
	ui.TextInput(c, &a.topo.DrawerFilter).Label("筛选程序").Placeholder("搜索程序名…").FillWidth().Shrink(0)

	rowTargets := []string{"直连"}
	if graph.ProxyFeatureEnabled {
		rowTargets = append(rowTargets, "代理")
	}
	for _, vpn := range graph.VPNs {
		prefix := "VPN:"
		if vpn.IsProxyTUN {
			prefix = "代理 TUN:"
		}
		rowTargets = append(rowTargets, prefix+fallbackText(vpn.DisplayName, vpn.Name))
	}
	for _, nic := range graph.NICs {
		rowTargets = append(rowTargets, "网卡:"+nic.DisplayName)
	}

	// Map each program chip to its exact canvas TargetNode so filtering matches
	// the canvas 1:1 (including rules pinned to the current Primary NIC -> Direct).
	progChipTarget := make(map[string]string, len(graph.ProgramChips))
	for _, ch := range graph.ProgramChips {
		progChipTarget[ch.ID] = ch.TargetNode
	}

	filter := strings.ToLower(strings.TrimSpace(a.topo.DrawerFilter))
	ui.Scroll(c).FillWidth().Grow(1).MinHeight(0).Label("程序规则列表").Children(func() {
		ui.Column(c).FillWidth().Gap(6).Padding(0, 2, 4, 0).Children(func() {
			shown := 0
			for _, prog := range a.programs {
				prog := prog
				if filter != "" && !strings.Contains(strings.ToLower(prog.Process), filter) {
					continue
				}
				effectiveMode := prog.Mode
				effectiveTargetID, effectiveTargetName := prog.TargetID, prog.TargetName
				if ov, ok := a.topo.Draft.ProgramTargets[prog.ID]; ok {
					effectiveMode = "direct"
					effectiveTargetID, effectiveTargetName = ov.ID, ov.Name
				} else if ov, ok := a.topo.Draft.ProgramModes[prog.ID]; ok {
					effectiveMode = ov
					effectiveTargetID, effectiveTargetName = "", ""
				}
				isProxy := effectiveMode == "proxy" && effectiveTargetID == ""
				currentNode := topoNodeDirect
				currentChoice := "直连"
				dotColor := blue
				if isProxy {
					currentNode = topoNodeProxy
					currentChoice = "代理"
					dotColor = teal
				} else if effectiveTargetID != "" || effectiveTargetName != "" {
					matchedTarget := false
					for _, vpn := range graph.VPNs {
						if (effectiveTargetID != "" && vpn.ID == effectiveTargetID) || (effectiveTargetName != "" && strings.EqualFold(vpn.Name, effectiveTargetName)) {
							currentNode = vpn.NodeID
							prefix := "VPN:"
							dotColor = topoFlowColor("vpn")
							if vpn.IsProxyTUN {
								prefix = "代理 TUN:"
								dotColor = teal
							}
							currentChoice = prefix + fallbackText(vpn.DisplayName, vpn.Name)
							matchedTarget = true
							break
						}
					}
					if !matchedTarget {
						for _, nic := range graph.NICs {
							if (effectiveTargetID != "" && nic.ID == effectiveTargetID) || (effectiveTargetName != "" && strings.EqualFold(nic.Name, effectiveTargetName)) {
								if nic.ID == graph.DirectNICID {
									currentNode = topoNodeDirect
								} else {
									currentNode = nic.NodeID
								}
								dotColor = topoFlowColor("direct")
								currentChoice = "网卡:" + nic.DisplayName
								break
							}
						}
					}
				}
				if canvasTarget, ok := progChipTarget[prog.ID]; ok {
					currentNode = canvasTarget
				}
				if a.topo.DrawerGroupTarget != "" && currentNode != a.topo.DrawerGroupTarget {
					continue
				}
				shown++
				ui.Row(c).FillWidth().Padding(7, 10).Gap(6).Radius(9).Background(raised).Border(1, line).AlignItems(ui.Center).Children(func() {
					ui.Box(c).Size(6, 6).Radius(3).Background(dotColor).Shrink(0)
					ui.Text(c, prog.Process).FontSize(fontSmall).Grow(1).MinWidth(0).SingleLine().Tooltip(fallbackText(prog.Path, prog.Process))
					if len(rowTargets) > 1 {
						sel := currentChoice
						if ui.Select(c, &sel, rowTargets).Width(116).Shrink(0).Disabled(a.busy).Changed() {
							switch {
							case sel == "直连":
								a.topo.Draft.SetProgramMode(prog.ID, "direct")
							case sel == "代理":
								a.topo.Draft.SetProgramMode(prog.ID, "proxy")
							case strings.HasPrefix(sel, "网卡:"):
								label := strings.TrimPrefix(sel, "网卡:")
								for _, nic := range graph.NICs {
									if nic.DisplayName == label || nic.Name == label {
										a.topo.Draft.SetProgramTarget(prog.ID, nic.ID, nic.Name)
										break
									}
								}
							default:
								label := strings.TrimPrefix(strings.TrimPrefix(sel, "代理 TUN:"), "VPN:")
								for _, vpn := range graph.VPNs {
									if fallbackText(vpn.DisplayName, vpn.Name) == label || vpn.Name == label {
										a.topo.Draft.SetProgramTarget(prog.ID, vpn.ID, vpn.Name)
										break
									}
								}
							}
						}
					} else {
						ui.Row(c).Shrink(0).Padding(2, 7).Radius(6).Background(blue.Alpha(0.14)).Children(func() {
							ui.Text(c, "直连").FontSize(fontCaption).TextColor(blue).SingleLine()
						})
					}
					iconButton(c, iconClose, "删除规则").Disabled(a.busy).OnClick(func() {
						a.removeProgramRuleByID(prog.ID)
					})
				})
			}
			if shown == 0 {
				ui.Text(c, "没有匹配的程序规则").FontSize(fontCaption).TextColor(muted)
			}
		})
	})
}

func (a *App) drawerRulesNode(c *ui.Context, graph FlowGraph) {
	drawerSectionLabel(c, "快速添加域名 / IP / 网段")
	ui.Column(c).FillWidth().Shrink(0).Padding(10).Gap(8).Radius(10).Background(raised).Border(1, line).Children(func() {
		ruleInput := ui.TextInput(c, &a.topo.QuickRuleInput).Label("目标地址").Placeholder("如 github.com 或 10.80.0.0/16").FillWidth()
		targets := []string{"直连"}
		if graph.ProxyFeatureEnabled {
			targets = []string{"代理", "直连"}
		}
		for _, nic := range graph.NICs {
			targets = append(targets, "网卡:"+nic.DisplayName)
		}
		for _, vpn := range graph.VPNs {
			prefix := "VPN:"
			if vpn.IsProxyTUN {
				prefix = "代理 TUN:"
			}
			targets = append(targets, prefix+fallbackText(vpn.DisplayName, vpn.Name))
		}
		modeValid := false
		for _, item := range targets {
			if item == a.topo.QuickRuleMode {
				modeValid = true
				break
			}
		}
		if !modeValid {
			a.topo.QuickRuleMode = targets[0]
		}
		if ruleInput.Changed() {
			a.ruleFormError = ""
		}
		if ruleInput.Submitted() && !a.busy && strings.TrimSpace(a.topo.QuickRuleInput) != "" {
			a.addQuickTopologyRule(graph)
		}
		ui.Row(c).FillWidth().Gap(6).AlignItems(ui.Center).Children(func() {
			ui.Select(c, &a.topo.QuickRuleMode, targets).Label("出口").Grow(1).MinWidth(100)
			addDisabled := a.busy || strings.TrimSpace(a.topo.QuickRuleInput) == ""
			primaryButtonState(c, "添加", addDisabled).Width(76).Height(32).Shrink(0).OnClick(func() {
				a.addQuickTopologyRule(graph)
			})
		})
		if a.ruleFormError != "" {
			ui.Text(c, a.ruleFormError).FontSize(fontCaption).TextColor(danger).FillWidth()
		}
	})

	drawerSectionLabel(c, "域名与网段规则")
	if a.topo.DrawerGroupTarget != "" {
		a.drawerGroupFilterPill(c)
	}
	customRouteCount := 0
	for _, rr := range a.routeRules {
		if !rr.BuiltIn {
			customRouteCount++
		}
	}
	if len(a.domainRules) == 0 && customRouteCount == 0 {
		emptyState(c, "暂无域名或网段规则", "在上方输入域名、IP 或网段并选择出口")
		return
	}
	ui.TextInput(c, &a.topo.DrawerFilter).Label("筛选规则").Placeholder("搜索域名或网段…").FillWidth().Shrink(0)
	filter := strings.ToLower(strings.TrimSpace(a.topo.DrawerFilter))

	// Build a quick lookup of rule chip -> resolved target node so sub-group filtering matches the canvas 1:1.
	chipTargetByID := make(map[string]string, len(graph.DomainAndRuleChips))
	chipDuplicateByID := make(map[string]bool, len(graph.DomainAndRuleChips))
	for _, ch := range graph.DomainAndRuleChips {
		chipTargetByID[ch.ID] = ch.TargetNode
		if ch.Duplicate {
			chipDuplicateByID[ch.ID] = true
		}
	}

	ui.Scroll(c).FillWidth().Grow(1).MinHeight(0).Label("域名与网段列表").Children(func() {
		ui.Column(c).FillWidth().Gap(6).Padding(0, 2, 4, 0).Children(func() {
			shown := 0
			for _, dom := range a.domainRules {
				dom := dom
				if filter != "" && !strings.Contains(strings.ToLower(dom.Target), filter) {
					continue
				}
				if a.topo.DrawerGroupTarget != "" && chipTargetByID[dom.ID] != a.topo.DrawerGroupTarget {
					continue
				}
				shown++
				effectiveMode := dom.Mode
				if ov, ok := a.topo.Draft.DomainModes[dom.ID]; ok {
					effectiveMode = ov
				}
				targetDraft, hasTargetDraft := a.topo.Draft.DomainTargets[dom.ID]
				isProxy := !hasTargetDraft && effectiveMode == "proxy"
				ui.Row(c).FillWidth().Padding(7, 10).Gap(6).Radius(9).Background(raised).Border(1, line).AlignItems(ui.Center).Children(func() {
					dotColor := blue
					if hasTargetDraft {
						dotColor = topoFlowColor("direct")
						for _, vpn := range graph.VPNs {
							if (targetDraft.ID != "" && vpn.ID == targetDraft.ID) || (targetDraft.Name != "" && strings.EqualFold(vpn.Name, targetDraft.Name)) {
								if vpn.IsProxyTUN {
									dotColor = teal
								} else {
									dotColor = topoFlowColor("vpn")
								}
								break
							}
						}
					} else if isProxy {
						dotColor = teal
					}
					ui.Box(c).Size(6, 6).Radius(3).Background(dotColor).Shrink(0)
					ui.Text(c, dom.Target).FontSize(fontSmall).Grow(1).MinWidth(0).SingleLine().Tooltip(dom.Target)
					if chipDuplicateByID[dom.ID] {
						ui.Row(c).Shrink(0).Padding(1, 5).Radius(5).Background(warning.Alpha(0.16)).Border(1, warning.Alpha(0.45)).Tooltip("该域名已在访问规则中绑定，此条规则重复").Children(func() {
							ui.Text(c, "重复").FontSize(fontCaption).TextColor(warning).SingleLine()
						})
					}
					if hasTargetDraft {
						targetLbl := a.topologyAdapterLabelByID(targetDraft.ID, fallbackText(targetDraft.Name, "定向出口"))
						btn := ui.Button(c, targetLbl).Height(24).MaxWidth(124).Radius(6).Shrink(0).Disabled(a.busy).
							Background(dotColor.Alpha(0.16)).Border(1, dotColor.Alpha(0.4)).TextColor(dotColor).
							Tooltip("已草稿定向至 " + targetLbl + "，点击改回直连")
						btn.OnClick(func() {
							a.topo.Draft.SetDomainMode(dom.ID, "direct")
						})
					} else if graph.ProxyFeatureEnabled {
						label, next := "直连", "proxy"
						if isProxy {
							label, next = "代理", "direct"
						}
						btn := ui.Button(c, label).Height(24).Radius(6).Shrink(0).Disabled(a.busy)
						if isProxy {
							btn.Background(teal.Alpha(0.16)).Border(1, teal.Alpha(0.4)).TextColor(teal)
						} else {
							btn.Background(blue.Alpha(0.16)).Border(1, blue.Alpha(0.4)).TextColor(blue)
						}
						btn.OnClick(func() {
							a.topo.Draft.SetDomainMode(dom.ID, next)
						})
					} else {
						ui.Row(c).Shrink(0).Padding(2, 7).Radius(6).Background(blue.Alpha(0.14)).Children(func() {
							ui.Text(c, "直连").FontSize(fontCaption).TextColor(blue).SingleLine()
						})
					}
					iconButton(c, iconClose, "删除规则").Disabled(a.busy).OnClick(func() {
						a.removeDomainRuleByID(dom.ID)
					})
				})
			}

			for _, rr := range a.routeRules {
				rr := rr
				if rr.BuiltIn {
					continue
				}
				if filter != "" && !strings.Contains(strings.ToLower(rr.Match+rr.TargetName), filter) {
					continue
				}
				if a.topo.DrawerGroupTarget != "" && chipTargetByID[rr.ID] != a.topo.DrawerGroupTarget {
					continue
				}
				shown++
				targetID := rr.TargetID
				targetName := rr.TargetName
				if ov, ok := a.topo.Draft.RouteRuleTargets[rr.ID]; ok {
					targetID = ov.ID
					targetName = ov.Name
				}
				dotCol := topoFlowColor("direct")
				if strings.HasPrefix(chipTargetByID[rr.ID], topoNodeVPNPref) {
					dotCol = topoFlowColor("vpn")
				}
				ui.Row(c).FillWidth().Padding(7, 10).Gap(6).Radius(9).Background(raised).Border(1, line).AlignItems(ui.Center).Children(func() {
					ui.Box(c).Size(6, 6).Radius(3).Background(dotCol).Shrink(0)
					ui.Text(c, rr.Match).FontSize(fontSmall).Grow(1).MinWidth(0).SingleLine().Tooltip(rr.Match)
					ui.Text(c, a.topologyAdapterLabelByID(targetID, fallbackText(targetName, "主线路"))).FontSize(fontCaption).TextColor(muted).SingleLine().Shrink(0)
					iconButton(c, iconClose, "删除规则").Disabled(a.busy).OnClick(func() {
						a.removeRouteRuleByID(rr.ID)
					})
				})
			}
			if shown == 0 {
				ui.Text(c, "没有匹配的域名或网段规则").FontSize(fontCaption).TextColor(muted)
			}
		})
	})
}

func (a *App) drawerProxyNode(c *ui.Context, graph FlowGraph) {
	gwOn := !a.proxyCoreDisabled && a.gatewayEnabled
	if ui.Checkbox(c, &gwOn, "启用透明网关分流").Tooltip("以更高优先级接管分流，不修改代理软件配置").Disabled(a.busy).Changed() {
		a.setGatewayEnabled(gwOn)
	}
	if gwOn || graph.GatewayRunning {
		ui.Row(c).FillWidth().Gap(8).AlignItems(ui.End).Children(func() {
			inp := ui.TextInput(c, &a.topo.DrawerUpstreamInput).
				Label("上游代理地址").
				Placeholder("留空自动走代理 TUN 网卡，如 127.0.0.1:7890 或 http://127.0.0.1:10809").
				Grow(1).MinWidth(0)
			if inp.Submitted() && !a.busy {
				a.saveGatewayUpstreamProxy(a.topo.DrawerUpstreamInput)
			}
			ui.Button(c, "保存").Height(32).Padding(0, 12).Radius(8).Shrink(0).Disabled(a.busy).OnClick(func() {
				a.saveGatewayUpstreamProxy(a.topo.DrawerUpstreamInput)
			})
		})
	}
	if graph.GatewayRunning {
		st := graph.GatewayStats
		drawerSectionLabel(c, "透明网关状态")
		ui.Column(c).FillWidth().Padding(10, 12).Gap(6).Radius(10).Background(raised).Border(1, line).Children(func() {
			ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "接管状态").FontSize(fontCaption).TextColor(muted).Width(84).Shrink(0)
				ui.Row(c).Shrink(0).Padding(2, 7).Radius(5).Background(teal.Alpha(0.15)).Children(func() {
					ui.Text(c, "运行中").FontSize(fontCaption).Bold().TextColor(teal).SingleLine()
				})
			})
			drawerKV(c, "虚拟网卡", fmt.Sprintf("%s (%s)", fallbackText(st.AdapterName, "NetRouter"), st.TunnelIP))
			nrptText := "未启用"
			if st.NRPTActive {
				nrptText = "已生效 (127.0.0.53)"
			}
			drawerKV(c, "系统 DNS", nrptText)
			upstreamDisplay := strings.TrimSpace(st.UpstreamProxy)
			if strings.HasPrefix(upstreamDisplay, "TUN:") {
				upstreamDisplay = strings.TrimPrefix(upstreamDisplay, "TUN:") + " TUN"
			}
			drawerKV(c, "上游代理", fallbackText(upstreamDisplay, "未检测到（当前直连/VPN）"))
			drawerKV(c, "实时统计", fmt.Sprintf("直连 %d · VPN %d · 代理 %d · DNS %d", st.TotalDirect, st.TotalVPN, st.TotalProxy, st.TotalDNS))
		})
	} else if graph.GatewayEnabled && strings.TrimSpace(graph.GatewayStats.LastError) != "" {
		drawerSectionLabel(c, "透明网关异常")
		ui.Column(c).FillWidth().Padding(10, 12).Gap(8).Radius(10).Background(danger.Alpha(0.10)).Border(1, danger.Alpha(0.35)).Children(func() {
			ui.Text(c, graph.GatewayStats.LastError).FontSize(fontCaption).TextColor(danger).FillWidth()
			ui.Button(c, "重试启动").Height(28).Padding(0, 12).Radius(7).Disabled(a.busy).OnClick(func() {
				a.setGatewayEnabled(true)
			})
		})
	}

	ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
		if !graph.GatewayRunning {
			ui.Text(c, "透明网关未运行").FontSize(fontCaption).TextColor(muted).Grow(1).MinWidth(0).SingleLine()
		} else {
			ui.Box(c).Grow(1)
		}
		ui.Button(c, "透明网关设置").Height(26).Padding(0, 10).Radius(7).Shrink(0).OnClick(func() {
			a.topo.DrawerOpen = false
			a.settingsTab = settingsTabProxy
			a.switchPage(pageSettings)
		})
	})

	drawerSectionLabel(c, "代理出站网卡")
	ui.Column(c).FillWidth().Gap(6).Children(func() {
		pinnedUplink := a.manualSingleNIC || (a.scheme != nil && !a.scheme.AutoAdaptNICs && len(a.scheme.DefaultEgress) > 0 && graph.ProxyUplinkNICID != "")
		autoActive := a.topo.Draft.ProxyUplinkNICID == "auto" || (a.topo.Draft.ProxyUplinkNICID == "" && !pinnedUplink)
		btnAuto := ui.Button(c, "自动选择（优先备选网卡）").Tooltip("双网卡时自动走备选网卡，单卡或异常自动切回主线路").FillWidth().Height(32).Radius(8).Disabled(a.busy)
		if autoActive {
			btnAuto.Background(teal.Alpha(0.16)).Border(1, teal.Alpha(0.45)).TextColor(teal)
		}
		btnAuto.OnClick(func() {
			a.topo.Draft.SetProxyUplinkNIC("auto")
		})
		for _, nic := range graph.NICs {
			nic := nic
			active := a.topo.Draft.ProxyUplinkNICID == nic.ID || (a.topo.Draft.ProxyUplinkNICID == "" && pinnedUplink && nic.ID == graph.ProxyUplinkNICID)
			btn := ui.Button(c, fmt.Sprintf("固定走 %s（%s）", nic.DisplayName, nic.HealthLabel)).FillWidth().Height(32).Radius(8).Disabled(a.busy || !nic.Up)
			if active {
				btn.Background(teal.Alpha(0.16)).Border(1, teal.Alpha(0.45)).TextColor(teal)
			}
			btn.OnClick(func() {
				a.topo.Draft.SetProxyUplinkNIC(nic.ID)
			})
		}
	})
}

func (a *App) drawerDirectNode(c *ui.Context, graph FlowGraph) {
	drawerSectionLabel(c, "直连出口状态")
	ui.Column(c).FillWidth().Padding(10, 12).Gap(6).Radius(10).Background(raised).Border(1, line).Children(func() {
		drawerKV(c, "当前主出口", fallbackText(graph.DirectNICName, "—"))
		drawerKV(c, "物理网卡", fmt.Sprintf("%d 块", len(graph.NICs)))
		drawerKV(c, "故障切换", map[bool]string{true: "自动顺延", false: "已关闭"}[a.autoFallback])
		if graph.ProxyFeatureEnabled {
			drawerKV(c, "IPv6 保护", fallbackText(a.ipv6GuardStatus, "已启用"))
			dnsState := "未启用"
			if graph.GatewayRunning && graph.GatewayStats.NRPTActive {
				dnsState = "NRPT 已生效 (127.0.0.53)"
			}
			drawerKV(c, "透明网关 DNS", dnsState)
		}
	})
	ui.Row(c).FillWidth().Gap(8).Children(func() {
		ui.Button(c, "立即同步路由").Grow(1).Height(32).Radius(8).Disabled(a.busy).OnClick(func() {
			if a.proxyCoreDisabled {
				a.applySettingsNICOrder()
			} else {
				targetMode := "split"
				if a.scheme != nil && a.scheme.Mode != "" {
					targetMode = a.scheme.Mode
				}
				a.applyMode(targetMode)
			}
		})
		ui.Button(c, "网络设置").Grow(1).Height(32).Radius(8).OnClick(func() {
			a.settingsTab = settingsTabNetwork
			a.switchPage(pageSettings)
		})
	})
}

func (a *App) drawerVPNNode(c *ui.Context, graph FlowGraph, vpnID string) {
	var found *FlowVPNNode
	for i := range graph.VPNs {
		if graph.VPNs[i].ID == vpnID {
			found = &graph.VPNs[i]
			break
		}
	}
	if found == nil {
		ui.Text(c, "该 VPN 隧道当前已断开").FontSize(fontSmall).TextColor(muted)
		return
	}
	drawerSectionLabel(c, "VPN 隧道状态")
	ui.Column(c).FillWidth().Padding(10, 12).Gap(6).Radius(10).Background(raised).Border(1, line).Children(func() {
		if custom := a.adapterCustomName(found.ID); custom != "" {
			drawerKV(c, "自定义名称", custom)
		}
		drawerKV(c, "系统名称", found.Name)
		drawerKV(c, "隧道 IP", fallbackText(found.IPv4, "—"))
		drawerKV(c, "自动接管路由", fmt.Sprintf("%d 条", found.RouteCount))
		if graph.ProxyFeatureEnabled {
			drawerKV(c, "代理 TUN 排除", "已自动排除")
		}
	})
	if a.topo.DrawerRenameID != found.ID {
		a.topo.DrawerRenameID = found.ID
		a.topo.DrawerRenameText = a.adapterCustomName(found.ID)
	}
	drawerSectionLabel(c, "自定义名称")
	ui.Column(c).FillWidth().Padding(10).Gap(8).Radius(10).Background(raised).Border(1, line).Children(func() {
		input := ui.TextInput(c, &a.topo.DrawerRenameText).
			Label("网卡名称").
			Placeholder("留空使用系统名（" + found.Name + "）").
			FillWidth()
		if input.Submitted() && !a.busy {
			a.setAdapterCustomName(found.ID, a.topo.DrawerRenameText)
			a.topo.DrawerRenameText = a.adapterCustomName(found.ID)
		}
		ui.Row(c).FillWidth().Gap(6).Children(func() {
			primaryButton(c, "保存名称").Grow(1).Height(30).Disabled(a.busy).OnClick(func() {
				a.setAdapterCustomName(found.ID, a.topo.DrawerRenameText)
				a.topo.DrawerRenameText = a.adapterCustomName(found.ID)
			})
			if a.adapterCustomName(found.ID) != "" {
				ui.Button(c, "还原").Height(30).Radius(8).Shrink(0).Disabled(a.busy).OnClick(func() {
					a.setAdapterCustomName(found.ID, "")
					a.topo.DrawerRenameText = ""
				})
			}
		})
	})
	if len(found.SampleCIDRs) > 0 {
		drawerSectionLabel(c, "已识别的专网网段")
		ui.Row(c).FillWidth().Wrap().Gap(6).Children(func() {
			for _, cidr := range found.SampleCIDRs {
				ui.Row(c).Padding(3, 8).Radius(6).Background(raised).Border(1, line).Children(func() {
					ui.Text(c, cidr).FontSize(fontCaption).TextColor(ink).SingleLine().Selectable()
				})
			}
			if found.RouteCount > len(found.SampleCIDRs) {
				ui.Row(c).Padding(3, 8).Radius(6).Background(raised).Children(func() {
					ui.Text(c, fmt.Sprintf("+%d 条", found.RouteCount-len(found.SampleCIDRs))).FontSize(fontCaption).TextColor(muted)
				})
			}
		})
	}
	var assigned []FlowChip
	for _, grp := range graph.ProgramGroups {
		if grp.TargetNode == found.NodeID {
			assigned = append(assigned, grp.Chips...)
			break
		}
	}
	for _, grp := range graph.RuleGroups {
		if grp.TargetNode == found.NodeID {
			assigned = append(assigned, grp.Chips...)
			break
		}
	}
	if len(assigned) > 0 {
		drawerSectionLabel(c, fmt.Sprintf("指定走此出口的规则 (%d)", len(assigned)))
		accent := topoFlowColor("vpn")
		if found.IsProxyTUN {
			accent = teal
		}
		ui.Column(c).FillWidth().Gap(5).Children(func() {
			for _, ch := range assigned {
				ui.Row(c).FillWidth().Padding(6, 10).Gap(6).Radius(8).Background(raised).Border(1, accent.Alpha(0.32)).AlignItems(ui.Center).Children(func() {
					ui.Box(c).Size(6, 6).Radius(3).Background(accent).Shrink(0)
					ui.Text(c, ch.Label).FontSize(fontSmall).Grow(1).MinWidth(0).SingleLine().Selectable().Tooltip(ch.Label)
				})
			}
		})
	}
}

func (a *App) drawerGroupFilterPill(c *ui.Context) {
	ui.Row(c).FillWidth().Shrink(0).Padding(6, 10).Gap(8).Radius(8).
		Background(teal.Alpha(0.10)).Border(1, teal.Alpha(0.32)).AlignItems(ui.Center).Children(func() {
		ui.Text(c, "仅看去向："+fallbackText(a.topo.DrawerGroupLabel, a.topo.DrawerGroupTarget)).FontSize(fontCaption).TextColor(teal).Grow(1).MinWidth(0).SingleLine()
		ui.Button(c, "显示全部").Height(22).Radius(6).Shrink(0).OnClick(func() {
			a.topo.SelectedGroupKey = ""
			a.topo.DrawerGroupTarget = ""
			a.topo.DrawerGroupLabel = ""
		})
	})
}

func (a *App) drawerNICNode(c *ui.Context, graph FlowGraph, nicID string) {
	var found *FlowNICNode
	for i := range graph.NICs {
		if graph.NICs[i].ID == nicID {
			found = &graph.NICs[i]
			break
		}
	}
	if found == nil {
		ui.Text(c, "未找到该网卡").FontSize(fontSmall).TextColor(muted)
		return
	}
	drawerSectionLabel(c, "网卡状态")
	ui.Column(c).FillWidth().Padding(10, 12).Gap(6).Radius(10).Background(raised).Border(1, line).Children(func() {
		rankText := fmt.Sprintf("#%d 备用线路", found.Priority)
		if found.Priority == 1 {
			rankText = "#1 主线路"
		}
		drawerKV(c, "出口顺位", rankText)
		if custom := a.adapterCustomName(found.ID); custom != "" {
			drawerKV(c, "自定义名称", custom)
		}
		drawerKV(c, "系统名称", found.Name)
		drawerKV(c, "类型", found.KindLabel)
		drawerKV(c, "实时状态", found.HealthLabel)
		drawerKV(c, "IPv4 地址", fallbackText(found.IPv4, "—"))
		drawerKV(c, "默认网关", fallbackText(found.Gateway, "—"))
		drawerKV(c, "接口跃点", fmt.Sprintf("%d", found.Metric))
	})

	if a.topo.DrawerRenameID != found.ID {
		a.topo.DrawerRenameID = found.ID
		a.topo.DrawerRenameText = a.adapterCustomName(found.ID)
	}
	drawerSectionLabel(c, "自定义名称")
	ui.Column(c).FillWidth().Padding(10).Gap(8).Radius(10).Background(raised).Border(1, line).Children(func() {
		input := ui.TextInput(c, &a.topo.DrawerRenameText).
			Label("网卡名称").
			Placeholder("留空使用系统名（" + found.Name + "）").
			FillWidth()
		if input.Submitted() && !a.busy {
			a.setAdapterCustomName(found.ID, a.topo.DrawerRenameText)
			a.topo.DrawerRenameText = a.adapterCustomName(found.ID)
		}
		ui.Row(c).FillWidth().Gap(6).Children(func() {
			primaryButton(c, "保存名称").Grow(1).Height(30).Disabled(a.busy).OnClick(func() {
				a.setAdapterCustomName(found.ID, a.topo.DrawerRenameText)
				a.topo.DrawerRenameText = a.adapterCustomName(found.ID)
			})
			if a.adapterCustomName(found.ID) != "" {
				ui.Button(c, "还原").Height(30).Radius(8).Shrink(0).Disabled(a.busy).OnClick(func() {
					a.setAdapterCustomName(found.ID, "")
					a.topo.DrawerRenameText = ""
				})
			}
		})
	})

	if found.Up || !found.IsPrimary {
		drawerSectionLabel(c, "快捷操作")
		ui.Column(c).FillWidth().Gap(6).Children(func() {
			if !found.IsPrimary {
				primaryButton(c, "设为默认主出口").FillWidth().Height(32).Disabled(a.busy).OnClick(func() {
					a.topo.Draft.SetPrimaryNIC(found.ID)
					a.status = fmt.Sprintf("草稿：将 %s 设为默认主出口，点击「应用变更」生效", found.DisplayName)
				})
			}
			if graph.ProxyFeatureEnabled && graph.ProxyEnabled && !found.CarriesProxy && found.Up {
				ui.Button(c, "设为代理出站网卡").FillWidth().Height(32).Radius(8).Disabled(a.busy).OnClick(func() {
					a.topo.Draft.SetProxyUplinkNIC(found.ID)
					a.status = fmt.Sprintf("草稿：代理出站改为 %s，点击「应用变更」生效", found.DisplayName)
				})
			}
		})
	}
}

func drawerKV(c *ui.Context, key, val string) {
	ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
		ui.Text(c, key).FontSize(fontCaption).TextColor(muted).Width(84).Shrink(0)
		ui.Text(c, val).FontSize(fontSmall).TextColor(ink).Grow(1).MinWidth(0).SingleLine().Tooltip(val).Selectable()
	})
}

// addTopologyProgramRule validates, persists, and applies a new program rule
// directly from the Topology drawer without stranding changes in legacy
// rule-draft.json (which is unmounted in pure-routing mode).
func (a *App) addTopologyProgramRule(graph FlowGraph) {
	if a.busy {
		return
	}
	mode := "direct"
	targetID, targetName := "", ""
	chosen := strings.TrimSpace(a.topo.QuickProgTarget)
	switch {
	case chosen == "代理" && graph.ProxyFeatureEnabled:
		mode = "proxy"
	case strings.HasPrefix(chosen, "代理 TUN:") || strings.HasPrefix(chosen, "VPN:"):
		label := strings.TrimPrefix(strings.TrimPrefix(chosen, "代理 TUN:"), "VPN:")
		for _, vpn := range graph.VPNs {
			if fallbackText(vpn.DisplayName, vpn.Name) == label || vpn.Name == label {
				targetID, targetName = vpn.ID, vpn.Name
				break
			}
		}
	case strings.HasPrefix(chosen, "网卡:"):
		label := strings.TrimPrefix(chosen, "网卡:")
		for _, nic := range graph.NICs {
			if nic.DisplayName == label || nic.Name == label {
				targetID, targetName = nic.ID, nic.Name
				break
			}
		}
	default:
		if graph.ProxyFeatureEnabled && a.programMode == "proxy" && chosen == "" {
			mode = "proxy"
		}
	}
	group := a.programProxyGroup
	if mode == "proxy" && strings.TrimSpace(group) == "" {
		group = fallbackText(a.defaultProxyGroup, "PROXY")
	}
	rule := ProgramRule{
		Process: a.programProcess, Path: a.programPath, SHA256: a.programSHA256, Publisher: a.programPublisher,
		Mode: mode, ProxyGroup: group, TargetID: targetID, TargetName: targetName, Enabled: true,
	}
	normalized, err := normalizeProgramRules([]ProgramRule{rule})
	if err != nil {
		a.ruleFormError = "添加程序分流失败：" + err.Error()
		a.status = a.ruleFormError
		return
	}
	rule = normalized[0]
	policy, loadErr := a.routingPolicyStore.Load()
	if loadErr != nil {
		a.ruleFormError = "读取分流策略失败：" + loadErr.Error()
		a.status = a.ruleFormError
		return
	}
	nextPrograms := append([]ProgramRule(nil), policy.Programs...)
	updated := false
	for i := range nextPrograms {
		if strings.EqualFold(nextPrograms[i].Process, rule.Process) {
			rule.ID = nextPrograms[i].ID
			nextPrograms[i] = rule
			updated = true
			break
		}
	}
	if !updated {
		nextPrograms = append(nextPrograms, rule)
	}
	policy.Programs = nextPrograms
	if err := a.routingPolicyStore.Save(policy); err != nil {
		a.ruleFormError = "保存程序规则失败：" + err.Error()
		a.status = a.ruleFormError
		return
	}
	a.programs = nextPrograms
	a.topo.rulesRev++
	a.programProcess = ""
	a.programPath = ""
	a.programSHA256 = ""
	a.programPublisher = ""
	a.ruleFormError = ""
	a.status = "已添加程序规则：" + rule.Process
	if a.scheme != nil && a.scheme.Enabled {
		a.applyMode(a.scheme.Mode)
	}
}

// addQuickTopologyRule parses a single user input (domain, IP, or CIDR),
// validates and persists it directly to the active store (never stranding
// drafts in rule-draft.json), preserves user input on validation error, and
// applies it when a scheme is active.
func (a *App) addQuickTopologyRule(graph FlowGraph) {
	if a.busy {
		return
	}
	raw := strings.TrimSpace(a.topo.QuickRuleInput)
	if raw == "" {
		return
	}
	target := a.topo.QuickRuleMode
	isIPOrCIDR := false
	if _, err := netip.ParsePrefix(raw); err == nil {
		isIPOrCIDR = true
	} else if _, err := netip.ParseAddr(raw); err == nil {
		isIPOrCIDR = true
	}

	if graph.ProxyFeatureEnabled && (target == "代理" || (target == "直连" && !isIPOrCIDR)) {
		mode := "direct"
		group := ""
		if target == "代理" {
			mode = "proxy"
			group = fallbackText(a.defaultProxyGroup, "PROXY")
		}
		rule := DomainRule{Target: raw, Mode: mode, ProxyGroup: group, Enabled: true}
		normalized, err := normalizeDomainRules([]DomainRule{rule})
		if err != nil {
			a.ruleFormError = "添加域名分流规则失败：" + err.Error()
			a.status = a.ruleFormError
			return
		}
		rule = normalized[0]
		policy, loadErr := a.routingPolicyStore.Load()
		if loadErr != nil {
			a.ruleFormError = "读取分流策略失败：" + loadErr.Error()
			a.status = a.ruleFormError
			return
		}
		nextDomains := append([]DomainRule(nil), policy.DomainRules...)
		updated := false
		for i := range nextDomains {
			if strings.EqualFold(nextDomains[i].Target, rule.Target) {
				rule.ID = nextDomains[i].ID
				nextDomains[i] = rule
				updated = true
				break
			}
		}
		if !updated {
			nextDomains = append(nextDomains, rule)
		}
		policy.DomainRules = nextDomains
		if err := a.routingPolicyStore.Save(policy); err != nil {
			a.ruleFormError = "保存域名规则失败：" + err.Error()
			a.status = a.ruleFormError
			return
		}
		a.domainRules = nextDomains
		a.topo.rulesRev++
		a.topo.QuickRuleInput = ""
		a.ruleFormError = ""
		a.status = "已添加域名规则：" + rule.Target
		if a.scheme != nil && a.scheme.Enabled {
			a.applyMode(a.scheme.Mode)
		}
		return
	}

	// Route directly to a specific NIC or VPN via RouteRule (matched by ID).
	targetID, targetName := "", ""
	if strings.HasPrefix(target, "网卡:") {
		display := strings.TrimPrefix(target, "网卡:")
		for _, nic := range graph.NICs {
			if nic.DisplayName == display || nic.Name == display {
				targetID, targetName = nic.ID, nic.Name
				break
			}
		}
	} else if strings.HasPrefix(target, "VPN:") || strings.HasPrefix(target, "代理 TUN:") {
		display := strings.TrimPrefix(strings.TrimPrefix(target, "代理 TUN:"), "VPN:")
		for _, vpn := range graph.VPNs {
			if fallbackText(vpn.DisplayName, vpn.Name) == display || vpn.Name == display {
				targetID, targetName = vpn.ID, vpn.Name
				break
			}
		}
	} else if graph.DirectNICID != "" {
		if ad, err := a.snapshot.Adapter(graph.DirectNICID); err == nil {
			targetID, targetName = ad.ID, ad.Name
		}
	}
	if targetID == "" {
		if ad, err := a.named(a.wired); err == nil {
			targetID, targetName = ad.ID, ad.Name
		}
	}
	if targetID == "" {
		a.ruleFormError = "未找到可用的目标网卡或 VPN"
		a.status = a.ruleFormError
		return
	}

	var existingRouteID, existingRouteCreatedAt string
	for _, rr := range a.routeRules {
		if !rr.BuiltIn && domainOrIPMatchesTarget(rr.Match, raw, isIPOrCIDR) {
			existingRouteID = rr.ID
			existingRouteCreatedAt = rr.CreatedAt
			break
		}
	}
	updatedRules, err := a.ruleStore.Upsert(RouteRule{
		ID: existingRouteID, Match: raw, TargetID: targetID, TargetName: targetName,
		DNS: a.ruleDNS, Enabled: true, CreatedAt: existingRouteCreatedAt,
	})
	if err != nil {
		a.ruleFormError = "添加访问规则失败：" + err.Error()
		a.status = a.ruleFormError
		return
	}
	a.routeRules = updatedRules
	a.topo.rulesRev++
	a.topo.QuickRuleInput = ""
	a.ruleFormError = ""
	a.status = "已添加访问规则：" + raw
	if a.scheme != nil && a.scheme.Enabled {
		a.applyMode(a.scheme.Mode)
	}
}

func (a *App) removeProgramRuleByID(id string) {
	if a.busy || id == "" {
		return
	}
	next := make([]ProgramRule, 0, len(a.programs))
	for _, p := range a.programs {
		if p.ID != id {
			next = append(next, p)
		}
	}
	policy, loadErr := a.routingPolicyStore.Load()
	if loadErr != nil {
		a.status = "读取分流策略失败：" + loadErr.Error()
		return
	}
	policy.Programs = next
	if err := a.routingPolicyStore.Save(policy); err != nil {
		a.status = "删除程序规则失败：" + err.Error()
		return
	}
	a.programs = next
	delete(a.topo.Draft.ProgramModes, id)
	delete(a.topo.Draft.ProgramTargets, id)
	a.topo.Draft.Revision++
	a.topo.rulesRev++
	a.status = "已删除程序规则"
	if a.scheme != nil && a.scheme.Enabled {
		a.applyMode(a.scheme.Mode)
	}
}

func (a *App) removeDomainRuleByID(id string) {
	if a.busy || id == "" {
		return
	}
	next := make([]DomainRule, 0, len(a.domainRules))
	for _, d := range a.domainRules {
		if d.ID != id {
			next = append(next, d)
		}
	}
	policy, loadErr := a.routingPolicyStore.Load()
	if loadErr != nil {
		a.status = "读取分流策略失败：" + loadErr.Error()
		return
	}
	policy.DomainRules = next
	if err := a.routingPolicyStore.Save(policy); err != nil {
		a.status = "删除域名规则失败：" + err.Error()
		return
	}
	a.domainRules = next
	delete(a.topo.Draft.DomainModes, id)
	delete(a.topo.Draft.DomainTargets, id)
	a.topo.Draft.Revision++
	a.topo.rulesRev++
	a.status = "已删除域名规则"
	if a.scheme != nil && a.scheme.Enabled {
		a.applyMode(a.scheme.Mode)
	}
}

func (a *App) removeRouteRuleByID(id string) {
	if a.busy || id == "" {
		return
	}
	next := make([]RouteRule, 0, len(a.routeRules))
	for _, r := range a.routeRules {
		if r.ID != id {
			next = append(next, r)
		}
	}
	if err := a.ruleStore.Save(next); err != nil {
		a.status = "删除访问规则失败：" + err.Error()
		return
	}
	a.routeRules = next
	delete(a.topo.Draft.RouteRuleTargets, id)
	a.topo.Draft.Revision++
	a.topo.rulesRev++
	a.status = "已删除访问规则"
	if a.scheme != nil && a.scheme.Enabled {
		a.applyMode(a.scheme.Mode)
	}
}
