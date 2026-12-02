package app

import (
	"fmt"
	"strings"

	"github.com/egoist/mygo/ui"
)

func (a *App) adapterRulesPage(c *ui.Context) {
	b := &a.adapterBoard
	ui.Column(c).Fill().Gap(8).Children(func() {
		ui.Row(c).FillWidth().Wrap().Gap(8).Children(func() {
			ui.Button(c, "网卡看板").Disabled(!b.List).OnClick(func() { b.List = false })
			ui.Button(c, "规则列表").Disabled(b.List).OnClick(func() { b.List = true })
			ui.Text(c, "分配先存草稿，预览后统一应用").FontSize(11).TextColor(muted)
		})
		if b.List {
			a.rulesPage(c)
			return
		}
		// One scroll container keeps all actions reachable in short windows.
		// Right padding keeps cards clear of the overlay scrollbar.
		ui.Scroll(c).Fill().Padding(0, 16, 0, 0).Children(func() {
			ui.Column(c).FillWidth().Gap(10).Children(func() {
				a.adapterBoardTools(c)
				a.ruleDraftBar(c)
				groups := a.boardGroups()
				a.adapterBoardHeader(c, groups)
				if len(groups) == 0 {
					empty := "暂无匹配的网卡或目标。清除筛选，或刷新网卡后添加目标。"
					if b.HiddenTab {
						empty = "没有隐藏的网卡。点击卡片右上角的眼睛图标可把网卡收进这里。"
					}
					ui.Text(c, empty).TextColor(muted)
				}
				width, _ := c.Size()
				side, padding := pageLayout(c)
				available := width - side - padding*2 - 24
				columns := planAdapterBoardColumnsWithState(groups, b.Expanded, b.AddOpen, b.RoutesOpen, boardColumnCount(available))
				const colGap = 12
				colWidth := (available - colGap*float32(max(1, len(columns)-1))) / float32(max(1, len(columns)))
				ui.Row(c).FillWidth().Gap(colGap).AlignItems(ui.Start).Children(func() {
					for _, column := range columns {
						ui.Column(c).Width(max(240, colWidth)).MinWidth(0).Gap(8).Children(func() {
							for _, group := range column {
								a.adapterBoardCard(c, group)
							}
						})
					}
				})
			})
		})
	})
}

// boardGroups is the filtered group list every board control works from, so
// the toolbar's bulk actions and the rendered cards never disagree.
func (a *App) boardGroups() []adapterBoardGroup {
	groups := a.boardScopedGroups()
	kept := groups[:0]
	for _, group := range groups {
		// Each tab lists exactly one side of the hidden flag.
		if hidden := a.adapterBoard.Hidden[group.Key]; hidden == a.adapterBoard.HiddenTab {
			kept = append(kept, group)
		}
	}
	return kept
}

// boardScopedGroups is every group the board is scoped to: filtered, sorted,
// and (unless showing all adapters) relevance-trimmed, split into neither tab.
// Groups the user hid are always kept: an adapter that goes offline or loses
// its last binding must stay reachable in the hidden tab so it can be restored.
func (a *App) boardScopedGroups() []adapterBoardGroup {
	b := &a.adapterBoard
	groups := filterAdapterBoard(buildAdapterBoard(a.snapshot, a.routeRules), b.Filter, b.Source)
	sortAdapterBoardGroups(groups, b.Sort, a.displayAdapterName)
	if b.ShowAll {
		return groups
	}
	kept := groups[:0]
	for _, group := range groups {
		if b.isRelevant(group) || b.Hidden[group.Key] {
			kept = append(kept, group)
		}
	}
	return kept
}

// adapterBoardHeader is the two-tab switch plus the compact icon toolbar
// above the cards.
func (a *App) adapterBoardHeader(c *ui.Context, groups []adapterBoardGroup) {
	b := &a.adapterBoard
	scoped := a.boardScopedGroups()
	hiddenCount := 0
	for _, group := range scoped {
		if b.Hidden[group.Key] {
			hiddenCount++
		}
	}
	visibleCount := len(scoped) - hiddenCount
	ui.Row(c).FillWidth().Wrap().Gap(6).AlignItems(ui.Center).Children(func() {
		boardTab(c, iconEye, fmt.Sprintf("未隐藏 %d", visibleCount), "查看未隐藏的网卡；眼睛图标表示当前可见", !b.HiddenTab, func() { b.HiddenTab = false })
		boardTab(c, iconEyeOff, fmt.Sprintf("隐藏 %d", hiddenCount), "查看已隐藏的网卡；眼睛图标表示当前不可见", b.HiddenTab, func() { b.HiddenTab = true })
		ui.Text(c, "眼睛图标可隐藏或恢复网卡").Grow(1).FontSize(11).TextColor(muted)
	})
	online := 0
	for _, group := range groups {
		if group.Adapter.Up {
			online++
		}
	}
	ui.Row(c).FillWidth().Wrap().Gap(6).AlignItems(ui.Center).Children(func() {
		ui.Text(c, fmt.Sprintf("网卡分组 %d · 在线 %d", len(groups), online)).Grow(1).FontSize(11).TextColor(muted)
		allExpanded := len(groups) > 0
		for _, group := range groups {
			if !b.Expanded[group.Key] {
				allExpanded = false
				break
			}
		}
		expandIcon := iconPlus
		expandTip := "展开全部网卡"
		if allExpanded {
			expandIcon = iconCollapse
			expandTip = "收起全部网卡"
		}
		iconButton(c, expandIcon, expandTip).OnClick(func() {
			if b.Expanded == nil {
				b.Expanded = map[string]bool{}
			}
			for _, group := range groups {
				if allExpanded {
					delete(b.Expanded, group.Key)
				} else {
					b.Expanded[group.Key] = true
				}
			}
		})
		sortTip := "排序：" + boardSortLabels[b.Sort]
		iconButton(c, iconSort, sortTip).OnClick(func() {
			b.Sort = (b.Sort + 1) % len(boardSortLabels)
			a.persistBoardView()
		})
	})
}

// boardTab renders one segmented tab with a real SVG icon. Text is used for
// the count and the accessibility label only; the eye glyph itself is never
// simulated with a character.
func boardTab(c *ui.Context, icon *ui.SVG, label, tooltip string, active bool, onClick func()) {
	ui.Button(c, "").Label(tooltip).Tooltip(tooltip).OnClick(onClick).Children(func() {
		ui.Row(c).Gap(5).AlignItems(ui.Center).Children(func() {
			color := muted
			if active {
				color = teal
			}
			ui.Icon(c, icon).Size(15, 15).TextColor(color)
			text := ui.Text(c, label).FontSize(13).TextColor(color)
			if active {
				text.Bold()
			}
		})
	})
}

// hiddenBoardGroupCount reports how many scoped groups the user hid, even
// while the visible tab is showing.
func (a *App) hiddenBoardGroupCount() int {
	count := 0
	for _, group := range a.boardScopedGroups() {
		if a.adapterBoard.Hidden[group.Key] {
			count++
		}
	}
	return count
}

func (a *App) adapterBoardTools(c *ui.Context) {
	b := &a.adapterBoard
	cardPanel(c, 12, 8).Children(func() {
		ui.Row(c).FillWidth().Wrap().Gap(8).AlignItems(ui.End).Children(func() {
			formInput(c, &b.NewTarget, "新目标", "域名、单个 IPv4 或 CIDR", 240)
			chip := ui.Button(c, "拖动新目标").Disabled(a.busy || strings.TrimSpace(b.NewTarget) == "").Tooltip("拖到网卡卡片；也可点击卡片中的“添加目标到此网卡”")
			if !a.busy && strings.TrimSpace(b.NewTarget) != "" {
				chip.Drag(adapterBoardDrag{Target: b.NewTarget})
				if chip.Dragging() {
					chip.Border(2, teal).Background(raised)
				}
			}
			ui.Button(c, "批量操作").OnClick(func() { b.ShowTools = !b.ShowTools })
			label := "显示全部网卡"
			if b.ShowAll {
				label = "仅显示相关网卡"
			}
			ui.Button(c, label).Tooltip("默认显示在线网卡和已有目标或路由的网卡").OnClick(func() {
				b.ShowAll = !b.ShowAll
				b.RowPages = nil
			})
		})
		ui.Row(c).FillWidth().Wrap().Gap(8).Children(func() {
			if ui.TextInput(c, &b.Filter).Placeholder("筛选网卡、目标或下一跳").Label("筛选看板").Width(240).Changed() {
				b.RowPages = nil
			}
			if b.Source == "" {
				b.Source = "全部来源"
			}
			if ui.Select(c, &b.Source, []string{"全部来源", "用户规则", "系统路由"}).Label("路由来源").Width(140).Changed() {
				b.RowPages = nil
			}
		})
		ui.Text(c, "拖动目标换网卡 · 点 + 新增").FontSize(11).TextColor(muted)
		if b.ShowTools {
			ids := []string{}
			for _, g := range filterAdapterBoard(buildAdapterBoard(a.snapshot, a.routeRules), b.Filter, "用户规则") {
				for _, r := range g.Rules {
					ids = append(ids, r.ID)
				}
			}
			formSelect(c, &a.ruleTarget, "批量目标网卡", a.routeTargetNames(), 240)
			a.ruleBatchBar(c, RuleKindAccess, ids)
			a.adapterBoardOfflineTools(c)
			// The shared editor action opens the existing list form.
			if a.ruleEditingID != "" && a.ruleFormOpen {
				b.List = true
			}
		}
	})
}

func (a *App) adapterBoardCard(c *ui.Context, group adapterBoardGroup) {
	b := &a.adapterBoard
	c.Key("adapter-board-" + group.Key)
	box := ui.Column(c).Label("网卡分组 "+group.Key).FillWidth().MinWidth(0).Padding(12).Gap(8).Radius(12).Background(panel).Border(1, line)
	targetable := b.isTarget(group.Adapter)
	_, adapterPresent := a.adapterBoardCardAdapter(group)
	canAdd := targetable && adapterPresent
	if !a.busy && canAdd {
		if _, over := ui.DragOver[adapterBoardDrag](box); over {
			box.Border(2, teal).Background(raised)
		}
		if payload, ok := ui.Drop[adapterBoardDrag](box); ok {
			var ids []string
			if payload.RuleID != "" {
				ids = []string{payload.RuleID}
			}
			n, err := a.assignAdapterBoard(ids, payload.Target, group.Adapter)
			if err != nil || n > 0 {
				a.ruleActionResult(n, err)
			}
			if err == nil && payload.RuleID == "" && b.NewTarget == payload.Target {
				b.NewTarget = ""
			}
		}
	}
	box.Children(func() {
		ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
			statusLed(c, statusColor(group.Adapter.Up), 6)
			name := a.displayAdapterName(group.Adapter.Name)
			ui.Text(c, name).Grow(1).MinWidth(0).Bold().SingleLine().Tooltip(name + "\n" + group.Adapter.ID)
			state := "在线"
			if !group.Adapter.Up {
				state = "离线"
			}
			ui.Text(c, state).FontSize(11).TextColor(statusColor(group.Adapter.Up))
			if canAdd {
				iconButton(c, iconPlus, "直接添加目标到此网卡").Disabled(a.busy).OnClick(func() { a.openAdapterBoardCardForm(group.Key) })
			}
			expanded := b.Expanded[group.Key]
			toggle := iconDown
			if expanded {
				toggle = iconUp
			}
			iconButton(c, toggle, "展开或收起这张网卡的分组；收起后仍可接收拖入的目标").OnClick(func() {
				if b.Expanded == nil {
					b.Expanded = map[string]bool{}
				}
				b.Expanded[group.Key] = !expanded
			})
			hideIcon, hideTip := iconEye, "隐藏此网卡；可从顶部“隐藏”分组恢复"
			if b.Hidden[group.Key] {
				hideIcon, hideTip = iconEyeOff, "显示此网卡；重新放回未隐藏分组"
			}
			iconButton(c, hideIcon, hideTip).OnClick(func() {
				if b.Hidden == nil {
					b.Hidden = map[string]bool{}
				}
				b.Hidden[group.Key] = !b.Hidden[group.Key]
				a.persistBoardView()
			})
		})
		detail := fmt.Sprintf("用户规则 %d · 系统路由 %d", len(group.Rules), len(group.Routes))
		ip, gateway := boardAdapterNetwork(group.Adapter, a.snapshot.Routes)
		if ip != "" {
			detail += " · " + ip
			if gateway != "" {
				detail += " · 网关 " + gateway
			}
		}
		if len(group.Rules)+len(group.Routes) == 0 && targetable {
			detail += " · 可拖入目标"
		}
		text := ui.Text(c, detail).FontSize(11).TextColor(muted)
		if ip != "" && len(group.Adapter.Addresses) > 1 {
			text.Tooltip(strings.Join(group.Adapter.Addresses, "\n"))
		}
		if !b.Expanded[group.Key] {
			return
		}
		if !group.Adapter.Up {
			ui.Text(c, "保留绑定；连接恢复后按已应用规则处理").FontSize(11).TextColor(warning).SingleLine().Tooltip("离线网卡仍可编辑草稿；应用前请检查预览提示")
		}
		if !targetable {
			ui.Text(c, "不可作为出口（受管隧道或非出口接口）").FontSize(11).TextColor(muted).SingleLine().Tooltip("受管代理隧道、回环和未知虚拟接口不能接收目标绑定；系统路由仅作展示")
		} else if !adapterPresent {
			ui.Text(c, "网卡已不在系统中，无法新增目标").FontSize(11).TextColor(muted).SingleLine()
		}
		ui.Row(c).FillWidth().Wrap().Gap(6).Children(func() {
			iconButton(c, iconPlus, "添加目标到此网卡").Disabled(a.busy || !canAdd).OnClick(func() { a.openAdapterBoardCardForm(group.Key) })
			ids := a.selectedRuleIDs(RuleKindAccess)
			iconButton(c, iconRoute, "移动所选到此网卡").Disabled(a.busy || !canAdd || len(ids) == 0).OnClick(func() { a.ruleActionResult(a.assignAdapterBoard(ids, "", group.Adapter)) })
		})
		if b.AddOpen[group.Key] {
			a.adapterBoardCardAddForm(c, group)
		}
		emptyTargets := "此网卡还没有用户目标。"
		if canAdd {
			emptyTargets = "此网卡还没有用户目标，可点上方 + 直接添加。"
		}
		if len(group.Rules)+len(group.Routes) == 0 {
			ui.Text(c, emptyTargets).FontSize(12).TextColor(muted)
			return
		}
		if len(group.Rules) > 0 {
			ui.Text(c, fmt.Sprintf("用户目标 %d", len(group.Rules))).FontSize(11).TextColor(muted)
			if b.RowPages == nil {
				b.RowPages = map[string]int{}
			}
			rulesStart, rulesEnd, rulesPages := boardPageBounds(len(group.Rules), b.RowPages[group.Key], 12)
			b.RowPages[group.Key] = rulesStart / 12
			for i := rulesStart; i < rulesEnd; i++ {
				r := group.Rules[i]
				c.Key("board-rule-" + r.ID)
				row := ui.Row(c).Label("用户目标 " + r.ID).FillWidth().MinWidth(0).Gap(6).Padding(7).Radius(6).Background(raised).AlignItems(ui.Center)
				if !a.busy {
					row.Drag(adapterBoardDrag{RuleID: r.ID})
					if row.Dragging() {
						row.Border(2, teal).Background(panel)
					}
				}
				row.Children(func() {
					a.ruleCheck(c, RuleKindAccess, r.ID)
					ui.Text(c, r.Match).Grow(1).MinWidth(0).SingleLine().Tooltip(r.Match + "\n" + ruleLine(r) + "\n断线时：" + adapterBoardOfflineLabel(r))
					ui.Text(c, enabledText(r.Enabled)).FontSize(10).TextColor(muted)
				})
			}
			if rulesPages > 1 {
				page := rulesStart / 12
				ui.Row(c).FillWidth().Gap(6).AlignItems(ui.Center).Children(func() {
					iconButton(c, iconUp, "用户目标上一页").Disabled(page == 0).OnClick(func() { b.RowPages[group.Key] = page - 1 })
					ui.Text(c, fmt.Sprintf("用户目标 %d / %d 页", page+1, rulesPages)).FontSize(11)
					iconButton(c, iconDown, "用户目标下一页").Disabled(page >= rulesPages-1).OnClick(func() { b.RowPages[group.Key] = page + 1 })
				})
			}
		} else {
			ui.Text(c, emptyTargets).FontSize(12).TextColor(muted)
		}
		if len(group.Routes) > 0 {
			a.adapterBoardRoutesSection(c, group)
		}
	})
}

// adapterBoardCardAddForm is self-contained: it does not depend on the top
// "新目标" input, so an empty toolbar can never disable adding from a card.
func (a *App) adapterBoardCardAddForm(c *ui.Context, group adapterBoardGroup) {
	b := &a.adapterBoard
	b.ensureCardMaps()
	key := group.Key
	target := b.AddTarget[key]
	if target == nil {
		target = new(string)
		b.AddTarget[key] = target
	}
	ui.Column(c).FillWidth().Gap(5).Padding(8).Radius(8).Background(raised).Children(func() {
		ui.Text(c, "添加目标（域名 / IPv4 / CIDR）").FontSize(11).TextColor(muted)
		// target is a stable pointer owned by the board state, so the input's
		// editor keeps its text across frames and keeps it on validation errors.
		input := ui.TextInput(c, target).Label("卡片目标").Placeholder("域名、IPv4 或 CIDR").FillWidth().AutoFocus()
		if input.Changed() {
			delete(b.AddError, key)
		}
		if input.Submitted() && !a.busy {
			a.submitAdapterBoardCardTarget(group)
		}
		ui.Row(c).FillWidth().Wrap().Gap(6).Children(func() {
			iconButton(c, iconCheck, "添加卡片目标到草稿").Disabled(a.busy).OnClick(func() { a.submitAdapterBoardCardTarget(group) })
			iconButton(c, iconClose, "取消添加").OnClick(func() { a.cancelAdapterBoardCardForm(key) })
		})
		if message := b.AddError[key]; message != "" {
			ui.Text(c, message).FontSize(11).TextColor(danger).Selectable()
		}
	})
}

// adapterBoardRoutesSection groups externally-owned Windows/VPN routes under
// one collapsible read-only heading instead of repeating the label on each row.
func (a *App) adapterBoardRoutesSection(c *ui.Context, group adapterBoardGroup) {
	b := &a.adapterBoard
	b.ensureCardMaps()
	key := group.Key
	open := b.RoutesOpen[key]
	icon := iconDown
	if open {
		icon = iconUp
	}
	ui.Button(c, "").Label("展开或收起系统 / VPN 路由").Tooltip("由 Windows 或 VPN 客户端维护，只读").Height(26).OnClick(func() {
		b.RoutesOpen[key] = !open
		if !open {
			b.RoutePages[key] = 0
		}
	}).Children(func() {
		ui.Row(c).Gap(5).AlignItems(ui.Center).Children(func() {
			ui.Icon(c, icon).Size(13, 13).TextColor(muted)
			ui.Text(c, fmt.Sprintf("系统 / VPN 路由 %d", len(group.Routes))).FontSize(12).Bold()
			ui.Text(c, "只读").FontSize(10).TextColor(muted)
		})
	})
	if !open {
		return
	}
	start, end, pages := boardPageBounds(len(group.Routes), b.RoutePages[key], 12)
	b.RoutePages[key] = start / 12
	for i := start; i < end; i++ {
		r := group.Routes[i]
		c.Key(fmt.Sprintf("board-route-%s-%d", r.Key(), i))
		ui.Column(c).FillWidth().MinWidth(0).Gap(2).Padding(7).Children(func() {
			ui.Text(c, r.Prefix).SingleLine().Tooltip(r.Prefix).FontSize(12)
			detail := fmt.Sprintf("下一跳 %s · 跃点 %d", r.NextHop, r.Metric)
			ui.Text(c, detail).SingleLine().Tooltip(detail).FontSize(10).TextColor(muted)
		})
	}
	if pages > 1 {
		page := start / 12
		ui.Row(c).FillWidth().Gap(6).AlignItems(ui.Center).Children(func() {
			iconButton(c, iconUp, "系统路由上一页").Disabled(page == 0).OnClick(func() { b.RoutePages[key] = page - 1 })
			ui.Text(c, fmt.Sprintf("系统路由 %d / %d 页", page+1, pages)).FontSize(11)
			iconButton(c, iconDown, "系统路由下一页").Disabled(page >= pages-1).OnClick(func() { b.RoutePages[key] = page + 1 })
		})
	}
}
