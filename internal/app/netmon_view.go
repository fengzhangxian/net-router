package app

import (
	"net-router/internal/netmon"
	"strconv"
	"strings"

	"github.com/egoist/mygo/ui"
)

const (
	netMonMaxLiveRows    = 2000
	netMonMaxHistoryRows = 2000
	netMonMaxProgItems   = 2000
	netMonScrollRightPad = 14
	netMonCopyBtnWidth   = 58
	netMonProgPanelWidth = 268
)

func (a *App) netMonitorPage(c *ui.Context) {
	mon := a.ensureNetMonitor()
	routeCtx := a.ensureNetMonRouteContextFresh()
	st := mon.Status()
	width, _ := c.Size()
	compact := width < 960
	narrowSplit := width < 1120
	hideMetaCols := width < 1240

	if a.netMonUI.Tab < 0 || a.netMonUI.Tab >= len(netMonTabTitles) {
		a.netMonUI.Tab = netMonTabLive
	}
	if a.netMonUI.ViewMode < 0 || a.netMonUI.ViewMode >= len(netMonViewTitles) {
		a.netMonUI.ViewMode = netMonViewByProgram
	}
	if a.netMonUI.ProtocolChoice == "" {
		a.netMonUI.ProtocolChoice = "全部协议"
	}
	if a.netMonUI.HistoryRange == "" {
		a.netMonUI.HistoryRange = "近 7 天"
	}
	if a.netMonUI.RetentionChoice == "" {
		a.netMonUI.RetentionChoice = retentionChoiceFromDays(a.netMonUI.Retention)
	}

	ui.Column(c).Fill().Gap(10).Children(func() {
		a.netMonitorToolbar(c, st, compact)
		if !st.Supported {
			a.netMonitorEmptyCard(c, "当前系统不支持本地程序网络请求监控", "该功能使用 Windows 系统事件（ETW）采集本机网络访问记录。")
			return
		}
		if st.Error != "" && !st.Running {
			ui.Row(c).FillWidth().Shrink(0).Padding(8, 12).Radius(10).Gap(8).
				Background(warning.Alpha(0.10)).Border(1, warning.Alpha(0.32)).AlignItems(ui.Center).Children(func() {
				ui.Icon(c, iconWarning).Size(15, 15).TextColor(warning).Shrink(0)
				ui.Text(c, "监控未运行："+st.Error).FontSize(fontSmall).TextColor(warning).Grow(1).MinWidth(0).SingleLine().Tooltip(st.Error)
			})
		}

		if a.netMonUI.Tab == netMonTabLive {
			snap := a.cachedLiveSnapshot(mon)
			a.netMonitorFilterBar(c, false, len(snap.Programs), len(snap.Events), len(snap.Records), compact)
			if a.netMonUI.ViewMode == netMonViewByProgram {
				a.netMonitorProgramSplit(c, snap.Programs, compact, narrowSplit, hideMetaCols, true, routeCtx)
			} else {
				a.netMonitorLiveDetailPanel(c, snap.Events, compact, narrowSplit, hideMetaCols, routeCtx)
			}
		} else {
			a.reloadNetMonHistory(false)
			snap := a.netMonUI.HistorySnap
			a.ensureHistoryViewCaches(&snap)
			a.netMonitorFilterBar(c, true, len(snap.Programs), len(snap.Records), len(snap.Records), compact)
			if a.netMonUI.HistoryError != "" {
				a.netMonitorEmptyCard(c, "加载历史记录失败", a.netMonUI.HistoryError)
				return
			}
			if a.netMonUI.HistoryLoading && !a.netMonUI.HistoryLoaded {
				a.netMonitorEmptyCard(c, "正在加载历史记录…", "正在读取本地持久化的访问汇总。")
				return
			}
			if a.netMonUI.ViewMode == netMonViewByProgram {
				a.netMonitorProgramSplit(c, snap.Programs, compact, narrowSplit, hideMetaCols, false, routeCtx)
			} else {
				a.netMonitorHistoryDetailPanel(c, snap.Records, compact, narrowSplit, hideMetaCols, routeCtx)
			}
		}
	})
}

func (a *App) netMonitorToolbar(c *ui.Context, st netmon.Status, compact bool) {
	ui.Row(c).FillWidth().Shrink(0).Wrap().Gap(8).AlignItems(ui.Center).Children(func() {
		// Live / History segmented pill
		ui.Row(c).Shrink(0).Padding(3).Gap(3).Radius(11).Background(glassPillBg).Border(1, glassPillBorder).
			InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.10)).AlignItems(ui.Center).Children(func() {
			for idx, title := range netMonTabTitles {
				idx, title := idx, title
				active := a.netMonUI.Tab == idx
				btn := ui.Button(c, title).Height(30).Radius(8).Shrink(0)
				if active {
					btn.Background(glassNavActive).Border(1, glassNavBorder).TextColor(ink)
				} else {
					btn.Background(ui.Transparent).Border(0, ui.Transparent).TextColor(muted)
				}
				btn.OnClick(func() {
					a.netMonUI.Tab = idx
					if idx == netMonTabHistory {
						a.reloadNetMonHistory(true)
					}
				})
			}
		})

		// Status pill
		ledCol := muted
		statusLabel := "已暂停"
		if st.Running {
			ledCol = teal
			statusLabel = "监控中 · " + strconv.Itoa(st.LiveUniqueCount) + " 条"
		}
		ui.Row(c).Shrink(0).Gap(6).Padding(5, 10).Radius(9).
			Background(ledCol.Alpha(0.11)).Border(1, ledCol.Alpha(0.32)).AlignItems(ui.Center).Children(func() {
			statusLed(c, ledCol, 6)
			ui.Text(c, statusLabel).FontSize(fontCaption).TextColor(ledCol).SingleLine()
		})

		if !compact {
			ui.Box(c).Grow(1)
		}

		// SNI deep domain detection toggle
		sniChecked := a.netMonUI.SNIEnabled
		if ui.Checkbox(c, &sniChecked, "SNI 识别").
			Tooltip("开启 Windows 内置旁路 SNI/HTTP 识别，可穿透浏览器自带 DoH 与共享 CDN IP").
			Disabled(!st.Supported).Changed() {
			a.setNetMonitorSNI(sniChecked)
		}

		// Clear button for current tab
		if a.netMonUI.Tab == netMonTabLive {
			ui.Button(c, "清空实时").Height(30).Radius(8).Shrink(0).
				Tooltip("仅清空当前内存中的实时记录，保留已保存的历史记录").
				OnClick(a.clearNetMonitorLive)
		} else {
			ui.Button(c, "刷新历史").Height(30).Radius(8).Shrink(0).
				OnClick(func() { a.reloadNetMonHistory(true) })
			ui.Button(c, "清空历史").Height(30).Radius(8).Shrink(0).
				Tooltip("删除本地保存的全部历史记录文件").
				OnClick(a.clearNetMonitorHistory)
		}

		// Primary action: Pause / Start monitoring
		actionLabel := "开始监控"
		if st.Running {
			actionLabel = "暂停监控"
		}
		primaryButtonState(c, actionLabel, !st.Supported).Height(30).Radius(8).Shrink(0).
			Tooltip("按程序记录本机访问的域名与 IP").
			OnClick(a.toggleNetMonitorRunning)
	})
}

func (a *App) netMonitorFilterBar(c *ui.Context, isHistory bool, progCount, rowCount, uniqueCount int, compact bool) {
	ui.Row(c).FillWidth().Shrink(0).Wrap().Gap(8).AlignItems(ui.Center).Children(func() {
		// View mode pill: By Program / Detail list
		ui.Row(c).Shrink(0).Padding(2).Gap(2).Radius(9).Background(glassPillBg).Border(1, glassPillBorder).
			AlignItems(ui.Center).Children(func() {
			for idx, title := range netMonViewTitles {
				idx, title := idx, title
				active := a.netMonUI.ViewMode == idx
				btn := ui.Button(c, title).Height(26).Radius(7).Shrink(0)
				if active {
					btn.Background(glassNavActive).Border(1, glassNavBorder).TextColor(ink)
				} else {
					btn.Background(ui.Transparent).Border(0, ui.Transparent).TextColor(muted)
				}
				btn.OnClick(func() { a.netMonUI.ViewMode = idx })
			}
		})

		inputW := float32(236)
		if compact {
			inputW = 160
		}
		if ui.TextInput(c, &a.netMonUI.Filter).Placeholder("筛选程序、域名、IP、路由或端口…").Label("筛选监控记录").Width(inputW).Changed() {
			a.netMonUI.liveProgListState.ScrollTo(0, ui.Start)
			a.netMonUI.histProgListState.ScrollTo(0, ui.Start)
			a.netMonUI.liveProgItemListState.ScrollTo(0, ui.Start)
			a.netMonUI.histProgItemListState.ScrollTo(0, ui.Start)
			a.netMonUI.liveDetailListState.ScrollTo(0, ui.Start)
			a.netMonUI.histDetailListState.ScrollTo(0, ui.Start)
			if isHistory {
				a.scheduleNetMonHistoryReload()
			}
		}

		if ui.Select(c, &a.netMonUI.ProtocolChoice, netMonProtoOptions).Label("协议筛选").Width(96).Changed() {
			a.resetNetMonListScrolls()
			if isHistory {
				a.reloadNetMonHistory(true)
			}
		}

		if ui.Checkbox(c, &a.netMonUI.DomainOnly, "仅看域名").Tooltip("隐藏无域名的纯 IP 连接").Changed() {
			a.resetNetMonListScrolls()
			if isHistory {
				a.reloadNetMonHistory(true)
			}
		}

		if isHistory {
			if ui.Select(c, &a.netMonUI.HistoryRange, netMonRangeOptions).Label("历史范围").Width(104).Changed() {
				a.reloadNetMonHistory(true)
			}
			if ui.Select(c, &a.netMonUI.RetentionChoice, netMonRetainOptions).Label("保留天数").Width(106).Changed() {
				a.setNetMonitorRetentionChoice(a.netMonUI.RetentionChoice)
			}
		}

		if !compact {
			ui.Box(c).Grow(1)
			summary := strconv.Itoa(progCount) + " 个程序 · " + strconv.Itoa(uniqueCount) + " 个目标"
			if !isHistory && a.netMonUI.ViewMode == netMonViewDetails {
				summary = strconv.Itoa(progCount) + " 个程序 · " + strconv.Itoa(rowCount) + " 条明细"
			}
			ui.Text(c, summary).FontSize(fontCaption).TextColor(muted).SingleLine()
		}
	})
}

func (a *App) netMonitorEmptyCard(c *ui.Context, title, detail string) {
	ui.Column(c).FillWidth().Grow(1).MinHeight(0).Radius(14).
		Background(panel).Border(1, line).Padding(24).Center().Gap(8).Label("网络监控空状态").Children(func() {
		ui.Icon(c, iconMonitor).Size(24, 24).TextColor(muted)
		ui.Text(c, title).FontSize(fontHeading).Bold().TextColor(ink).SingleLine()
		ui.Text(c, detail).FontSize(fontSmall).TextColor(muted)
	})
}

func (a *App) netMonitorProgramSplit(c *ui.Context, programs []netmon.ProgramSummary, compact bool, narrowSplit bool, hideMetaCols bool, isLive bool, routeCtx *netMonRouteContext) {
	if len(programs) == 0 {
		msg := "点击「开始监控」或等待本机程序发起网络请求后，这里会按程序归类显示域名与 IP。"
		if !isLive {
			msg = "当前筛选范围内暂无历史记录。系统会自动持久化每日访问汇总。"
		}
		a.netMonitorEmptyCard(c, "暂无网络请求记录", msg)
		return
	}

	progListState := &a.netMonUI.histProgListState
	progItemListState := &a.netMonUI.histProgItemListState
	selectedProg := &a.netMonUI.HistorySelectedProgram
	if isLive {
		progListState = &a.netMonUI.liveProgListState
		progItemListState = &a.netMonUI.liveProgItemListState
		selectedProg = &a.netMonUI.LiveSelectedProgram
	}

	// Ensure selection points to an existing program.
	selectedIdx := -1
	for i := range programs {
		if strings.EqualFold(programs[i].Process, *selectedProg) {
			selectedIdx = i
			break
		}
	}
	if selectedIdx < 0 {
		selectedIdx = 0
		if !strings.EqualFold(*selectedProg, programs[0].Process) {
			*selectedProg = programs[0].Process
			progItemListState.ScrollTo(0, ui.Start)
		}
	}
	selected := programs[selectedIdx]

	var progViews []netMonProgRowView
	if isLive {
		if len(a.netMonUI.liveProgViews) != len(programs) {
			a.netMonUI.liveProgViews = resetRowCache(a.netMonUI.liveProgViews, len(programs))
		}
		progViews = a.netMonUI.liveProgViews
	} else {
		if len(a.netMonUI.histProgViews) != len(programs) {
			a.netMonUI.histProgViews = resetRowCache(a.netMonUI.histProgViews, len(programs))
		}
		progViews = a.netMonUI.histProgViews
	}

	renderList := func(panelW float32, panelH float32) {
		box := ui.Column(c).Radius(14).Background(panel).Border(1, line).Padding(12).Gap(8).Label("程序列表面板")
		if panelW > 0 {
			box.Width(panelW).FillHeight().Shrink(0)
		} else {
			box.FillWidth().Height(panelH).Shrink(0)
		}
		box.Children(func() {
			ui.Row(c).FillWidth().Shrink(0).AlignItems(ui.Center).Gap(6).Children(func() {
				ui.Icon(c, iconApp).Size(14, 14).TextColor(teal).Shrink(0)
				ui.Text(c, "应用程序 ("+strconv.Itoa(len(programs))+")").FontSize(fontSmall).Bold().SingleLine()
			})
			ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.7))

			progListState.Key = func(i int) any {
				if i >= 0 && i < len(programs) {
					return programs[i].Process
				}
				return i
			}
			ui.List(c, progListState, len(programs), func(i int) {
				p := programs[i]
				if !progViews[i].ready {
					progViews[i] = formatProgRowView(p, isLive)
				}
				pv := progViews[i]
				active := i == selectedIdx
				ui.Column(c).FillWidth().Padding(0, netMonScrollRightPad, 4, 0).Children(func() {
					row := ui.Column(c).FillWidth().Shrink(0).Padding(8, 10).Radius(9).Gap(3).
						Cursor(ui.CursorPointer).Focusable()
					if active {
						row.Background(teal.Alpha(0.14)).Border(1, teal.Alpha(0.40))
					} else if row.Hovered() {
						row.Background(glassHover).Border(1, line.Alpha(0.5))
					} else {
						row.Background(ui.Transparent).Border(1, ui.Transparent)
					}
					procName := p.Process
					procPath := p.ProcessPath
					canDragProc := !a.busy && isDraggableNetMonProcess(procName)
					if canDragProc {
						tip := "拖拽调整分流 · " + procName
						if procPath != "" {
							tip = procPath + "\n" + tip
						}
						row.Tooltip(tip)
					} else if procPath != "" {
						row.Tooltip(procPath)
					}
					row.OnClick(func() {
						if !strings.EqualFold(*selectedProg, procName) {
							*selectedProg = procName
							progItemListState.ScrollTo(0, ui.Start)
						}
					})
					if canDragProc {
						payload := topoDragPayload{
							Kind:        topoDragNetMonProgram,
							Label:       procName,
							ProcessPath: procPath,
						}
						row.Drag(payload)
						if row.Dragging() {
							row.Background(deep.Mix(teal, 0.25).Alpha(0.96)).Border(1.5, teal)
							a.noteNetMonDragActive(payload)
						}
					}
					row.Children(func() {
						ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(6).Children(func() {
							nameColor := ink
							if active {
								nameColor = teal
							}
							ui.Text(c, procName).FontSize(fontSmall).Bold().TextColor(nameColor).Grow(1).MinWidth(0).SingleLine()
							if canDragProc && row.Hovered() {
								ui.Icon(c, iconDrag).Size(12, 12).TextColor(teal.Alpha(0.8)).Shrink(0)
							}
							ui.Text(c, pv.CountText).FontSize(fontCaption).TextColor(muted).Shrink(0).SingleLine()
						})
						ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(8).Children(func() {
							ui.Text(c, pv.StatsText).FontSize(fontCaption).TextColor(muted).Grow(1).MinWidth(0).SingleLine()
							ui.Text(c, pv.TimeText).FontSize(fontCaption).TextColor(muted.Alpha(0.8)).Shrink(0).SingleLine()
						})
					})
				})
			}).FillWidth().Grow(1).MinHeight(0).Label("监控程序滚动列表")
		})
	}

	renderDetail := func() {
		timeW := float32(64)
		if !isLive {
			timeW = 86
			if compact || narrowSplit {
				timeW = 72
			}
		}
		showCountCol := !narrowSplit || compact
		ui.Column(c).Grow(1).MinWidth(0).MinHeight(0).FillHeight().Radius(14).
			Background(panel).Border(1, line).Padding(12, 14).Gap(8).Label("程序访问目标面板").Children(func() {
			ui.Row(c).FillWidth().Shrink(0).AlignItems(ui.Center).Gap(8).Children(func() {
				canDragSel := !a.busy && isDraggableNetMonProcess(selected.Process)
				progBadge := ui.Row(c).Shrink(0).Padding(2, 6).Gap(5).Radius(7).AlignItems(ui.Center)
				if canDragSel {
					progBadge.Cursor(ui.CursorPointer).Tooltip("拖拽调整「" + selected.Process + "」分流")
					if progBadge.Hovered() {
						progBadge.Background(glassHover)
					}
					payload := topoDragPayload{
						Kind:        topoDragNetMonProgram,
						Label:       selected.Process,
						ProcessPath: selected.ProcessPath,
					}
					progBadge.Drag(payload)
					if progBadge.Dragging() {
						progBadge.Background(deep.Mix(teal, 0.25).Alpha(0.96)).Border(1.5, teal)
						a.noteNetMonDragActive(payload)
					}
				}
				progBadge.Children(func() {
					ui.Text(c, selected.Process).FontSize(fontHeading).Bold().TextColor(ink).Shrink(0).SingleLine()
					if canDragSel {
						ui.Icon(c, iconDrag).Size(12, 12).TextColor(muted.Alpha(0.65)).Shrink(0)
					}
				})
				if selected.ProcessPath != "" {
					ui.Text(c, selected.ProcessPath).FontSize(fontCaption).TextColor(muted).Grow(1).MinWidth(0).SingleLine().Tooltip(selected.ProcessPath).Selectable()
				} else {
					ui.Box(c).Grow(1)
				}
				if selected.ProcessPath != "" {
					pathCopy := selected.ProcessPath
					ui.Button(c, "复制路径").Height(26).Padding(0, 10).Radius(6).Shrink(0).OnClick(func() {
						a.copyNetMonValue("程序路径", pathCopy)
					})
				}
			})
			ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.7))

			routeColW := netMonRouteColWidth(compact, narrowSplit, hideMetaCols, false)
			ipColW := float32(156)
			if compact || narrowSplit {
				ipColW = 118
			} else if hideMetaCols {
				ipColW = 136
			}
			routeColTitle := "路由 / 网速"
			if !isLive {
				routeColTitle = "路由 / 流量"
			}
			// Column header (aligned with virtual list's right scrollbar clearance and draggable cell padding)
			ui.Row(c).FillWidth().Shrink(0).Padding(2, 6+netMonScrollRightPad, 2, 6).Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "域名").FontSize(fontCaption).TextColor(muted).Padding(0, 5).Grow(1).MinWidth(0).SingleLine()
				ui.Text(c, routeColTitle).FontSize(fontCaption).TextColor(muted).Padding(0, 4).Width(routeColW).Shrink(0).SingleLine()
				ui.Text(c, "目标 IP:端口").FontSize(fontCaption).TextColor(muted).Padding(0, 5).Width(ipColW).Shrink(0).SingleLine()
				if !hideMetaCols {
					ui.Text(c, "协议").FontSize(fontCaption).TextColor(muted).Width(38).Shrink(0).SingleLine()
					ui.Text(c, "来源").FontSize(fontCaption).TextColor(muted).Width(54).Shrink(0).SingleLine()
				}
				if showCountCol {
					ui.Text(c, "次数").FontSize(fontCaption).TextColor(muted).Width(44).Shrink(0).SingleLine()
				}
				ui.Text(c, "最近访问").FontSize(fontCaption).TextColor(muted).Width(timeW).Shrink(0).SingleLine()
				ui.Box(c).Width(netMonCopyBtnWidth).Shrink(0)
			})
			ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.5))

			items := selected.Items
			if len(items) > netMonMaxProgItems {
				items = items[:netMonMaxProgItems]
			}
			var itemViews []netMonAggRowView
			if isLive {
				if a.netMonUI.liveItemCacheProc != selected.Process || a.netMonUI.liveItemCacheLen != len(items) {
					a.netMonUI.liveItemCacheProc = selected.Process
					a.netMonUI.liveItemCacheLen = len(items)
					a.netMonUI.liveItemViews = resetRowCache(a.netMonUI.liveItemViews, len(items))
				}
				itemViews = a.netMonUI.liveItemViews
			} else {
				if a.netMonUI.histItemCacheProc != selected.Process || a.netMonUI.histItemCacheLen != len(items) {
					a.netMonUI.histItemCacheProc = selected.Process
					a.netMonUI.histItemCacheLen = len(items)
					a.netMonUI.histItemViews = resetRowCache(a.netMonUI.histItemViews, len(items))
				}
				itemViews = a.netMonUI.histItemViews
			}

			rowPadY := a.netMonitorRowPadY()
			progItemListState.Key = func(idx int) any {
				if idx >= 0 && idx < len(items) {
					it := items[idx]
					return it.Process + "|" + it.Domain + "|" + it.DstIP + ":" + strconv.FormatUint(uint64(it.DstPort), 10) + "|" + it.Protocol
				}
				return idx
			}
			ui.List(c, progItemListState, len(items), func(idx int) {
				item := items[idx]
				if !itemViews[idx].ready {
					itemViews[idx] = formatAggRowView(item, isLive, routeCtx)
				}
				ui.Column(c).FillWidth().Padding(0, netMonScrollRightPad, 0, 0).Children(func() {
					a.netMonitorAggRowCached(c, item, &itemViews[idx], compact, hideMetaCols, false, showCountCol, routeColW, ipColW, timeW, rowPadY)
					if idx < len(items)-1 {
						ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.35))
					}
				})
			}).FillWidth().Grow(1).MinHeight(0).Label("程序访问明细滚动区")
		})
	}

	if compact {
		ui.Column(c).FillWidth().Grow(1).MinHeight(0).Gap(10).Children(func() {
			renderList(0, 156)
			renderDetail()
		})
	} else {
		panelW := float32(netMonProgPanelWidth)
		if narrowSplit {
			panelW = 192
		} else if hideMetaCols {
			panelW = 220
		}
		ui.Row(c).FillWidth().Grow(1).MinHeight(0).Gap(12).AlignItems(ui.Stretch).Children(func() {
			renderList(panelW, 0)
			renderDetail()
		})
	}
}

func (a *App) netMonitorLiveDetailPanel(c *ui.Context, events []netmon.Event, compact bool, narrowSplit bool, hideMetaCols bool, routeCtx *netMonRouteContext) {
	if len(events) == 0 {
		a.netMonitorEmptyCard(c, "暂无实时请求明细", "程序发起新的 TCP/UDP 请求后会实时出现在这里。")
		return
	}
	if len(events) > netMonMaxLiveRows {
		events = events[:netMonMaxLiveRows]
	}
	if len(a.netMonUI.liveEventViews) < len(events) {
		a.netMonUI.liveEventViews = resetRowCache(a.netMonUI.liveEventViews, len(events))
	}
	evViews := a.netMonUI.liveEventViews

	procColW := float32(132)
	routeColW := netMonRouteColWidth(compact, narrowSplit, hideMetaCols, true)
	ipColW := float32(156)
	if compact {
		procColW = 96
		ipColW = 120
	} else if narrowSplit {
		procColW = 108
		ipColW = 124
	} else if hideMetaCols {
		procColW = 120
		ipColW = 136
	}
	rowPadY := a.netMonitorRowPadY()
	ui.Column(c).FillWidth().Grow(1).MinHeight(0).Radius(14).
		Background(panel).Border(1, line).Padding(12, 14).Gap(8).Label("实时请求明细面板").Children(func() {
		ui.Row(c).FillWidth().Shrink(0).Padding(2, 6+netMonScrollRightPad, 2, 6).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Text(c, "时间").FontSize(fontCaption).TextColor(muted).Width(62).Shrink(0).SingleLine()
			ui.Text(c, "程序").FontSize(fontCaption).TextColor(muted).Padding(0, 5).Width(procColW).Shrink(0).SingleLine()
			ui.Text(c, "域名").FontSize(fontCaption).TextColor(muted).Padding(0, 5).Grow(1).MinWidth(0).SingleLine()
			ui.Text(c, "路由 / 网速").FontSize(fontCaption).TextColor(muted).Padding(0, 4).Width(routeColW).Shrink(0).SingleLine()
			ui.Text(c, "目标 IP:端口").FontSize(fontCaption).TextColor(muted).Padding(0, 5).Width(ipColW).Shrink(0).SingleLine()
			if !hideMetaCols {
				ui.Text(c, "协议").FontSize(fontCaption).TextColor(muted).Width(38).Shrink(0).SingleLine()
				ui.Text(c, "来源").FontSize(fontCaption).TextColor(muted).Width(54).Shrink(0).SingleLine()
			}
			ui.Box(c).Width(netMonCopyBtnWidth).Shrink(0)
		})
		ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.6))

		a.netMonUI.liveDetailListState.Key = func(i int) any {
			if i >= 0 && i < len(events) {
				return events[i].ID
			}
			return i
		}
		ui.List(c, &a.netMonUI.liveDetailListState, len(events), func(i int) {
			ev := events[i]
			if !evViews[i].ready {
				evViews[i] = formatLiveEventView(ev, routeCtx)
			}
			vw := evViews[i]
			domainCol := muted
			if vw.HasDomain {
				domainCol = ink
			}
			copyLabel := vw.CopyLabel
			copyVal := vw.CopyVal
			ui.Column(c).FillWidth().Padding(0, netMonScrollRightPad, 0, 0).Children(func() {
				ui.Row(c).FillWidth().Shrink(0).Padding(rowPadY, 6).Gap(8).AlignItems(ui.Center).Children(func() {
					ui.Text(c, vw.TimeText).FontSize(fontCaption).TextColor(muted).Width(62).Shrink(0).SingleLine()
					a.netMonDraggableCell(c, ev.Process, procColW, false, true, ink, vw.ProcessTip, topoDragPayload{
						Kind:        topoDragNetMonProgram,
						Label:       ev.Process,
						ProcessPath: ev.ProcessPath,
					}, vw.CanDragProc)
					a.netMonDraggableCell(c, vw.DomainText, 0, true, false, domainCol, vw.DomainText, topoDragPayload{
						Kind:  topoDragNetMonDomain,
						Label: ev.Domain,
					}, vw.HasDomain)
					netMonRouteSpeedCell(c, routeColW, vw.RoutePath, vw.RouteKind, vw.SpeedText, vw.SpeedActive, vw.SpeedHigh, vw.RouteTip)
					a.netMonDraggableCell(c, vw.Target, ipColW, false, false, muted, vw.Target, topoDragPayload{
						Kind:  topoDragNetMonIP,
						Label: vw.DragIP,
					}, vw.CanDragIP)
					if !hideMetaCols {
						ui.Text(c, ev.Protocol).FontSize(fontCaption).TextColor(protoColor(ev.Protocol)).Width(38).Shrink(0).SingleLine()
						ui.Text(c, sourceLabel(ev.DomainSource)).FontSize(fontCaption).TextColor(sourceColor(ev.DomainSource)).Width(54).Shrink(0).SingleLine()
					}
					ui.Button(c, "复制").Height(26).Width(netMonCopyBtnWidth).Padding(0, 8).Radius(6).Shrink(0).
						Tooltip(vw.CopyTip).
						OnClick(func() { a.copyNetMonValue(copyLabel, copyVal) })
				})
				if i < len(events)-1 {
					ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.35))
				}
			})
		}).FillWidth().Grow(1).MinHeight(0).Label("实时请求滚动列表")
	})
}

func (a *App) netMonitorHistoryDetailPanel(c *ui.Context, records []netmon.AggregatedRecord, compact bool, narrowSplit bool, hideMetaCols bool, routeCtx *netMonRouteContext) {
	if len(records) == 0 {
		a.netMonitorEmptyCard(c, "暂无历史记录", "开启监控后，访问记录会自动按天持久化保存到本地。")
		return
	}
	if len(records) > netMonMaxHistoryRows {
		records = records[:netMonMaxHistoryRows]
	}
	if len(a.netMonUI.histDetailViews) < len(records) {
		a.netMonUI.histDetailViews = resetRowCache(a.netMonUI.histDetailViews, len(records))
	}
	histViews := a.netMonUI.histDetailViews

	procColW := float32(132)
	routeColW := netMonRouteColWidth(compact, narrowSplit, hideMetaCols, true)
	ipColW := float32(156)
	timeColW := float32(86)
	if compact {
		procColW = 96
		ipColW = 120
		timeColW = 72
	} else if narrowSplit {
		procColW = 108
		ipColW = 124
		timeColW = 72
	} else if hideMetaCols {
		procColW = 120
		ipColW = 136
	}
	showCountCol := !compact && !narrowSplit
	rowPadY := a.netMonitorRowPadY()
	ui.Column(c).FillWidth().Grow(1).MinHeight(0).Radius(14).
		Background(panel).Border(1, line).Padding(12, 14).Gap(8).Label("历史请求明细面板").Children(func() {
		ui.Row(c).FillWidth().Shrink(0).Padding(2, 6+netMonScrollRightPad, 2, 6).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Text(c, "程序").FontSize(fontCaption).TextColor(muted).Padding(0, 5).Width(procColW).Shrink(0).SingleLine()
			ui.Text(c, "域名").FontSize(fontCaption).TextColor(muted).Padding(0, 5).Grow(1).MinWidth(0).SingleLine()
			ui.Text(c, "路由 / 流量").FontSize(fontCaption).TextColor(muted).Padding(0, 4).Width(routeColW).Shrink(0).SingleLine()
			ui.Text(c, "目标 IP:端口").FontSize(fontCaption).TextColor(muted).Padding(0, 5).Width(ipColW).Shrink(0).SingleLine()
			if !hideMetaCols {
				ui.Text(c, "协议").FontSize(fontCaption).TextColor(muted).Width(38).Shrink(0).SingleLine()
				ui.Text(c, "来源").FontSize(fontCaption).TextColor(muted).Width(54).Shrink(0).SingleLine()
			}
			if showCountCol {
				ui.Text(c, "次数").FontSize(fontCaption).TextColor(muted).Width(44).Shrink(0).SingleLine()
			}
			ui.Text(c, "最近访问").FontSize(fontCaption).TextColor(muted).Width(timeColW).Shrink(0).SingleLine()
			ui.Box(c).Width(netMonCopyBtnWidth).Shrink(0)
		})
		ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.6))

		a.netMonUI.histDetailListState.Key = func(i int) any {
			if i >= 0 && i < len(records) {
				r := records[i]
				return r.Process + "|" + r.Domain + "|" + r.DstIP + ":" + strconv.FormatUint(uint64(r.DstPort), 10) + "|" + r.Protocol
			}
			return i
		}
		ui.List(c, &a.netMonUI.histDetailListState, len(records), func(i int) {
			rec := records[i]
			if !histViews[i].ready {
				histViews[i] = formatAggRowView(rec, false, routeCtx)
			}
			ui.Column(c).FillWidth().Padding(0, netMonScrollRightPad, 0, 0).Children(func() {
				a.netMonitorAggRowCached(c, rec, &histViews[i], compact, hideMetaCols, true, showCountCol, routeColW, ipColW, timeColW, rowPadY)
				if i < len(records)-1 {
					ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.35))
				}
			})
		}).FillWidth().Grow(1).MinHeight(0).Label("历史请求滚动列表")
	})
}

func (a *App) resetNetMonListScrolls() {
	a.netMonUI.liveProgListState.ScrollTo(0, ui.Start)
	a.netMonUI.histProgListState.ScrollTo(0, ui.Start)
	a.netMonUI.liveProgItemListState.ScrollTo(0, ui.Start)
	a.netMonUI.histProgItemListState.ScrollTo(0, ui.Start)
	a.netMonUI.liveDetailListState.ScrollTo(0, ui.Start)
	a.netMonUI.histDetailListState.ScrollTo(0, ui.Start)
}

func (a *App) netMonitorRowPadY() float32 {
	if a.tableDensity == tableDensityCompact {
		return 3
	}
	return 5
}

func (a *App) netMonitorAggRowCached(c *ui.Context, item netmon.AggregatedRecord, vw *netMonAggRowView, compact bool, hideMetaCols bool, showProcess bool, showCountCol bool, routeColW float32, ipColW float32, timeW float32, rowPadY float32) {
	domainCol := muted
	if vw.HasDomain {
		domainCol = ink
	}
	copyLabel := vw.CopyLabel
	copyVal := vw.CopyVal

	procColW := float32(132)
	if compact && showProcess {
		procColW = 96
	} else if !showCountCol && showProcess {
		procColW = 108
	} else if hideMetaCols && showProcess {
		procColW = 120
	}
	ui.Row(c).FillWidth().Shrink(0).Padding(rowPadY, 6).Gap(8).AlignItems(ui.Center).Children(func() {
		if showProcess {
			a.netMonDraggableCell(c, item.Process, procColW, false, true, ink, vw.ProcessTip, topoDragPayload{
				Kind:        topoDragNetMonProgram,
				Label:       item.Process,
				ProcessPath: item.ProcessPath,
			}, vw.CanDragProc)
		}
		a.netMonDraggableCell(c, vw.DomainText, 0, true, false, domainCol, vw.DomainText, topoDragPayload{
			Kind:  topoDragNetMonDomain,
			Label: item.Domain,
		}, vw.HasDomain)
		netMonRouteSpeedCell(c, routeColW, vw.RoutePath, vw.RouteKind, vw.SpeedText, vw.SpeedActive, vw.SpeedHigh, vw.RouteTip)
		a.netMonDraggableCell(c, vw.Target, ipColW, false, false, muted, vw.Target, topoDragPayload{
			Kind:  topoDragNetMonIP,
			Label: vw.DragIP,
		}, vw.CanDragIP)
		if !hideMetaCols {
			ui.Text(c, item.Protocol).FontSize(fontCaption).TextColor(protoColor(item.Protocol)).Width(38).Shrink(0).SingleLine()
			ui.Text(c, sourceLabel(item.DomainSource)).FontSize(fontCaption).TextColor(sourceColor(item.DomainSource)).Width(54).Shrink(0).SingleLine()
		}
		if showCountCol {
			ui.Text(c, vw.CountText).FontSize(fontCaption).TextColor(muted).Width(44).Shrink(0).SingleLine()
		}
		ui.Text(c, vw.TimeText).FontSize(fontCaption).TextColor(muted).Width(timeW).Shrink(0).SingleLine().Tooltip(vw.TimeTip)
		ui.Button(c, "复制").Height(26).Width(netMonCopyBtnWidth).Padding(0, 8).Radius(6).Shrink(0).
			Tooltip(vw.CopyTip).
			OnClick(func() { a.copyNetMonValue(copyLabel, copyVal) })
	})
}

func netMonRouteColWidth(compact, narrowSplit, hideMetaCols, hasProcessCol bool) float32 {
	if compact {
		if hasProcessCol {
			return 124
		}
		return 140
	}
	if narrowSplit {
		if hasProcessCol {
			return 148
		}
		return 128
	}
	if hideMetaCols {
		if hasProcessCol {
			return 168
		}
		return 184
	}
	if hasProcessCol {
		return 206
	}
	return 224
}

func netMonRouteColor(kind string) ui.Color {
	switch kind {
	case "proxy":
		return topoColProxy
	case "direct":
		return topoColDirect
	case "vpn":
		return topoColVPN
	case "reject":
		return warning
	default:
		return muted
	}
}

func netMonRouteSpeedCell(c *ui.Context, width float32, routePath, routeKind, speedText string, speedActive, speedHigh bool, tip string) {
	routeCol := netMonRouteColor(routeKind)
	row := ui.Row(c).Width(width).Shrink(0).Padding(2, 4).Gap(6).AlignItems(ui.Center)
	if tip != "" {
		row.Tooltip(tip)
	}
	row.Children(func() {
		if routePath != "" && routePath != "-" {
			ui.Box(c).Size(6, 6).Radius(3).Background(routeCol).Shrink(0)
		}
		ui.Text(c, routePath).FontSize(fontCaption).TextColor(routeCol).Grow(1).MinWidth(0).SingleLine()
		if speedText != "" {
			speedCol := muted.Alpha(0.75)
			if speedHigh {
				speedCol = teal
			} else if speedActive {
				speedCol = ink
			}
			t := ui.Text(c, speedText).FontSize(fontCaption).TextColor(speedCol).Shrink(0).SingleLine()
			if speedHigh {
				t.Bold()
			}
		}
	})
}

func (a *App) netMonDraggableCell(
	c *ui.Context,
	text string,
	width float32,
	grow bool,
	bold bool,
	color ui.Color,
	baseTip string,
	payload topoDragPayload,
	draggable bool,
) {
	cell := ui.Row(c).Padding(2, 5).Radius(6).AlignItems(ui.Center)
	if grow {
		cell.Grow(1).MinWidth(0)
	} else {
		cell.Width(width).Shrink(0)
	}
	textCol := color
	if draggable && !a.busy {
		cell.Cursor(ui.CursorPointer)
		if cell.Hovered() {
			cell.Background(glassHover)
		}
		tip := "拖拽调整分流 · " + payload.Label
		if baseTip != "" && baseTip != payload.Label {
			tip = baseTip + "\n" + tip
		}
		cell.Tooltip(tip)
		cell.Drag(payload)
		if cell.Dragging() {
			// High-contrast frosted pill so MyGo's dragGhost stays crisp over dark topology canvas.
			cell.Background(deep.Mix(teal, 0.28).Alpha(0.96)).Border(1.5, teal)
			textCol = ink
			a.noteNetMonDragActive(payload)
		}
	} else if baseTip != "" {
		cell.Tooltip(baseTip)
	}
	cell.Children(func() {
		t := ui.Text(c, text).FontSize(fontSmall).TextColor(textCol).Grow(1).MinWidth(0).SingleLine()
		if bold {
			t.Bold()
		}
	})
}

func protoColor(proto string) ui.Color {
	if proto == "UDP" {
		return blue
	}
	return teal
}

func sourceLabel(src string) string {
	if src == "" {
		return "-"
	}
	return src
}

func sourceColor(src string) ui.Color {
	switch src {
	case netmon.SourceSNI, netmon.SourceHTTP:
		return teal
	case netmon.SourceDNSETW, netmon.SourceUDP53:
		return blue
	default:
		return muted
	}
}
