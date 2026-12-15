package app

import (
	"fmt"
	"net-router/internal/netmon"
	"strings"

	"github.com/egoist/mygo/ui"
)

const (
	netMonMaxLiveRows     = 250
	netMonMaxHistoryRows  = 300
	netMonMaxProgItems    = 200
	netMonScrollRightPad  = 14
	netMonCopyBtnWidth    = 58
	netMonProgPanelWidth  = 268
)

func (a *App) netMonitorPage(c *ui.Context) {
	mon := a.ensureNetMonitor()
	st := mon.Status()
	width, _ := c.Size()
	compact := width < 960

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
			a.netMonitorEmptyCard(c, "当前系统不支持本地程序网络请求监控", "该功能使用 Windows 原生系统事件（ETW）采集，无需代理软件与第三方驱动。")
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
			snap := mon.LiveSnapshot(a.currentNetMonFilter())
			a.netMonitorFilterBar(c, false, len(snap.Programs), len(snap.Events), len(snap.Records), compact)
			if a.netMonUI.ViewMode == netMonViewByProgram {
				a.netMonitorProgramSplit(c, snap.Programs, compact, true)
			} else {
				a.netMonitorLiveDetailPanel(c, snap.Events, compact)
			}
		} else {
			a.reloadNetMonHistory(false)
			snap := a.netMonUI.HistorySnap
			a.netMonitorFilterBar(c, true, len(snap.Programs), len(snap.Records), len(snap.Records), compact)
			if a.netMonUI.HistoryError != "" {
				a.netMonitorEmptyCard(c, "加载历史记录失败", a.netMonUI.HistoryError)
				return
			}
			if a.netMonUI.ViewMode == netMonViewByProgram {
				a.netMonitorProgramSplit(c, snap.Programs, compact, false)
			} else {
				a.netMonitorHistoryDetailPanel(c, snap.Records, compact)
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
			statusLabel = fmt.Sprintf("监控中 · %d 条", st.LiveUniqueCount)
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
			Tooltip("纯 Windows 原生监控，完全独立于代理软件").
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
		if ui.TextInput(c, &a.netMonUI.Filter).Placeholder("筛选程序、域名、IP 或端口…").Label("筛选监控记录").Width(inputW).Changed() && isHistory {
			a.reloadNetMonHistory(true)
		}

		if ui.Select(c, &a.netMonUI.ProtocolChoice, netMonProtoOptions).Label("协议筛选").Width(96).Changed() && isHistory {
			a.reloadNetMonHistory(true)
		}

		if ui.Checkbox(c, &a.netMonUI.DomainOnly, "仅看域名").Tooltip("隐藏无域名的纯 IP 连接").Changed() && isHistory {
			a.reloadNetMonHistory(true)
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
			summary := fmt.Sprintf("%d 个程序 · %d 个目标", progCount, uniqueCount)
			if !isHistory && a.netMonUI.ViewMode == netMonViewDetails {
				summary = fmt.Sprintf("%d 个程序 · %d 条明细", progCount, rowCount)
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

func (a *App) netMonitorProgramSplit(c *ui.Context, programs []netmon.ProgramSummary, compact bool, isLive bool) {
	if len(programs) == 0 {
		msg := "点击「开始监控」或等待本机程序发起网络请求后，这里会按程序归类显示域名与 IP。"
		if !isLive {
			msg = "当前筛选范围内暂无历史记录。系统会自动持久化每日访问汇总。"
		}
		a.netMonitorEmptyCard(c, "暂无网络请求记录", msg)
		return
	}

	// Ensure selection points to an existing program.
	selectedIdx := -1
	for i, p := range programs {
		if strings.EqualFold(p.Process, a.netMonUI.SelectedProgram) {
			selectedIdx = i
			break
		}
	}
	if selectedIdx < 0 {
		selectedIdx = 0
		a.netMonUI.SelectedProgram = programs[0].Process
	}
	selected := programs[selectedIdx]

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
				ui.Text(c, fmt.Sprintf("应用程序 (%d)", len(programs))).FontSize(fontSmall).Bold().SingleLine()
			})
			ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.7))
			ui.Scroll(c).FillWidth().Grow(1).MinHeight(0).Label("监控程序滚动列表").Children(func() {
				ui.Column(c).FillWidth().Padding(0, netMonScrollRightPad, 0, 0).Gap(4).Children(func() {
					for i, p := range programs {
						p := p
						active := i == selectedIdx
						row := ui.Column(c).FillWidth().Shrink(0).Padding(8, 10).Radius(9).Gap(3).
							Cursor(ui.CursorPointer).Focusable()
						if active {
							row.Background(teal.Alpha(0.14)).Border(1, teal.Alpha(0.40))
						} else if row.Hovered() {
							row.Background(glassHover).Border(1, line.Alpha(0.5))
						} else {
							row.Background(ui.Transparent).Border(1, ui.Transparent)
						}
						if p.ProcessPath != "" {
							row.Tooltip(p.ProcessPath)
						}
						row.OnClick(func() {
							a.netMonUI.SelectedProgram = p.Process
						})
						lastText := p.LastSeen.Format("15:04:05")
						if !isLive {
							lastText = p.LastSeen.Format("01-02 15:04")
						}
						row.Children(func() {
							ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(8).Children(func() {
								nameColor := ink
								if active {
									nameColor = teal
								}
								ui.Text(c, p.Process).FontSize(fontSmall).Bold().TextColor(nameColor).Grow(1).MinWidth(0).SingleLine()
								ui.Text(c, fmt.Sprintf("%d次", p.RequestCount)).FontSize(fontCaption).TextColor(muted).Shrink(0).SingleLine()
							})
							ui.Row(c).FillWidth().AlignItems(ui.Center).Gap(8).Children(func() {
								ui.Text(c, fmt.Sprintf("%d 域名 · %d IP", p.UniqueDomains, p.UniqueIPs)).
									FontSize(fontCaption).TextColor(muted).Grow(1).MinWidth(0).SingleLine()
								ui.Text(c, lastText).FontSize(fontCaption).TextColor(muted.Alpha(0.8)).Shrink(0).SingleLine()
							})
						})
					}
				})
			})
		})
	}

	renderDetail := func() {
		timeW := float32(64)
		if !isLive {
			timeW = 86
		}
		ui.Column(c).Grow(1).MinWidth(0).MinHeight(0).FillHeight().Radius(14).
			Background(panel).Border(1, line).Padding(12, 14).Gap(8).Label("程序访问目标面板").Children(func() {
			ui.Row(c).FillWidth().Shrink(0).AlignItems(ui.Center).Gap(8).Children(func() {
				ui.Text(c, selected.Process).FontSize(fontHeading).Bold().TextColor(ink).Shrink(0).SingleLine()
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

			// Column header (aligned with scroll body's right scrollbar clearance)
			ui.Row(c).FillWidth().Shrink(0).Padding(2, 6+netMonScrollRightPad, 2, 6).Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "域名").FontSize(fontCaption).TextColor(muted).Grow(1).MinWidth(0).SingleLine()
				ui.Text(c, "目标 IP:端口").FontSize(fontCaption).TextColor(muted).Width(156).Shrink(0).SingleLine()
				if !compact {
					ui.Text(c, "协议").FontSize(fontCaption).TextColor(muted).Width(38).Shrink(0).SingleLine()
					ui.Text(c, "来源").FontSize(fontCaption).TextColor(muted).Width(54).Shrink(0).SingleLine()
				}
				ui.Text(c, "次数").FontSize(fontCaption).TextColor(muted).Width(44).Shrink(0).SingleLine()
				ui.Text(c, "最近访问").FontSize(fontCaption).TextColor(muted).Width(timeW).Shrink(0).SingleLine()
				ui.Box(c).Width(netMonCopyBtnWidth).Shrink(0)
			})
			ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.5))

			items := selected.Items
			if len(items) > netMonMaxProgItems {
				items = items[:netMonMaxProgItems]
			}
			ui.Scroll(c).FillWidth().Grow(1).MinHeight(0).Label("程序访问明细滚动区").Children(func() {
				ui.Column(c).FillWidth().Padding(0, netMonScrollRightPad, 0, 0).Gap(2).Children(func() {
					for idx, item := range items {
						item := item
						a.netMonitorAggRow(c, item, compact, false, isLive)
						if idx < len(items)-1 {
							ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.35))
						}
					}
				})
			})
		})
	}

	if compact {
		ui.Column(c).FillWidth().Grow(1).MinHeight(0).Gap(10).Children(func() {
			renderList(0, 156)
			renderDetail()
		})
	} else {
		ui.Row(c).FillWidth().Grow(1).MinHeight(0).Gap(12).AlignItems(ui.Stretch).Children(func() {
			renderList(netMonProgPanelWidth, 0)
			renderDetail()
		})
	}
}

func (a *App) netMonitorLiveDetailPanel(c *ui.Context, events []netmon.Event, compact bool) {
	if len(events) == 0 {
		a.netMonitorEmptyCard(c, "暂无实时请求明细", "程序发起新的 TCP/UDP 请求后会实时出现在这里。")
		return
	}
	if len(events) > netMonMaxLiveRows {
		events = events[:netMonMaxLiveRows]
	}

	rowPadY := a.netMonitorRowPadY()
	ui.Column(c).FillWidth().Grow(1).MinHeight(0).Radius(14).
		Background(panel).Border(1, line).Padding(12, 14).Gap(8).Label("实时请求明细面板").Children(func() {
		ui.Row(c).FillWidth().Shrink(0).Padding(2, 6+netMonScrollRightPad, 2, 6).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Text(c, "时间").FontSize(fontCaption).TextColor(muted).Width(62).Shrink(0).SingleLine()
			ui.Text(c, "程序").FontSize(fontCaption).TextColor(muted).Width(136).Shrink(0).SingleLine()
			ui.Text(c, "域名").FontSize(fontCaption).TextColor(muted).Grow(1).MinWidth(0).SingleLine()
			ui.Text(c, "目标 IP:端口").FontSize(fontCaption).TextColor(muted).Width(156).Shrink(0).SingleLine()
			if !compact {
				ui.Text(c, "协议").FontSize(fontCaption).TextColor(muted).Width(38).Shrink(0).SingleLine()
				ui.Text(c, "来源").FontSize(fontCaption).TextColor(muted).Width(54).Shrink(0).SingleLine()
			}
			ui.Box(c).Width(netMonCopyBtnWidth).Shrink(0)
		})
		ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.6))

		ui.Scroll(c).FillWidth().Grow(1).MinHeight(0).Label("实时请求滚动列表").Children(func() {
			ui.Column(c).FillWidth().Padding(0, netMonScrollRightPad, 0, 0).Gap(2).Children(func() {
				for i, ev := range events {
					ev := ev
					domainText := ev.Domain
					domainCol := ink
					if domainText == "" {
						domainText = "仅 IP"
						domainCol = muted
					}
					target := fmt.Sprintf("%s:%d", ev.DstIP, ev.DstPort)
					copyVal := ev.Domain
					copyLabel := "域名"
					if copyVal == "" {
						copyVal = ev.DstIP
						copyLabel = "IP"
					}
					ui.Row(c).FillWidth().Shrink(0).Padding(rowPadY, 6).Gap(8).AlignItems(ui.Center).Children(func() {
						ui.Text(c, ev.Timestamp.Format("15:04:05")).FontSize(fontCaption).TextColor(muted).Width(62).Shrink(0).SingleLine()
						procTip := ev.Process
						if ev.ProcessPath != "" {
							procTip = ev.ProcessPath
						}
						ui.Text(c, ev.Process).FontSize(fontSmall).Bold().TextColor(ink).Width(136).Shrink(0).SingleLine().Tooltip(procTip)
						ui.Text(c, domainText).FontSize(fontSmall).TextColor(domainCol).Grow(1).MinWidth(0).SingleLine().Tooltip(domainText).Selectable()
						ui.Text(c, target).FontSize(fontSmall).TextColor(muted).Width(156).Shrink(0).SingleLine().Tooltip(target).Selectable()
						if !compact {
							ui.Text(c, ev.Protocol).FontSize(fontCaption).TextColor(protoColor(ev.Protocol)).Width(38).Shrink(0).SingleLine()
							ui.Text(c, sourceLabel(ev.DomainSource)).FontSize(fontCaption).TextColor(sourceColor(ev.DomainSource)).Width(54).Shrink(0).SingleLine()
						}
						ui.Button(c, "复制").Height(26).Width(netMonCopyBtnWidth).Padding(0, 8).Radius(6).Shrink(0).
							Tooltip("复制" + copyLabel + "：" + copyVal).
							OnClick(func() { a.copyNetMonValue(copyLabel, copyVal) })
					})
					if i < len(events)-1 {
						ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.35))
					}
				}
			})
		})
	})
}

func (a *App) netMonitorHistoryDetailPanel(c *ui.Context, records []netmon.AggregatedRecord, compact bool) {
	if len(records) == 0 {
		a.netMonitorEmptyCard(c, "暂无历史记录", "开启监控后，访问记录会自动按天持久化保存到本地。")
		return
	}
	if len(records) > netMonMaxHistoryRows {
		records = records[:netMonMaxHistoryRows]
	}

	ui.Column(c).FillWidth().Grow(1).MinHeight(0).Radius(14).
		Background(panel).Border(1, line).Padding(12, 14).Gap(8).Label("历史请求明细面板").Children(func() {
		ui.Row(c).FillWidth().Shrink(0).Padding(2, 6+netMonScrollRightPad, 2, 6).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Text(c, "程序").FontSize(fontCaption).TextColor(muted).Width(132).Shrink(0).SingleLine()
			ui.Text(c, "域名").FontSize(fontCaption).TextColor(muted).Grow(1).MinWidth(0).SingleLine()
			ui.Text(c, "目标 IP:端口").FontSize(fontCaption).TextColor(muted).Width(156).Shrink(0).SingleLine()
			if !compact {
				ui.Text(c, "协议").FontSize(fontCaption).TextColor(muted).Width(38).Shrink(0).SingleLine()
				ui.Text(c, "来源").FontSize(fontCaption).TextColor(muted).Width(54).Shrink(0).SingleLine()
			}
			ui.Text(c, "次数").FontSize(fontCaption).TextColor(muted).Width(44).Shrink(0).SingleLine()
			ui.Text(c, "最近访问").FontSize(fontCaption).TextColor(muted).Width(86).Shrink(0).SingleLine()
			ui.Box(c).Width(netMonCopyBtnWidth).Shrink(0)
		})
		ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.6))

		ui.Scroll(c).FillWidth().Grow(1).MinHeight(0).Label("历史请求滚动列表").Children(func() {
			ui.Column(c).FillWidth().Padding(0, netMonScrollRightPad, 0, 0).Gap(2).Children(func() {
				for i, rec := range records {
					rec := rec
					a.netMonitorAggRow(c, rec, compact, true, false)
					if i < len(records)-1 {
						ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.35))
					}
				}
			})
		})
	})
}

func (a *App) netMonitorRowPadY() float32 {
	if a.tableDensity == tableDensityCompact {
		return 3
	}
	return 5
}

func (a *App) netMonitorAggRow(c *ui.Context, item netmon.AggregatedRecord, compact bool, showProcess bool, isLive bool) {
	domainText := item.Domain
	domainCol := ink
	if domainText == "" {
		domainText = "仅 IP"
		domainCol = muted
	}
	target := fmt.Sprintf("%s:%d", item.DstIP, item.DstPort)
	copyVal := item.Domain
	copyLabel := "域名"
	if copyVal == "" {
		copyVal = item.DstIP
		copyLabel = "IP"
	}
	timeText := item.LastSeen.Format("15:04:05")
	timeW := float32(64)
	if !isLive {
		timeText = item.LastSeen.Format("01-02 15:04")
		timeW = 86
	}

	ui.Row(c).FillWidth().Shrink(0).Padding(a.netMonitorRowPadY(), 6).Gap(8).AlignItems(ui.Center).Children(func() {
		if showProcess {
			tip := item.Process
			if item.ProcessPath != "" {
				tip = item.ProcessPath
			}
			ui.Text(c, item.Process).FontSize(fontSmall).Bold().TextColor(ink).Width(132).Shrink(0).SingleLine().Tooltip(tip)
		}
		ui.Text(c, domainText).FontSize(fontSmall).TextColor(domainCol).Grow(1).MinWidth(0).SingleLine().Tooltip(domainText).Selectable()
		ui.Text(c, target).FontSize(fontSmall).TextColor(muted).Width(156).Shrink(0).SingleLine().Tooltip(target).Selectable()
		if !compact {
			ui.Text(c, item.Protocol).FontSize(fontCaption).TextColor(protoColor(item.Protocol)).Width(38).Shrink(0).SingleLine()
			ui.Text(c, sourceLabel(item.DomainSource)).FontSize(fontCaption).TextColor(sourceColor(item.DomainSource)).Width(54).Shrink(0).SingleLine()
		}
		ui.Text(c, fmt.Sprintf("%d", item.Count)).FontSize(fontCaption).TextColor(muted).Width(44).Shrink(0).SingleLine()
		ui.Text(c, timeText).FontSize(fontCaption).TextColor(muted).Width(timeW).Shrink(0).SingleLine().
			Tooltip("首次：" + item.FirstSeen.Format("2006-01-02 15:04:05") + "\n最近：" + item.LastSeen.Format("2006-01-02 15:04:05"))
		ui.Button(c, "复制").Height(26).Width(netMonCopyBtnWidth).Padding(0, 8).Radius(6).Shrink(0).
			Tooltip("复制" + copyLabel + "：" + copyVal).
			OnClick(func() { a.copyNetMonValue(copyLabel, copyVal) })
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
