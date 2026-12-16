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
	a.beginQuickRouteFrame(c.Now())
	applySkin(skinByID(a.uiTheme))
	applyUIFont(a.uiFont)
	c.SetTheme(appTheme())
	if c.Vibrancy() {
		// 窗口启用了系统材质：根节点不画背景，让毛玻璃透出。
		c.Root().Background(ui.Transparent)
	} else {
		c.Root().Background(deep)
	}
	bar := c.TitleBar()
	if a.onboarding.Open {
		a.onboardingWizardView(c, bar)
		return
	}
	a.bindShortcuts(c)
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
		side.LinearGradient(ui.LinearGradient{
			Angle: 180,
			From:  sidebarTop.Alpha(alpha * 0.78),
			To:    sidebarBottom.Alpha(alpha * 0.86),
		})
	} else {
		side.Background(sidebarBottom.Alpha(max(0.78, alpha)))
	}
	side.Draw(func(p *ui.Painter, r ui.Rect) {
		p.Line(r.X+r.W-1, r.Y, r.X+r.W-1, r.Y+r.H, 1, line)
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
		ui.Row(c).Height(barHeight).Shrink(0).Padding(0, 14).Gap(10).
			AlignItems(ui.Center).DragWindow().Children(func() {
			ui.Box(c).Size(29, 29).Radius(9).Center().
				LinearGradient(ui.LinearGradient{Angle: 135, From: teal, To: cyan}).
				InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.30)).
				Shadow(0, 4, 14, -2, teal.Alpha(0.32)).Children(func() {
				ui.Image(c, logo).Width(19).Height(19)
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
				ui.Column(c).Shrink(0).Padding(0, 14, 14, 14).Gap(10).Children(func() {
					a.modeCard(c)
					ui.Text(c, "Net Router "+Version).FontSize(fontCaption).TextColor(muted.Alpha(0.85))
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
	if p, ok := ui.DragOver[topoDragPayload](main); ok && p.FromNetMon() {
		a.noteNetMonDragActive(p)
	}
	if p, ok := ui.Drop[topoDragPayload](main); ok && p.FromNetMon() {
		a.clearQuickRouteDrag()
	}
	main.Draw(func(p *ui.Painter, r ui.Rect) { drawAmbient(p, r, vibrant, a.overlayAlpha()) })
	main.Children(func() {
		a.topBar(c, bar)
		var settingsIssues []settingsIssue
		if a.page == pageSettings {
			settingsIssues = a.settingsValidation()
		}
		ui.Row(c).FillWidth().Shrink(0).Padding(12, padding, 0).Gap(12).
			AlignItems(ui.Center).Children(func() {
			ui.Text(c, pageTitles[a.page]).FontSize(fontTitle).Bold().SingleLine().Grow(1).MinWidth(0)
			if a.page == pageSettings {
				ui.Button(c, "重新运行配置向导").Height(30).Radius(8).Shrink(0).Disabled(a.busy).
					Tooltip("3 步快速完成主线路、工作模式与开机自启配置").
					OnClick(func() { a.openOnboardingWizard(true) })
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
				primaryButtonState(c, "保存设置", disabled).Tooltip(tooltip).OnClick(a.saveAppSettings)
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
		a.renderNetMonQuickRouteOverlay(c)
		a.renderQuickRouteUndoToast(c)
	})
}

func fixedListPage(page int) bool {
	return page == pageTopology || page == pageMonitor || page == pageDiagnostics
}

func (a *App) pageBody(c *ui.Context, settingsIssues []settingsIssue) {
	switch a.page {
	case pageTopology:
		a.topologyWorkbenchPage(c)
	case pageMonitor:
		a.netMonitorPage(c)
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
		ui.Row(c).FillWidth().Shrink(0).AlignItems(ui.Center).Children(func() {
			ui.Row(c).Shrink(0).Padding(3).Gap(3).Radius(11).Background(glassPillBg).Border(1, glassPillBorder).
				InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.10)).AlignItems(ui.Center).Children(func() {
				for idx, title := range diagTabTitles {
					idx, title := idx, title
					active := a.diagTab == idx
					btn := ui.Button(c, title).Height(30).Radius(8).Shrink(0)
					if active {
						btn.Background(glassNavActive).Border(1, glassNavBorder).TextColor(ink)
					} else {
						btn.Background(ui.Transparent).Border(0, ui.Transparent).TextColor(muted)
					}
					btn.OnClick(func() {
						a.diagTab = idx
					})
				}
			})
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
	ui.Column(c).FillWidth().Shrink(0).Children(func() {
		ui.Row(c).Height(barHeight).Shrink(0).AlignItems(ui.Center).
			Padding(0, 12+bar.Right, 0, pagePadding).Gap(8).Children(func() {
			if compactChrome(c) {
				ui.Row(c).Gap(6).AlignItems(ui.Center).DragWindow().Children(func() {
					ui.Text(c, pageTitles[a.page]).FontSize(fontSmall).Bold().TextColor(ink.Alpha(0.86)).SingleLine()
				})
			} else {
				ui.Row(c).Gap(6).AlignItems(ui.Center).DragWindow().Children(func() {
					ui.Text(c, "NET ROUTER").FontSize(fontCaption).Bold().LetterSpacing(1.4).
						TextColor(ink.Alpha(0.75))
					ui.Text(c, "/").FontSize(fontCaption).TextColor(muted.Alpha(0.55))
					crumb := pageTitles[a.page]
					if a.page == pageSettings && a.settingsTab >= 0 && a.settingsTab < len(settingsTabTitles) {
						crumb += " / " + settingsTabTitles[a.settingsTab]
					}
					ui.Text(c, crumb).FontSize(fontCaption).TextColor(muted)
				})
			}
			ui.Box(c).Grow(1).Height(barHeight).DragWindow()
			a.topBarLinePills(c)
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
			if bar.Right > 0 {
				ui.Box(c).Width(1).Height(16).Background(line).Shrink(0)
				ui.Box(c).Width(4).Shrink(0)
			}
		})
		ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.65))
	})
}

const (
	uiCacheFNVOffset uint64 = 14695981039346656037
	uiCacheFNVPrime  uint64 = 1099511628211
)

func uiCacheHashByte(h uint64, b byte) uint64 {
	return (h ^ uint64(b)) * uiCacheFNVPrime
}

func uiCacheHashU64(h, v uint64) uint64 {
	h = (h ^ (v & 0xff)) * uiCacheFNVPrime
	h = (h ^ ((v >> 8) & 0xff)) * uiCacheFNVPrime
	h = (h ^ ((v >> 16) & 0xff)) * uiCacheFNVPrime
	h = (h ^ ((v >> 24) & 0xff)) * uiCacheFNVPrime
	h = (h ^ ((v >> 32) & 0xff)) * uiCacheFNVPrime
	h = (h ^ ((v >> 40) & 0xff)) * uiCacheFNVPrime
	h = (h ^ ((v >> 48) & 0xff)) * uiCacheFNVPrime
	return (h ^ ((v >> 56) & 0xff)) * uiCacheFNVPrime
}

func uiCacheHashStr(h uint64, s string) uint64 {
	for i := 0; i < len(s); i++ {
		h = (h ^ uint64(s[i])) * uiCacheFNVPrime
	}
	return (h ^ 0xff) * uiCacheFNVPrime
}

func uiCacheHashBool(h uint64, b bool) uint64 {
	if b {
		return uiCacheHashByte(h, 1)
	}
	return uiCacheHashByte(h, 0)
}

func uiCacheHashRoute(h uint64, r network.Route) uint64 {
	h = uiCacheHashStr(h, r.InterfaceID)
	h = uiCacheHashStr(h, r.Prefix)
	h = uiCacheHashStr(h, r.NextHop)
	return uiCacheHashU64(h, uint64(r.Metric))
}

func uiCacheSnapshotHash(s network.Snapshot) uint64 {
	h := uiCacheFNVOffset
	h = uiCacheHashBool(h, s.Elevated)
	h = uiCacheHashU64(h, uint64(len(s.Adapters)))
	h = uiCacheHashU64(h, uint64(len(s.Routes)))
	for i := range s.Adapters {
		ad := &s.Adapters[i]
		h = uiCacheHashStr(h, ad.ID)
		h = uiCacheHashStr(h, ad.Name)
		h = uiCacheHashStr(h, ad.Description)
		h = uiCacheHashStr(h, ad.Kind)
		h = uiCacheHashU64(h, uint64(ad.IfType))
		h = uiCacheHashBool(h, ad.Up)
		h = uiCacheHashBool(h, ad.Tunnel)
		h = uiCacheHashBool(h, ad.Loopback)
		h = uiCacheHashU64(h, uint64(ad.Metric))
		h = uiCacheHashU64(h, uint64(ad.Index))
		h = uiCacheHashU64(h, ad.LUID)
		h = uiCacheHashU64(h, uint64(len(ad.Addresses)))
		for _, addr := range ad.Addresses {
			h = uiCacheHashStr(h, addr)
		}
	}
	for i := range s.Routes {
		h = uiCacheHashRoute(h, s.Routes[i])
	}
	return h
}

func uiCacheEgressHash(list []EgressPreference) uint64 {
	if len(list) == 0 {
		return 0
	}
	h := uiCacheFNVOffset
	for i := range list {
		h = uiCacheHashStr(h, list[i].ID)
		h = uiCacheHashStr(h, list[i].Name)
	}
	return h
}

func uiCacheStringMapHash(m map[string]string) uint64 {
	if len(m) == 0 {
		return 0
	}
	var acc uint64
	for k, v := range m {
		h := uiCacheHashStr(uiCacheFNVOffset, k)
		h = uiCacheHashStr(h, v)
		acc ^= h
	}
	return acc
}

type detectedEnvCacheKey struct {
	lastRefresh       string
	snapHash          uint64
	adaptersLen       int
	routesLen         int
	elevated          bool
	proxyCoreDisabled bool
	settingsProxyOff  bool
	tunnelState       ProxyTunnelState
	tunnelAdapterID   string
	tunnelAdapterName string
	tunnelAdapterLUID uint64
	probeExe          string
	probeCtrlOK       bool
	probeProbedAt     int64
}

// snapshotCacheKey returns the monotonic snapshotVersion in O(1) when the
// snapshot was updated via setSnapshot, falling back to structural FNV hashing
// for unit tests that mutate a.snapshot directly.
func (a *App) snapshotCacheKey() uint64 {
	if a.snapshotVersion > 0 {
		return a.snapshotVersion
	}
	return uiCacheSnapshotHash(a.snapshot)
}

func (a *App) cachedDetectedEnvironment() NetworkEnvironment {
	tunnel := a.cachedProxyTunnel()
	key := detectedEnvCacheKey{
		lastRefresh:       a.lastRefresh,
		snapHash:          a.snapshotCacheKey(),
		adaptersLen:       len(a.snapshot.Adapters),
		routesLen:         len(a.snapshot.Routes),
		elevated:          a.snapshot.Elevated,
		proxyCoreDisabled: a.proxyCoreDisabled,
		settingsProxyOff:  a.appSettings.ProxyCoreDisabled,
		tunnelState:       tunnel.State,
		tunnelAdapterID:   tunnel.Adapter.ID,
		tunnelAdapterName: tunnel.Adapter.Name,
		tunnelAdapterLUID: tunnel.Adapter.LUID,
		probeExe:          a.envProbe.ExecutablePath,
		probeCtrlOK:       a.envProbe.ControllerOK,
		probeProbedAt:     a.envProbe.ProbedAt.UnixNano(),
	}
	if a.detectedEnvCacheValid && a.detectedEnvCacheKey == key {
		return a.detectedEnvCache
	}
	env := EvaluateNetworkEnvironmentWithTunnel(a.snapshot, a.appSettings, tunnel, a.envProbe)
	a.detectedEnvCacheKey = key
	a.detectedEnvCache = env
	a.detectedEnvCacheValid = true
	return env
}

type physicalLineOrderCacheKey struct {
	lastRefresh      string
	snapHash         uint64
	adaptersLen      int
	routesLen        int
	workingLen       int
	workingHash      uint64
	schemeEgressLen  int
	schemeEgressHash uint64
}

type cachedPhysicalLine struct {
	pref       EgressPreference
	found      bool
	osName     string
	desc       string
	kindLabel  string
	online     bool
	hasDefault bool
}

func (a *App) cachedPhysicalLines() ([]cachedPhysicalLine, []EgressPreference) {
	key := physicalLineOrderCacheKey{
		lastRefresh: a.lastRefresh,
		snapHash:    a.snapshotCacheKey(),
		adaptersLen: len(a.snapshot.Adapters),
		routesLen:   len(a.snapshot.Routes),
	}
	if a.egressEdit != nil && len(a.egressEdit.Working) > 0 {
		key.workingLen = len(a.egressEdit.Working)
		key.workingHash = uiCacheEgressHash(a.egressEdit.Working)
	} else if a.scheme != nil && len(a.scheme.DefaultEgress) > 0 {
		key.schemeEgressLen = len(a.scheme.DefaultEgress)
		key.schemeEgressHash = uiCacheEgressHash(a.scheme.DefaultEgress)
	}
	if a.physicalLineCacheValid && a.physicalLineCacheKey == key {
		return a.physicalLineCache, a.physicalOrderCache
	}

	var raw []EgressPreference
	if a.egressEdit != nil && len(a.egressEdit.Working) > 0 {
		raw = EffectiveEgressOrder(a.snapshot, a.egressEdit.Working)
	} else if a.scheme != nil && len(a.scheme.DefaultEgress) > 0 {
		raw = EffectiveEgressOrder(a.snapshot, a.scheme.DefaultEgress)
	} else {
		raw = RecommendedPhysicalOrder(a.snapshot)
	}
	lines := make([]cachedPhysicalLine, 0, len(raw))
	order := make([]EgressPreference, 0, len(raw))
	for _, pref := range raw {
		ad, err := a.snapshot.Adapter(pref.ID)
		found := err == nil
		if found && !isPhysicalAdapter(ad) {
			continue
		}
		osName := pref.Name
		kindLabel := "物理网卡"
		desc := ""
		online := false
		hasDefault := false
		if found {
			if ad.Name != "" {
				osName = ad.Name
			}
			switch ad.Kind {
			case "Ethernet":
				kindLabel = "有线"
			case "Wi-Fi":
				kindLabel = "无线"
			}
			desc = strings.TrimSpace(ad.Description)
			online = ad.Up
			hasDefault = online && egressHasDefaultRoute(a.snapshot, ad.ID)
		}
		if osName == "" {
			osName = pref.ID
		}
		lines = append(lines, cachedPhysicalLine{
			pref:       pref,
			found:      found,
			osName:     osName,
			desc:       desc,
			kindLabel:  kindLabel,
			online:     online,
			hasDefault: hasDefault,
		})
		order = append(order, pref)
	}
	a.physicalLineCacheKey = key
	a.physicalLineCache = lines
	a.physicalOrderCache = order
	a.physicalLineCacheValid = true
	return lines, order
}

type topBarLinePill struct {
	label string
	color ui.Color
	tip   string
}

type topBarPillsCacheKey struct {
	skinID           string
	lastRefresh      string
	snapHash         uint64
	adaptersLen      int
	routesLen        int
	workingLen       int
	workingHash      uint64
	hasScheme        bool
	schemeMode       string
	schemeEnabled    bool
	schemeWiredID    string
	schemeWiredName  string
	schemeWifiID     string
	schemeWifiName   string
	schemeAutoAdapt  bool
	schemeEgressLen  int
	schemeEgressHash uint64
	gatewayStamp     uint64
	wired            string
	wifi             string
	wiredDisplay     string
	wifiDisplay      string
	adapterNamesRev  uint64
	customNamesLen   int
	customNamesHash  uint64
}

func (a *App) cachedTopBarLinePills() []topBarLinePill {
	key := topBarPillsCacheKey{
		skinID:          activeSkinID,
		lastRefresh:     a.lastRefresh,
		snapHash:        a.snapshotCacheKey(),
		adaptersLen:     len(a.snapshot.Adapters),
		routesLen:       len(a.snapshot.Routes),
		gatewayStamp:    a.lineGateways.stateStamp(),
		wired:           a.wired,
		wifi:            a.wifi,
		wiredDisplay:    a.wiredDisplayName,
		wifiDisplay:     a.wifiDisplayName,
		adapterNamesRev: a.adapterNamesRev,
		customNamesLen:  len(a.customAdapterNames),
		customNamesHash: uiCacheStringMapHash(a.customAdapterNames),
	}
	if a.egressEdit != nil && len(a.egressEdit.Working) > 0 {
		key.workingLen = len(a.egressEdit.Working)
		key.workingHash = uiCacheEgressHash(a.egressEdit.Working)
	}
	if a.scheme != nil {
		key.hasScheme = true
		key.schemeMode = a.scheme.Mode
		key.schemeEnabled = a.scheme.Enabled
		key.schemeWiredID = a.scheme.WiredID
		key.schemeWiredName = a.scheme.WiredName
		key.schemeWifiID = a.scheme.WifiID
		key.schemeWifiName = a.scheme.WifiName
		key.schemeAutoAdapt = a.scheme.AutoAdaptNICs
		key.schemeEgressLen = len(a.scheme.DefaultEgress)
		key.schemeEgressHash = uiCacheEgressHash(a.scheme.DefaultEgress)
	}
	if a.topBarPillsCacheValid && a.topBarPillsCacheKey == key {
		return a.topBarPillsCache
	}

	lines, _ := a.cachedPhysicalLines()
	if len(lines) == 0 {
		a.topBarPillsCacheKey = key
		a.topBarPillsCache = nil
		a.topBarPillsCacheValid = true
		return nil
	}
	var wiredDown bool
	if a.scheme != nil {
		wiredDown = a.lineGateways.isAdapterDown(a.snapshot, *a.scheme, lines[0].pref.ID)
	}

	pills := make([]topBarLinePill, 0, 2)
	pLine := lines[0]
	pName := a.adapterDisplayNameByID(pLine.pref.ID, pLine.osName)
	pColor := danger
	pState := "未连接"
	switch {
	case pLine.online && !wiredDown && pLine.hasDefault:
		pColor = healthyGreen
		pState = "已联网"
	case pLine.online && !wiredDown:
		pColor = warning
		pState = "仅内网（无默认网关）"
	case pLine.online && wiredDown:
		pColor = warning
		pState = "网关无应答（已自动绕开）"
	}
	pTip := fmt.Sprintf("#1 主线路：%s（%s）· %s", pName, pLine.kindLabel, pState)
	if pName != pLine.osName {
		pTip = fmt.Sprintf("#1 主线路：%s（系统名：%s · %s）· %s", pName, pLine.osName, pLine.kindLabel, pState)
	}
	pills = append(pills, topBarLinePill{label: "主 · " + pName, color: pColor, tip: pTip})

	if len(lines) >= 2 {
		backupTotal := len(lines) - 1
		backupOnline := 0
		firstOnlineName := ""
		tipLines := make([]string, 0, backupTotal)
		for idx, bLine := range lines[1:] {
			bName := a.adapterDisplayNameByID(bLine.pref.ID, bLine.osName)
			bState := "未连接"
			if bLine.online && bLine.hasDefault {
				bState = "已联网"
				backupOnline++
				if firstOnlineName == "" {
					firstOnlineName = bName
				}
			} else if bLine.online {
				bState = "仅内网"
			}
			if bName != bLine.osName {
				tipLines = append(tipLines, fmt.Sprintf("#%d 备用：%s（%s · %s）· %s", idx+2, bName, bLine.osName, bLine.kindLabel, bState))
			} else {
				tipLines = append(tipLines, fmt.Sprintf("#%d 备用：%s（%s）· %s", idx+2, bName, bLine.kindLabel, bState))
			}
		}
		bTip := strings.Join(tipLines, "\n")
		primaryHealthy := pLine.online && !wiredDown && pLine.hasDefault
		switch {
		case !primaryHealthy && firstOnlineName != "":
			pills = append(pills, topBarLinePill{label: "接管 · " + firstOnlineName, color: blue, tip: "主线路不可用，当前由备用线路接管：\n" + bTip})
		case backupOnline == 1 && backupTotal == 1:
			pills = append(pills, topBarLinePill{label: "备 · " + firstOnlineName, color: healthyGreen, tip: bTip})
		case backupOnline > 0:
			pills = append(pills, topBarLinePill{label: fmt.Sprintf("备用 %d/%d", backupOnline, backupTotal), color: healthyGreen, tip: bTip})
		case backupTotal == 1:
			pills = append(pills, topBarLinePill{label: "备用 · 待机", color: muted, tip: bTip})
		default:
			pills = append(pills, topBarLinePill{label: fmt.Sprintf("备用 0/%d", backupTotal), color: muted, tip: bTip})
		}
	}

	a.topBarPillsCacheKey = key
	a.topBarPillsCache = pills
	a.topBarPillsCacheValid = true
	return pills
}

// topBarLinePills renders multi-NIC-aware status pills in the top title bar
// using the actual physical adapter names from the user's priority order,
// avoiding hardcoded "主线路 / 无线" assumptions and alarming red states for
// unused standby backup adapters.
func (a *App) topBarLinePills(c *ui.Context) {
	pills := a.cachedTopBarLinePills()
	if len(pills) == 0 {
		connectionPillWithHealth(c, "未连接网络", false, false)
		return
	}
	for i := range pills {
		a.renderStatusPill(c, pills[i].label, pills[i].color, pills[i].tip)
	}
}

func (a *App) renderStatusPill(c *ui.Context, label string, color ui.Color, tip string) {
	ui.Row(c).Shrink(0).Gap(7).Padding(5, 11).Radius(999).AlignItems(ui.Center).
		Background(glassPillBg).Border(1, glassPillBorder).
		InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.12)).
		Tooltip(tip).Children(func() {
		statusLed(c, color, 6)
		ui.Text(c, label).FontSize(fontCaption).TextColor(ink.Alpha(0.88)).SingleLine()
	})
}

// statusBar 是底部纤细一体化磨砂状态栏：状态灯、状态文字、等宽更新时间与轻量化关闭按钮。
func (a *App) statusBar(c *ui.Context) {
	_, padding := pageLayout(c)
	ui.Column(c).FillWidth().Shrink(0).Padding(8, 0, 0, 0).Children(func() {
		ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.70))
		ui.Row(c).FillWidth().Height(32).Shrink(0).Padding(0, padding).Gap(8).AlignItems(ui.Center).
			Background(ui.RGBA(8, 13, 24, 0.44)).Children(func() {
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
			ui.Text(c, text).FontSize(fontCaption).TextColor(ink.Alpha(0.88)).Grow(1).MinWidth(0).SingleLine().Tooltip(text)
			ui.Text(c, "更新 "+fallbackText(a.lastRefresh, "--:--:--")).FontSize(fontCaption).Font(activeMonoFontStack()).TextColor(muted).SingleLine().Shrink(0)
			if strings.TrimSpace(a.status) != "" && !a.busy {
				ui.Button(c, "").Width(22).Height(22).Radius(6).Padding(0).Shrink(0).
					Background(ui.Transparent).Border(0, ui.Transparent).
					Label("关闭状态提示").Tooltip("关闭状态提示").OnClick(func() { a.status = "" }).Children(func() {
					ui.Icon(c, iconClose).Size(12, 12).TextColor(muted)
				})
			}
		})
	})
}

// cardPanel 是极光玻璃面板的外观，供普通卡片和紧凑表单卡片共用。
// 保持 Radius(14) 与可见玻璃折射边框以兼容布局回归测试。
func cardPanel(c *ui.Context, padding, gap float32) ui.Element {
	panelCard := ui.Column(c).FillWidth().Shrink(0).Padding(padding).Gap(gap).Radius(14).
		LinearGradient(glassCardGradient(false)).Border(1, line).
		BorderLinearGradient(glassBorderGradient()).
		InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.16)).
		Shadow(0, 12, 32, -10, ui.RGBA(4, 9, 20, 0.36))
	return panelCard
}

// card 是页面中的玻璃面板：半透明磨砂底、折光高光边与柔和投影。
func card(c *ui.Context, title, subtitle string, body func()) ui.Element {
	panelCard := cardPanel(c, 16, 10)
	panelCard.Children(func() {
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			statusLed(c, teal, 7)
			ui.Text(c, title).Bold().FontSize(fontHeading).SingleLine()
		})
		if subtitle != "" {
			ui.Text(c, subtitle).FontSize(fontSmall).TextColor(muted)
		}
		body()
	})
	return panelCard
}

// cardIcon 与 card 相同，但标题前使用磨砂玻璃微图标徽章。
func cardIcon(c *ui.Context, icon *ui.SVG, title, subtitle string, body func()) ui.Element {
	panelCard := cardPanel(c, 16, 10)
	panelCard.Children(func() {
		ui.Row(c).Gap(9).AlignItems(ui.Center).Children(func() {
			glassIconWell(c, icon, teal, 26)
			ui.Text(c, title).Bold().FontSize(fontHeading).SingleLine()
		})
		if subtitle != "" {
			ui.Text(c, subtitle).FontSize(fontSmall).TextColor(muted)
		}
		body()
	})
	return panelCard
}

// iconButton 是统一尺寸的图标按钮：固定 30×28，磨砂玻璃底，提示文字承载语义。
func iconButton(c *ui.Context, icon *ui.SVG, tooltip string) ui.Element {
	return iconButtonState(c, icon, tooltip, false)
}

func iconButtonState(c *ui.Context, icon *ui.SVG, tooltip string, disabled bool) ui.Element {
	btn := ui.Button(c, "").Width(30).Height(28).Shrink(0).Radius(8).Padding(0).
		Disabled(disabled).Label(tooltip).Tooltip(tooltip)
	if disabled {
		btn.Background(ui.RGBA(255, 255, 255, 0.03)).Border(1, line.Alpha(0.55))
	} else {
		btn.Background(glassPillBg).Border(1, glassPillBorder)
	}
	return btn.Children(func() {
		ic := ui.Icon(c, icon).Size(14, 14)
		if disabled {
			ic.TextColor(muted.Alpha(0.42))
		} else {
			ic.TextColor(ink.Alpha(0.85))
		}
	})
}

func dragGripHandle(c *ui.Context, tooltip string, disabled bool) ui.Element {
	col := muted.Alpha(0.75)
	if disabled {
		col = muted.Alpha(0.28)
	}
	grip := ui.Row(c).Width(22).Height(26).Shrink(0).Radius(6).Center().
		Label(tooltip).Tooltip(tooltip)
	if !disabled {
		grip.Cursor(ui.CursorPointer)
	}
	return grip.Children(func() {
		ui.Icon(c, iconDrag).Size(14, 14).TextColor(col)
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
				metric(c, "活动路由", strconv.Itoa(len(a.snapshot.Routes)), platformOSDisplayName()+" IPv4", blue)
				fourthMetric()
			})
		} else {
			ui.Row(c).FillWidth().Gap(10).Children(func() {
				metric(c, a.displayWiredName(), connectionText(upWired), a.wired, statusColor(upWired))
				secondMetric()
				metric(c, "活动路由", strconv.Itoa(len(a.snapshot.Routes)), platformOSDisplayName()+" IPv4", blue)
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
	pendingRules := a.RulePendingChanges()
	if !a.envProbe.ProbedAt.IsZero() && env.ProxyState == EnvProxyNotInstalled &&
		len(a.subscriptions) == 0 && !a.subscriptionCardExpanded && !a.subscriptionFormOpen &&
		a.ruleFormError == "" && a.ruleFormNotice == "" && pendingRules == 0 {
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
		if pendingRules > 0 || a.rulePreviewOpen || a.ruleFormError != "" || a.ruleFormNotice != "" {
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

var settingsTabTitles = []string{"常规", "透明网关", "网络与备份"}

func settingsIssueTab(key string) int {
	switch key {
	case "wiredName", "wifiName", "wifiSSID":
		return settingsTabGeneral
	case "gatewayUpstreamProxy", "proxyDiscovery":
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
	ui.Row(c).FillWidth().Shrink(0).AlignItems(ui.Center).Children(func() {
		ui.Row(c).Shrink(0).Padding(3).Gap(3).Radius(11).Background(glassPillBg).Border(1, glassPillBorder).
			InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.10)).AlignItems(ui.Center).Children(func() {
			for idx, title := range settingsTabTitles {
				idx, title := idx, title
				active := a.settingsTab == idx
				label := title
				if tabErrors[idx] > 0 {
					label = fmt.Sprintf("%s (%d)", title, tabErrors[idx])
				}
				btn := ui.Button(c, label).Height(30).Radius(8).Shrink(0)
				if active {
					btn.Background(glassNavActive).Border(1, glassNavBorder).TextColor(ink)
				} else if tabErrors[idx] > 0 {
					btn.Background(ui.Transparent).Border(1, danger.Alpha(0.45)).TextColor(danger)
				} else {
					btn.Background(ui.Transparent).Border(0, ui.Transparent).TextColor(muted)
				}
				btn.OnClick(func() {
					if a.settingsTab != idx {
						a.settingsTab = idx
						a.pageScroll.Y = 0
					}
				})
			}
		})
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
			a.settingsPrimaryLineCard(c)
			if twoCol {
				ui.Row(c).FillWidth().Gap(14).AlignItems(ui.Stretch).Children(func() {
					ui.Column(c).Grow(1).MinWidth(0).Children(func() {
						a.settingsStartupCard(c, issues).Grow(1)
					})
					ui.Column(c).Grow(1).MinWidth(0).Children(func() {
						a.appearanceCard(c).Grow(1)
					})
				})
			} else {
				a.settingsStartupCard(c, issues)
				a.appearanceCard(c)
			}
		case settingsTabProxy:
			a.settingsFlClashCard(c, issues)
			if !a.proxyCoreDisabled {
				a.settingsGatewayDNSCard(c)
			}
		case settingsTabNetwork:
			if twoCol {
				ui.Row(c).FillWidth().Gap(14).AlignItems(ui.Stretch).Children(func() {
					ui.Column(c).Grow(1).MinWidth(0).Children(func() {
						a.settingsNetworkCardWithIssues(c, issues).Grow(1)
					})
					ui.Column(c).Grow(1).MinWidth(0).Children(func() {
						a.settingsAdvancedNetworkCard(c, issues).Grow(1)
					})
				})
			} else {
				a.settingsNetworkCardWithIssues(c, issues)
				a.settingsAdvancedNetworkCard(c, issues)
			}
			a.settingsBackupAndHistoryCard(c, issues)
		}
	})
}

const settingsCustomChoiceLabel = "自定义…"

func (a *App) settingsStartupCard(c *ui.Context, issues []settingsIssue) ui.Element {
	return cardIcon(c, iconPower, "启动与无线", "", func() {
		if ui.Checkbox(c, &a.startupEnabled, "开机自启").
			Disabled(a.busy || a.startup == nil).Changed() {
			a.setStartup(a.startupEnabled)
		}
		if ui.Checkbox(c, &a.silentStart, "静默启动").Changed() {
			a.setSilentStart(a.silentStart)
		}
		ui.Checkbox(c, &a.autoConnectWifi, "自动连接无线网络")
		if a.autoConnectWifi {
			const unsetLabel = "未选择"
			options := make([]string, 0, len(a.savedWifiProfiles)+2)
			options = append(options, unsetLabel)
			curSSID := strings.TrimSpace(a.wifiAutoConnectSSID)
			inSaved := false
			for _, name := range a.savedWifiProfiles {
				options = append(options, name)
				if name == curSSID {
					inSaved = true
				}
			}
			options = append(options, settingsCustomChoiceLabel)

			selected := unsetLabel
			switch {
			case a.customWifiInput || (curSSID != "" && !inSaved):
				selected = settingsCustomChoiceLabel
			case curSSID != "":
				selected = curSSID
			}
			if settingsSelect(c, &selected, "目标无线网络", options, 0, settingsIssueFor(issues, "wifiSSID")).Changed() {
				switch selected {
				case unsetLabel:
					a.customWifiInput = false
					a.wifiAutoConnectSSID = ""
				case settingsCustomChoiceLabel:
					a.customWifiInput = true
				default:
					a.customWifiInput = false
					a.wifiAutoConnectSSID = selected
				}
			}
			if a.customWifiInput || (curSSID != "" && !inSaved) {
				settingsInput(c, &a.wifiAutoConnectSSID, "无线网络名称", "输入已保存的 Wi-Fi 名称", 0, settingsIssueFor(issues, "wifiSSID"))
			}
			if strings.TrimSpace(a.wifiAutoConnectSSID) != "" && !a.wifiLocationAllowed {
				ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
					ui.Text(c, "位置服务未开启").FontSize(fontCaption).TextColor(warning)
					ui.Button(c, "修复").OnClick(a.fixWifiLocationAccess)
				})
			}
		}
	})
}

type settingsNICDrag struct {
	ID string
}

func (a *App) ensureEgressEditor() *DefaultEgressEditor {
	if a.egressEdit != nil {
		return a.egressEdit
	}
	var applied []EgressPreference
	if a.scheme != nil {
		applied = a.scheme.DefaultEgress
	}
	if ed, err := OpenDefaultEgressEditor(a.engine.Store.Root, applied); err == nil {
		a.egressEdit = ed
	}
	return a.egressEdit
}

func (a *App) settingsPhysicalPriorityOrder() []EgressPreference {
	_, order := a.cachedPhysicalLines()
	return order
}

func (a *App) applySettingsNICOrder() {
	if a.busy {
		return
	}
	ed := a.ensureEgressEditor()
	order := a.settingsPhysicalPriorityOrder()
	if len(order) == 0 {
		a.status = "未检测到可用物理网卡"
		return
	}
	if ed != nil && len(ed.Working) == 0 {
		_ = ed.ReplaceOrder(order)
	}
	// Keep in-memory wired/wifi aligned with the new #1 / #2 physical slots.
	tempScheme := a.buildSchemeFromOrder(a.snapshot, order, a.startupEnabled)
	a.wired = tempScheme.WiredName
	a.wifi = tempScheme.WifiName
	a.manualSingleNIC = tempScheme.WifiID == ""
	a.syncAdapterChoices()
	targetMode := "split"
	if a.scheme != nil && a.scheme.Mode != "" {
		targetMode = a.scheme.Mode
	}
	a.applyMode(targetMode)
}

func (a *App) settingsPrimaryLineCard(c *ui.Context) {
	width, _ := c.Size()
	compactRow := width < 920
	lines, order := a.cachedPhysicalLines()
	dirty := a.egressEdit != nil && a.egressEdit.Dirty
	secondaryCard(c, iconLines, "主线路与多网卡优先级", "", func() {
		if !dirty && len(order) > 1 {
			ui.Button(c, "按联网状态推荐排序").Height(26).Radius(7).Shrink(0).Disabled(a.busy).OnClick(func() {
				if ed := a.ensureEgressEditor(); ed != nil {
					_ = ed.ResetPhysicalOrder(a.snapshot, RecommendedPhysicalOrder(a.snapshot))
					a.status = "已按当前联网状态重排，点击「应用主线路顺序」生效"
				}
			})
		}
	}, func() {
		if len(order) == 0 {
			ui.Text(c, "未检测到物理网卡，请连接网线或 Wi-Fi 后刷新。").FontSize(fontSmall).TextColor(muted)
			return
		}
		ui.Column(c).FillWidth().Gap(6).Children(func() {
			for idx, item := range lines {
				idx, pref := idx, item.pref
				found := item.found
				osName := item.osName
				name := a.adapterDisplayNameByID(pref.ID, osName)
				hasCustomName := a.adapterCustomName(pref.ID) != ""
				kindLabel := item.kindLabel
				online := item.online
				hasDefault := item.hasDefault
				stateText, stateColor := "未连接", muted
				if !found {
					stateText, stateColor = "已移除", warning
				} else if hasDefault {
					stateText, stateColor = "已联网", healthyGreen
				} else if online {
					stateText, stateColor = "仅内网", warning
				}
				nameTip := name + "\n系统网卡：" + osName + "\n" + pref.ID
				if found && item.desc != "" {
					nameTip = name + "\n系统网卡：" + osName + "\n" + item.desc + "\n" + pref.ID
				}
				isPrimary := idx == 0
				isRenaming := a.renamingAdapterID == pref.ID
				rowBg := raised.Alpha(0.55)
				rowBorder := line
				if isPrimary {
					rowBg = teal.Alpha(0.09)
					rowBorder = teal.Alpha(0.42)
				}
				rowCard := ui.Column(c).FillWidth().Padding(8, 10).Gap(8).Radius(9).
					Background(rowBg).Border(1, rowBorder)
				if !a.busy && len(order) > 1 {
					if payload, ok := ui.Drop[settingsNICDrag](rowCard); ok && payload.ID != pref.ID {
						if ed := a.ensureEgressEditor(); ed != nil {
							if moveErr := ed.MovePhysicalTo(a.snapshot, payload.ID, idx); moveErr != nil {
								a.status = "调整优先级失败：" + moveErr.Error()
							} else {
								a.status = "已调整网卡优先级，点击「应用主线路顺序」生效"
							}
						}
					}
					if _, over := ui.DragOver[settingsNICDrag](rowCard); over {
						rowCard.Border(1.5, teal)
					}
				}
				rowCard.Children(func() {
					rowBox := ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center)
					if compactRow {
						rowBox.Wrap()
					}
					rowBox.Children(func() {
						if len(order) > 1 {
							handle := dragGripHandle(c, "拖拽排序", a.busy)
							if !a.busy {
								handle.Drag(settingsNICDrag{ID: pref.ID})
							}
						}
						badge := "#" + strconv.Itoa(idx+1) + " 备用"
						badgeColor := muted
						if isPrimary {
							badge = "#1 主线路"
							badgeColor = teal
						}
						ui.Row(c).Width(76).Shrink(0).Center().Padding(3, 6).Radius(6).Background(badgeColor.Alpha(0.14)).Children(func() {
							ui.Text(c, badge).FontSize(fontCaption).Bold().TextColor(badgeColor).SingleLine()
						})
						ui.Row(c).Grow(1).MinWidth(120).Gap(6).AlignItems(ui.Center).Tooltip(nameTip).Children(func() {
							if name != osName {
								ui.Text(c, name).FontSize(fontSmall).Bold().SingleLine().Shrink(1).MinWidth(0)
								ui.Text(c, "("+osName+")").FontSize(fontCaption).TextColor(muted).SingleLine().Shrink(0)
							} else {
								ui.Text(c, name).FontSize(fontSmall).Bold().SingleLine().Shrink(1).MinWidth(0)
							}
							renameTip := "自定义网卡名称"
							if hasCustomName {
								renameTip = "修改或还原自定义名称"
							}
							iconButtonState(c, iconEdit, renameTip, a.busy).Width(24).Height(24).Label("自定义网卡名称 · " + name).OnClick(func() {
								if a.renamingAdapterID == pref.ID {
									a.renamingAdapterID = ""
									a.renamingAdapterText = ""
								} else {
									a.renamingAdapterID = pref.ID
									a.renamingAdapterText = a.adapterCustomName(pref.ID)
								}
							})
						})
						ui.Text(c, kindLabel).Width(36).FontSize(fontCaption).TextColor(muted).SingleLine().Shrink(0)
						ui.Text(c, stateText).Width(54).FontSize(fontCaption).TextColor(stateColor).SingleLine().Shrink(0)
						ui.Row(c).Shrink(0).Gap(6).AlignItems(ui.Center).Children(func() {
							if len(order) > 1 {
								if isPrimary {
									ui.Row(c).Width(104).Height(26).Shrink(0).Center().Radius(7).
										Background(teal.Alpha(0.10)).Children(func() {
										ui.Text(c, "当前主线路").FontSize(fontCaption).TextColor(teal).SingleLine()
									})
								} else {
									ui.Button(c, "设为主线路").Width(104).Height(26).Radius(7).Shrink(0).Disabled(a.busy).OnClick(func() {
										if ed := a.ensureEgressEditor(); ed != nil {
											if setErr := ed.SetPhysicalPrimary(a.snapshot, pref.ID, osName); setErr != nil {
												a.status = "设置主线路失败：" + setErr.Error()
											} else {
												a.status = fmt.Sprintf("草稿：已将 %s 设为 #1 主线路，点击「应用主线路顺序」生效", name)
											}
										}
									})
								}
								iconButtonState(c, iconUp, "上移", a.busy || idx == 0).Label("上移 · " + name).OnClick(func() {
									if ed := a.ensureEgressEditor(); ed != nil {
										if moveErr := ed.MovePhysical(a.snapshot, pref.ID, -1); moveErr != nil {
											a.status = "调整优先级失败：" + moveErr.Error()
										} else {
											a.status = "已调整网卡优先级，点击「应用主线路顺序」生效"
										}
									}
								})
								iconButtonState(c, iconDown, "下移", a.busy || idx == len(order)-1).Label("下移 · " + name).OnClick(func() {
									if ed := a.ensureEgressEditor(); ed != nil {
										if moveErr := ed.MovePhysical(a.snapshot, pref.ID, 1); moveErr != nil {
											a.status = "调整优先级失败：" + moveErr.Error()
										} else {
											a.status = "已调整网卡优先级，点击「应用主线路顺序」生效"
										}
									}
								})
							}
						})
					})
					if isRenaming {
						ui.Row(c).FillWidth().Wrap().Gap(8).AlignItems(ui.Center).Padding(2, 0, 0, 0).Children(func() {
							input := ui.TextInput(c, &a.renamingAdapterText).
								Label("自定义名称").
								Placeholder("输入自定义名称，留空恢复系统名「" + osName + "」").
								Grow(1).MinWidth(180)
							if input.Submitted() && !a.busy {
								a.setAdapterCustomName(pref.ID, a.renamingAdapterText)
							}
							primaryButton(c, "保存").Height(28).Shrink(0).Disabled(a.busy).OnClick(func() {
								a.setAdapterCustomName(pref.ID, a.renamingAdapterText)
							})
							if hasCustomName {
								ui.Button(c, "还原默认").Height(28).Radius(8).Shrink(0).Disabled(a.busy).OnClick(func() {
									a.setAdapterCustomName(pref.ID, "")
								})
							}
							ui.Button(c, "取消").Height(28).Radius(8).Shrink(0).OnClick(func() {
								a.renamingAdapterID = ""
								a.renamingAdapterText = ""
							})
						})
					}
				})
			}
		})
		if dirty || a.scheme == nil {
			ui.Row(c).FillWidth().Wrap().Gap(8).AlignItems(ui.Center).Padding(4, 0, 0, 0).Children(func() {
				if dirty {
					ui.Text(c, "优先级草稿未应用").FontSize(fontCaption).TextColor(warning)
					ui.Button(c, "恢复").Height(28).Radius(8).Disabled(a.busy).OnClick(func() {
						if err := a.egressEdit.Reset(); err != nil {
							a.status = "恢复失败：" + err.Error()
						} else {
							a.status = "已恢复已应用的主线路顺序"
						}
					})
				}
				ui.Box(c).Grow(1)
				primaryButtonState(c, "应用主线路顺序", a.busy).Height(28).OnClick(a.applySettingsNICOrder)
			})
		}
	})
}

func (a *App) settingsFlClashCard(c *ui.Context, issues []settingsIssue) {
	cardIcon(c, iconPlug, "透明网关与代理转发", "", func() {
		enabled := !a.proxyCoreDisabled
		if ui.Checkbox(c, &enabled, "启用透明网关").Changed() {
			a.proxyCoreDisabled = !enabled
			a.gatewayEnabled = enabled
		}
		if a.proxyCoreDisabled {
			return
		}

		// 1. Tier-1 Upstream Proxy selector (auto-detected local SOCKS5/HTTP listeners + TUN fallback + custom).
		const autoTUNLabel = "自动走代理 TUN 网卡"
		curUpstream := strings.TrimSpace(a.gatewayUpstreamProxy)
		upstreamOpts := make([]string, 0, len(a.detectedProxyListeners)+2)
		upstreamOptAddr := make(map[string]string, len(a.detectedProxyListeners))
		upstreamOpts = append(upstreamOpts, autoTUNLabel)
		matchedUpstreamLabel := ""
		for _, ln := range a.detectedProxyListeners {
			lbl := fmt.Sprintf("%s (%s)", ln.Addr, ln.ProcessName)
			upstreamOpts = append(upstreamOpts, lbl)
			upstreamOptAddr[lbl] = ln.Addr
			if strings.EqualFold(curUpstream, ln.Addr) ||
				strings.EqualFold(curUpstream, "socks5://"+ln.Addr) ||
				strings.EqualFold(curUpstream, "http://"+ln.Addr) {
				matchedUpstreamLabel = lbl
			}
		}
		upstreamOpts = append(upstreamOpts, settingsCustomChoiceLabel)

		upstreamSel := autoTUNLabel
		switch {
		case a.customUpstreamInput || (curUpstream != "" && matchedUpstreamLabel == ""):
			upstreamSel = settingsCustomChoiceLabel
		case matchedUpstreamLabel != "":
			upstreamSel = matchedUpstreamLabel
		}
		if settingsSelect(c, &upstreamSel, "默认上游代理", upstreamOpts, 0, settingsIssueFor(issues, "gatewayUpstreamProxy")).Changed() {
			switch upstreamSel {
			case autoTUNLabel:
				a.customUpstreamInput = false
				a.gatewayUpstreamProxy = ""
			case settingsCustomChoiceLabel:
				a.customUpstreamInput = true
			default:
				a.customUpstreamInput = false
				if addr, ok := upstreamOptAddr[upstreamSel]; ok {
					a.gatewayUpstreamProxy = addr
				}
			}
		}
		if a.customUpstreamInput || (curUpstream != "" && matchedUpstreamLabel == "") {
			settingsInput(c, &a.gatewayUpstreamProxy, "自定义上游地址", "127.0.0.1:7890 / socks5://... / http://...", 0, settingsIssueFor(issues, "gatewayUpstreamProxy"))
		}

		// 2. Tier-2 Default Proxy TUN adapter selector (directly visible; handles multiple proxy apps cleanly).
		candidates := listGatewayProxyTUNCandidates(a.engine.Store.Root, a.snapshot, a.appSettings)
		onlineCount := 0
		firstOnlineName := ""
		for _, ad := range candidates {
			if ad.Up {
				onlineCount++
				if firstOnlineName == "" {
					firstOnlineName = ad.Name
				}
			}
		}
		autoProxyTUNLabel := "自动识别"
		if onlineCount == 1 && firstOnlineName != "" {
			autoProxyTUNLabel = "自动识别 (" + firstOnlineName + ")"
		} else if onlineCount > 1 {
			autoProxyTUNLabel = fmt.Sprintf("自动识别（检测到 %d 个代理 TUN）", onlineCount)
		}
		tunOpts := make([]string, 0, len(candidates)+2)
		tunOptValue := make(map[string]string, len(candidates)+1)
		tunOpts = append(tunOpts, autoProxyTUNLabel)
		curTUN := strings.TrimSpace(a.proxyTunnelInterface)
		matchedTUNLabel := ""
		for _, ad := range candidates {
			ip := firstUsableAdapterIPv4(ad.Addresses)
			lbl := ad.Name
			if ip.IsValid() {
				lbl = fmt.Sprintf("%s (%s)", ad.Name, ip.String())
			}
			if !ad.Up {
				lbl += " · 离线"
			}
			tunOpts = append(tunOpts, lbl)
			tunOptValue[lbl] = ad.Name
			if curTUN != "" && adapterMatchesInterface(ad, curTUN) {
				matchedTUNLabel = lbl
			}
		}
		if curTUN != "" && matchedTUNLabel == "" {
			lbl := curTUN + " · 未在线"
			tunOpts = append(tunOpts, lbl)
			tunOptValue[lbl] = curTUN
			matchedTUNLabel = lbl
		}
		tunSel := autoProxyTUNLabel
		if matchedTUNLabel != "" {
			tunSel = matchedTUNLabel
		}
		if settingsSelect(c, &tunSel, "默认代理 TUN 网卡", tunOpts, 0, settingsIssueFor(issues, "proxyDiscovery")).Changed() {
			if tunSel == autoProxyTUNLabel {
				a.proxyTunnelInterface = ""
			} else if val, ok := tunOptValue[tunSel]; ok {
				a.proxyTunnelInterface = val
			}
		}

		// 3. Optional extra anti-loop process selector under collapsed Advanced.
		ui.Collapsible(c, "高级", &a.showCustomProxyParams, func() {
			const autoExeLabel = "自动识别"
			curExe := strings.TrimSpace(a.proxyExecutableName)
			exeOpts := []string{autoExeLabel}
			seenExe := map[string]bool{}
			matchedExe := ""
			for _, ln := range a.detectedProxyListeners {
				name := strings.TrimSpace(ln.ProcessName)
				if name == "" || seenExe[strings.ToLower(name)] {
					continue
				}
				seenExe[strings.ToLower(name)] = true
				exeOpts = append(exeOpts, name)
				if strings.EqualFold(curExe, name) {
					matchedExe = name
				}
			}
			exeOpts = append(exeOpts, settingsCustomChoiceLabel)
			exeSel := autoExeLabel
			switch {
			case a.customProxyExeInput || (curExe != "" && matchedExe == ""):
				exeSel = settingsCustomChoiceLabel
			case matchedExe != "":
				exeSel = matchedExe
			}
			if settingsSelect(c, &exeSel, "额外防回环代理进程", exeOpts, 0, "").Changed() {
				switch exeSel {
				case autoExeLabel:
					a.customProxyExeInput = false
					a.proxyExecutableName = ""
				case settingsCustomChoiceLabel:
					a.customProxyExeInput = true
				default:
					a.customProxyExeInput = false
					a.proxyExecutableName = exeSel
				}
			}
			if a.customProxyExeInput || (curExe != "" && matchedExe == "") {
				settingsInput(c, &a.proxyExecutableName, "自定义进程名", "如 sing-box.exe", 0, "")
			}
		})
	})
}

func (a *App) settingsGatewayDNSCard(c *ui.Context) {
	cardIcon(c, iconGlobe, "透明网关 DNS", "", func() {
		a.dnsPage(c)
		ui.Row(c).FillWidth().Children(func() {
			ui.Box(c).Grow(1)
			primaryButton(c, "保存并应用 DNS").Disabled(a.busy).OnClick(a.saveDNSSettings)
		})
	})
}

func (a *App) settingsNetworkCard(c *ui.Context) {
	a.settingsNetworkCardWithIssues(c, a.settingsValidation())
}

func (a *App) settingsNetworkCardWithIssues(c *ui.Context, issues []settingsIssue) ui.Element {
	return cardIcon(c, iconShield, "网络保护", "", func() {
		ui.Checkbox(c, &a.autoFallback, "线路故障自动切换")
		if !a.proxyCoreDisabled {
			ui.Checkbox(c, &a.protectProxyEgress, "防回环出口保护")
			ui.Checkbox(c, &a.blockIPv6Egress, "拦截 IPv6 默认出口")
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
	secondaryCard(c, iconArchive, "配置备份与恢复", "", func() {
		ui.Button(c, "立即备份").Height(28).Radius(8).Shrink(0).Disabled(a.busy).OnClick(a.createConfigurationBackupNow)
		ui.Button(c, "导出配置").Height(28).Radius(8).Shrink(0).Disabled(a.busy).OnClick(a.exportConfigurationBackup)
		ui.Button(c, "导入恢复").Height(28).Radius(8).Shrink(0).Disabled(a.busy).OnClick(a.importConfigurationBackup)
	}, func() {
		info := a.configBackupInfo
		infoColor := teal
		if info == "" || info == "尚未创建本地备份" {
			info = backupDir
			infoColor = muted
		}
		ui.Text(c, info).FontSize(fontCaption).TextColor(infoColor).SingleLine().Tooltip(info)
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
			ui.Button(c, "查询").Width(84).Height(34).Radius(9).Shrink(0).Disabled(a.busy).OnClick(a.queryRoute)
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
					modeLabel, modeColor := a.modeStatus()
					diagStatPill(c, modeLabel, modeColor)
					order := a.settingsPhysicalPriorityOrder()
					if len(order) > 0 {
						pOS := order[0].Name
						pUp := false
						pDefault := false
						if ad, err := a.snapshot.Adapter(order[0].ID); err == nil {
							if ad.Name != "" {
								pOS = ad.Name
							}
							pUp = ad.Up
							pDefault = pUp && egressHasDefaultRoute(a.snapshot, ad.ID)
						}
						pName := a.adapterDisplayNameByID(order[0].ID, pOS)
						col := muted
						txt := "主 · " + pName + " 断开"
						if pUp && pDefault {
							col = blue
							txt = "主 · " + pName + " 在线"
						} else if pUp {
							col = warning
							txt = "主 · " + pName + " 仅内网"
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
				primaryButtonState(c, btnLabel, a.diagnosticRunning).Height(32).OnClick(a.runNetworkDiagnostics)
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
	cardIcon(c, iconRoute, "流向实测", "", func() {
		ui.Row(c).FillWidth().Wrap().Gap(8).AlignItems(ui.End).Children(func() {
			target := formInput(c, &a.simulationInput, "目标", "域名 / IP / 程序路径", 0)
			ui.Select(c, &a.simulationKind, []string{"自动", "域名", "IP", "程序"}).Label("类型").Width(96)
			ui.Button(c, "实测").Width(84).Height(34).Radius(9).Shrink(0).Disabled(a.simulationRunning).OnClick(a.runSimulation)
			if target.Submitted() && !a.simulationRunning {
				a.runSimulation()
			}
		})
		if a.simulationResult.Input != "" {
			res := a.simulationResult
			summaryCol := teal
			borderCol := line
			if res.Diverged {
				summaryCol = danger
				borderCol = danger.Alpha(0.45)
			}
			ui.Column(c).FillWidth().Gap(6).Padding(10, 12).Radius(9).Background(raised).Border(1, borderCol).Children(func() {
				ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
					ui.Text(c, simulationSummary(res)).FontSize(fontSmall).Bold().TextColor(summaryCol).Grow(1).MinWidth(0)
					iconButton(c, iconCollapse, "关闭实测结果").Disabled(a.simulationRunning).OnClick(func() { a.simulationResult = SimulationResult{} })
				})
				ui.Text(c, "实际出口："+fallbackText(a.displayAdapterName(res.Adapter), "默认线路")).FontSize(fontCaption).TextColor(muted)
				if res.LiveChecked && res.Diverged && res.ExpectedAdapter != "" {
					ui.Text(c, "配置预期："+fallbackText(res.ExpectedLine, "直连")+" → "+a.displayAdapterName(res.ExpectedAdapter)).FontSize(fontCaption).TextColor(warning)
				}
				if len(res.ResolvedIPs) > 0 {
					dnsText := "DNS 解析：" + strings.Join(res.ResolvedIPs, ", ")
					dnsCol := muted
					if res.ResolvedFakeIP {
						dnsText += "（Fake-IP）"
						dnsCol = warning
					}
					ui.Text(c, dnsText).FontSize(fontCaption).TextColor(dnsCol)
				}
				if res.OSRoutePrefix != "" {
					ui.Text(c, fmt.Sprintf("系统路由：%s → %s（%s）", res.OSRoutePrefix, a.displayAdapterName(res.OSRouteAdapter), fallbackText(res.OSRouteNextHop, "直连"))).FontSize(fontCaption).TextColor(muted)
				}
				if res.ProxyLiveMatched != "" {
					ui.Text(c, "代理内核实测："+res.ProxyLiveMatched).FontSize(fontCaption).TextColor(muted)
				}
				if res.DuplicateRule != "" {
					ui.Text(c, "重复规则："+res.DuplicateRule).FontSize(fontCaption).TextColor(warning)
				}
				if res.Note != "" {
					ui.Text(c, res.Note).FontSize(fontCaption).TextColor(warning)
				}
				for _, step := range res.Steps {
					ui.Text(c, "· "+step).FontSize(fontCaption).TextColor(muted)
				}
			})
		}
	})
}

func (a *App) speedProbeCard(c *ui.Context) {
	cardIcon(c, iconBolt, "路径测速", "", func() {
		speedPlaceholder := "留空使用默认测速地址"
		if !a.proxyCoreDisabled {
			speedPlaceholder = "留空使用默认节点测速"
		}
		ui.Row(c).FillWidth().Gap(8).AlignItems(ui.End).Children(func() {
			url := formInput(c, &a.speedURL, "测速地址", speedPlaceholder, 0)
			ui.Button(c, "开始测速").Width(84).Height(34).Radius(9).Shrink(0).Disabled(a.diagnosticRunning).OnClick(a.runSpeedProbe)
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
	cardIcon(c, iconPulse, "路径 MTU 探测", "", func() {
		ui.Row(c).FillWidth().Gap(8).AlignItems(ui.End).Children(func() {
			host := formInput(c, &a.mtuHost, "目标主机", "留空使用默认探测目标", 0)
			ui.Button(c, "开始探测").Width(84).Height(34).Radius(9).Shrink(0).Disabled(a.diagnosticRunning).OnClick(a.runPathMTU)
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

type settingsPresetOption struct {
	label string
	value string
}

var diagDNSHostPresets = []settingsPresetOption{
	{label: "默认 (www.baidu.com)", value: ""},
	{label: "www.qq.com", value: "www.qq.com"},
	{label: "www.google.com", value: "www.google.com"},
	{label: "github.com", value: "github.com"},
}

var diagDelayURLPresets = []settingsPresetOption{
	{label: "默认 (gstatic 204)", value: ""},
	{label: "Cloudflare 204", value: "https://cp.cloudflare.com/generate_204"},
	{label: "Google 204", value: "https://www.google.com/generate_204"},
}

func renderPresetSelectOrInput(c *ui.Context, value *string, customFlag *bool, label, customPlaceholder string, presets []settingsPresetOption, issue string) {
	opts := make([]string, 0, len(presets)+1)
	byLabel := make(map[string]string, len(presets))
	cur := strings.TrimSpace(*value)
	matchedLabel := ""
	for _, p := range presets {
		opts = append(opts, p.label)
		byLabel[p.label] = p.value
		if strings.EqualFold(cur, p.value) {
			matchedLabel = p.label
		}
	}
	opts = append(opts, settingsCustomChoiceLabel)

	sel := presets[0].label
	switch {
	case *customFlag || (cur != "" && matchedLabel == ""):
		sel = settingsCustomChoiceLabel
	case matchedLabel != "":
		sel = matchedLabel
	}
	if settingsSelect(c, &sel, label, opts, 0, issue).Changed() {
		if sel == settingsCustomChoiceLabel {
			*customFlag = true
		} else {
			*customFlag = false
			*value = byLabel[sel]
		}
	}
	if *customFlag || (cur != "" && matchedLabel == "") {
		settingsInput(c, value, "自定义"+label, customPlaceholder, 0, issue)
	}
}

func (a *App) settingsAdvancedNetworkCard(c *ui.Context, issues []settingsIssue) ui.Element {
	return cardIcon(c, iconSliders, "网络诊断目标", "", func() {
		ui.Column(c).FillWidth().Gap(10).Children(func() {
			renderPresetSelectOrInput(c, &a.diagnosticsDNSHost, &a.customDiagHostInput, "解析诊断域名", "如 example.com", diagDNSHostPresets, settingsIssueFor(issues, "diagnosticsTargets"))
			renderPresetSelectOrInput(c, &a.diagnosticsDelayURL, &a.customDiagDelayInput, "延迟测试地址", "如 https://cp.cloudflare.com/generate_204", diagDelayURLPresets, "")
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
	if a.proxyCoreDisabled {
		if a.scheme.Mode == "wifi" || a.currentEffectiveMode() == "wifi" {
			return "备用线路承载", blue
		}
		return "通用网络路由", teal
	}
	if a.scheme.Mode == "wifi" || a.currentEffectiveMode() == "wifi" {
		if effectiveModeDirect(a.scheme.Mode, "wifi") {
			return "仅无线（直连）", blue
		}
		return "仅无线", blue
	}
	if a.scheme.Mode == "wired" {
		return "主线路直连", warning
	}
	return "智能分流", teal
}

func (a *App) effectiveModeLabel() string {
	if a.scheme == nil || !a.scheme.Enabled {
		return "未启用"
	}
	if a.proxyCoreDisabled {
		if a.scheme.Mode == "wifi" || a.currentEffectiveMode() == "wifi" {
			return "备用线路"
		}
		return "通用网络路由"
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
	if a.proxyCoreDisabled {
		primaryLabel := a.topologyAdapterLabel(a.wired)
		secondaryLabel := a.topologyAdapterLabel(a.wifi)
		if a.scheme.Mode == "wifi" || effective == "wifi" {
			return "备用线路承载 · " + fallbackText(secondaryLabel, a.displayWifiName())
		}
		if a.hasSecondaryWifi() && a.adapterUp(a.wifi) {
			return "通用网络路由 · 主 " + fallbackText(primaryLabel, a.displayWiredName()) + " / 备 " + fallbackText(secondaryLabel, a.displayWifiName())
		}
		return "通用网络路由 · " + fallbackText(primaryLabel, a.displayWiredName())
	}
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
