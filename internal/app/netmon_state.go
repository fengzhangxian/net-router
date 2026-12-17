package app

import (
	"fmt"
	"net-router/internal/logging"
	"net-router/internal/netmon"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo/ui"
)

const (
	netMonTabLive    = 0
	netMonTabHistory = 1

	netMonViewByProgram = 0
	netMonViewDetails   = 1
)

var (
	netMonTabTitles     = []string{"实时监控", "历史记录"}
	netMonViewTitles    = []string{"按程序聚合", "明细列表"}
	netMonProtoOptions  = []string{"全部协议", "TCP", "UDP"}
	netMonRangeOptions  = []string{"今天", "近 3 天", "近 7 天", "全部保留"}
	netMonRetainOptions = []string{"保留 7 天", "保留 14 天", "保留 30 天"}
)

type netMonProgRowView struct {
	ready     bool
	CountText string
	StatsText string
	TimeText  string
}

type netMonAggRowView struct {
	ready       bool
	ProcessTip  string
	CanDragProc bool
	DomainText  string
	HasDomain   bool
	RoutePath   string
	RouteKind   string
	RouteTip    string
	SpeedText   string
	SpeedActive bool
	SpeedHigh   bool
	Target      string
	DragIP      string
	CanDragIP   bool
	CountText   string
	TimeText    string
	TimeTip     string
	CopyVal     string
	CopyLabel   string
	CopyTip     string
}

type netMonLiveEventView struct {
	ready       bool
	TimeText    string
	ProcessTip  string
	CanDragProc bool
	DomainText  string
	HasDomain   bool
	RoutePath   string
	RouteKind   string
	RouteTip    string
	SpeedText   string
	SpeedActive bool
	SpeedHigh   bool
	Target      string
	DragIP      string
	CanDragIP   bool
	CopyVal     string
	CopyLabel   string
	CopyTip     string
}

type netMonitorUIState struct {
	Tab             int
	ViewMode        int
	Filter          string
	ProtocolChoice  string
	DomainOnly             bool
	LiveSelectedProgram    string
	HistorySelectedProgram string
	HistoryRange           string
	RetentionChoice        string

	HistoryLoaded   bool
	HistoryLoading  bool
	HistoryDirty    bool
	HistoryError    string
	HistorySnap     netmon.HistorySnapshot
	HistoryLoadedAt time.Time
	LastHistoryKey  string
	HistoryGen           uint64
	historyReqSeq        uint64
	historyFilterMu      sync.Mutex
	historyFilterTimer   *time.Timer
	historyFilterPending bool

	AutoStart  bool
	SNIEnabled bool
	Retention  int

	// Virtualized list states (render only visible rows at 60fps; split per tab
	// so switching between Live and History never carries stale scroll anchors).
	liveProgListState     ui.ListState
	histProgListState     ui.ListState
	liveProgItemListState ui.ListState
	histProgItemListState ui.ListState
	liveDetailListState   ui.ListState
	histDetailListState   ui.ListState

	// Revision-keyed caches so steady-state frames do zero snapshot rebuilds,
	// zero fmt.Sprintf, and zero Time.Format calls.
	liveCacheRev        uint64
	liveCacheSec        int64
	liveCacheActiveRate bool
	liveCacheFilter     netmon.Filter
	liveCacheSnap       netmon.LiveSnapshot
	liveProgViews       []netMonProgRowView
	liveEventViews      []netMonLiveEventView
	liveItemCacheProc   string
	liveItemCacheLen    int
	liveItemViews       []netMonAggRowView

	histCacheGen        uint64
	histCacheLen        int
	histCacheFirstProc  string
	histCacheFirstDom   string
	histCacheFirstCount int64
	histCacheFirstLast  time.Time
	histProgViews       []netMonProgRowView
	histDetailViews     []netMonAggRowView
	histItemCacheProc   string
	histItemCacheLen    int
	histItemViews       []netMonAggRowView
}

func defaultNetMonitorUIState() netMonitorUIState {
	return netMonitorUIState{
		Tab:                   netMonTabLive,
		ViewMode:              netMonViewByProgram,
		ProtocolChoice:        "全部协议",
		HistoryRange:          "近 7 天",
		RetentionChoice:       "保留 7 天",
		AutoStart:             true,
		SNIEnabled:            true,
		Retention:             netmon.DefaultRetentionDays,
		liveProgListState:     ui.ListState{KeepOffset: true},
		histProgListState:     ui.ListState{KeepOffset: true},
		liveProgItemListState: ui.ListState{KeepOffset: true},
		histProgItemListState: ui.ListState{KeepOffset: true},
		liveDetailListState:   ui.ListState{KeepOffset: true},
		histDetailListState:   ui.ListState{KeepOffset: true},
	}
}

func (a *App) cachedLiveSnapshot(mon *netmon.Monitor) netmon.LiveSnapshot {
	filter := a.currentNetMonFilter()
	rev := mon.Revision()
	now := time.Now()
	nowSec := now.Unix()
	activeTraffic := mon.HasActiveTraffic(now)
	uiState := &a.netMonUI
	// Freeze live row order while dragging from Network Monitor so 1Hz packet
	// arrivals never shift rows underneath the active drag source.
	if a.quickRoute.activeDrag != nil && uiState.liveCacheRev != 0 && uiState.liveCacheFilter == filter {
		return uiState.liveCacheSnap
	}
	if uiState.liveCacheRev == rev && uiState.liveCacheFilter == filter && rev != 0 &&
		((!activeTraffic && !uiState.liveCacheActiveRate) || uiState.liveCacheSec == nowSec) {
		return uiState.liveCacheSnap
	}
	snap := mon.LiveSnapshot(filter)
	uiState.liveCacheRev = snap.Revision
	uiState.liveCacheSec = nowSec
	uiState.liveCacheActiveRate = activeTraffic
	uiState.liveCacheFilter = filter
	uiState.liveCacheSnap = snap
	uiState.liveProgViews = resetRowCache(uiState.liveProgViews, len(snap.Programs))
	uiState.liveEventViews = resetRowCache(uiState.liveEventViews, len(snap.Events))
	uiState.liveItemCacheProc = ""
	uiState.liveItemCacheLen = 0
	return snap
}

func (a *App) ensureHistoryViewCaches(snap *netmon.HistorySnapshot) {
	uiState := &a.netMonUI
	var firstProc, firstDom string
	var firstCount int64
	var firstLast time.Time
	if len(snap.Records) > 0 {
		r0 := snap.Records[0]
		firstProc, firstDom, firstCount, firstLast = r0.Process, r0.Domain, r0.Count, r0.LastSeen
	}
	if uiState.histCacheGen == uiState.HistoryGen &&
		uiState.histCacheLen == len(snap.Records) &&
		len(uiState.histProgViews) == len(snap.Programs) &&
		uiState.histCacheFirstProc == firstProc &&
		uiState.histCacheFirstDom == firstDom &&
		uiState.histCacheFirstCount == firstCount &&
		uiState.histCacheFirstLast.Equal(firstLast) {
		return
	}
	uiState.histCacheGen = uiState.HistoryGen
	uiState.histCacheLen = len(snap.Records)
	uiState.histCacheFirstProc = firstProc
	uiState.histCacheFirstDom = firstDom
	uiState.histCacheFirstCount = firstCount
	uiState.histCacheFirstLast = firstLast
	uiState.histProgViews = resetRowCache(uiState.histProgViews, len(snap.Programs))
	uiState.histDetailViews = resetRowCache(uiState.histDetailViews, len(snap.Records))
	uiState.histItemCacheProc = ""
	uiState.histItemCacheLen = 0
}

func resetRowCache[T any](buf []T, n int) []T {
	if cap(buf) < n {
		return make([]T, n)
	}
	buf = buf[:n]
	clear(buf)
	return buf
}

func formatProgRowView(p netmon.ProgramSummary, isLive bool) netMonProgRowView {
	lastText := p.LastSeen.Format("15:04:05")
	if !isLive {
		lastText = p.LastSeen.Format("01-02 15:04")
	}
	return netMonProgRowView{
		ready:     true,
		CountText: strconv.FormatInt(p.RequestCount, 10) + "次",
		StatsText: strconv.Itoa(p.UniqueDomains) + " 域名 · " + strconv.Itoa(p.UniqueIPs) + " IP",
		TimeText:  lastText,
	}
}

func resolveFallbackRouteInfo(routeCtx *netMonRouteContext, pid uint32, proc, procPath, proto, srcIPStr, dstIPStr string, dstPort uint16, domain, path, kind, detail string) (string, string, string) {
	if path != "" {
		return path, kind, detail
	}
	if routeCtx != nil {
		var srcIP, dstIP netip.Addr
		if srcIPStr != "" {
			srcIP, _ = netip.ParseAddr(srcIPStr)
		}
		if dstIPStr != "" {
			dstIP, _ = netip.ParseAddr(dstIPStr)
		}
		if info := routeCtx.resolve(netmon.RouteQuery{
			PID:         pid,
			Process:     proc,
			ProcessPath: procPath,
			Protocol:    proto,
			SrcIP:       srcIP,
			DstIP:       dstIP,
			DstPort:     dstPort,
			Domain:      domain,
		}); info.Path != "" {
			return info.Path, info.Kind, info.Detail
		}
	}
	return "-", "", ""
}

func formatAggRowView(item netmon.AggregatedRecord, isLive bool, routeCtx *netMonRouteContext) netMonAggRowView {
	domainText := item.Domain
	hasDomain := domainText != ""
	if !hasDomain {
		domainText = "仅 IP"
	}
	target := item.DstIP + ":" + strconv.FormatUint(uint64(item.DstPort), 10)
	copyVal := item.Domain
	copyLabel := "域名"
	if copyVal == "" {
		copyVal = item.DstIP
		copyLabel = "IP"
	}
	timeText := item.LastSeen.Format("15:04:05")
	if !isLive {
		timeText = item.LastSeen.Format("01-02 15:04")
	}
	procTip := item.Process
	if item.ProcessPath != "" {
		procTip = item.ProcessPath
	}
	dragIP, canDragIP := normalizeNetMonDraggableIP(item.DstIP)

	routePath, routeKind, routeDetail := resolveFallbackRouteInfo(
		routeCtx, 0, item.Process, item.ProcessPath, item.Protocol,
		item.SrcIP, item.DstIP, item.DstPort, item.Domain,
		item.RoutePath, item.RouteKind, item.RouteDetail,
	)
	speedText := ""
	speedActive := false
	speedHigh := false
	if isLive {
		totalBPS := item.SpeedUpBPS + item.SpeedDownBPS
		speedText = formatNetMonSpeed(totalBPS)
		speedActive = totalBPS >= 1
		speedHigh = totalBPS >= 100*1024
	} else if totalBytes := item.BytesUp + item.BytesDown; totalBytes > 0 {
		speedText = formatNetMonBytes(totalBytes)
	}
	routeTip := buildNetMonRouteTooltip(routeDetail, routePath, isLive, item.SpeedUpBPS, item.SpeedDownBPS, item.BytesUp, item.BytesDown)

	return netMonAggRowView{
		ready:       true,
		ProcessTip:  procTip,
		CanDragProc: isDraggableNetMonProcess(item.Process),
		DomainText:  domainText,
		HasDomain:   hasDomain,
		RoutePath:   routePath,
		RouteKind:   routeKind,
		RouteTip:    routeTip,
		SpeedText:   speedText,
		SpeedActive: speedActive,
		SpeedHigh:   speedHigh,
		Target:      target,
		DragIP:      dragIP,
		CanDragIP:   canDragIP,
		CountText:   strconv.FormatInt(item.Count, 10),
		TimeText:    timeText,
		TimeTip:     "首次：" + item.FirstSeen.Format("2006-01-02 15:04:05") + "\n最近：" + item.LastSeen.Format("2006-01-02 15:04:05"),
		CopyVal:     copyVal,
		CopyLabel:   copyLabel,
		CopyTip:     "复制" + copyLabel + "：" + copyVal,
	}
}

func formatLiveEventView(ev netmon.Event, routeCtx *netMonRouteContext) netMonLiveEventView {
	domainText := ev.Domain
	hasDomain := domainText != ""
	if !hasDomain {
		domainText = "仅 IP"
	}
	target := ev.DstIP + ":" + strconv.FormatUint(uint64(ev.DstPort), 10)
	copyVal := ev.Domain
	copyLabel := "域名"
	if copyVal == "" {
		copyVal = ev.DstIP
		copyLabel = "IP"
	}
	procTip := ev.Process
	if ev.ProcessPath != "" {
		procTip = ev.ProcessPath
	}
	dragIP, canDragIP := normalizeNetMonDraggableIP(ev.DstIP)

	routePath, routeKind, routeDetail := resolveFallbackRouteInfo(
		routeCtx, ev.PID, ev.Process, ev.ProcessPath, ev.Protocol,
		ev.SrcIP, ev.DstIP, ev.DstPort, ev.Domain,
		ev.RoutePath, ev.RouteKind, ev.RouteDetail,
	)
	totalBPS := ev.SpeedUpBPS + ev.SpeedDownBPS
	speedText := formatNetMonSpeed(totalBPS)
	routeTip := buildNetMonRouteTooltip(routeDetail, routePath, true, ev.SpeedUpBPS, ev.SpeedDownBPS, ev.BytesUp, ev.BytesDown)

	return netMonLiveEventView{
		ready:       true,
		TimeText:    ev.Timestamp.Format("15:04:05"),
		ProcessTip:  procTip,
		CanDragProc: isDraggableNetMonProcess(ev.Process),
		DomainText:  domainText,
		HasDomain:   hasDomain,
		RoutePath:   routePath,
		RouteKind:   routeKind,
		RouteTip:    routeTip,
		SpeedText:   speedText,
		SpeedActive: totalBPS >= 1,
		SpeedHigh:   totalBPS >= 100*1024,
		Target:      target,
		DragIP:      dragIP,
		CanDragIP:   canDragIP,
		CopyVal:     copyVal,
		CopyLabel:   copyLabel,
		CopyTip:     "复制" + copyLabel + "：" + copyVal,
	}
}

func (a *App) ensureNetMonitor() *netmon.Monitor {
	if a.netMonitor != nil {
		return a.netMonitor
	}
	dir := ""
	if a.engine.Store.Root != "" {
		dir = filepath.Join(a.engine.Store.Root, "netmon")
	}
	retention := a.netMonUI.Retention
	if retention <= 0 {
		retention = netmon.DefaultRetentionDays
	}
	a.netMonitor = netmon.New(netmon.Config{
		DataDir:         dir,
		RetentionDays:   retention,
		MaxLiveEvents:   netmon.DefaultMaxLiveEvents,
		EnablePacketSNI: a.netMonUI.SNIEnabled,
		FlushInterval:   netmon.DefaultFlushInterval,
	})
	a.refreshNetMonRouteContext()
	a.netMonitor.SetRouteResolver(a.resolveNetMonRoute)
	return a.netMonitor
}

func retentionChoiceFromDays(days int) string {
	switch {
	case days >= 30:
		return "保留 30 天"
	case days >= 14:
		return "保留 14 天"
	default:
		return "保留 7 天"
	}
}

func retentionDaysFromChoice(choice string) int {
	switch choice {
	case "保留 30 天":
		return 30
	case "保留 14 天":
		return 14
	default:
		return 7
	}
}

func historyDaysFromRange(choice string) int {
	switch choice {
	case "今天":
		return 1
	case "近 3 天":
		return 3
	case "全部保留":
		return 0
	default:
		return 7
	}
}

func (a *App) currentNetMonFilter() netmon.Filter {
	proto := ""
	switch a.netMonUI.ProtocolChoice {
	case "TCP", "UDP":
		proto = a.netMonUI.ProtocolChoice
	}
	return netmon.Filter{
		Query:      a.netMonUI.Filter,
		Protocol:   proto,
		DomainOnly: a.netMonUI.DomainOnly,
	}
}

func (a *App) applyNetMonitorSettings(settings AppSettings) {
	retention := settings.NetMonitorRetentionDays
	if retention < netmon.MinRetentionDays {
		retention = netmon.DefaultRetentionDays
	} else if retention > netmon.MaxRetentionDays {
		retention = netmon.MaxRetentionDays
	}
	a.netMonUI.AutoStart = settings.NetMonitorAutoStart
	a.netMonUI.SNIEnabled = settings.NetMonitorSNIEnabled
	a.netMonUI.Retention = retention
	a.netMonUI.RetentionChoice = retentionChoiceFromDays(retention)
	if a.netMonitor != nil {
		a.netMonitor.SetRetentionDays(retention)
		_ = a.netMonitor.SetSNIEnabled(settings.NetMonitorSNIEnabled)
	}
}

// startNetMonitor starts the standalone OS network request monitor when enabled
// in settings and triggers a UI redraw at most once per second only when
// pageMonitor is visible AND the monitor's revision has actually changed.
func (a *App) startNetMonitor() {
	mon := a.ensureNetMonitor()
	if a.netMonUI.AutoStart && mon.Supported() {
		if err := mon.Start(); err != nil {
			logging.AppendRuntimeLog(a.engine.Store.Root, "启动本地网络请求监控失败："+err.Error())
		}
	}

	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		var lastRev uint64
		wasActiveTraffic := false
		for {
			select {
			case <-a.stopCh:
				return
			case <-ticker.C:
				if a.activePage.Load() == int32(pageMonitor) && !a.windowHidden.Load() && a.win != nil {
					if a.netMonitor != nil && a.netMonitor.Status().Running {
						rev := a.netMonitor.Revision()
						activeTraffic := a.netMonitor.HasActiveTraffic(time.Now())
						if rev != lastRev || activeTraffic || wasActiveTraffic {
							lastRev = rev
							wasActiveTraffic = activeTraffic
							a.win.Invalidate()
						}
					}
				}
			}
		}
	}()
}

func (a *App) stopNetMonitor() {
	a.stopNetMonHistoryTimer()
	if a.netMonitor != nil {
		a.netMonitor.Stop()
	}
}

func (a *App) toggleNetMonitorRunning() {
	mon := a.ensureNetMonitor()
	st := mon.Status()
	if st.Running {
		mon.Stop()
		a.status = "已暂停本地网络请求监控"
		a.persistNetMonitorPref(func(s *AppSettings) {
			s.NetMonitorAutoStart = false
		})
		a.netMonUI.AutoStart = false
		return
	}
	if err := mon.Start(); err != nil {
		a.status = "启动监控失败：" + err.Error()
		return
	}
	a.status = "已开启本地网络请求监控"
	a.persistNetMonitorPref(func(s *AppSettings) {
		s.NetMonitorAutoStart = true
	})
	a.netMonUI.AutoStart = true
}

func (a *App) setNetMonitorSNI(enabled bool) {
	a.netMonUI.SNIEnabled = enabled
	mon := a.ensureNetMonitor()
	if err := mon.SetSNIEnabled(enabled); err != nil {
		a.status = "切换 SNI 识别失败：" + err.Error()
		return
	}
	a.persistNetMonitorPref(func(s *AppSettings) {
		s.NetMonitorSNIEnabled = enabled
	})
	if enabled {
		a.status = "已开启 SNI/HTTP 深度域名识别"
	} else {
		a.status = "已关闭 SNI 深度识别（仅使用系统 DNS 与连接事件）"
	}
}

func (a *App) setNetMonitorRetentionChoice(choice string) {
	days := retentionDaysFromChoice(choice)
	a.netMonUI.RetentionChoice = choice
	a.netMonUI.Retention = days
	if mon := a.ensureNetMonitor(); mon != nil {
		mon.SetRetentionDays(days)
	}
	a.persistNetMonitorPref(func(s *AppSettings) {
		s.NetMonitorRetentionDays = days
	})
	a.reloadNetMonHistory(true)
}

func (a *App) persistNetMonitorPref(mutate func(*AppSettings)) {
	if a.engine.Store.Root == "" {
		return
	}
	saved, err := a.appSettingsStore.Update(func(s *AppSettings) error {
		mutate(s)
		return nil
	})
	if err != nil {
		logging.AppendRuntimeLog(a.engine.Store.Root, "保存监控选项失败："+err.Error())
		return
	}
	a.appSettings.NetMonitorAutoStart = saved.NetMonitorAutoStart
	a.appSettings.NetMonitorSNIEnabled = saved.NetMonitorSNIEnabled
	a.appSettings.NetMonitorRetentionDays = saved.NetMonitorRetentionDays
	if a.settingsBaselineSet {
		a.settingsBaseline.NetMonitorAutoStart = saved.NetMonitorAutoStart
		a.settingsBaseline.NetMonitorSNIEnabled = saved.NetMonitorSNIEnabled
		a.settingsBaseline.NetMonitorRetentionDays = saved.NetMonitorRetentionDays
	}
}

func (a *App) clearNetMonitorLive() {
	if a.netMonitor != nil {
		a.netMonitor.ClearLive()
	}
	a.netMonUI.LiveSelectedProgram = ""
	a.netMonUI.liveCacheRev = 0
	a.status = "已清空实时记录（历史记录不受影响）"
}

func (a *App) clearNetMonitorHistory() {
	if a.netMonitor != nil {
		if err := a.netMonitor.ClearHistory(); err != nil {
			a.status = "清空历史记录失败：" + err.Error()
			return
		}
	}
	a.stopNetMonHistoryTimer()
	a.netMonUI.historyReqSeq++
	a.netMonUI.HistoryLoading = false
	a.netMonUI.HistoryDirty = false
	a.netMonUI.HistoryError = ""
	a.netMonUI.HistorySnap = netmon.HistorySnapshot{Days: historyDaysFromRange(a.netMonUI.HistoryRange)}
	a.netMonUI.HistoryLoaded = true
	a.netMonUI.HistoryLoadedAt = time.Now()
	a.netMonUI.HistoryGen++
	a.netMonUI.HistorySelectedProgram = ""
	a.status = "已清空本地网络监控历史记录"
}

func (a *App) stopNetMonHistoryTimer() {
	a.netMonUI.historyFilterMu.Lock()
	if a.netMonUI.historyFilterTimer != nil {
		a.netMonUI.historyFilterTimer.Stop()
		a.netMonUI.historyFilterTimer = nil
	}
	a.netMonUI.historyFilterPending = false
	a.netMonUI.historyFilterMu.Unlock()
}

func (a *App) isHistoryFilterPending() bool {
	a.netMonUI.historyFilterMu.Lock()
	pending := a.netMonUI.historyFilterPending
	a.netMonUI.historyFilterMu.Unlock()
	return pending
}

func (a *App) scheduleNetMonHistoryReload() {
	if a.win == nil {
		a.reloadNetMonHistory(true)
		return
	}
	a.netMonUI.historyFilterMu.Lock()
	if a.netMonUI.historyFilterTimer != nil {
		a.netMonUI.historyFilterTimer.Stop()
	}
	a.netMonUI.historyFilterPending = true
	a.netMonUI.historyFilterTimer = time.AfterFunc(200*time.Millisecond, func() {
		a.netMonUI.historyFilterMu.Lock()
		a.netMonUI.historyFilterPending = false
		a.netMonUI.historyFilterTimer = nil
		a.netMonUI.historyFilterMu.Unlock()
		if a.isQuitting() {
			return
		}
		a.postUI(func() {
			if a.netMonUI.Tab == netMonTabHistory {
				a.reloadNetMonHistory(true)
			}
		})
	})
	a.netMonUI.historyFilterMu.Unlock()
}

func (a *App) reloadNetMonHistory(force bool) {
	if !force && a.netMonUI.HistoryLoaded && a.isHistoryFilterPending() {
		return
	}
	if force {
		a.stopNetMonHistoryTimer()
	}
	filter := a.currentNetMonFilter()
	days := historyDaysFromRange(a.netMonUI.HistoryRange)
	key := fmt.Sprintf("%d|%s|%s|%t", days, filter.Protocol, strings.ToLower(strings.TrimSpace(filter.Query)), filter.DomainOnly)
	if !force && a.netMonUI.HistoryLoaded && a.netMonUI.LastHistoryKey == key && time.Since(a.netMonUI.HistoryLoadedAt) < netmon.DefaultFlushInterval {
		return
	}
	if a.netMonUI.HistoryLoading {
		if force || a.netMonUI.LastHistoryKey != key {
			a.netMonUI.HistoryDirty = true
		}
		return
	}
	a.netMonUI.historyReqSeq++
	reqSeq := a.netMonUI.historyReqSeq
	a.netMonUI.HistoryLoading = true
	a.netMonUI.HistoryDirty = false
	a.netMonUI.LastHistoryKey = key
	mon := a.ensureNetMonitor()
	go func() {
		snap, err := mon.HistorySnapshot(days, filter)
		a.postUI(func() {
			if reqSeq != a.netMonUI.historyReqSeq {
				return
			}
			a.netMonUI.HistoryLoading = false
			a.netMonUI.HistoryLoaded = true
			a.netMonUI.HistoryLoadedAt = time.Now()
			if err != nil {
				a.netMonUI.HistoryError = err.Error()
			} else {
				a.netMonUI.HistoryError = ""
				a.netMonUI.HistorySnap = snap
				a.netMonUI.HistoryGen++
			}
			if a.netMonUI.HistoryDirty {
				a.netMonUI.HistoryDirty = false
				a.reloadNetMonHistory(true)
			}
		})
	}()
}

func (a *App) copyNetMonValue(label, value string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	if err := copyTextToClipboard(value); err != nil {
		a.status = err.Error()
		return
	}
	a.status = fmt.Sprintf("已复制%s：%s", label, value)
}
