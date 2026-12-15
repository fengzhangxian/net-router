package app

import (
	"fmt"
	"net-router/internal/logging"
	"net-router/internal/netmon"
	"path/filepath"
	"strings"
	"sync"
	"time"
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

type netMonitorUIState struct {
	Tab             int
	ViewMode        int
	Filter          string
	ProtocolChoice  string
	DomainOnly      bool
	SelectedProgram string
	HistoryRange    string
	RetentionChoice string

	HistoryLoaded   bool
	HistoryLoading  bool
	HistoryDirty    bool
	HistoryError    string
	HistorySnap     netmon.HistorySnapshot
	HistoryLoadedAt time.Time
	LastHistoryKey  string

	AutoStart  bool
	SNIEnabled bool
	Retention  int

	mu sync.Mutex
}

func defaultNetMonitorUIState() netMonitorUIState {
	return netMonitorUIState{
		Tab:             netMonTabLive,
		ViewMode:        netMonViewByProgram,
		ProtocolChoice:  "全部协议",
		HistoryRange:    "近 7 天",
		RetentionChoice: "保留 7 天",
		AutoStart:       true,
		SNIEnabled:      true,
		Retention:       netmon.DefaultRetentionDays,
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
// in settings and runs a low-cost UI refresh tick only while pageMonitor is visible.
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
		for {
			select {
			case <-a.stopCh:
				return
			case <-ticker.C:
				if a.activePage.Load() == int32(pageMonitor) && !a.windowHidden.Load() && a.win != nil {
					if a.netMonitor != nil && a.netMonitor.Status().Running {
						a.win.Invalidate()
					}
				}
			}
		}
	}()
}

func (a *App) stopNetMonitor() {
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
	a.netMonUI.SelectedProgram = ""
	a.status = "已清空实时记录（历史记录不受影响）"
}

func (a *App) clearNetMonitorHistory() {
	if a.netMonitor != nil {
		if err := a.netMonitor.ClearHistory(); err != nil {
			a.status = "清空历史记录失败：" + err.Error()
			return
		}
	}
	a.netMonUI.HistorySnap = netmon.HistorySnapshot{Days: historyDaysFromRange(a.netMonUI.HistoryRange)}
	a.netMonUI.HistoryLoaded = true
	a.netMonUI.HistoryLoadedAt = time.Now()
	a.netMonUI.SelectedProgram = ""
	a.status = "已清空本地网络监控历史记录"
}

func (a *App) reloadNetMonHistory(force bool) {
	filter := a.currentNetMonFilter()
	days := historyDaysFromRange(a.netMonUI.HistoryRange)
	key := fmt.Sprintf("%d|%s|%s|%t", days, filter.Protocol, strings.ToLower(strings.TrimSpace(filter.Query)), filter.DomainOnly)
	if !force && a.netMonUI.HistoryLoaded && a.netMonUI.LastHistoryKey == key && time.Since(a.netMonUI.HistoryLoadedAt) < 2*time.Second {
		return
	}
	if a.netMonUI.HistoryLoading {
		a.netMonUI.HistoryDirty = true
		return
	}
	a.netMonUI.HistoryLoading = true
	a.netMonUI.HistoryDirty = false
	a.netMonUI.LastHistoryKey = key
	mon := a.ensureNetMonitor()
	go func() {
		snap, err := mon.HistorySnapshot(days, filter)
		a.postUI(func() {
			a.netMonUI.HistoryLoading = false
			a.netMonUI.HistoryLoaded = true
			a.netMonUI.HistoryLoadedAt = time.Now()
			if err != nil {
				a.netMonUI.HistoryError = err.Error()
			} else {
				a.netMonUI.HistoryError = ""
				a.netMonUI.HistorySnap = snap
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
