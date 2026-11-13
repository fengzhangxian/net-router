package app

import (
	"errors"
	"fmt"
	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
	"net-router/internal/logging"
	"net-router/internal/network"
)

type App struct {
	adapterBoard                adapterBoardState
	egressEdit                  *DefaultEgressEditor
	win                         *mygo.Window
	tray                        *mygo.Tray
	trayMenu                    *mygo.Menu
	startup                     Startup
	startupItem                 *mygo.MenuItem
	startupEnabled              bool
	startupNote                 string
	quitting                    bool
	engine                      Engine
	snapshot                    network.Snapshot
	backups                     []Backup
	page                        int
	busy                        bool
	status                      string
	lastRefresh                 string
	wired                       string
	wifi                        string
	wiredChoice                 string
	wifiChoice                  string
	priority                    *network.PriorityPlan
	agreed                      bool
	preview                     string
	applyPreview                applyPreviewState
	routeNIC                    string
	prefix                      string
	gateway                     string
	routeMetric                 string
	routePlan                   *network.Route
	routeFilter                 string
	routeState                  ui.ListState
	source                      string
	subscriptionURL             string
	subscriptions               []SubscriptionSource
	subscriptionFormName        string
	subscriptionFormURL         string
	subscriptionFormSource      string
	subscriptionDiff            string
	subscriptionInfo            string
	companyDNS                  string
	companyDNSManual            bool
	subscriptionEditing         int
	exclusions                  string
	profileReady                bool
	profileInfo                 string
	backupChoice                string
	restorePreview              string
	schemeStore                 SchemeStore
	scheme                      *DesktopScheme
	autoApply                   bool
	autoApplying                bool
	routeWatch                  bool
	topologyWatch               bool
	routeRules                  []RouteRule
	ruleStore                   RouteRuleStore
	routingPolicyStore          RoutingPolicyStore
	appSettingsStore            AppSettingsStore
	domainRules                 []DomainRule
	domainTarget                string
	domainMode                  string
	domainProxyGroup            string
	domainFilter                string
	domainSelected              int
	domainState                 ui.ListState
	programs                    []ProgramRule
	programProcess              string
	programPath                 string
	programSHA256               string
	programPublisher            string
	programMode                 string
	programProxyGroup           string
	programFilter               string
	programSelected             int
	programState                ui.ListState
	networkRecovery             networkRecoveryState
	ruleSelection               map[RuleKind]map[string]bool
	ruleEditingKind             RuleKind
	ruleEditingID               string
	ruleEditingLabel            string
	rulePreviewOpen             bool
	ruleFormOpen                bool
	ruleFormTouched             bool
	ruleFormError               string
	ruleFormNotice              string
	windowPrograms              []WindowProgram
	windowChoices               []string
	windowChoice                string
	capturingWindow             bool
	programsLoading             bool
	programsAutoLoaded          bool
	appSettings                 AppSettings
	settingsBaseline            AppSettings
	settingsBaselineSet         bool
	tableDensity                string
	uiOpacity                   float64
	uiTheme                     string
	appearanceSaving            bool
	wiredDisplayName            string
	wifiDisplayName             string
	adapterLabelRevision        uint64
	controllerURL               string
	controllerSecret            string
	controllerTest              string
	defaultProxyGroup           string
	autoFallback                bool
	autoUpdateSubscription      bool
	forceReloadUnchanged        bool
	protectProxyEgress          bool
	blockIPv6Egress             bool
	targetGuard                 bool
	ipv6GuardStatus             string
	ipv6GuardItem               *mygo.MenuItem
	autoStartFlClash            bool
	flClashExePath              string
	autoConnectWifi             bool
	wifiAutoConnectSSID         string
	wifiLocationAllowed         bool
	dnsSettings                 DNSSettings
	subscriptionInterval        string
	profileOverrides            string
	tunMTU                      string
	tunStack                    string
	proxyGroups                 []string
	topologyFilter              string
	topologyRows                []TopologyRow
	topologyUpdated             string
	topologyRefreshing          bool
	topologyScroll              ui.ScrollState
	topologyPage                int
	ruleMatch                   string
	ruleTarget                  string
	ruleDNS                     string
	ruleAutoNetwork             bool
	ruleChoice                  string
	ruleFilter                  string
	ruleState                   ui.ListState
	ruleSelected                int
	queryTarget                 string
	queryResults                []RouteDecision
	querySummary                string
	showAdvanced                bool
	showConfigOverrides         bool
	configurationHistory        *ConfigurationHistory
	configurationHistoryPreview *ConfigurationHistoryPreview
	configurationHistoryLimit   string
	configBackupInfo            string
	diagnosticReport            DiagnosticReport
	diagnosticRunning           bool
	speedURL                    string
	speedProbe                  SpeedProbe
	mtuHost                     string
	mtuResult                   string
	simulationInput             string
	simulationKind              string
	simulationResult            SimulationResult
	simulationRunning           bool
	syncWarnings                []string
	lastSync                    string
	networkRunner               *serialRunner
	startupMu                   sync.Mutex
	routeWatchMu                sync.Mutex
	topologyWatchMu             sync.Mutex
	runtimeStateMu              sync.RWMutex
	effectiveMode               string

	// Rule draft editor. All rule edits are staged here and only written to the
	// live route/policy files by ApplyRuleDraft.
	ruleEdit          RuleEditorState
	ruleEditPreview   RuleEditPreview
	ruleEditStatus    RuleApplyStatus
	ruleEditConflicts []RuleConflict
	ruleEditSession   ruleEditSession
	ruleEditMu        sync.Mutex
	// ruleEditSync is a test seam for the network synchronization step. Nil
	// means use synchronizeSavedSchemeLocked.
	ruleEditSync func(forceFetch, forceReload bool) (ConfigurationSyncResult, error)
	// applyStatus covers every apply/save operation, not only rule drafts.
	applyStatus ApplyStatusState
}

const (
	pageOverview = iota
	pageDualNetwork
	pagePrograms
	pageDomainRouting
	pageRules
	pageDiagnostics
	pageNetworkDiagnostics
	pageDNS
	pageSettings
)

type TopologyRow struct {
	Count       int
	Process     string
	Destination string
	Network     string
	Route       string
	Rule        string
	Egress      string
}

func newApp(e Engine) *App {
	a := &App{
		engine: e, schemeStore: SchemeStore{Root: e.Store.Root}, ruleStore: RouteRuleStore{Root: e.Store.Root},
		routingPolicyStore: RoutingPolicyStore{Root: e.Store.Root},
		appSettingsStore:   AppSettingsStore{Root: e.Store.Root},
		autoApply:          true, status: "正在读取本机网络…", routeMetric: "10",
		exclusions: defaultExclusions, profileInfo: "配置订阅后，软件会动态生成并加载 Net Router 运行配置。",
		ruleAutoNetwork: true, subscriptionEditing: -1, configBackupInfo: latestConfigurationBackupInfo(e.Store.Root),
		networkRunner:  newSerialRunner(),
		speedURL:       "https://speed.cloudflare.com/__down?bytes=5000000",
		mtuHost:        "www.baidu.com",
		simulationKind: "自动",
		uiOpacity:      defaultOverlayOpacity,
		uiTheme:        defaultSkinID,
	}
	settings, err := a.appSettingsStore.Load()
	if err == nil {
		a.configurationHistoryLimit = strconv.Itoa(settings.ConfigurationHistoryLimit)
		a.configurationHistory, err = a.newConfigurationHistory(settings.ConfigurationHistoryLimit)
	}
	if err != nil {
		a.status = "配置历史初始化失败：" + err.Error()
	}
	return a
}

func (a *App) refresh() {
	if a.busy {
		return
	}
	a.busy = true
	go func() {
		s, err := a.engine.Net.Snapshot()
		backups, bErr := a.engine.Store.List()
		startupEnabled := false
		var startupErr error
		if a.startup != nil {
			startupEnabled, startupErr = a.startup.Enabled()
		}
		scheme, schemeErr := a.schemeStore.Load()
		var egressApplied []EgressPreference
		if scheme != nil {
			egressApplied = scheme.DefaultEgress
		}
		egressEditor, egressErr := OpenDefaultEgressEditor(a.engine.Store.Root, egressApplied)
		boardHidden, boardSort := loadBoardView(a.engine.Store.Root)
		rules, rulesErr := a.ruleStore.Load()
		networkPolicy, policyErr := a.routingPolicyStore.Load()
		appSettings, settingsErr := a.appSettingsStore.Load()
		proxyGroups := loadProxyGroups(a.engine.Store.Root)
		// Build the persisted editor base before touching the UI. A dirty draft
		// is kept as-is; only BaseStale is updated when disk content changed.
		persistedRules := RuleEditSnapshot{
			RouteRules: rules, DomainRules: networkPolicy.DomainRules, ProgramRules: networkPolicy.Programs,
		}
		if scheme != nil {
			persistedRules.Subscriptions = schemeSubscriptionSources(*scheme, false)
		}
		effectiveRules, editErr := a.prepareRuleEditorRefresh(persistedRules)
		a.win.Update(func() {
			a.busy = false
			a.startupEnabled = startupEnabled
			a.scheme = scheme
			a.egressEdit = egressEditor
			a.adapterBoard.Hidden = boardHidden
			a.adapterBoard.Sort = boardSort
			a.applyAppSettings(appSettings)
			a.proxyGroups = proxyGroups
			if a.programProxyGroup == "" {
				a.programProxyGroup = appSettings.DefaultProxyGroup
			}
			if a.programMode == "" {
				a.programMode = "direct"
			}
			if a.domainProxyGroup == "" {
				a.domainProxyGroup = appSettings.DefaultProxyGroup
			}
			if a.domainMode == "" {
				a.domainMode = "direct"
			}
			if scheme != nil {
				a.autoApply = scheme.StartOnLogin
				a.wired = scheme.WiredName
				a.wifi = scheme.WifiName
				a.loadSchemeProfile(*scheme)
			}
			a.startupNote = ""
			var loadNotes []string
			if startupErr != nil {
				loadNotes = append(loadNotes, startupErr.Error())
			}
			if schemeErr != nil {
				loadNotes = append(loadNotes, schemeErr.Error())
			}
			if rulesErr != nil {
				loadNotes = append(loadNotes, rulesErr.Error())
			}
			if policyErr != nil {
				loadNotes = append(loadNotes, policyErr.Error())
			}
			if settingsErr != nil {
				loadNotes = append(loadNotes, settingsErr.Error())
			}
			if editErr != nil {
				loadNotes = append(loadNotes, editErr.Error())
			}
			if egressErr != nil {
				loadNotes = append(loadNotes, "默认出口顺序草稿读取失败："+egressErr.Error())
			}
			a.startupNote = strings.Join(loadNotes, "；")
			if a.startupItem != nil {
				a.syncStartupMenu()
			}
			if err != nil {
				a.status = "读取失败：" + err.Error()
				return
			}
			a.snapshot = s
			a.backups = backups
			a.lastRefresh = time.Now().Format("15:04:05")
			a.applyRuleEditorUI(effectiveRules, s, scheme)
			a.refreshCompanyDNSDisplay()
			if s.Elevated {
				// Persistent guards survive this process, so a start must always
				// reconcile them: remove them when the feature is off, and rebuild
				// them against the current LUIDs when it is on. Otherwise a filter
				// left over from an older adapter would keep blocking traffic.
				go a.refreshTargetGuardsWith(ReconcileTargetGuards, CleanupTargetGuards)
			}
			a.priority = nil
			a.routePlan = nil
			a.agreed = false
			for _, nic := range s.Adapters {
				if a.wired == "" && nic.Kind == "Ethernet" {
					a.wired = nic.Name
				}
				if a.wifi == "" && nic.Kind == "Wi-Fi" {
					a.wifi = nic.Name
				}
			}
			if a.companyDNS == "" {
				if wired, nicErr := a.named(a.wired); nicErr == nil {
					a.companyDNS = firstIPv4DNS(wired)
				}
			}
			if a.routeNIC == "" {
				a.routeNIC = a.displayWiredName()
			}
			a.syncAdapterChoices()
			a.bindRuleDefaults()
			if bErr != nil {
				a.status = "网络已读取；备份读取失败：" + bErr.Error()
				if a.startupNote != "" {
					a.status += "；" + a.startupNote
				}
			} else if a.startupNote != "" {
				a.status = "网络状态已刷新；" + a.startupNote
			} else {
				a.status = "网络状态已刷新，未修改任何网络设置"
			}
		})
	}()
}

func (a *App) refreshWindowPrograms() {
	if a.programsLoading {
		return
	}
	a.programsLoading = true
	a.programsAutoLoaded = true
	go func() {
		programs, err := listRunningPrograms()
		a.win.Update(func() {
			a.programsLoading = false
			if err != nil {
				a.windowChoices = nil
				a.status = "读取运行程序失败：" + err.Error()
				return
			}
			a.windowPrograms = programs
			a.windowChoice = ""
			a.windowChoices = nil
			for _, program := range programs {
				a.windowChoices = append(a.windowChoices, programChoiceLabel(program))
			}
			a.status = fmt.Sprintf("已识别 %d 个运行程序", len(a.windowChoices))
		})
	}()
}

// ensureRunningPrograms 在进入程序分流页时自动加载一次程序列表；
// 手动“刷新程序”始终可以重新扫描。
func (a *App) ensureRunningPrograms() {
	if a.win == nil || a.programsLoading || a.programsAutoLoaded || len(a.windowChoices) > 0 {
		return
	}
	a.refreshWindowPrograms()
}

func (a *App) useSelectedWindowProgram() {
	if a.windowChoice == "" {
		a.status = "请先选择一个运行窗口"
		return
	}
	for _, program := range a.windowPrograms {
		if programChoiceLabel(program) == a.windowChoice {
			a.setProgramSelection(program)
			return
		}
	}
	a.status = "程序列表已变化，请刷新后重新选择"
}

func (a *App) captureForegroundProgram() {
	if a.capturingWindow {
		return
	}
	a.capturingWindow = true
	a.status = "窗口识别将在 3 秒后捕获；请切换到目标程序"
	a.win.Hide()
	go func() {
		time.Sleep(3 * time.Second)
		program, err := foregroundWindowProgram()
		a.win.Update(func() {
			a.capturingWindow = false
			a.win.Show()
			a.win.Focus()
			if err != nil {
				a.status = "窗口识别失败：" + err.Error()
				return
			}
			a.setProgramSelection(program)
		})
	}()
}

func (a *App) addProgramRule() {
	if a.busy {
		return
	}
	rule := ProgramRule{
		Process: a.programProcess, Path: a.programPath, SHA256: a.programSHA256, Publisher: a.programPublisher,
		Mode: a.programMode, ProxyGroup: a.programProxyGroup,
		Enabled: true,
	}
	if rule.Mode == "proxy" && rule.ProxyGroup == "" {
		rule.ProxyGroup = a.defaultProxyGroup
	}
	normalized, err := normalizeProgramRules([]ProgramRule{rule})
	if err != nil {
		a.ruleFormError = "添加程序分流失败：" + err.Error()
		a.status = a.ruleFormError
		return
	}
	rule = normalized[0]
	if rule.Path != "" {
		a.busy = true
		a.status = "正在校验程序文件…"
		go func() {
			verifyErr := verifyProgramRule(rule)
			a.win.Update(func() {
				a.busy = false
				if verifyErr != nil {
					a.ruleFormError = "添加程序分流失败：" + verifyErr.Error()
					a.status = a.ruleFormError
					return
				}
				a.saveVerifiedProgramRule(NetworkPolicy{}, rule)
			})
		}()
		return
	}
	a.saveVerifiedProgramRule(NetworkPolicy{}, rule)
}

func (a *App) saveVerifiedProgramRule(_ NetworkPolicy, rule ProgramRule) {
	if _, err := a.AddProgramRuleDraft(rule); err != nil {
		a.ruleFormError = "添加程序分流失败：" + err.Error()
		a.status = a.ruleFormError
		return
	}
	a.programProcess = ""
	a.programPath = ""
	a.programSHA256 = ""
	a.programPublisher = ""
	a.ruleFormError = ""
	a.status = "程序分流规则已加入草稿，待预览后统一应用"
}

func (a *App) selectedProgramRule() (ProgramRule, error) {
	programs := a.filteredPrograms()
	if a.programSelected < 0 || a.programSelected >= len(programs) {
		return ProgramRule{}, errors.New("请先选择一条程序分流规则")
	}
	return programs[a.programSelected], nil
}

func (a *App) filteredPrograms() []ProgramRule {
	query := strings.ToLower(strings.TrimSpace(a.programFilter))
	out := make([]ProgramRule, 0, len(a.programs))
	for _, program := range a.programs {
		label := strings.ToLower(program.Process + " " + program.Mode + " " + program.ProxyGroup)
		if query == "" || strings.Contains(label, query) {
			out = append(out, program)
		}
	}
	return out
}

func (a *App) addDomainRule() {
	if a.busy {
		return
	}
	rule := DomainRule{
		Target: a.domainTarget, Mode: a.domainMode, ProxyGroup: a.domainProxyGroup,
		Enabled: true,
	}
	if rule.Mode == "proxy" && rule.ProxyGroup == "" {
		rule.ProxyGroup = a.defaultProxyGroup
	}
	if _, err := a.AddDomainRuleDraft(rule); err != nil {
		a.ruleFormError = "添加域名分流规则失败：" + err.Error()
		a.status = a.ruleFormError
		return
	}
	a.domainTarget = ""
	a.ruleFormError = ""
	a.status = "域名分流规则已加入草稿，待预览后统一应用"
}

func (a *App) selectedDomainRule() (DomainRule, error) {
	rules := a.filteredDomainRules()
	if a.domainSelected < 0 || a.domainSelected >= len(rules) {
		return DomainRule{}, errors.New("请先选择一条域名分流规则")
	}
	return rules[a.domainSelected], nil
}

func (a *App) filteredDomainRules() []DomainRule {
	query := strings.ToLower(strings.TrimSpace(a.domainFilter))
	out := make([]DomainRule, 0, len(a.domainRules))
	for _, rule := range a.domainRules {
		label := strings.ToLower(rule.Target + " " + rule.Kind + " " + rule.Mode + " " + rule.ProxyGroup)
		if query == "" || strings.Contains(label, query) {
			out = append(out, rule)
		}
	}
	return out
}

func (a *App) toggleSelectedDomainRule() {
	if a.busy {
		return
	}
	selected, err := a.selectedDomainRule()
	if err != nil {
		a.ruleFormError = err.Error()
		a.status = a.ruleFormError
		return
	}
	if _, err = a.BatchSetRulesEnabled(RuleKindDomain, []string{selected.ID}, !selected.Enabled); err != nil {
		a.ruleFormError = err.Error()
		a.status = a.ruleFormError
		return
	}
	a.ruleFormError = ""
	a.status = "域名分流规则状态已加入草稿，待预览后统一应用"
}

func (a *App) deleteSelectedDomainRule() {
	if a.busy {
		return
	}
	selected, err := a.selectedDomainRule()
	if err != nil {
		a.ruleFormError = err.Error()
		a.status = a.ruleFormError
		return
	}
	if _, err = a.BatchDeleteRules(RuleKindDomain, []string{selected.ID}); err != nil {
		a.ruleFormError = err.Error()
		a.status = a.ruleFormError
		return
	}
	a.domainSelected = 0
	a.ruleFormError = ""
	a.status = "域名分流规则删除已加入草稿，待预览后统一应用"
}

func (a *App) toggleSelectedProgramRule() {
	if a.busy {
		return
	}
	selected, err := a.selectedProgramRule()
	if err != nil {
		a.ruleFormError = err.Error()
		a.status = a.ruleFormError
		return
	}
	if _, err = a.BatchSetRulesEnabled(RuleKindProgram, []string{selected.ID}, !selected.Enabled); err != nil {
		a.ruleFormError = err.Error()
		a.status = a.ruleFormError
		return
	}
	a.ruleFormError = ""
	a.status = "程序分流规则状态已加入草稿，待预览后统一应用"
}

func (a *App) deleteSelectedProgramRule() {
	if a.busy {
		return
	}
	selected, err := a.selectedProgramRule()
	if err != nil {
		a.ruleFormError = err.Error()
		a.status = a.ruleFormError
		return
	}
	if _, err = a.BatchDeleteRules(RuleKindProgram, []string{selected.ID}); err != nil {
		a.ruleFormError = err.Error()
		a.status = a.ruleFormError
		return
	}
	a.programSelected = 0
	a.ruleFormError = ""
	a.status = "程序分流规则删除已加入草稿，待预览后统一应用"
}

func (a *App) loadSchemeProfile(scheme DesktopScheme) {
	a.subscriptions = normalizeSubscriptionSources(scheme.Subscriptions)
	if len(a.subscriptions) == 0 {
		a.subscriptions = legacySubscriptionSources(scheme)
	}
	if primary := primarySubscriptionSource(a.subscriptions); primary != nil {
		if primary.URL != "" {
			a.subscriptionURL = primary.URL
			a.profileReady = true
			a.profileInfo = fmt.Sprintf("已配置 %d 个订阅源。", len(a.subscriptions))
		}
		if primary.ProfileSource != "" {
			a.source = primary.ProfileSource
			a.profileReady = true
			a.profileInfo = "已加载本地代理配置。"
		}
	}
	if scheme.CompanyDNS != "" || !scheme.CompanyDNSManual {
		a.companyDNS = effectiveCompanyDNS(scheme, a.snapshot, a.currentModeOrDefault(scheme))
	}
	a.companyDNSManual = scheme.CompanyDNSManual
	a.exclusions = scheme.ProfileExclusions
	if scheme.LastProfileSync != "" {
		a.lastSync = scheme.LastProfileSync
	}
}

func (a *App) bindRuleDefaults() {
	if a.ruleTarget == "" {
		a.ruleTarget = a.displayWiredName()
	}
}

func firstIPv4DNS(adapter network.Adapter) string {
	return firstUsableIPv4DNS(adapter.DNS)
}

func (a *App) applyAppSettings(settings AppSettings) {
	a.appSettings = settings
	a.settingsBaseline = settings
	a.settingsBaselineSet = true
	a.tableDensity = settings.TableDensity
	if a.tableDensity == "" {
		a.tableDensity = defaultTableDensity
	}
	a.wiredDisplayName = settings.WiredDisplayName
	a.wifiDisplayName = settings.WifiDisplayName
	a.controllerURL = settings.ControllerURL
	a.controllerSecret = settings.ControllerSecret
	a.defaultProxyGroup = settings.DefaultProxyGroup
	a.autoFallback = settings.AutoFallback
	a.autoUpdateSubscription = settings.AutoUpdateSubscription
	a.forceReloadUnchanged = settings.ForceReloadUnchanged
	a.protectProxyEgress = settings.ProtectProxyEgress
	a.blockIPv6Egress = settings.BlockIPv6Egress
	a.targetGuard = settings.TargetGuardEnabled
	a.refreshIPv6GuardStatus()
	a.autoStartFlClash = settings.AutoStartFlClash
	a.flClashExePath = settings.FlClashExePath
	a.autoConnectWifi = settings.AutoConnectWifi
	a.wifiAutoConnectSSID = settings.WifiAutoConnectSSID
	a.wifiLocationAllowed = wifiLocationUsable()
	a.subscriptionInterval = strconv.Itoa(settings.SubscriptionIntervalMinutes)
	a.profileOverrides = settings.ProfileOverrides
	if settings.TunMTU > 0 {
		a.tunMTU = strconv.Itoa(settings.TunMTU)
	} else {
		a.tunMTU = ""
	}
	a.tunStack = settings.TunStack
	a.configurationHistoryLimit = strconv.Itoa(settings.ConfigurationHistoryLimit)
	a.uiOpacity = settings.UIOverlayOpacity
	a.uiTheme = skinByID(settings.UITheme).ID
	setHighContrastRendering(settings.HighContrastBackground)
	a.dnsSettings = defaultDNSSettings()
	if settings.DNS != nil {
		a.dnsSettings = *settings.DNS
	}
}

func (a *App) displayWiredName() string {
	if name := strings.TrimSpace(a.wiredDisplayName); name != "" {
		return name
	}
	return a.wired
}

func (a *App) displayWifiName() string {
	if name := strings.TrimSpace(a.wifiDisplayName); name != "" {
		return name
	}
	return a.wifi
}

func (a *App) displayAdapterName(actual string) string {
	switch actual {
	case a.wired:
		return a.displayWiredName()
	case a.wifi:
		return a.displayWifiName()
	default:
		return actual
	}
}

func (a *App) onAdapterLabelsChanged() {
	oldWired := a.appSettings.WiredLabel(a.wired)
	oldWifi := a.appSettings.WifiLabel(a.wifi)
	wired := strings.TrimSpace(a.wiredDisplayName)
	wifi := strings.TrimSpace(a.wifiDisplayName)
	if wired == "" {
		wired = a.wired
	}
	if wifi == "" {
		wifi = a.wifi
	}

	a.appSettings.WiredDisplayName = strings.TrimSpace(a.wiredDisplayName)
	a.appSettings.WifiDisplayName = strings.TrimSpace(a.wifiDisplayName)
	a.wiredChoice = wired
	a.wifiChoice = wifi
	if a.ruleTarget == "" || a.ruleTarget == oldWired || a.ruleTarget == a.wired {
		a.ruleTarget = wired
	}
	if a.routeNIC == "" || a.routeNIC == oldWired || a.routeNIC == a.wired {
		a.routeNIC = wired
	}
	for index := range a.topologyRows {
		a.topologyRows[index].Egress = replaceAdapterLabel(a.topologyRows[index].Egress, oldWired, wired, a.wired)
		a.topologyRows[index].Egress = replaceAdapterLabel(a.topologyRows[index].Egress, oldWifi, wifi, a.wifi)
	}

	a.adapterLabelRevision++
	revision := a.adapterLabelRevision
	a.status = "网卡显示名称已实时更新，正在保存…"
	if a.win != nil {
		a.win.Invalidate()
	}
	time.AfterFunc(300*time.Millisecond, func() {
		if a.win == nil {
			return
		}
		a.win.Update(func() {
			if revision != a.adapterLabelRevision {
				return
			}
			settings, err := a.appSettingsStore.Load()
			if err == nil {
				settings.WiredDisplayName = strings.TrimSpace(a.wiredDisplayName)
				settings.WifiDisplayName = strings.TrimSpace(a.wifiDisplayName)
				err = a.appSettingsStore.Save(settings)
			}
			if err != nil {
				a.status = "网卡显示名称已更新，但保存失败：" + err.Error()
				return
			}
			a.appSettings.WiredDisplayName = settings.WiredDisplayName
			a.appSettings.WifiDisplayName = settings.WifiDisplayName
			a.settingsBaseline = settings
			a.settingsBaselineSet = true
			a.status = "网卡显示名称已实时保存"
		})
	})
}

func replaceAdapterLabel(value, oldLabel, newLabel, actualName string) string {
	if value == oldLabel || value == actualName {
		return newLabel
	}
	if strings.HasPrefix(value, oldLabel) {
		return newLabel + strings.TrimPrefix(value, oldLabel)
	}
	if strings.HasPrefix(value, actualName) {
		return newLabel + strings.TrimPrefix(value, actualName)
	}
	return value
}

// persistAppearance 只保存外观设置，拖动透明度滑块时不必同步网络方案。
func (a *App) persistAppearance() {
	settings := a.appSettings
	settings.UIOverlayOpacity = a.uiOpacity
	settings.UITheme = a.uiTheme
	settings.HighContrastBackground = a.highContrastBackground()
	settings.TableDensity = a.effectiveTableDensity()
	if err := a.appSettingsStore.Save(settings); err != nil {
		a.status = "外观设置保存失败：" + err.Error()
		return
	}
	a.appSettings = settings
	a.settingsBaseline = settings
	a.settingsBaselineSet = true
}

// Reload inside the network queue: an earlier refresh must never reinstall
// filters from settings or adapter identities captured before a later save.
func (a *App) refreshTargetGuardsWith(reconcile func(network.Snapshot, []RouteRule, []ResolvedRouteRule) (func() error, error), cleanup func() error) error {
	err := a.networkRunner.Do("刷新目标断线保护", func() error {
		settings, err := a.appSettingsStore.Load()
		if err != nil {
			return err
		}
		snapshot, err := a.engine.Net.Snapshot()
		if err != nil {
			return err
		}
		if !snapshot.Elevated {
			return ErrElevationRequired
		}
		if !settings.TargetGuardEnabled {
			return cleanup()
		}
		rules, err := a.ruleStore.Load()
		if err != nil {
			return err
		}
		_, err = reconcile(snapshot, rules, nil)
		return err
	})
	if err != nil {
		message := "刷新目标断线保护失败：" + err.Error()
		logging.AppendRuntimeLog(a.engine.Store.Root, message)
		update := func() { a.status = message }
		if a.win != nil {
			a.win.Update(update)
		} else {
			update()
		}
	}
	return err
}

func (a *App) saveSettingsSchemeFields(companyDNS string, companyDNSManual bool, exclusions string) error {
	scheme, err := a.schemeStore.Load()
	if err != nil || scheme == nil {
		return err
	}
	scheme.CompanyDNS = strings.TrimSpace(companyDNS)
	scheme.CompanyDNSManual = companyDNSManual
	scheme.ProfileExclusions = strings.TrimSpace(exclusions)
	return a.schemeStore.Save(*scheme)
}

func (a *App) saveAppSettings() {
	if a.busy {
		return
	}
	if !a.settingsBaselineSet {
		a.status = "设置尚未加载完成，请稍后再试"
		return
	}
	issues := a.settingsValidation()
	if len(issues) > 0 {
		a.status = fmt.Sprintf("有 %d 项设置需要修正，请查看设置页顶部的错误汇总", len(issues))
		return
	}
	if !a.settingsDirtyGiven(issues) {
		a.status = "没有未保存的更改"
		return
	}
	settings := a.settingsDraft()
	dns := a.appSettings.DNS
	settings.DNS = dns
	companyDNS, companyDNSManual, exclusions := a.companyDNS, a.companyDNSManual, a.exclusions
	a.operation("保存应用设置", func() error {
		if err := a.networkRunner.Do("保存设置与方案", func() error {
			if err := a.saveConfigurationHistoryBeforeApplyLocked("应用设置"); err != nil {
				return err
			}
			if err := a.appSettingsStore.Save(settings); err != nil {
				return err
			}
			return a.saveSettingsSchemeFields(companyDNS, companyDNSManual, exclusions)
		}); err != nil {
			return err
		}
		saved, err := a.appSettingsStore.Load()
		if err != nil {
			return err
		}
		scheme, err := a.schemeStore.Load()
		if err != nil {
			return err
		}
		a.win.Update(func() {
			a.applyAppSettings(saved)
			if scheme != nil {
				a.scheme = scheme
			}
		})
		if scheme == nil {
			return nil
		}
		result, err := a.synchronizeSavedScheme(false, true)
		return configurationApplyError(result, err, profileConfigured(*scheme))
	})
}

func (a *App) refreshProxyGroups() {
	groups := loadProxyGroups(a.engine.Store.Root)
	a.proxyGroups = groups
	if a.defaultProxyGroup == "" && len(groups) > 0 {
		a.defaultProxyGroup = groups[0]
	}
	if a.programProxyGroup == "" {
		a.programProxyGroup = a.defaultProxyGroup
	}
	a.status = fmt.Sprintf("已读取 %d 个代理组", len(groups))
}

func (a *App) testControllerConnection() {
	go func() {
		baseURL, err := validateControllerURL(a.controllerURL)
		var controller flClashController
		if err == nil {
			secret := strings.TrimSpace(a.controllerSecret)
			if baseURL == "" || secret == "" {
				discovered, discoverErr := configuredFlClashController(a.engine.Store.Root)
				if baseURL == "" {
					if discoverErr != nil {
						err = discoverErr
					} else {
						controller = discovered
					}
				} else if secret == "" && discoverErr == nil {
					secret = discovered.secret
				}
			}
			if baseURL != "" {
				controller = flClashController{baseURL: baseURL, secret: secret}
			}
		}
		if err == nil {
			var config flClashControllerConfig
			client := &http.Client{Timeout: 4 * time.Second}
			err = getFlClashControllerJSON(client, controller, "/configs", &config)
		}
		a.win.Update(func() {
			if err != nil {
				a.controllerTest = "连接失败：" + err.Error()
				a.status = a.controllerTest
				return
			}
			a.controllerTest = "连接成功，控制接口可用"
			a.status = a.controllerTest
		})
	}()
}

func (a *App) refreshTopology() {
	if a.topologyRefreshing {
		return
	}
	a.topologyRefreshing = true
	wiredLabel := a.displayWiredName()
	wifiLabel := a.displayWifiName()
	effectiveMode := a.currentEffectiveMode()
	go func() {
		connections, err := loadFlClashConnections(a.engine.Store.Root)
		a.win.Update(func() {
			a.topologyRefreshing = false
			if err != nil {
				a.status = "刷新流量拓扑失败：" + err.Error()
				return
			}
			rows := make([]TopologyRow, 0, len(connections))
			indexByKey := make(map[string]int, len(connections))
			for _, connection := range connections {
				process := connectionProcessLabel(connection)
				destination := strings.TrimSpace(connection.Metadata.Host)
				if destination == "" {
					destination = strings.TrimSpace(connection.Metadata.Destination)
				}
				if destination == "" {
					continue
				}
				if connection.Metadata.DestinationPort != "" && connection.Metadata.DestinationPort != "0" {
					destination += ":" + connection.Metadata.DestinationPort
				}
				route := strings.Join(connection.Chains, " → ")
				if route == "" {
					route = "规则外 / DIRECT"
				}
				rule := connection.Rule
				if connection.RulePayload != "" {
					rule += " " + connection.RulePayload
				}
				if rule == "" {
					if strings.EqualFold(connection.Metadata.Type, "Inner") {
						rule = "核心内部探测"
					} else {
						rule = "默认路由"
					}
				}
				egress := topologyConnectionEgress(connection, a.snapshot, effectiveMode, wiredLabel, wifiLabel)
				row := TopologyRow{
					Count: 1, Process: process, Destination: destination,
					Network: strings.ToUpper(connection.Metadata.Network), Route: route, Rule: rule, Egress: egress,
				}
				key := strings.Join([]string{row.Process, row.Destination, row.Network, row.Route, row.Rule, row.Egress}, "\x00")
				if index, exists := indexByKey[key]; exists {
					rows[index].Count++
				} else {
					indexByKey[key] = len(rows)
					rows = append(rows, row)
				}
			}
			a.topologyRows = rows
			a.topologyUpdated = time.Now().Format("15:04:05")
			a.status = fmt.Sprintf("已刷新 %d 条代理连接", len(rows))
		})
	}()
}

func (a *App) filteredTopologyRows() []TopologyRow {
	query := strings.ToLower(strings.TrimSpace(a.topologyFilter))
	rows := make([]TopologyRow, 0, len(a.topologyRows))
	for _, row := range a.topologyRows {
		label := strings.ToLower(row.Process + " " + row.Destination + " " + row.Route + " " + row.Rule + " " + row.Egress)
		if query == "" || strings.Contains(label, query) {
			rows = append(rows, row)
		}
	}
	return rows
}

func pageTopologyRows(rows []TopologyRow, requestedPage, pageSize int) ([]TopologyRow, int, int) {
	if pageSize <= 0 {
		pageSize = 100
	}
	totalPages := (len(rows) + pageSize - 1) / pageSize
	if totalPages == 0 {
		totalPages = 1
	}
	page := requestedPage
	if page < 0 {
		page = 0
	}
	if page >= totalPages {
		page = totalPages - 1
	}
	start := page * pageSize
	end := start + pageSize
	if end > len(rows) {
		end = len(rows)
	}
	return rows[start:end], page, totalPages
}

func connectionProcessLabel(connection flClashConnection) string {
	process := strings.TrimSpace(connection.Metadata.Process)
	if process == "" {
		process = strings.TrimSpace(connection.Metadata.ProcessPath)
	}
	if process != "" {
		process = filepath.Base(process)
		if process != "." {
			return process
		}
	}
	if strings.EqualFold(connection.Metadata.Type, "Inner") {
		return "FlClash 内部连接"
	}
	return "进程信息未上报"
}

func connectionUsesDirect(connection flClashConnection) bool {
	if len(connection.Chains) == 0 {
		return false
	}
	for _, chain := range connection.Chains {
		switch strings.ToUpper(strings.TrimSpace(chain)) {
		case "DIRECT", "REJECT":
			return true
		}
	}
	return false
}

func topologyConnectionEgress(connection flClashConnection, snapshot network.Snapshot, effectiveMode, wiredLabel, wifiLabel string) string {
	if effectiveMode == "wired" {
		return wiredLabel
	}
	if !connectionUsesDirect(connection) {
		return wifiLabel + "（代理出口）"
	}
	address, err := netip.ParseAddr(strings.TrimSpace(connection.Metadata.Destination))
	if err != nil {
		return "直连"
	}
	_, adapter, found := bestRouteForAddress(snapshot, address.Unmap())
	if !found {
		return "直连"
	}
	switch adapter.Kind {
	case "Ethernet":
		return wiredLabel
	case "Wi-Fi":
		return wifiLabel
	default:
		return adapter.Name
	}
}

func loadProxyGroups(dataRoot string) []string {
	seen := make(map[string]bool)
	groups := []string{}
	for _, name := range []string{"flclash-split-runtime.yaml", "flclash-wired-runtime.yaml", "flclash-wifi-runtime.yaml"} {
		raw, err := os.ReadFile(filepath.Join(dataRoot, name))
		if err != nil {
			continue
		}
		var doc yaml.Node
		if yaml.Unmarshal(raw, &doc) != nil || len(doc.Content) == 0 {
			continue
		}
		for group := range proxyGroupNameSet(doc.Content[0]) {
			if !seen[group] {
				seen[group] = true
				groups = append(groups, group)
			}
		}
	}
	sort.Strings(groups)
	return groups
}

func (a *App) operation(label string, fn func() error) {
	if a.busy {
		return
	}
	a.busy = true
	a.status = label + "…"
	scope := a.BeginApplyStatus(applyStatusKind(label), label)
	go func() {
		err := fn()
		s, readErr := a.engine.Net.Snapshot()
		backups, bErr := a.engine.Store.List()
		a.win.Update(func() {
			scope.Done(err)
			a.busy = false
			a.priority = nil
			a.routePlan = nil
			a.agreed = false
			a.restorePreview = ""
			if readErr == nil {
				a.snapshot = s
				a.lastRefresh = time.Now().Format("15:04:05")
			}
			if bErr == nil {
				a.backups = backups
			}
			if err != nil {
				a.status = label + "失败：" + err.Error()
			} else {
				a.status = label + "完成"
				if len(a.syncWarnings) > 0 {
					a.status += "；" + a.syncWarnings[0]
				}
			}
			if readErr != nil {
				a.status += "；状态刷新失败：" + readErr.Error()
			}
			if bErr != nil {
				a.status += "；备份读取失败：" + bErr.Error()
			}
		})
	}()
}

func (a *App) named(name string) (network.Adapter, error) {
	for _, nic := range a.snapshot.Adapters {
		if nic.Name == name || a.displayAdapterName(nic.Name) == name {
			return nic, nil
		}
	}
	return network.Adapter{}, fmt.Errorf("请选择有效的网卡")
}

func (a *App) adapterNames(kind string) []string {
	names := []string{}
	for _, nic := range a.snapshot.Adapters {
		if kind == "" || nic.Kind == kind {
			names = append(names, nic.Name)
		}
	}
	return names
}

func (a *App) adapterDisplayNames(kind string) []string {
	names := a.adapterNames(kind)
	for index := range names {
		names[index] = a.displayAdapterName(names[index])
	}
	return names
}

func (a *App) syncAdapterChoices() {
	a.wiredChoice = a.displayWiredName()
	a.wifiChoice = a.displayWifiName()
}

func (a *App) applyAndSaveScheme() {
	a.applyMode("split")
}

func (a *App) applyWiredMode() {
	a.applyMode("wired")
}

func (a *App) wifiAdapterForMode(mode string) (network.Adapter, error) {
	wifi, err := a.named(a.wifi)
	if err == nil {
		return wifi, nil
	}
	if mode == "wired" && a.scheme != nil && a.scheme.WifiID != "" {
		return network.Adapter{ID: a.scheme.WifiID, Name: a.scheme.WifiName}, nil
	}
	return network.Adapter{}, err
}

// wiredAdapterForApply resolves the wired adapter used for a manual apply.
// A disconnected wired adapter can disappear from the snapshot while the
// wireless line still works, so fall back to the saved scheme identity.
func (a *App) wiredAdapterForApply() (network.Adapter, error) {
	wired, err := a.named(a.wired)
	if err == nil {
		return wired, nil
	}
	if a.scheme != nil && (a.scheme.WiredID != "" || a.scheme.WiredName != "") {
		return network.Adapter{ID: a.scheme.WiredID, Name: a.scheme.WiredName}, nil
	}
	return network.Adapter{}, err
}

func (a *App) applyMode(mode string) {
	// The temporary wireless mode is never stored as the user's selection.
	persistedMode := mode
	if persistedMode == "wifi" {
		persistedMode = "split"
		if a.scheme != nil && (a.scheme.Mode == "split" || a.scheme.Mode == "wired") {
			persistedMode = a.scheme.Mode
		}
	}
	wired, err := a.wiredAdapterForApply()
	if err != nil {
		a.status = err.Error()
		return
	}
	a.refreshCompanyDNSDisplay()
	wifi, wifiErr := a.wifiAdapterForMode(persistedMode)
	if persistedMode == "split" {
		if wifiErr != nil {
			a.status = "智能分流需要连接并选择备用无线网卡"
			return
		}
		// With the wired adapter not carrying traffic the wireless line
		// temporarily takes over, so there is no priority plan to validate yet.
		if adapterCarriesTraffic(a.snapshot, wired.ID) {
			if _, err = network.MakePriorityPlan(a.snapshot, wired.ID, wifi.ID); err != nil {
				a.status = "当前网络不能启用智能分流：" + err.Error()
				return
			}
		}
	}
	savedSubscriptions := a.schemeSubscriptionsForSave()
	profileMode := "local"
	if primary := primarySubscriptionSource(savedSubscriptions); primary != nil && primary.URL != "" {
		profileMode = "subscription"
	}
	scheme := DesktopScheme{
		ID: "default", Name: modeName(persistedMode), Mode: persistedMode, Enabled: true,
		WiredID: wired.ID, WiredName: wired.Name, WifiID: wifi.ID, WifiName: wifi.Name,
		ProfileMode: profileMode, SubscriptionURL: a.subscriptionURL, ProfileSource: a.source,
		Subscriptions: append([]SubscriptionSource(nil), savedSubscriptions...),
		CompanyDNS:    a.companyDNS, CompanyDNSManual: a.companyDNSManual, ProfileExclusions: a.exclusions, FailoverToWired: true, StartOnLogin: a.autoApply,
		DefaultEgress: a.egressAppliedOrderForSave(a.snapshot),
	}
	saveScheme := func() error {
		if err := a.saveConfigurationHistoryBeforeApplyLocked("网络方案"); err != nil {
			return err
		}
		return a.schemeStore.Save(scheme)
	}
	if a.networkRunner != nil {
		err = a.networkRunner.Do("保存网络方案", saveScheme)
	} else {
		err = saveScheme()
	}
	if err != nil {
		a.status = "保存网络方案失败：" + err.Error()
		return
	}
	a.scheme = &scheme
	if !a.snapshot.Elevated {
		args := []string{"--tray", "--auto-apply", "--data-dir", a.engine.Store.Root}
		if err = requestElevationArgs(args...); err != nil {
			a.status = "方案已保存，但未启动管理员进程：" + err.Error()
			return
		}
		a.status = "方案已保存；请在 UAC 中确认管理员授权"
		a.quit()
		return
	}
	a.operation("应用"+scheme.Name, func() error {
		err := a.networkRunner.Do("应用网络方案", func() error {
			snapshot, err := a.engine.Net.Snapshot()
			if err != nil {
				return err
			}
			effective := scheme
			settings, settingsErr := a.appSettingsStore.Load()
			if settingsErr != nil {
				return settingsErr
			}
			if !hasUsableLine(snapshot, scheme) {
				return errors.New("暂无可用网络：请连接有线或 Wi-Fi 后重试")
			}
			effective.Mode, _ = resolveEffectiveMode(a.engine.Store.Root, effective, snapshot, settings)
			sync := func() error {
				_, syncErr := a.syncConfigurationLocked(effective, snapshot, true, scheme.Mode, true)
				return syncErr
			}
			// The temporary wireless mode leaves NIC metrics untouched so the
			// persisted mode can resume once the wired line recovers.
			return a.applyModeMetrics(scheme, snapshot, effective.Mode, sync)
		})
		if err != nil {
			return err
		}
		if a.autoApply && a.startup != nil {
			if err := a.startup.SetEnabled(true); err != nil {
				return fmt.Errorf("网络分流已应用，但自动启动设置失败：%w", err)
			}
		}
		a.startRouteWatch()
		return nil
	})
}

// applyModeMetrics applies the NIC priority required by a mode and runs sync
// afterwards. The temporary wireless mode never touches metrics. Metric
// changes are rolled back when sync fails so a failed recovery cannot leave
// the persisted mode half-applied.
func (a *App) applyModeMetrics(scheme DesktopScheme, snapshot network.Snapshot, mode string, sync func() error) error {
	switch mode {
	case "wifi":
		return sync()
	case "wired":
		if len(scheme.DefaultEgress) > 0 {
			// The cable the user picked must keep metric 1 even when a VPN was
			// ranked first for split mode.
			if order := EgressOrderWithFirst(scheme.DefaultEgress, scheme.WiredID); len(order) > 0 {
				return a.applyEgressOrder(order, snapshot, sync)
			}
		}
		original, err := snapshot.Adapter(scheme.WiredID)
		if err != nil {
			return err
		}
		return applyWithMetricRollback(original, a.engine.Net.SetMetric, func() error {
			if metricErr := a.engine.ApplyAdapterMetric(scheme.WiredID, 1); metricErr != nil {
				return metricErr
			}
			return sync()
		})
	default:
		if len(scheme.DefaultEgress) > 0 {
			return a.applyEgressOrder(scheme.DefaultEgress, snapshot, sync)
		}
		original, err := snapshot.Adapter(scheme.WiredID)
		if err != nil {
			return err
		}
		return applyWithMetricRollback(original, a.engine.Net.SetMetric, func() error {
			plan, planErr := network.MakePriorityPlan(snapshot, scheme.WiredID, scheme.WifiID)
			if planErr != nil {
				return planErr
			}
			if metricErr := a.engine.ApplyPriority(plan); metricErr != nil {
				return metricErr
			}
			return sync()
		})
	}
}

// applyEgressOrder writes the user's default-egress priority and commits the
// matching draft only after the metric changes and the configuration sync both
// succeed. Entries that cannot take part (offline, removed, no default route)
// keep their slot so they return to the same position once reachable again.
func (a *App) applyEgressOrder(order []EgressPreference, snapshot network.Snapshot, sync func() error) error {
	result, err := ApplyDefaultEgressWithSync(snapshot, order, a.engine.Net.SetMetric, sync)
	if err != nil {
		return err
	}
	if a.egressEdit != nil {
		if adoptErr := a.egressEdit.AdoptApplied(order); adoptErr != nil {
			a.status = "默认出口顺序已生效，但草稿清理失败：" + adoptErr.Error()
			return nil
		}
	}
	if len(result.Skipped) > 0 {
		notes := make([]string, 0, len(result.Skipped))
		for _, skip := range result.Skipped {
			notes = append(notes, egressLabel(skip.Preference)+"："+skip.Reason)
		}
		a.status = "默认出口顺序已应用；本次跳过 " + strings.Join(notes, "；")
	}
	return nil
}

// egressAppliedOrderForSave persists the user-ranked order, appending newly
// attached physical adapters so the next start shows what is really in effect.
func (a *App) egressAppliedOrderForSave(snapshot network.Snapshot) []EgressPreference {
	if a.egressEdit == nil {
		return nil
	}
	return a.egressEdit.AppliedOrderForSave(snapshot)
}

func (a *App) waitAndApplyScheme() {
	logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用开始")
	if a.autoApplying {
		return
	}
	a.autoApplying = true
	defer func() { a.autoApplying = false }()
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		_, statErr := os.Stat(a.schemeStore.Path())
		logging.AppendRuntimeLog(a.engine.Store.Root, fmt.Sprintf("自动应用检查方案文件：exists=%t err=%v", statErr == nil, statErr))
		scheme, err := a.schemeStore.Load()
		logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用读取方案："+a.schemeStore.Path())
		if err != nil {
			logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用读取方案失败："+err.Error())
			a.setAutoStatus("自动应用失败："+err.Error(), false)
			return
		}
		if scheme == nil {
			logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用未找到方案文件")
			a.setAutoStatus("没有已启用的双网卡方案", false)
			return
		}
		if !scheme.Enabled {
			logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用方案处于停用状态")
			a.setAutoStatus("没有已启用的双网卡方案", false)
			return
		}
		s, err := a.engine.Net.Snapshot()
		if err != nil {
			logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用读取网络失败："+err.Error())
		} else {
			logging.AppendRuntimeLog(a.engine.Store.Root, fmt.Sprintf("自动应用网络快照：mode=%s elevated=%t wired=%s wifi=%s", scheme.Mode, s.Elevated, scheme.WiredName, scheme.WifiName))
		}
		if err == nil {
			effective := *scheme
			settings, settingsErr := a.appSettingsStore.Load()
			if settingsErr != nil {
				err = settingsErr
			} else {
				s = a.prepareStartupNetwork(effective, s, settings)
				if !hasUsableLine(s, effective) {
					logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用：暂无可承载流量的网络，等待恢复")
					a.setAutoStatus("暂无可用网络，等待网络恢复后自动应用", false)
					time.Sleep(2 * time.Second)
					continue
				}
				var fallbackReason string
				effective.Mode, fallbackReason = resolveEffectiveMode(a.engine.Store.Root, effective, s, settings)
				if fallbackReason != "" {
					logging.AppendRuntimeLog(a.engine.Store.Root, "自动回退："+fallbackReason)
				}
			}
			modeNote := scheme.Name
			if effective.Mode != scheme.Mode {
				modeNote = modeName(effective.Mode) + "（自动回退）"
			}
			if err == nil {
				// Metrics and sync run as one serial command so a network-event
				// inspection cannot interleave its own metric changes.
				var result ConfigurationSyncResult
				err = a.networkRunner.Do("启动应用网络方案", func() error {
					fresh, snapErr := a.engine.Net.Snapshot()
					if snapErr != nil {
						return snapErr
					}
					return a.applyModeMetrics(*scheme, fresh, effective.Mode, func() error {
						var syncErr error
						result, syncErr = a.syncConfigurationLocked(effective, fresh, false, scheme.Mode, false)
						return syncErr
					})
				})
				if err == nil {
					a.runtimeStateMu.Lock()
					a.effectiveMode = effective.Mode
					a.runtimeStateMu.Unlock()
					logging.AppendRuntimeLog(a.engine.Store.Root, fmt.Sprintf("自动应用完成：%s，路由=%d", modeNote, result.ManagedRoutes))
					note := "启动自动应用完成：" + modeNote
					if result.Generated {
						if result.FlClashApplied {
							note += "；FlClash 运行配置已按当前订阅同步"
						} else {
							note += "；FlClash 运行配置已生成，但尚未成功加载"
						}
					}
					if len(result.Warnings) > 0 {
						note += "；" + result.Warnings[0]
					}
					if a.startup != nil {
						if startupErr := a.startup.SetEnabled(scheme.StartOnLogin); startupErr != nil {
							note += "；开机启动设置失败：" + startupErr.Error()
						}
					}
					a.setAutoStatus(note, true)
					a.startRouteWatch()
					a.refresh()
					return
				}
				logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用同步失败："+err.Error())
			}
		}
		if !errors.Is(err, ErrElevationRequired) && s.Elevated {
			logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用失败："+err.Error())
			a.setAutoStatus("自动应用失败："+err.Error(), false)
			return
		}
		time.Sleep(2 * time.Second)
	}
	logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用等待网络超时")
	// Keep watching: the network may come back after the startup window and
	// the inspection applies the saved scheme as soon as a line is usable.
	a.startRouteWatch()
	a.setAutoStatus("启动自动应用等待超时：请连接网络后重试", false)
}

// fixWifiLocationAccess grants desktop applications the location permission
// that the network shell needs before it may join a wireless profile.
func (a *App) fixWifiLocationAccess() {
	if !isElevated() {
		if err := requestElevationArgs("--enable-desktop-location", "--data-dir", a.engine.Store.Root); err != nil {
			a.status = "修复无线网络权限失败：" + err.Error()
			return
		}
		a.status = "已请求管理员权限，正在修复无线网络连接权限"
		return
	}
	if err := enableDesktopLocationAccess(); err != nil {
		a.status = "修复无线网络权限失败：" + err.Error()
		return
	}
	a.wifiLocationAllowed = wifiLocationUsable()
	if !a.wifiLocationAllowed {
		a.status = "已写入位置服务设置；Windows 的位置开关需要重启后生效，请重启电脑再验证自动连接"
		return
	}
	a.status = "已开启位置服务并重启无线服务，现在可以自动连接无线网络"
}

// startupNeedsWifi reports whether startup should bring the wireless line
// and the proxy client online. A wired scheme that is currently offline also
// needs the wireless line so the temporary wifi mode can take over.
func startupNeedsWifi(scheme DesktopScheme, snapshot network.Snapshot) bool {
	if scheme.Mode == "split" || scheme.Mode == "wifi" {
		return true
	}
	return !adapterCarriesTraffic(snapshot, scheme.WiredID)
}

// prepareStartupNetwork brings the wireless line and the proxy client online
// right after a login, so a fresh boot reaches the configured scheme instead
// of falling back to the wired line.
func (a *App) prepareStartupNetwork(scheme DesktopScheme, snapshot network.Snapshot, settings AppSettings) network.Snapshot {
	if !startupNeedsWifi(scheme, snapshot) {
		return snapshot
	}
	if ssid := strings.TrimSpace(settings.WifiAutoConnectSSID); settings.AutoConnectWifi && ssid != "" {
		adapter, adapterErr := snapshot.Adapter(scheme.WifiID)
		if adapterErr != nil || !adapter.Up {
			logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用尝试连接无线网络："+ssid)
			if err := connectWifiProfile(ssid, scheme.WifiID); err != nil {
				logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用连接无线网络失败："+err.Error())
			} else if waitForWifiAdapter(scheme.WifiID, 45*time.Second) {
				logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用：无线网络已连接")
				if refreshed, err := a.engine.Net.Snapshot(); err == nil {
					snapshot = refreshed
				}
			}
		}
	}
	if settings.AutoStartFlClash {
		path, err := ensureFlClashRunning(a.engine.Store.Root, flClashLaunchTimeout)
		if err != nil {
			logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用启动 FlClash 失败："+err.Error())
		} else if path != "" {
			logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用已启动 FlClash："+path)
			waitForFlClashTunnel(20 * time.Second)
			if refreshed, refreshErr := a.engine.Net.Snapshot(); refreshErr == nil {
				snapshot = refreshed
			}
		}
	}
	return snapshot
}

// forwardingGuardSettings decides how inspection handles the egress guard for
// the effective mode. In the temporary wireless mode the wired path must not
// stay protected; when the wired adapter is gone the saved forwarding state is
// kept untouched because restoring it needs that adapter.
func forwardingGuardSettings(settings AppSettings, scheme DesktopScheme, snapshot network.Snapshot, mode string) (AppSettings, bool) {
	if mode != "wifi" {
		return settings, false
	}
	if _, err := snapshot.Adapter(scheme.WiredID); err != nil {
		return settings, true
	}
	settings.ProtectProxyEgress = false
	return settings, false
}

func (a *App) startRouteWatch() {
	a.routeWatchMu.Lock()
	if a.routeWatch {
		a.routeWatchMu.Unlock()
		return
	}
	a.routeWatch = true
	a.routeWatchMu.Unlock()
	go func() {
		watcher, watchErr := network.NewChangeWatcher()
		var events <-chan struct{}
		if watchErr == nil {
			defer watcher.Close()
			events = watcher.Events()
			logging.AppendRuntimeLog(a.engine.Store.Root, "网络变更事件监听已启动")
		} else {
			logging.AppendRuntimeLog(a.engine.Store.Root, "网络变更事件监听启动失败："+watchErr.Error())
		}
		interval := 20 * time.Second
		if events != nil {
			interval = 60 * time.Second
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		const offlineStatus = "暂无可用网络，等待网络恢复"
		// An inspection changes routes and may reload FlClash, which itself
		// raises route events. Keep event-driven inspections at least this far
		// apart so they cannot keep re-triggering each other.
		const minEventInterval = 10 * time.Second
		lastHealthError := ""
		nextSubscriptionAttempt := time.Time{}
		nextWifiAttempt := time.Time{}
		lastInspection := time.Time{}
		for {
			select {
			case <-ticker.C:
			case <-events:
				wait := 1500 * time.Millisecond
				if remaining := minEventInterval - time.Since(lastInspection); remaining > wait {
					wait = remaining
				}
				time.Sleep(wait)
			drainEvents:
				for {
					select {
					case <-events:
					default:
						break drainEvents
					}
				}
			}
			lastInspection = time.Now()
			func() {
				_ = a.networkRunner.Do("网络巡检", func() error {
					now := time.Now()
					a.observeProxySelections(now)
					woke := a.networkRecovery.heartbeat(now, interval)
					if woke {
						// After sleep the saved retry window may still be open;
						// reconnect and verify immediately instead of waiting.
						nextWifiAttempt = time.Time{}
					}
					snapshot, err := a.engine.Net.Snapshot()
					if err != nil || !snapshot.Elevated {
						return nil
					}
					scheme, schemeErr := a.schemeStore.Load()
					settings, settingsErr := a.appSettingsStore.Load()
					if schemeErr != nil {
						err = schemeErr
					} else if settingsErr != nil {
						err = settingsErr
					} else if scheme == nil || !scheme.Enabled {
						err = errors.New("没有已启用的网络方案")
					}
					if err == nil {
						if !hasUsableLine(snapshot, *scheme) {
							// Neither line can carry traffic. Reconnecting Wi-Fi is
							// the only local remedy; applying a configuration now
							// would only produce misleading failures.
							a.networkRecovery.wait(now, offlineStatus)
							if settings.AutoConnectWifi && strings.TrimSpace(settings.WifiAutoConnectSSID) != "" &&
								time.Now().After(nextWifiAttempt) {
								nextWifiAttempt = time.Now().Add(60 * time.Second)
								ssid := settings.WifiAutoConnectSSID
								a.networkRecovery.wait(now, "正在重新连接无线网络："+ssid)
								if connectErr := connectWifiProfile(ssid, scheme.WifiID); connectErr != nil {
									a.networkRecovery.wait(now, "无线网络重连失败："+connectErr.Error())
									logging.AppendRuntimeLog(a.engine.Store.Root, "自动巡检连接无线网络失败："+connectErr.Error())
								} else {
									a.networkRecovery.wait(time.Now(), "无线网络已连接，等待线路就绪："+ssid)
								}
							}
							if offlineStatus != lastHealthError {
								lastHealthError = offlineStatus
								a.setAutoStatus(offlineStatus, false)
							}
							return nil
						}
						desiredMode, fallbackReason := resolveEffectiveMode(a.engine.Store.Root, *scheme, snapshot, settings)
						guardSettings, skipGuard := forwardingGuardSettings(settings, *scheme, snapshot, desiredMode)
						if !skipGuard {
							if guardErr := protectConfiguredEgress(a.engine.Store.Root, guardSettings, *scheme, snapshot); guardErr != nil {
								a.setAutoStatus(guardErr.Error(), false)
								return nil
							}
						}
						if guardErr := protectIPv6EgressFor(a.engine.Store.Root, settings, desiredMode, scheme.Mode, *scheme, snapshot); guardErr != nil {
							a.setAutoStatus(guardErr.Error(), false)
							return nil
						}
						if scheme.Mode == "split" && fallbackReason != "" && settings.AutoConnectWifi &&
							strings.TrimSpace(settings.WifiAutoConnectSSID) != "" && time.Now().After(nextWifiAttempt) {
							adapter, adapterErr := snapshot.Adapter(scheme.WifiID)
							if adapterErr != nil || !adapter.Up {
								nextWifiAttempt = time.Now().Add(60 * time.Second)
								ssid := settings.WifiAutoConnectSSID
								a.networkRecovery.wait(now, "正在重新连接无线网络："+ssid)
								if err := connectWifiProfile(ssid, scheme.WifiID); err != nil {
									logging.AppendRuntimeLog(a.engine.Store.Root, "自动巡检连接无线网络失败："+err.Error())
								}
							}
						}
						previousMode := a.currentEffectiveMode()
						routeMissing := managedRoutesMissing(a.engine.Store.Root, snapshot)
						fingerprint := networkFingerprint(*scheme, snapshot, desiredMode, fallbackReason)
						needRuntime := a.networkRecovery.needsRecovery(fingerprint)
						modeChanged := desiredMode != previousMode
						forceApply := a.networkRecovery.needsForceApply()
						if paused, pauseReason := a.networkRecovery.pausedNetworkApply(); paused {
							// A restored configuration waits for the user's
							// explicit apply. Keep guards and reconnect logic
							// active, but do not change routes or FlClash.
							a.networkRecovery.wait(now, pauseReason)
							return nil
						}
						if !a.networkRecovery.ready(now) {
							// A failed recovery is retried after a short delay;
							// polling must not replay the same failed apply.
							return nil
						}
						if modeChanged || routeMissing || needRuntime || forceApply {
							a.networkRecovery.begin(now, recoveryEventReason(recoveryEvent{
								previousMode: previousMode, desiredMode: desiredMode, fallbackReason: fallbackReason,
								routeMissing: routeMissing, woke: woke, forceApply: forceApply,
							}))
						}
						if modeChanged || routeMissing || forceApply || needRuntime {
							var result ConfigurationSyncResult
							var syncErr error
							sync := func() error {
								var innerErr error
								result, innerErr = a.synchronizeSavedSchemeLocked(false, false)
								return configurationApplyError(result, innerErr, profileConfigured(*scheme))
							}
							if desiredMode != "wifi" && previousMode != desiredMode {
								// Entering a physical mode (including recovery from
								// the temporary wireless line): apply that mode's
								// NIC priority before syncing, and roll it back if
								// the sync fails.
								// Re-read the network: DHCP and FlClash keep adding
								// routes right after a cable returns, and a stale
								// fingerprint would make the priority change fail.
								fresh, snapErr := a.engine.Net.Snapshot()
								if snapErr != nil {
									fresh = snapshot
								}
								syncErr = a.applyModeMetrics(*scheme, fresh, desiredMode, sync)
							} else {
								syncErr = sync()
							}
							err = syncErr
							if err == nil {
								lastHealthError = ""
								message := fmt.Sprintf("网络变化后已重新计算并应用 %d 条专用路由", result.ManagedRoutes)
								switch {
								case result.FallbackReason != "":
									message = result.FallbackReason
								case previousMode == "wifi" && desiredMode != "wifi":
									message = "有线线路已恢复，已回到" + modeName(desiredMode)
								}
								a.networkRecovery.complete(time.Now(), fingerprint, message)
								a.setAutoStatus(message, false)
							} else {
								a.networkRecovery.fail(time.Now(), "恢复网络配置失败："+err.Error())
							}
						} else {
							var repaired int
							repaired, err = EnsureManagedRoutes(a.engine.Store.Root, snapshot)
							if err == nil && repaired > 0 {
								lastHealthError = ""
								message := fmt.Sprintf("已自动恢复 %d 条网络专用路由", repaired)
								a.networkRecovery.complete(time.Now(), fingerprint, message)
								a.setAutoStatus(message, false)
							} else if err == nil && lastHealthError == offlineStatus {
								// The network came back in the same mode; clear the
								// stale "no network" status.
								lastHealthError = ""
								message := "网络已恢复，" + modeName(desiredMode) + "继续运行"
								a.networkRecovery.complete(time.Now(), fingerprint, message)
								a.setAutoStatus(message, false)
							}
							if err != nil {
								a.networkRecovery.fail(time.Now(), "恢复专用路由失败："+err.Error())
							}
							// 核验运行配置可检测 FlClash 重启或外部配置变化；
							// 控制器与哈希一致时 applyFlClashRuntime 会跳过重载。
							if err == nil && (desiredMode == "split" || desiredMode == "wifi") {
								err = a.verifyAndReloadFlClashRuntime(snapshot, desiredMode)
								if err != nil {
									a.networkRecovery.fail(time.Now(), "恢复代理运行配置失败："+err.Error())
								}
							}
							if err == nil && needRuntime && repaired == 0 {
								message := "网络已恢复，" + modeName(desiredMode) + "继续运行"
								if fallbackReason != "" {
									message = fallbackStatusMessage(desiredMode, fallbackReason)
									if desiredMode == "wifi" {
										message = wifiFallbackMessage(scheme.Mode)
									}
								}
								a.networkRecovery.complete(time.Now(), fingerprint, message)
								a.setAutoStatus(message, false)
							}
							if err == nil && settings.AutoUpdateSubscription && !subscriptionPinnedForScheme(a.engine.Store.Root, *scheme) &&
								subscriptionUpdateDue(*scheme, settings) && time.Now().After(nextSubscriptionAttempt) {
								nextSubscriptionAttempt = time.Now().Add(5 * time.Minute)
								var update ConfigurationSyncResult
								update, err = a.synchronizeSavedSchemeLocked(true, true)
								if err == nil && !update.DidFetchProfile {
									err = fmt.Errorf("订阅更新未成功，保留可用配置，5 分钟后重试：%s", strings.Join(update.Warnings, "；"))
								}
								if err == nil {
									a.setAutoStatus("订阅已按计划自动更新并应用", false)
								}
							}
						}
						if err == nil && fallbackReason != "" && lastHealthError != fallbackReason {
							lastHealthError = fallbackReason
							message := fallbackStatusMessage(desiredMode, fallbackReason)
							if desiredMode == "wifi" {
								message = wifiFallbackMessage(scheme.Mode)
							}
							a.setAutoStatus(message, false)
						}
					}
					if err != nil {
						message := err.Error()
						if message != lastHealthError {
							lastHealthError = message
							a.setAutoStatus("网络自动巡检失败："+message, false)
						}
					}
					return nil
				})
			}()
		}
	}()
}

func (a *App) startTopologyWatch() {
	a.topologyWatchMu.Lock()
	if a.topologyWatch {
		a.topologyWatchMu.Unlock()
		return
	}
	a.topologyWatch = true
	a.topologyWatchMu.Unlock()
	go func() {
		ticker := time.NewTicker(4 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			a.win.Update(func() {
				if a.page == pageDiagnostics && !a.topologyRefreshing && !a.busy {
					a.refreshTopology()
				}
			})
		}
	}()
}

func subscriptionUpdateDue(scheme DesktopScheme, settings AppSettings) bool {
	hasRemote := false
	for _, source := range schemeSubscriptionSources(scheme, false) {
		hasRemote = hasRemote || (source.Enabled && source.URL != "")
	}
	if !hasRemote || settings.SubscriptionIntervalMinutes < 5 {
		return false
	}
	if scheme.LastProfileSync == "" {
		return true
	}
	last, err := time.Parse(time.RFC3339, scheme.LastProfileSync)
	if err != nil {
		return true
	}
	return time.Since(last) >= time.Duration(settings.SubscriptionIntervalMinutes)*time.Minute
}

func managedRoutesMissing(dataRoot string, snapshot network.Snapshot) bool {
	state := peekProxyRouteState(filepath.Join(dataRoot, proxyRoutesFileName))
	for _, route := range state.Routes {
		if !routeInSnapshot(snapshot, route) {
			return true
		}
	}
	return false
}

func (a *App) verifyAndReloadFlClashRuntime(snapshot network.Snapshot, mode string) error {
	flClashUp := false
	for _, adapter := range snapshot.Adapters {
		label := strings.ToLower(adapter.Name + " " + adapter.Description)
		if strings.Contains(label, "flclash") && adapter.Up {
			flClashUp = true
			break
		}
	}
	if !flClashUp {
		return nil
	}
	scheme, err := a.schemeStore.Load()
	if err != nil || scheme == nil || !profileConfigured(*scheme) {
		return err
	}
	// Use the mode the inspection resolved so FlClash always runs the
	// runtime that matches the applied metrics and routes.
	path := filepath.Join(a.engine.Store.Root, flClashRuntimeName(mode))
	if _, statErr := os.Stat(path); statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return nil
		}
		return statErr
	}
	return applyFlClashRuntime(path)
}

func (a *App) synchronizeSavedScheme(forceFetch, forceFlClashReload bool) (ConfigurationSyncResult, error) {
	var result ConfigurationSyncResult
	err := a.networkRunner.Do("同步方案", func() error {
		var innerErr error
		result, innerErr = a.synchronizeSavedSchemeLocked(forceFetch, forceFlClashReload)
		return innerErr
	})
	return result, err
}

func (a *App) synchronizeSavedSchemeLocked(forceFetch, forceFlClashReload bool) (ConfigurationSyncResult, error) {
	scheme, err := a.schemeStore.Load()
	if err != nil {
		return ConfigurationSyncResult{}, err
	}
	if scheme == nil {
		return ConfigurationSyncResult{}, errors.New("请先应用一个网络方案")
	}
	snapshot, err := a.engine.Net.Snapshot()
	if err != nil {
		return ConfigurationSyncResult{}, err
	}
	settings, err := a.appSettingsStore.Load()
	if err != nil {
		return ConfigurationSyncResult{}, err
	}
	effective := *scheme
	mode, fallbackReason := resolveEffectiveMode(a.engine.Store.Root, effective, snapshot, settings)
	effective.Mode = mode
	result, err := a.syncConfigurationLocked(effective, snapshot, forceFetch, scheme.Mode, forceFlClashReload)
	if fallbackReason != "" {
		if mode == "wifi" {
			result.FallbackReason = wifiFallbackMessage(scheme.Mode)
		} else {
			result.FallbackReason = "智能分流暂时不可用，主线路正在临时承载：" + fallbackReason
		}
	}
	return result, err
}

func (a *App) runConfigurationSync(scheme DesktopScheme, snapshot network.Snapshot, forceFetch bool, persistedMode string, forceFlClashReload bool) (ConfigurationSyncResult, error) {
	var result ConfigurationSyncResult
	err := a.networkRunner.Do("应用网络配置", func() error {
		var innerErr error
		result, innerErr = a.syncConfigurationLocked(scheme, snapshot, forceFetch, persistedMode, forceFlClashReload)
		return innerErr
	})
	return result, err
}

func (a *App) syncConfigurationLocked(scheme DesktopScheme, snapshot network.Snapshot, forceFetch bool, persistedMode string, forceFlClashReload bool) (ConfigurationSyncResult, error) {
	a.startupMu.Lock()
	result, err := SyncConfigurationWithOptions(a.engine.Store.Root, scheme, snapshot, forceFetch, persistedMode, forceFlClashReload)
	a.startupMu.Unlock()
	a.win.Update(func() {
		a.refreshIPv6GuardStatus()
		a.syncStartupMenu()
	})
	if err == nil {
		a.runtimeStateMu.Lock()
		a.effectiveMode = scheme.Mode
		a.runtimeStateMu.Unlock()
	}
	if persistedMode != "" && scheme.Mode != persistedMode {
		switch scheme.Mode {
		case "wired":
			result.FallbackReason = "智能分流暂时不可用，主线路正在临时承载"
		case "wifi":
			result.FallbackReason = wifiFallbackMessage(persistedMode)
		default:
			result.FallbackReason = "已恢复到用户配置的智能分流模式"
		}
	}
	if result.CompletedAt != "" {
		a.win.Update(func() {
			a.lastSync = result.CompletedAt
			a.syncWarnings = result.Warnings
		})
	}
	return result, err
}

func (a *App) currentEffectiveMode() string {
	a.runtimeStateMu.RLock()
	defer a.runtimeStateMu.RUnlock()
	return a.effectiveMode
}

// currentModeOrDefault returns the mode traffic is actually using.
func (a *App) currentModeOrDefault(scheme DesktopScheme) string {
	if mode := a.currentEffectiveMode(); mode != "" {
		return mode
	}
	if scheme.Mode != "" {
		return scheme.Mode
	}
	return "split"
}

// refreshCompanyDNSDisplay shows the detected fallback DNS while automatic
// mode is on. A manual value is left exactly as typed.
func (a *App) refreshCompanyDNSDisplay() {
	if a.companyDNSManual {
		return
	}
	if dns := a.detectCompanyDNS(); dns != "" {
		a.companyDNS = dns
	}
}

func (a *App) detectCompanyDNS() string {
	scheme := DesktopScheme{}
	if a.scheme != nil {
		scheme = *a.scheme
	}
	if scheme.WiredID == "" {
		if adapter, err := a.named(a.wired); err == nil {
			scheme.WiredID = adapter.ID
		}
	}
	if scheme.WifiID == "" {
		if adapter, err := a.named(a.wifi); err == nil {
			scheme.WifiID = adapter.ID
		}
	}
	return detectLineDNS(scheme, a.snapshot, a.currentModeOrDefault(scheme))
}

func (a *App) generateProfileNow() {
	scheme, err := a.saveCurrentSchemeSettings()
	if err != nil {
		a.status = err.Error()
		return
	}
	a.operation("同步订阅和路由", func() error {
		snapshot, err := a.engine.Net.Snapshot()
		if err != nil {
			return err
		}
		settings, err := a.appSettingsStore.Load()
		if err != nil {
			return err
		}
		preferredMode := scheme.Mode
		scheme.Mode, _ = resolveEffectiveMode(a.engine.Store.Root, scheme, snapshot, settings)
		result, err := a.runConfigurationSync(scheme, snapshot, true, preferredMode, true)
		if err != nil {
			return err
		}
		if !result.Generated {
			return errors.New("路由已更新，但没有生成 FlClash 运行配置，请检查订阅")
		}
		if !result.FlClashApplied {
			return errors.New("运行配置已生成，但 FlClash 未成功加载；请确认 FlClash 正在运行")
		}
		a.win.Update(func() {
			a.subscriptionInfo = fmt.Sprintf(
				"%d 个订阅源 · %d 节点 · %d 个代理组 · %d 条规则",
				result.Subscription.Sources, result.Summary.Nodes, result.Summary.Groups, result.Summary.Rules,
			)
			a.subscriptionDiff = subscriptionDiffSummary(result.Subscription.Diff)
			a.profileInfo = "订阅已刷新，FlClash 内核已加载并校验通过。"
			a.lastSync = result.CompletedAt
		})
		return nil
	})
}

func modeName(mode string) string {
	switch mode {
	case "wired":
		return "主线路优先"
	case "wifi":
		return "仅无线"
	default:
		return "智能分流"
	}
}

// fallbackStatusMessage renders the temporary mode used while the configured
// primary line is unavailable. The wireless line is never persisted as the
// selected mode; it only carries traffic until the original line recovers.
func fallbackStatusMessage(mode, reason string) string {
	if mode == "wifi" {
		return wifiFallbackMessage("split")
	}
	return "主线路正在临时承载：" + reason
}

func wifiFallbackMessage(persistedMode string) string {
	if effectiveModeDirect(persistedMode, "wifi") {
		return "有线网卡不可用，当前使用仅无线直连临时模式"
	}
	return "有线网卡不可用，当前使用仅无线临时模式"
}

func (a *App) saveCurrentSchemeSettings() (DesktopScheme, error) {
	scheme, err := a.currentSchemeFromForm()
	if err != nil {
		return DesktopScheme{}, err
	}
	save := func() error {
		if err := a.saveConfigurationHistoryBeforeApplyLocked("网络方案"); err != nil {
			return err
		}
		return a.schemeStore.Save(scheme)
	}
	if a.networkRunner != nil {
		err = a.networkRunner.Do("保存网络方案", save)
	} else {
		err = save()
	}
	if err != nil {
		return DesktopScheme{}, err
	}
	a.scheme = &scheme
	return scheme, nil
}

// currentSchemeFromForm builds the scheme from the form without saving it.
func (a *App) currentSchemeFromForm() (DesktopScheme, error) {
	wired, err := a.wiredAdapterForApply()
	if err != nil {
		return DesktopScheme{}, fmt.Errorf("请选择有效的主有线网卡：%w", err)
	}
	wifi, wifiErr := a.named(a.wifi)
	// Build from a copy: a preview must not change the active scheme.
	current := a.scheme
	if current == nil {
		current = &DesktopScheme{
			ID: "default", Name: "智能分流", Mode: "split", Enabled: true,
			WiredID: wired.ID, WiredName: wired.Name, WifiID: wifi.ID, WifiName: wifi.Name,
			CompanyDNS: a.companyDNS, CompanyDNSManual: a.companyDNSManual, ProfileExclusions: a.exclusions, FailoverToWired: true, StartOnLogin: a.autoApply,
		}
	}
	scheme := *current
	savedSubscriptions := a.schemeSubscriptionsForSave()
	if len(savedSubscriptions) > 0 {
		scheme.Subscriptions = normalizeSubscriptionSources(savedSubscriptions)
		if !a.ruleEditHasSubscriptionDraft() {
			a.subscriptionURL, a.source = "", ""
			scheme.SubscriptionURL, scheme.ProfileSource = "", ""
			if primary := primarySubscriptionSource(scheme.Subscriptions); primary != nil {
				a.subscriptionURL = primary.URL
				a.source = primary.ProfileSource
			}
		}
	} else {
		scheme.Subscriptions = nil
		scheme.SubscriptionURL = a.subscriptionURL
		scheme.ProfileSource = a.source
	}
	if !a.ruleEditHasSubscriptionDraft() {
		a.subscriptions = normalizeSubscriptionSources(scheme.Subscriptions)
		if len(a.subscriptions) == 0 {
			a.subscriptions = legacySubscriptionSources(scheme)
		}
	}
	scheme.WiredID, scheme.WiredName = wired.ID, wired.Name
	if wifiErr == nil {
		scheme.WifiID, scheme.WifiName = wifi.ID, wifi.Name
	} else if scheme.Mode == "split" {
		return DesktopScheme{}, errors.New("智能分流需要连接并选择备用无线网卡")
	}
	a.refreshCompanyDNSDisplay()
	scheme.CompanyDNS = a.companyDNS
	scheme.CompanyDNSManual = a.companyDNSManual
	scheme.ProfileExclusions = a.exclusions
	scheme.DefaultEgress = a.egressAppliedOrderForSave(a.snapshot)
	if primary := primarySubscriptionSource(scheme.Subscriptions); primary != nil {
		scheme.SubscriptionURL, scheme.ProfileSource = primary.URL, primary.ProfileSource
	}
	if strings.TrimSpace(scheme.SubscriptionURL) != "" {
		scheme.ProfileMode = "subscription"
	} else if strings.TrimSpace(scheme.ProfileSource) != "" {
		scheme.ProfileMode = "local"
	}
	return scheme, nil
}

func (a *App) setAutoStatus(message string, refresh bool) {
	if a.win == nil {
		return
	}
	a.win.Update(func() {
		a.status = message
		if refresh {
			a.refresh()
		}
	})
}

func (a *App) validateProfile() {
	if a.busy {
		return
	}
	scheme, err := a.saveCurrentSchemeSettings()
	if err != nil {
		a.status = err.Error()
		return
	}
	a.busy = true
	a.status = "正在下载并检查订阅…"
	go func() {
		prepared, prepareErr := a.prepareSubscriptionsForAction(scheme)
		var summary ProfileSummary
		var transformErr error
		if prepared.Path != "" {
			raw, readErr := os.ReadFile(prepared.Path)
			if readErr != nil {
				transformErr = readErr
			} else {
				snapshot, snapshotErr := a.engine.Net.Snapshot()
				if snapshotErr != nil {
					transformErr = snapshotErr
				} else if options, optionsErr := a.profileOptionsForScheme(scheme, snapshot, scheme.Mode); optionsErr != nil {
					transformErr = optionsErr
				} else {
					_, summary, transformErr = TransformProfile(raw, options)
				}
			}
		}
		a.win.Update(func() {
			a.busy = false
			switch {
			case prepareErr != nil && prepared.Path == "":
				a.profileReady = false
				a.profileInfo = prepareErr.Error()
				a.status = "订阅检查失败：" + prepareErr.Error()
			case transformErr != nil:
				a.profileReady = false
				a.profileInfo = transformErr.Error()
				a.status = "配置检查失败：" + transformErr.Error()
			default:
				a.profileReady = true
				a.subscriptionInfo = fmt.Sprintf("%d 个订阅源 · %d 个节点 · %d 个代理组 · %d 条规则", prepared.Sources, summary.Nodes, summary.Groups, summary.Rules)
				if prepared.Sources > 1 || prepared.Diff.AddedRules != 0 || len(prepared.Diff.AddedProxies) > 0 {
					a.subscriptionDiff = subscriptionDiffSummary(prepared.Diff)
				}
				a.profileInfo = "订阅有效，可生成并自动应用 FlClash 运行配置。"
				a.status = "订阅检查通过"
				if prepareErr != nil {
					a.status += "（正在使用本地缓存）"
				}
			}
		})
	}()
}

func (a *App) exportProfile() {
	scheme, err := a.saveCurrentSchemeSettings()
	if err != nil {
		a.status = err.Error()
		return
	}
	go func() {
		prepared, err := a.prepareSubscriptionsForAction(scheme)
		if err != nil && prepared.Path == "" {
			a.win.Update(func() {
				a.status = "导出失败：" + err.Error()
			})
			return
		}
		usedCache := err != nil
		source := prepared.Path
		defaultPath := filepath.Join(a.engine.Store.Root, "net-router-"+scheme.Mode+"-"+time.Now().Format("20060102-150405")+".yaml")
		destination, err := mygo.Dialog.Save(mygo.SaveDialogOptions{Parent: a.win, Title: "导出 FlClash 导入文件", DefaultPath: defaultPath, Filters: []mygo.FileFilter{{Name: "YAML", Extensions: []string{"yaml"}}}})
		if err == nil && destination != "" {
			snapshot, snapshotErr := a.engine.Net.Snapshot()
			if snapshotErr != nil {
				err = snapshotErr
			} else if options, optionsErr := a.profileOptionsForScheme(scheme, snapshot, scheme.Mode); optionsErr != nil {
				err = optionsErr
			} else {
				_, err = ExportProfile(source, destination, options)
			}
		}
		a.win.Update(func() {
			if err != nil {
				a.status = "导出失败：" + err.Error()
			} else if destination != "" {
				a.status = "已导出独立备份 " + destination + "；当前运行配置仍由 Net Router 自动同步"
				if usedCache {
					a.status += "（本次使用本地缓存）"
				}
			}
		})
	}()
}

func (a *App) profileOptionsForScheme(scheme DesktopScheme, snapshot network.Snapshot, mode string) (ProfileOptions, error) {
	rules, err := a.ruleStore.Load()
	if err != nil {
		return ProfileOptions{}, err
	}
	policy, err := a.routingPolicyStore.Load()
	if err != nil {
		return ProfileOptions{}, err
	}
	settings, err := (AppSettingsStore{Root: a.engine.Store.Root}).Load()
	if err != nil {
		return ProfileOptions{}, err
	}
	scheme.Mode = mode
	overrides, err := settingsProfileOverrides(settings, scheme, snapshot)
	if err != nil {
		return ProfileOptions{}, err
	}
	rules = bindBuiltInRules(rules, snapshot, scheme)
	companyDNS := effectiveCompanyDNS(scheme, snapshot, mode)
	rules = applyDefaultRuleDNS(rules, companyDNS, snapshot)
	return ProfileOptions{
		Mode:             mode,
		Wifi:             scheme.WifiName,
		Wired:            scheme.WiredName,
		CompanyDNS:       companyDNS,
		Exclusions:       mergeTunnelExclusions(scheme.ProfileExclusions, snapshot),
		RouteRules:       enabledRouteRules(rules),
		DirectDomains:    policy.DirectDomains,
		Programs:         policy.Programs,
		DomainRules:      policy.DomainRules,
		ProfileOverrides: overrides,
	}, nil
}

func (a *App) addAccessRule() {
	if a.busy {
		return
	}
	target, err := a.named(a.ruleTarget)
	if err != nil {
		a.ruleFormError = "请选择目标网卡"
		a.status = a.ruleFormError
		return
	}
	match := a.ruleMatch
	if a.ruleAutoNetwork {
		match, err = autoCompleteRuleNetwork(match, a.exclusions, a.routeRules)
		if err != nil {
			a.ruleFormError = "计算访问目标网段失败：" + err.Error()
			a.status = a.ruleFormError
			return
		}
		a.ruleMatch = match
	}
	if _, err = a.AddAccessRuleDraft(RouteRule{
		Match: match, TargetID: target.ID, TargetName: target.Name,
		DNS: a.ruleDNS, Enabled: true,
	}); err != nil {
		a.ruleFormError = "添加访问规则失败：" + err.Error()
		a.status = a.ruleFormError
		return
	}
	a.ruleMatch = ""
	a.ruleFormError = ""
	a.status = "访问规则已加入草稿，待预览后统一应用"
}

func (a *App) toggleSelectedRule() {
	rule, err := a.selectedRule()
	if err != nil {
		a.ruleFormError = err.Error()
		a.status = a.ruleFormError
		return
	}
	if _, err = a.BatchSetRulesEnabled(RuleKindAccess, []string{rule.ID}, !rule.Enabled); err != nil {
		a.ruleFormError = err.Error()
		a.status = a.ruleFormError
		return
	}
	a.ruleFormError = ""
	a.status = "访问规则状态已加入草稿，待预览后统一应用"
}

func (a *App) deleteSelectedRule() {
	rule, err := a.selectedRule()
	if err != nil {
		a.ruleFormError = err.Error()
		a.status = a.ruleFormError
		return
	}
	if _, err = a.BatchDeleteRules(RuleKindAccess, []string{rule.ID}); err != nil {
		a.ruleFormError = err.Error()
		a.status = a.ruleFormError
		return
	}
	a.ruleChoice = ""
	a.ruleFormError = ""
	a.status = "访问规则删除已加入草稿，待预览后统一应用"
}

func (a *App) selectedRule() (RouteRule, error) {
	filtered := a.filteredRules()
	if a.ruleSelected < 0 || a.ruleSelected >= len(filtered) {
		return RouteRule{}, errors.New("请先选择一条访问规则")
	}
	return filtered[a.ruleSelected], nil
}

func (a *App) filteredRules() []RouteRule {
	query := strings.ToLower(strings.TrimSpace(a.ruleFilter))
	out := make([]RouteRule, 0, len(a.routeRules))
	for _, rule := range a.routeRules {
		label := strings.ToLower(rule.Match + " " + a.displayAdapterName(rule.TargetName) + " " + rule.DNS)
		if query == "" || strings.Contains(label, query) {
			out = append(out, rule)
		}
	}
	return out
}

func (a *App) queryRoute() {
	if a.busy {
		return
	}
	target := strings.TrimSpace(a.queryTarget)
	if target == "" {
		a.status = "请输入 IP 或域名"
		return
	}
	a.busy = true
	a.status = "正在解析并计算实际出口…"
	a.queryResults = nil
	a.querySummary = ""
	go func() {
		snapshot, err := a.engine.Net.Snapshot()
		if err != nil {
			a.win.Update(func() {
				a.busy = false
				a.status = "读取当前网络失败：" + err.Error()
			})
			return
		}
		rules, err := a.ruleStore.Load()
		if err == nil {
			rules = bindBuiltInRules(rules, snapshot, schemeOrDefault(a.scheme))
			fallbackDNS := effectiveCompanyDNS(schemeOrDefault(a.scheme), snapshot, a.currentModeOrDefault(schemeOrDefault(a.scheme)))
			rules = applyDefaultRuleDNS(rules, fallbackDNS, snapshot)
			state := peekProxyRouteState(filepath.Join(a.engine.Store.Root, proxyRoutesFileName))
			endpoints := []string{}
			for _, route := range state.Routes {
				if route.Scope == "proxy" || route.Scope == "" {
					endpoints = append(endpoints, route.Prefix)
				}
			}
			policy, policyErr := a.routingPolicyStore.Load()
			if policyErr != nil {
				err = policyErr
			}
			var decisions []RouteDecision
			if err == nil {
				decisions, err = DecideRouteWithPolicy(snapshot, target, rules,
					RouteQueryPolicy{DomainRules: policy.DomainRules, DirectDNS: fallbackDNS},
					endpoints, nil)
			}
			if err == nil {
				a.win.Update(func() {
					a.snapshot = snapshot
					a.queryResults = decisions
					a.querySummary = fmt.Sprintf("已解析 %d 个 IPv4 地址", len(decisions))
				})
			}
		}
		a.win.Update(func() {
			a.busy = false
			if err != nil {
				a.status = "线路查询失败：" + err.Error()
			} else {
				a.status = "线路查询完成"
			}
		})
	}()
}

func schemeOrDefault(scheme *DesktopScheme) DesktopScheme {
	if scheme == nil {
		return DesktopScheme{}
	}
	return *scheme
}
