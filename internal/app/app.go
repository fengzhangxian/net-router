package app

import (
	"context"
	"errors"
	"fmt"
	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/markdown"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
	"net-router/internal/gateway"
	"net-router/internal/logging"
	"net-router/internal/netmon"
	"net-router/internal/network"
)

type App struct {
	adapterBoard                adapterBoardState
	egressEdit                  *DefaultEgressEditor
	win                         *mygo.Window
	tray                        *mygo.Tray
	trayMenu                    *mygo.Menu
	trayMenuProxyDisabled       bool
	startup                     Startup
	startupItem                 *mygo.MenuItem
	startupEnabled              bool
	autoApplyOnStart            bool
	autoApplyOnStartRevision    uint64
	pendingAutoApplyOnStart     bool
	silentStart                 bool
	silentStartRevision         uint64
	pendingSilentStart          bool
	startupNote                 string
	quitting                    bool
	engine                      Engine
	snapshot                    network.Snapshot
	snapshotVersion             uint64
	backups                     []Backup
	page                        int
	activePage                  atomic.Int32
	windowHidden                atomic.Bool
	settingsTab                 int
	diagTab                     int
	topo                        TopologyWorkbenchState
	quickRoute                  netMonQuickRouteState
	onboarding                  OnboardingState
	traffic                     interfaceTrafficTracker
	trafficWatch                bool
	trafficWatchMu              sync.Mutex
	lastSwitchDuration          time.Duration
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
	subscriptionEditingID       string
	subscriptionFormOpen        bool
	subscriptionFormIsLocal     bool
	subscriptionCardExpanded    bool
	manualSingleNIC             bool
	envProbe                    ProxyEnvironmentProbe
	savedWifiProfiles           []string
	detectedProxyListeners      []gateway.LocalProxyListener
	customWifiInput             bool
	customUpstreamInput         bool
	customDirectDNSInput        bool
	customProxyDNSInput         bool
	customDiagHostInput         bool
	customDiagDelayInput        bool
	customProxyExeInput         bool
	exclusions                  string
	profileReady                bool
	profileInfo                 string
	backupChoice                string
	restorePreview              string
	schemeStore                 SchemeStore
	scheme                      *DesktopScheme
	autoApply                   bool
	autoApplying                bool
	autoRetry                   autoApplyRetryState
	guardRefreshPending         int
	guardRefreshPendingMu       sync.Mutex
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
	lineGateways                lineGatewayHealth
	tempFailoverMetric          tempFailoverMetric
	startupWifiAttempted        bool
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
	uiFont                      string
	appearanceSaveTimer         *time.Timer
	wiredDisplayName            string
	wifiDisplayName             string
	customAdapterNames          map[string]string
	adapterNamesRev             uint64
	renamingAdapterID           string
	renamingAdapterText         string
	adapterLabelRevision        uint64
	adapterLabelTimer           *time.Timer
	appearanceRevision          uint64
	settingsWriteMu             sync.Mutex
	pendingWiredLabel           string
	pendingWifiLabel            string
	pendingAdapterNames         map[string]string
	pendingAppearanceOpacity    float64
	pendingAppearanceTheme      string
	pendingAppearanceFont       string
	pendingAppearanceHighC      bool
	pendingAppearanceDensity    string
	proxyTunnelCacheAt          time.Time
	proxyTunnelCacheKey         string
	proxyTunnelCacheAdapters    int
	proxyTunnelCacheRefresh     string
	proxyTunnelCacheIface       string
	proxyTunnelCacheFakeIPs     []string
	proxyTunnelCache            ProxyTunnelResolution
	profileOverridesCacheInput      string
	profileOverridesCacheValid      bool
	profileOverridesCacheErr        error
	detectedEnvCacheKey             detectedEnvCacheKey
	detectedEnvCacheValid           bool
	detectedEnvCache                NetworkEnvironment
	physicalLineCacheKey            physicalLineOrderCacheKey
	physicalLineCacheValid          bool
	physicalLineCache               []cachedPhysicalLine
	physicalOrderCache              []EgressPreference
	topBarPillsCacheKey             topBarPillsCacheKey
	topBarPillsCacheValid           bool
	topBarPillsCache                []topBarLinePill
	settingsValCacheKey             settingsValidationCacheKey
	settingsValCacheValid           bool
	settingsValCacheAt              time.Time
	settingsValCache                []settingsIssue
	settingsDirtyCacheKey           settingsDirtyCacheKey
	settingsDirtyCacheValid         bool
	settingsDirtyCacheVal           bool
	settingsDirtyCacheAppLineProbe  []string
	settingsDirtyCacheAppFakeIPs    []string
	settingsDirtyCacheBaseLineProbe []string
	settingsDirtyCacheBaseFakeIPs   []string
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
	managedDNS                  bool
	managedDNSListen            string
	ipv6GuardStatus             string
	ipv6GuardItem               *mygo.MenuItem
	proxyCoreDisabled           bool
	gatewayEnabled              bool
	gatewayUpstreamProxy        string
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
	additionalDirectExclusions  string
	proxyTunnelInterface        string
	proxyExecutablePath         string
	proxyExecutableName         string
	proxyDataDirectory          string
	diagnosticsDNSHost          string
	diagnosticsDelayURL         string
	proxyGroups                 []string
	topologyFilter              string
	topologyRows                []TopologyRow
	topologyUpdated             string
	topologyRefreshing          bool
	topologyScroll              ui.ScrollState
	pageScroll                  ui.ScrollState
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
	showCustomProxyParams       bool
	showNetworkDNSAdvanced      bool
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
	stopCh                      chan struct{}
	stopOnce                    sync.Once
	managedDNSPrewarmed         atomic.Bool
	// prewarmPrepare is a test seam for the managed-DNS warm-up; nil means use
	// prepareManagedDNSRuntime.
	prewarmPrepare  func(string, AppSettings, network.Snapshot, []RouteRule, string) error
	startupMu       sync.Mutex
	routeWatchMu    sync.Mutex
	topologyWatchMu sync.Mutex
	runtimeStateMu  sync.RWMutex
	effectiveMode   string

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
	applyStatus          ApplyStatusState
	updateState          UpdateUIState
	updateCancel         context.CancelFunc
	updateAPIURL            string
	startupUpdateChecked    bool
	aboutReleaseNotesScroll ui.ScrollState
	aboutReleaseNotesRaw    string
	aboutReleaseNotesNorm   string
	aboutMarkdownOpts       markdown.Options
	netMonitor              *netmon.Monitor
	netMonUI                netMonitorUIState
	proxyCatalog            proxyCatalogUIState
}

const (
	pageTopology = iota
	pageMonitor
	pageDiagnostics
	pageSettings
	pageAbout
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
	markGatewayShuttingDown(e.Store.Root, false)
	a := &App{
		engine: e, schemeStore: SchemeStore{Root: e.Store.Root}, ruleStore: RouteRuleStore{Root: e.Store.Root},
		routingPolicyStore: RoutingPolicyStore{Root: e.Store.Root},
		appSettingsStore:   AppSettingsStore{Root: e.Store.Root},
		autoApply:          true, autoApplyOnStart: true, status: "", routeMetric: "10",
		exclusions: defaultExclusions, profileInfo: "",
		ruleAutoNetwork: true, configBackupInfo: latestConfigurationBackupInfo(e.Store.Root),
		networkRunner:  newSerialRunner(e.Store.Root),
		stopCh:         make(chan struct{}),
		speedURL:       "",
		mtuHost:        "",
		simulationKind: "自动",
		uiOpacity:      defaultOverlayOpacity,
		uiTheme:        defaultSkinID,
		uiFont:         defaultFontID,
		netMonUI:       defaultNetMonitorUIState(),
		proxyCatalog:   defaultProxyCatalogUIState(),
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
	initialSubs := append([]SubscriptionSource(nil), a.subscriptions...)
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
		rules, rulesRepaired, rulesErr := a.ruleStore.LoadOrRepairResult()
		networkPolicy, policyErr := a.routingPolicyStore.Load()
		appSettings, settingsErr := a.appSettingsStore.Load()
		var envProbe ProxyEnvironmentProbe
		var discoveredProfile string
		if settingsErr == nil {
			envProbe = ProbeProxyEnvironment(a.engine.Store.Root, appSettings)
			if !appSettings.ProxyCoreDisabled && !appSettings.GatewayEnabled && (scheme == nil || len(schemeSubscriptionSources(*scheme, false)) == 0) {
				discoveredProfile = discoverFlClashActiveProfile(appSettings.ProxyDataDirectory)
			}
		}
		proxyGroups := loadProxyGroups(a.engine.Store.Root)
		savedWifiProfiles := listSavedWifiProfiles(s)
		var detectedProxyListeners []gateway.LocalProxyListener
		if settingsErr == nil {
			detectedProxyListeners = gateway.DiscoverLocalProxyListeners(knownGatewayProxyExeSet(appSettings))
		}
		// Build the persisted editor base before touching the UI. A dirty draft
		// is kept as-is; only BaseStale is updated when disk content changed.
		persistedRules := RuleEditSnapshot{
			RouteRules: rules, DomainRules: networkPolicy.DomainRules, ProgramRules: networkPolicy.Programs,
		}
		if scheme != nil {
			persistedRules.Subscriptions = schemeSubscriptionSources(*scheme, false)
		}
		effectiveRules, editErr := a.prepareRuleEditorRefreshWithSnapshot(persistedRules, s, initialSubs)
		a.postUI(func() {
			a.busy = false
			a.startupEnabled = startupEnabled
			if schemeErr == nil || a.scheme == nil {
				a.scheme = scheme
			}
			a.egressEdit = egressEditor
			a.adapterBoard.Hidden = boardHidden
			a.adapterBoard.Sort = boardSort
			if settingsErr == nil {
				if !a.settingsBaselineSet || !a.settingsDirty() {
					a.applyAppSettings(appSettings)
				}
				a.envProbe = envProbe
			}
			a.savedWifiProfiles = savedWifiProfiles
			a.detectedProxyListeners = detectedProxyListeners
			a.proxyGroups = proxyGroups
			if a.programProxyGroup == "" {
				a.programProxyGroup = a.appSettings.DefaultProxyGroup
			}
			if a.programMode == "" {
				a.programMode = "direct"
			}
			if a.domainProxyGroup == "" {
				a.domainProxyGroup = a.appSettings.DefaultProxyGroup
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
			if rulesRepaired {
				loadNotes = append(loadNotes, "访问规则文件损坏，已恢复内置规则，请重新添加自定义规则")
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
			a.setSnapshot(s)
			a.proxyTunnelCacheKey = ""
			a.adapterBoard.IsManagedTunnel = func(adapter network.Adapter) bool {
				resolved := a.cachedProxyTunnel()
				if !resolved.Online() {
					return false
				}
				if resolved.Adapter.ID != "" && strings.EqualFold(resolved.Adapter.ID, adapter.ID) {
					return true
				}
				return resolved.Adapter.LUID != 0 && resolved.Adapter.LUID == adapter.LUID
			}
			a.backups = backups
			a.lastRefresh = time.Now().Format("15:04:05")
			a.applyRuleEditorUI(effectiveRules, s, scheme)
			a.refreshCompanyDNSDisplay()
			if s.Elevated && !a.appSettings.ProxyCoreDisabled && a.appSettings.ManagedDNS.Enabled && !a.managedDNSPrewarmed.Load() {
				// The proxy core keeps pointing at our listener across restarts,
				// so it starts querying before the first apply has prepared any
				// answer. Warm the persisted rule roots once, so a cold query
				// does not pay for a full snapshot. An unsaved editor draft is
				// never published here: only stored rules may install routes.
				go a.prewarmManagedDNS()
			}
			if s.Elevated {
				// Persistent guards survive this process, so a start must always
				// reconcile them: remove them when the feature is off, and rebuild
				// them against the current LUIDs when it is on. Otherwise a filter
				// left over from an older adapter would keep blocking traffic.
				go a.refreshTargetGuardsWith(nil, nil)
			}
			a.priority = nil
			a.routePlan = nil
			a.agreed = false
			topo := DetectNetworkTopology(s)
			if a.scheme == nil {
				if topo.HasPrimary {
					a.wired = topo.Primary.Name
				}
				if topo.HasSecondary && topo.Secondary.Name != a.wired {
					a.wifi = topo.Secondary.Name
				} else {
					a.wifi = ""
				}
				a.manualSingleNIC = false
			} else {
				_, wiredExists := s.Adapter(a.scheme.WiredID)
				_, wifiExists := s.Adapter(a.scheme.WifiID)
				missingSavedAdapter := (a.scheme.WiredID != "" && wiredExists != nil) || (a.scheme.WifiID != "" && wifiExists != nil)
				if a.scheme.AutoAdaptNICs || missingSavedAdapter || len(a.scheme.DefaultEgress) > 0 {
					adapted := resolveSchemeAdapters(*a.scheme, s)
					if adapted.WiredName != "" {
						a.wired = adapted.WiredName
					}
					if adapted.WifiName != "" && !strings.EqualFold(adapted.WifiName, adapted.WiredName) {
						a.wifi = adapted.WifiName
					} else {
						a.wifi = ""
					}
					if a.scheme.AutoAdaptNICs {
						a.manualSingleNIC = false
					}
				} else if a.scheme.WifiID == "" && topo.HasSecondary {
					a.manualSingleNIC = true
				}
				if a.wired == "" && topo.HasPrimary {
					a.wired = topo.Primary.Name
				}
				if strings.EqualFold(a.wifi, a.wired) {
					a.wifi = ""
				}
			}
			if discoveredProfile != "" && len(a.subscriptions) == 0 && strings.TrimSpace(a.source) == "" && strings.TrimSpace(a.subscriptionURL) == "" {
				a.source = discoveredProfile
				a.profileReady = true
				a.subscriptions = normalizeSubscriptionSources([]SubscriptionSource{{
					ID:            "auto-local-proxy-profile",
					Name:          "本机代理配置（自动识别）",
					ProfileSource: discoveredProfile,
					Enabled:       true,
					Priority:      1,
				}})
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
				a.status = "已刷新"
			}
			if a.onboarding.Open {
				a.refreshOnboardingOrder()
			} else if !a.onboarding.AutoChecked && !a.windowHidden.Load() {
				if a.scheme == nil && !a.appSettings.SetupCompleted && !a.onboarding.Dismissed {
					a.openOnboardingWizard(false)
				} else {
					a.onboarding.AutoChecked = true
				}
			}
			if a.win != nil && !a.startupUpdateChecked {
				a.startupUpdateChecked = true
				a.checkForUpdates(true)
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
		a.postUI(func() {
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
	if a.win != nil {
		a.windowHidden.Store(true)
		a.win.Hide()
	}
	go func() {
		if !a.sleepOrStop(3 * time.Second) {
			a.postUI(func() { a.capturingWindow = false })
			return
		}
		program, err := foregroundWindowProgram()
		a.postUI(func() {
			a.capturingWindow = false
			if a.win != nil {
				a.windowHidden.Store(false)
				a.win.Show()
				a.win.Focus()
			}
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
			a.postUI(func() {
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
	if query == "" {
		return a.programs
	}
	out := make([]ProgramRule, 0, len(a.programs))
	for _, program := range a.programs {
		label := strings.ToLower(program.Process + " " + program.Mode + " " + program.ProxyGroup)
		if strings.Contains(label, query) {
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
	if query == "" {
		return a.domainRules
	}
	out := make([]DomainRule, 0, len(a.domainRules))
	for _, rule := range a.domainRules {
		label := strings.ToLower(rule.Target + " " + rule.Kind + " " + rule.Mode + " " + rule.ProxyGroup)
		if strings.Contains(label, query) {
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
		}
		if primary.ProfileSource != "" {
			a.source = primary.ProfileSource
			a.profileReady = true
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
	a.appSettings = cloneAppSettings(settings)
	a.settingsBaseline = cloneAppSettings(settings)
	a.settingsBaselineSet = true
	a.customAdapterNames = cloneStringMap(settings.AdapterDisplayNames)
	a.adapterNamesRev++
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
	a.managedDNS = settings.ManagedDNS.Enabled
	a.managedDNSListen = settings.ManagedDNS.ListenAddress
	a.refreshIPv6GuardStatus()
	a.proxyCoreDisabled = settings.ProxyCoreDisabled
	a.gatewayEnabled = settings.GatewayEnabled
	a.gatewayUpstreamProxy = settings.GatewayUpstreamProxy
	if a.tray != nil && a.trayMenuProxyDisabled != a.proxyCoreDisabled {
		a.syncStartupMenu()
	}
	a.autoStartFlClash = settings.AutoStartFlClash
	a.autoApplyOnStart = settings.AutoApplyOnStart
	a.silentStart = settings.SilentStart
	a.proxyCatalog.MirrorInput = settings.GitHubMirrorPrefix
	a.applyNetMonitorSettings(settings)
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
	a.additionalDirectExclusions = settings.AdditionalDirectExclusions
	a.proxyTunnelInterface = settings.ProxyTunnelInterface
	a.proxyExecutablePath = settings.ProxyExecutablePath
	a.proxyExecutableName = settings.ProxyExecutableName
	a.proxyDataDirectory = settings.ProxyDataDirectory
	a.diagnosticsDNSHost = strings.TrimSpace(settings.DiagnosticsDNSHost)
	a.diagnosticsDelayURL = strings.TrimSpace(settings.DiagnosticsDelayURL)
	a.mtuHost = strings.TrimSpace(settings.DiagnosticsMTUHost)
	a.speedURL = strings.TrimSpace(settings.DiagnosticsSpeedURL)
	a.configurationHistoryLimit = strconv.Itoa(settings.ConfigurationHistoryLimit)
	a.uiOpacity = settings.UIOverlayOpacity
	a.uiTheme = skinByID(settings.UITheme).ID
	a.uiFont = fontPresetByID(settings.UIFont).ID
	applyUIFont(a.uiFont)
	setHighContrastRendering(settings.HighContrastBackground)
	a.dnsSettings = defaultDNSSettings()
	if settings.DNS != nil {
		a.dnsSettings = *settings.DNS
	}
}

func (a *App) adapterCustomName(id string) string {
	if len(a.customAdapterNames) == 0 {
		return ""
	}
	return strings.TrimSpace(a.customAdapterNames[strings.TrimSpace(id)])
}

func isGenericLegacySlotLabel(name string) bool {
	switch strings.TrimSpace(name) {
	case "", "主线路", "无线线路", "备用线路":
		return true
	default:
		return false
	}
}

func (a *App) adapterDisplayNameByID(id, fallbackName string) string {
	if custom := a.adapterCustomName(id); custom != "" {
		return custom
	}
	osName := strings.TrimSpace(fallbackName)
	if ad, err := a.snapshot.Adapter(id); err == nil && strings.TrimSpace(ad.Name) != "" {
		osName = ad.Name
	}
	if osName == "" {
		osName = id
	}
	if a.wired != "" && strings.EqualFold(osName, a.wired) && !isGenericLegacySlotLabel(a.wiredDisplayName) {
		return strings.TrimSpace(a.wiredDisplayName)
	}
	if a.wifi != "" && strings.EqualFold(osName, a.wifi) && !isGenericLegacySlotLabel(a.wifiDisplayName) {
		return strings.TrimSpace(a.wifiDisplayName)
	}
	return osName
}

func (a *App) setAdapterCustomName(id, rawName string) {
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}
	name := strings.TrimSpace(rawName)
	if strings.ContainsAny(name, "\r\n") {
		a.status = "网卡自定义名称不能包含换行"
		return
	}
	if utf8.RuneCountInString(name) > 80 {
		a.status = "网卡自定义名称不能超过 80 个字符"
		return
	}
	osName := id
	if ad, err := a.snapshot.Adapter(id); err == nil && strings.TrimSpace(ad.Name) != "" {
		osName = ad.Name
	}
	next := cloneStringMap(a.customAdapterNames)
	if name == "" || name == osName {
		delete(next, id)
		if len(next) == 0 {
			next = nil
		}
		name = ""
	} else {
		if next == nil {
			next = make(map[string]string, 1)
		}
		next[id] = name
	}
	a.customAdapterNames = next
	a.appSettings.AdapterDisplayNames = cloneStringMap(next)
	if a.settingsBaselineSet {
		a.settingsBaseline.AdapterDisplayNames = cloneStringMap(next)
	}
	a.adapterNamesRev++
	if a.renamingAdapterID == id {
		a.renamingAdapterID = ""
		a.renamingAdapterText = ""
	}
	a.syncAdapterChoices()
	if name == "" {
		a.status = fmt.Sprintf("已恢复「%s」的系统默认名称", osName)
	} else {
		a.status = fmt.Sprintf("已将「%s」命名为「%s」", osName, name)
	}
	rev := a.adapterNamesRev
	a.settingsWriteMu.Lock()
	a.pendingAdapterNames = cloneStringMap(next)
	a.settingsWriteMu.Unlock()
	persist := func() {
		saved, err := a.appSettingsStore.Update(func(s *AppSettings) error {
			a.settingsWriteMu.Lock()
			latest := cloneStringMap(a.pendingAdapterNames)
			a.settingsWriteMu.Unlock()
			s.AdapterDisplayNames = latest
			return nil
		})
		a.postUI(func() {
			if rev != a.adapterNamesRev {
				return
			}
			if err != nil {
				a.status = "网卡自定义名称保存失败：" + err.Error()
				return
			}
			a.appSettings.AdapterDisplayNames = cloneStringMap(saved.AdapterDisplayNames)
			if a.settingsBaselineSet {
				a.settingsBaseline.AdapterDisplayNames = cloneStringMap(saved.AdapterDisplayNames)
			}
		})
	}
	if a.win == nil {
		persist()
		return
	}
	go persist()
}

func (a *App) displayWiredName() string {
	if a.wired != "" {
		for _, ad := range a.snapshot.Adapters {
			if strings.EqualFold(ad.Name, a.wired) {
				if custom := a.adapterCustomName(ad.ID); custom != "" {
					return custom
				}
				break
			}
		}
	}
	if name := strings.TrimSpace(a.wiredDisplayName); name != "" {
		return name
	}
	return a.wired
}

func (a *App) displayWifiName() string {
	if a.wifi != "" {
		for _, ad := range a.snapshot.Adapters {
			if strings.EqualFold(ad.Name, a.wifi) {
				if custom := a.adapterCustomName(ad.ID); custom != "" {
					return custom
				}
				break
			}
		}
	}
	if name := strings.TrimSpace(a.wifiDisplayName); name != "" {
		return name
	}
	return a.wifi
}

func (a *App) displayAdapterName(actual string) string {
	if strings.TrimSpace(actual) == "" {
		return ""
	}
	if len(a.customAdapterNames) > 0 {
		for _, ad := range a.snapshot.Adapters {
			if strings.EqualFold(ad.Name, actual) {
				if custom := a.adapterCustomName(ad.ID); custom != "" {
					return custom
				}
				break
			}
		}
	}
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
	wiredName := strings.TrimSpace(a.wiredDisplayName)
	wifiName := strings.TrimSpace(a.wifiDisplayName)
	a.settingsWriteMu.Lock()
	a.pendingWiredLabel = wiredName
	a.pendingWifiLabel = wifiName
	if a.adapterLabelTimer != nil {
		a.adapterLabelTimer.Stop()
		a.adapterLabelTimer = nil
	}
	saveLabels := func() {
		if a.isQuitting() {
			return
		}
		settings, err := a.appSettingsStore.Update(func(settings *AppSettings) error {
			a.settingsWriteMu.Lock()
			latestWired := a.pendingWiredLabel
			latestWifi := a.pendingWifiLabel
			a.settingsWriteMu.Unlock()
			settings.WiredDisplayName = latestWired
			settings.WifiDisplayName = latestWifi
			return nil
		})
		a.postUI(func() {
			if revision != a.adapterLabelRevision {
				return
			}
			if err != nil {
				a.status = "网卡显示名称已更新，但保存失败：" + err.Error()
				return
			}
			a.appSettings.WiredDisplayName = settings.WiredDisplayName
			a.appSettings.WifiDisplayName = settings.WifiDisplayName
			a.settingsBaseline = cloneAppSettings(settings)
			a.settingsBaselineSet = true
			a.status = "网卡显示名称已实时保存"
		})
	}
	if a.win == nil {
		a.settingsWriteMu.Unlock()
		saveLabels()
		return
	}
	a.adapterLabelTimer = time.AfterFunc(300*time.Millisecond, saveLabels)
	a.settingsWriteMu.Unlock()
	a.status = "网卡显示名称已实时更新，正在保存…"
	a.win.Invalidate()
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

// setAutoApplyOnStart 立即保存“启动时自动应用网络方案”开关，与“开机自启”独立互不影响。
func (a *App) setAutoApplyOnStart(enabled bool) {
	a.autoApplyOnStart = enabled
	a.autoApplyOnStartRevision++
	revision := a.autoApplyOnStartRevision
	a.settingsWriteMu.Lock()
	a.pendingAutoApplyOnStart = enabled
	a.settingsWriteMu.Unlock()
	run := func() {
		settings, err := a.appSettingsStore.Update(func(settings *AppSettings) error {
			a.settingsWriteMu.Lock()
			val := a.pendingAutoApplyOnStart
			a.settingsWriteMu.Unlock()
			settings.AutoApplyOnStart = val
			return nil
		})
		a.postUI(func() {
			if revision != a.autoApplyOnStartRevision {
				return
			}
			if err != nil {
				a.autoApplyOnStart = a.appSettings.AutoApplyOnStart
				a.status = "自动应用设置保存失败：" + err.Error()
				return
			}
			a.appSettings.AutoApplyOnStart = settings.AutoApplyOnStart
			if a.settingsBaselineSet {
				a.settingsBaseline.AutoApplyOnStart = settings.AutoApplyOnStart
			}
			if settings.AutoApplyOnStart {
				a.status = "已开启启动时自动应用网络方案"
			} else {
				a.status = "已关闭启动时自动应用网络方案"
			}
		})
	}
	if a.win == nil {
		run()
		return
	}
	go run()
}

// setSilentStart 立即保存静默启动开关，无需触发整套网络方案同步。
func (a *App) setSilentStart(enabled bool) {
	a.silentStart = enabled
	a.silentStartRevision++
	revision := a.silentStartRevision
	a.settingsWriteMu.Lock()
	a.pendingSilentStart = enabled
	a.settingsWriteMu.Unlock()
	run := func() {
		settings, err := a.appSettingsStore.Update(func(settings *AppSettings) error {
			a.settingsWriteMu.Lock()
			val := a.pendingSilentStart
			a.settingsWriteMu.Unlock()
			settings.SilentStart = val
			return nil
		})
		a.postUI(func() {
			if revision != a.silentStartRevision {
				return
			}
			if err != nil {
				a.silentStart = a.appSettings.SilentStart
				a.status = "静默启动设置保存失败：" + err.Error()
				return
			}
			a.appSettings.SilentStart = settings.SilentStart
			if a.settingsBaselineSet {
				a.settingsBaseline.SilentStart = settings.SilentStart
			}
			if settings.SilentStart {
				a.status = "已开启静默启动"
			} else {
				a.status = "已关闭静默启动"
			}
		})
	}
	if a.win == nil {
		run()
		return
	}
	go run()
}

// persistAppearance 只保存外观设置，拖动透明度滑块时不必同步网络方案。
func (a *App) persistAppearance() {
	a.appearanceRevision++
	revision := a.appearanceRevision
	opacity := a.uiOpacity
	theme := a.uiTheme
	font := fontPresetByID(a.uiFont).ID
	highContrast := a.highContrastBackground()
	density := a.effectiveTableDensity()
	a.settingsWriteMu.Lock()
	a.pendingAppearanceOpacity = opacity
	a.pendingAppearanceTheme = theme
	a.pendingAppearanceFont = font
	a.pendingAppearanceHighC = highContrast
	a.pendingAppearanceDensity = density
	a.settingsWriteMu.Unlock()
	run := func() {
		settings, err := a.appSettingsStore.Update(func(settings *AppSettings) error {
			a.settingsWriteMu.Lock()
			op, th, ft, hc, den := a.pendingAppearanceOpacity, a.pendingAppearanceTheme, a.pendingAppearanceFont, a.pendingAppearanceHighC, a.pendingAppearanceDensity
			a.settingsWriteMu.Unlock()
			settings.UIOverlayOpacity = op
			settings.UITheme = th
			settings.UIFont = ft
			settings.HighContrastBackground = hc
			settings.TableDensity = den
			return nil
		})
		a.postUI(func() {
			if revision != a.appearanceRevision {
				return
			}
			if err != nil {
				a.status = "外观设置保存失败：" + err.Error()
				return
			}
			a.appSettings = cloneAppSettings(settings)
			a.settingsBaseline = cloneAppSettings(settings)
			a.settingsBaselineSet = true
		})
	}
	if a.win == nil {
		run()
		return
	}
	go run()
}

var errHealthInspectionSkipped = errors.New("受管发布或网络状态已变化，等待下轮巡检")

// Capture before the network snapshot. A DNS publisher can add both prefixes
// and filters while slow reads run; never reconcile using that earlier view.
func readHealthPublicationState(root string) ([2]string, error) {
	var state [2]string
	for i, name := range []string{proxyRoutesFileName, managedDNSPublicationFileName} {
		raw, err := os.ReadFile(filepath.Join(root, name))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return state, err
		}
		state[i] = string(raw)
	}
	return state, nil
}

func withHealthPublication(root string, snapshot network.Snapshot, expected [2]string, validate func(network.Snapshot) error, apply func() error) error {
	unlock, ok := TryLockManagedDNSPublication()
	if !ok {
		return errHealthInspectionSkipped
	}
	defer unlock()
	current, err := readHealthPublicationState(root)
	if err != nil {
		return err
	}
	if current != expected {
		return errHealthInspectionSkipped
	}
	if validate != nil {
		if err := validate(snapshot); err != nil {
			return err
		}
	}
	return apply()
}

func prepareHealthTargetGuards(root string, snapshot network.Snapshot, rules []RouteRule, op targetGuardOperator) (func() error, error) {
	planned, err := targetGuardRulesFromSnapshot(snapshot, rules, nil)
	if err != nil {
		return nil, err
	}
	filters, err := planTargetGuards(planned)
	if err != nil {
		return nil, err
	}
	filters, err = mergeManagedDNSGuards(root, snapshot, filters)
	if err != nil {
		return nil, err
	}
	return func() error { return op.Replace(filters) }, nil
}

func (a *App) applyPreparedTargetGuardRefresh(snapshot network.Snapshot, state [2]string, settings AppSettings, rules []RouteRule) error {
	apply, err := prepareHealthTargetGuards(a.engine.Store.Root, snapshot, rules, defaultTargetGuardOperator())
	if err != nil {
		return err
	}
	return withHealthPublication(a.engine.Store.Root, snapshot, state, validateHealthAdapterIdentities, apply)
}

// At most one pending refresh exists and it is retried by the health loop with
// the inspection snapshot, so a busy gate cannot queue duplicate work. The
// counter is the remaining attempt budget: a new failure never extends a batch
// that is already being retried.
const maxPendingGuardRefreshAttempts = 3

func (a *App) markTargetGuardRefreshPending() {
	a.guardRefreshPendingMu.Lock()
	if a.guardRefreshPending == 0 {
		a.guardRefreshPending = maxPendingGuardRefreshAttempts
	}
	a.guardRefreshPendingMu.Unlock()
}

func (a *App) takeTargetGuardRefreshPending() bool {
	a.guardRefreshPendingMu.Lock()
	defer a.guardRefreshPendingMu.Unlock()
	if a.guardRefreshPending == 0 {
		return false
	}
	a.guardRefreshPending--
	return true
}

func (a *App) retryPendingTargetGuardRefresh(snapshot network.Snapshot) {
	if !a.takeTargetGuardRefreshPending() {
		return
	}
	state, err := readHealthPublicationState(a.engine.Store.Root)
	if err != nil {
		logging.AppendRuntimeLog(a.engine.Store.Root, "目标断线保护重试读取发布状态失败："+err.Error())
		return
	}
	settings, err := a.appSettingsStore.Load()
	if err != nil {
		logging.AppendRuntimeLog(a.engine.Store.Root, "目标断线保护重试读取设置失败："+err.Error())
		return
	}
	var rules []RouteRule
	if settings.TargetGuardEnabled {
		if rules, err = a.ruleStore.LoadOrRepair(); err != nil {
			logging.AppendRuntimeLog(a.engine.Store.Root, "目标断线保护重试读取规则失败："+err.Error())
			return
		}
	}
	err = a.applyPreparedTargetGuardRefresh(snapshot, state, settings, rules)
	if errors.Is(err, errHealthInspectionSkipped) {
		logging.AppendRuntimeLog(a.engine.Store.Root, "目标断线保护重试本轮跳过："+err.Error())
		return
	}
	if err != nil {
		logging.AppendRuntimeLog(a.engine.Store.Root, "目标断线保护重试失败："+err.Error())
	}
}

// 自动应用失败后的退避重试。间隔逐级翻倍并封顶 5 分钟，成功即清零；它和
// 目标断线保护的 pending 刷新各自计时，互不触发。进程退出或用户手动应用时
// 立即取消，避免覆盖用户操作。
var autoApplyRetryDelays = []time.Duration{15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute}

const autoApplyMaxRetries = 10

func autoApplyRetryDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	if attempt > len(autoApplyRetryDelays) {
		return autoApplyRetryDelays[len(autoApplyRetryDelays)-1]
	}
	return autoApplyRetryDelays[attempt-1]
}

// transientStartupError marks startup apply failures that the next pass of the
// startup loop resolves by itself: a line that is still coming up, or a
// snapshot that moved after the plan was built. Retrying inside the startup
// window avoids handing a self-clearing race to the backed-off retry queue.
func transientStartupError(err error) bool {
	return errors.Is(err, network.ErrPriorityLineUnavailable) || errors.Is(err, ErrPreviewStale)
}

type autoApplyRetryState struct {
	mu       sync.Mutex
	timer    *time.Timer
	attempts int
	next     time.Duration
	stopped  bool
	// apply is replaced by tests so retry policy can be verified without
	// touching the network; production leaves it nil and uses retryAutoApply.
	apply func() error
}

func (a *App) scheduleAutoApplyRetry(reason error) {
	a.autoRetry.mu.Lock()
	defer a.autoRetry.mu.Unlock()
	if a.quitting || a.autoRetry.stopped {
		return
	}
	if a.autoRetry.timer != nil {
		a.autoRetry.timer.Stop()
		a.autoRetry.timer = nil
	}
	if a.autoRetry.attempts >= autoApplyMaxRetries {
		logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用重试已达上限，等待网络巡检重新协调")
		return
	}
	a.autoRetry.attempts++
	delay := autoApplyRetryDelay(a.autoRetry.attempts)
	a.autoRetry.next = delay
	logging.AppendRuntimeLog(a.engine.Store.Root, fmt.Sprintf("自动应用将在 %s 后重试（第 %d 次）：%v", delay, a.autoRetry.attempts, reason))
	a.autoRetry.timer = time.AfterFunc(delay, a.runAutoApplyRetry)
}

func (a *App) runAutoApplyRetry() {
	a.autoRetry.mu.Lock()
	a.autoRetry.timer = nil
	stopped := a.autoRetry.stopped || a.quitting || a.autoRetry.attempts == 0
	apply := a.autoRetry.apply
	a.autoRetry.mu.Unlock()
	if stopped {
		return
	}
	if apply == nil {
		apply = a.retryAutoApply
	}
	if err := apply(); err != nil {
		logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用重试失败："+err.Error())
		a.setAutoStatus("自动应用重试失败："+err.Error(), false)
		a.scheduleAutoApplyRetry(err)
		return
	}
	a.resetAutoApplyRetry()
	logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用重试完成")
	a.setAutoStatus("启动自动应用完成：网络已恢复并重新应用", true)
}

func (a *App) resetAutoApplyRetry() {
	a.autoRetry.mu.Lock()
	if a.autoRetry.timer != nil {
		a.autoRetry.timer.Stop()
		a.autoRetry.timer = nil
	}
	a.autoRetry.attempts = 0
	a.autoRetry.next = 0
	a.autoRetry.mu.Unlock()
}

func (a *App) cancelAutoApplyRetry(reason string) {
	a.autoRetry.mu.Lock()
	had := a.autoRetry.attempts > 0
	if a.autoRetry.timer != nil {
		a.autoRetry.timer.Stop()
		a.autoRetry.timer = nil
	}
	a.autoRetry.attempts = 0
	a.autoRetry.next = 0
	a.autoRetry.mu.Unlock()
	if had {
		logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用重试已取消："+reason)
	}
}

// stopAutoApplyRetry is the process-exit path: it stops the timer and blocks
// any callback that already fired, so shutdown never leaves work queued.
func (a *App) stopAutoApplyRetry() {
	a.autoRetry.mu.Lock()
	a.autoRetry.stopped = true
	if a.autoRetry.timer != nil {
		a.autoRetry.timer.Stop()
		a.autoRetry.timer = nil
	}
	a.autoRetry.mu.Unlock()
}

func (a *App) setSnapshot(s network.Snapshot) {
	a.snapshot = s
	a.snapshotVersion++
}

func (a *App) stopBackground() {
	markGatewayShuttingDown(a.engine.Store.Root, true)
	a.settingsWriteMu.Lock()
	if a.adapterLabelTimer != nil {
		a.adapterLabelTimer.Stop()
		a.adapterLabelTimer = nil
	}
	if a.appearanceSaveTimer != nil {
		a.appearanceSaveTimer.Stop()
		a.appearanceSaveTimer = nil
	}
	a.settingsWriteMu.Unlock()
	a.topo.stopTraceTimer()
	a.stopQuickRouteUndoTimer()
	a.cancelUpdateDownload()
	a.cancelAllProxyDownloads()
	a.stopOnce.Do(func() {
		if a.stopCh != nil {
			close(a.stopCh)
		}
	})
	a.stopNetMonitor()
	if a.networkRunner != nil {
		a.networkRunner.CloseAndWait(3 * time.Second)
	}
	_ = stopManagedDNSRuntime(a.engine.Store.Root)
	hadGateway := activeGatewayEngine(a.engine.Store.Root) != nil
	if !hadGateway {
		if st, err := a.appSettingsStore.Load(); err == nil && st.GatewayEnabled {
			hadGateway = true
		}
	}
	stopGatewayRuntime(a.engine.Store.Root)
	if hadGateway && isElevated() {
		cleanupGatewayOrphanState()
	}
	if isElevated() {
		root := a.engine.Store.Root
		if _, err := os.Stat(filepath.Join(root, ipv6EgressGuardFileName)); err == nil {
			_ = reconcileIPv6EgressGuard(root, false, nil, platformIPv6EgressOps())
		}
		if _, err := os.Stat(filepath.Join(root, forwardingGuardFileName)); err == nil {
			_ = reconcileForwardingGuard(root, false, network.Adapter{}, physicalForwarding)
		}
	}
	clearInspectedSubscription()
	flClashHTTPTransport.CloseIdleConnections()
	managedDoHTransport.CloseIdleConnections()
	updaterHTTPTransport.CloseIdleConnections()
}

func (a *App) retryAutoApply() error {
	scheme, err := a.schemeStore.Load()
	if err != nil {
		return err
	}
	if scheme == nil || !scheme.Enabled {
		return errors.New("没有已启用的网络方案")
	}
	settings, err := a.appSettingsStore.Load()
	if err != nil {
		return err
	}
	return a.networkRunner.Do("重试自动应用", func() error {
		fresh, snapErr := a.engine.Net.Snapshot()
		if snapErr != nil {
			return snapErr
		}
		if !fresh.Elevated {
			return ErrElevationRequired
		}
		if !hasUsableLine(fresh, *scheme) {
			return errors.New("暂无可承载流量的网络")
		}
		effective := resolveSchemeAdapters(*scheme, fresh)
		effective.Mode, _ = a.resolveEffectiveMode(effective, fresh, settings)
		effective = a.applyGatewayHealthToScheme(effective, fresh)
		return a.applyModeMetrics(effective, fresh, effective.Mode, func() error {
			_, syncErr := a.syncConfigurationLocked(effective, fresh, false, scheme.Mode, false)
			return syncErr
		})
	})
}

// Reload inside the network queue: an earlier refresh must never reinstall
// filters from settings or adapter identities captured before a later save.
func (a *App) prewarmManagedDNS() {
	// Claim the single warm-up slot before doing any work: refresh() and the
	// start-up apply can both reach this point, and a second run would rebuild
	// the runtime from whatever the store holds by then.
	if !a.managedDNSPrewarmed.CompareAndSwap(false, true) {
		return
	}
	started := time.Now()
	// Run inside the network queue so a later apply always wins: without it a
	// warm-up that started earlier could finish last and reinstall stale rules,
	// or even re-enable a listener the user just turned off.
	prepared := 0
	err := a.networkRunner.Do("准备受管 DNS 地址", func() error {
		settings, err := a.appSettingsStore.Load()
		if err != nil {
			return err
		}
		if settings.ProxyCoreDisabled || !settings.ManagedDNS.Enabled {
			return nil
		}
		rules, err := a.ruleStore.LoadOrRepair()
		if err != nil {
			return err
		}
		if len(rules) == 0 {
			return nil
		}
		prepared = len(rules)
		snapshot, err := a.engine.Net.Snapshot()
		if err != nil {
			return err
		}
		if !snapshot.Elevated {
			// Publishing installs persistent WFP filters and routes; without
			// elevation there is nothing to prepare.
			return nil
		}
		companyDNS := ""
		if scheme, schemeErr := a.schemeStore.Load(); schemeErr == nil && scheme != nil {
			companyDNS = strings.TrimSpace(scheme.CompanyDNS)
		}
		if a.prewarmPrepare != nil {
			return a.prewarmPrepare(a.engine.Store.Root, settings, snapshot, rules, companyDNS)
		}
		_, err = prepareManagedDNSRuntime(a.engine.Store.Root, settings, snapshot, rules, companyDNS)
		return err
	})
	if err != nil {
		// Release the slot so a later refresh retries once the cause clears.
		a.managedDNSPrewarmed.Store(false)
		logging.AppendRuntimeLog(a.engine.Store.Root, "受管 DNS 启动预热未完成："+err.Error())
		return
	}
	logging.AppendRuntimeLog(a.engine.Store.Root, fmt.Sprintf("受管 DNS 启动预热完成，用时 %s，规则=%d", time.Since(started).Round(time.Millisecond), prepared))
}

func (a *App) refreshTargetGuardsWith(reconcile func(network.Snapshot, []RouteRule, []ResolvedRouteRule) (func() error, error), cleanup func() error) error {
	err := a.networkRunner.Do("刷新目标断线保护", func() error {
		state, err := readHealthPublicationState(a.engine.Store.Root)
		if err != nil {
			return err
		}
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
		var rules []RouteRule
		if settings.TargetGuardEnabled {
			rules, err = a.ruleStore.LoadOrRepair()
			if err != nil {
				return err
			}
		}
		var apply func() error
		var validate func(network.Snapshot) error
		if reconcile == nil && cleanup == nil {
			// Refresh does not use transactional undo. Replace itself is an atomic
			// WFP transaction, so no separate WFP rollback snapshot is needed.
			apply, err = prepareHealthTargetGuards(a.engine.Store.Root, snapshot, rules, defaultTargetGuardOperator())
			if err != nil {
				return err
			}
			validate = validateHealthAdapterIdentities
		} else {
			apply = func() error {
				if !settings.TargetGuardEnabled {
					return cleanup()
				}
				_, err := reconcile(snapshot, rules, nil)
				return err
			}
		}
		return withHealthPublication(a.engine.Store.Root, snapshot, state, validate, apply)
	})
	if err != nil && reconcile == nil && cleanup == nil {
		// A busy gate is a routine skip, not a settings problem: let the next
		// health tick retry with its inspection snapshot.
		a.markTargetGuardRefreshPending()
	}
	if errors.Is(err, errHealthInspectionSkipped) {
		logging.AppendRuntimeLog(a.engine.Store.Root, "刷新目标断线保护本轮跳过："+err.Error())
		return nil
	}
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
	draft := a.settingsDraft()
	companyDNS, companyDNSManual, exclusions := a.companyDNS, a.companyDNSManual, a.exclusions
	a.operation(operationSettings, "保存应用设置", func() error {
		if err := a.networkRunner.Do("保存设置与方案", func() error {
			if err := a.saveConfigurationHistoryBeforeApplyLocked("应用设置"); err != nil {
				return err
			}
			// Apply the form draft to the settings currently on disk. Window
			// geometry, appearance and DNS are owned by their own save paths, so
			// they must keep whatever a concurrent save already wrote.
			incoming := draft
			if _, err := a.appSettingsStore.Update(func(current *AppSettings) error {
				incoming.WindowX, incoming.WindowY = current.WindowX, current.WindowY
				incoming.WindowWidth, incoming.WindowHeight = current.WindowWidth, current.WindowHeight
				incoming.UITheme, incoming.UIOverlayOpacity = current.UITheme, current.UIOverlayOpacity
				incoming.UIFont = current.UIFont
				incoming.HighContrastBackground, incoming.TableDensity = current.HighContrastBackground, current.TableDensity
				incoming.AutoApplyOnStart = current.AutoApplyOnStart
				incoming.SilentStart = current.SilentStart
				incoming.SetupCompleted = current.SetupCompleted || incoming.SetupCompleted
				incoming.DNS = current.DNS
				incoming.AdapterDisplayNames = cloneStringMap(current.AdapterDisplayNames)
				*current = incoming
				return nil
			}); err != nil {
				return err
			}
			if a.configurationHistory != nil {
				a.configurationHistory.retention = incoming.ConfigurationHistoryLimit
			}
			return a.saveSettingsSchemeFields(companyDNS, companyDNSManual, exclusions)
		}); err != nil {
			return err
		}
		saved, err := a.appSettingsStore.Load()
		if err != nil {
			return err
		}
		var refreshedProbe *ProxyEnvironmentProbe
		if !saved.ProxyCoreDisabled {
			p := ProbeProxyEnvironment(a.engine.Store.Root, saved)
			refreshedProbe = &p
		}
		scheme, err := a.schemeStore.Load()
		if err != nil {
			return err
		}
		a.postUI(func() {
			a.applyAppSettings(saved)
			if refreshedProbe != nil {
				a.envProbe = *refreshedProbe
			}
			if saved.ProxyCoreDisabled {
				a.syncWarnings = nil
			}
			if scheme != nil {
				a.scheme = scheme
			}
		})
		if scheme == nil {
			if !saved.GatewayEnabled {
				dataRoot := a.engine.Store.Root
				return a.networkRunner.DoPriority("停止透明网关并还原保护", func() error {
					var errs []error
					stopGatewayRuntime(dataRoot)
					cleanupGatewayOrphanState()
					if fresh, snapErr := a.engine.Net.Snapshot(); snapErr == nil && fresh.Elevated {
						if err := reconcileIPv6EgressGuard(dataRoot, false, nil, platformIPv6EgressOps()); err != nil {
							errs = append(errs, err)
						}
						if _, exists, fErr := loadForwardingGuardState(filepath.Join(dataRoot, forwardingGuardFileName)); fErr == nil && exists {
							if err := reconcileForwardingGuard(dataRoot, false, network.Adapter{}, physicalForwarding); err != nil {
								errs = append(errs, err)
							}
						}
					}
					return errors.Join(errs...)
				})
			}
			return nil
		}
		result, err := a.synchronizeSavedScheme(false, true)
		return configurationApplyError(result, err, !saved.GatewayEnabled && proxyCoreActive(saved, *scheme))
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
	rawURL, rawSecret := a.controllerURL, a.controllerSecret
	go func() {
		baseURL, err := validateControllerURL(rawURL)
		var controller flClashController
		if err == nil {
			secret := strings.TrimSpace(rawSecret)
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
			client := newFlClashHTTPClient(4 * time.Second)
			err = getFlClashControllerJSON(client, controller, "/configs", &config)
		}
		a.postUI(func() {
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

func (a *App) detectedEnvironment() NetworkEnvironment {
	return a.cachedDetectedEnvironment()
}

func (a *App) autoDetectNICs() {
	a.manualSingleNIC = false
	topo := DetectNetworkTopology(a.snapshot)
	if topo.HasPrimary {
		a.wired = topo.Primary.Name
	} else {
		a.wired = ""
	}
	if topo.HasSecondary && !strings.EqualFold(topo.Secondary.Name, a.wired) {
		a.wifi = topo.Secondary.Name
	} else {
		a.wifi = ""
	}
	a.syncAdapterChoices()
	a.refreshCompanyDNSDisplay()
	env := a.detectedEnvironment()
	a.status = "已自动识别：" + env.TopologyLabel + " · " + env.StrategyTitle
}

func (a *App) cachedProxyTunnel() ProxyTunnelResolution {
	if a.proxyCoreDisabled {
		return ProxyTunnelResolution{State: ProxyTunnelUnknown}
	}
	if a.proxyTunnelCacheKey != "" &&
		a.proxyTunnelCacheAdapters == len(a.snapshot.Adapters) &&
		a.proxyTunnelCacheRefresh == a.lastRefresh &&
		a.proxyTunnelCacheIface == a.appSettings.ProxyTunnelInterface &&
		stringSlicesEqual(a.proxyTunnelCacheFakeIPs, a.appSettings.FakeIPRanges) &&
		time.Since(a.proxyTunnelCacheAt) < 500*time.Millisecond {
		return a.proxyTunnelCache
	}
	resolved := ResolveProxyTunnel(a.engine.Store.Root, a.snapshot, a.appSettings)
	a.proxyTunnelCacheKey = "ok"
	a.proxyTunnelCacheAdapters = len(a.snapshot.Adapters)
	a.proxyTunnelCacheRefresh = a.lastRefresh
	a.proxyTunnelCacheIface = a.appSettings.ProxyTunnelInterface
	a.proxyTunnelCacheFakeIPs = append([]string(nil), a.appSettings.FakeIPRanges...)
	a.proxyTunnelCacheAt = time.Now()
	a.proxyTunnelCache = resolved
	return resolved
}

func (a *App) refreshTopology() {
	if a.proxyCoreDisabled {
		a.topologyRows = nil
		a.topologyUpdated = ""
		return
	}
	if a.topologyRefreshing {
		return
	}
	a.topologyRefreshing = true
	wiredLabel := a.displayWiredName()
	wifiLabel := a.displayWifiName()
	if !a.hasSecondaryWifi() {
		wifiLabel = wiredLabel
	}
	effectiveMode := a.currentEffectiveMode()
	go func() {
		connections, err := loadFlClashConnections(a.engine.Store.Root)
		a.postUI(func() {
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
				egress := a.topologyConnectionEgressLabel(connection, effectiveMode, wiredLabel, wifiLabel)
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
	if query == "" {
		return a.topologyRows
	}
	rows := make([]TopologyRow, 0, len(a.topologyRows))
	for _, row := range a.topologyRows {
		label := strings.ToLower(row.Process + " " + row.Destination + " " + row.Route + " " + row.Rule + " " + row.Egress)
		if strings.Contains(label, query) {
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
		normalized := strings.ReplaceAll(process, `\`, string(filepath.Separator))
		process = filepath.Base(normalized)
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

func (a *App) topologyConnectionEgressLabel(connection flClashConnection, effectiveMode, wiredLabel, wifiLabel string) string {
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
	_, adapter, found := bestRouteForAddress(a.snapshot, address.Unmap())
	if !found {
		return "直连"
	}
	if custom := a.adapterDisplayNameByID(adapter.ID, ""); custom != "" {
		return custom
	}
	if a.scheme != nil {
		resolved := resolveSchemeAdapters(*a.scheme, a.snapshot)
		switch adapter.ID {
		case resolved.WiredID:
			return wiredLabel
		case resolved.WifiID:
			return wifiLabel
		}
	}
	return a.displayAdapterName(adapter.Name)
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

// runtimeMatchTarget returns the target of the MATCH rule in the active runtime
// configuration. The saved default group only seeds new rules, so it cannot
// substitute for the subscription's own default.
func runtimeMatchTarget(dataRoot string) string {
	for _, name := range activeFlClashRuntimeNames(dataRoot) {
		raw, err := os.ReadFile(filepath.Join(dataRoot, name))
		if err != nil {
			continue
		}
		var doc yaml.Node
		if yaml.Unmarshal(raw, &doc) != nil || len(doc.Content) == 0 {
			continue
		}
		rules := field(doc.Content[0], "rules")
		if rules == nil || rules.Kind != yaml.SequenceNode {
			continue
		}
		for _, rule := range rules.Content {
			var value string
			if rule.Decode(&value) != nil {
				continue
			}
			parts := strings.Split(value, ",")
			if len(parts) >= 2 && strings.EqualFold(strings.TrimSpace(parts[0]), "MATCH") {
				return strings.TrimSpace(parts[1])
			}
		}
	}
	return ""
}

// runtimeHasProxyGroup reports whether the active runtime still declares the
// group. When no runtime exists yet the answer is unknown, so the configured
// name is kept instead of being reported as missing.
func runtimeHasProxyGroup(dataRoot, name string) bool {
	if strings.TrimSpace(name) == "" {
		return true
	}
	groups := loadProxyGroups(dataRoot)
	return len(groups) == 0 || containsString(groups, name)
}

func loadProxyGroups(dataRoot string) []string {
	seen := make(map[string]bool)
	groups := []string{}
	// Only the runtime the program last loaded describes the active groups; a
	// leftover file from another mode may still hold names the subscription no
	// longer has.
	for _, name := range activeFlClashRuntimeNames(dataRoot) {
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

func (a *App) operation(kind operationKind, label string, fn func() error) {
	if a.busy {
		return
	}
	a.busy = true
	a.status = label + "…"
	scope := a.BeginApplyStatus(kind, label)
	started := time.Now()
	go func() {
		err := fn()
		elapsed := time.Since(started)
		s, readErr := a.engine.Net.Snapshot()
		backups, bErr := a.engine.Store.List()
		a.postUI(func() {
			scope.Done(err)
			a.busy = false
			a.priority = nil
			a.routePlan = nil
			a.agreed = false
			a.restorePreview = ""
			if readErr == nil {
				a.setSnapshot(s)
				a.lastRefresh = time.Now().Format("15:04:05")
			}
			if bErr == nil && backups != nil {
				a.backups = backups
			}
			if err != nil {
				a.status = label + "失败：" + err.Error()
			} else {
				if kind == operationScheme {
					a.lastSwitchDuration = elapsed
					a.status = fmt.Sprintf("%s完成（%d ms）", label, max(int64(1), elapsed.Milliseconds()))
				} else {
					a.status = label + "完成"
				}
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
			a.onQuickRouteOperationFinished(err)
		})
	}()
}

func (a *App) named(name string) (network.Adapter, error) {
	for _, nic := range a.snapshot.Adapters {
		if nic.Name == name {
			return nic, nil
		}
	}
	for _, nic := range a.snapshot.Adapters {
		if a.adapterDisplayNameByID(nic.ID, nic.Name) == name || a.displayAdapterName(nic.Name) == name {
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

func (a *App) physicalAdapterDisplayNames() []string {
	names := make([]string, 0, len(a.snapshot.Adapters))
	for _, adapter := range a.snapshot.Adapters {
		if adapter.Kind == "Virtual" || network.IsTunnel(adapter) {
			continue
		}
		names = append(names, a.displayAdapterName(adapter.Name))
	}
	return names
}

func (a *App) syncAdapterChoices() {
	a.wiredChoice = a.displayWiredName()
	if strings.TrimSpace(a.wifi) == "" || !a.hasSecondaryWifi() {
		a.wifiChoice = singleNICWifiOption
	} else {
		a.wifiChoice = a.displayWifiName()
	}
}

func (a *App) applyAndSaveScheme() {
	a.applyMode("split")
}

func (a *App) setGatewayEnabled(enabled bool) {
	if a.busy {
		return
	}
	saved, err := a.appSettingsStore.Update(func(s *AppSettings) error {
		s.GatewayEnabled = enabled
		s.ProxyCoreDisabled = !enabled
		s.AutoUpdateSubscription = false
		s.ManagedDNS.Enabled = false
		return nil
	})
	if err != nil {
		a.status = "保存透明网关设置失败：" + err.Error()
		return
	}
	a.applyAppSettings(saved)
	invalidateProxyEnvProbeCache()
	if strings.TrimSpace(a.topo.TraceInput) != "" {
		a.topo.TraceLastInput = ""
		a.topo.TraceResult = nil
	}
	a.topo.cachedGraphValid = false

	if !enabled {
		// Unconditionally tear down NetRouter WinTUN, /1 routes, dynamic WFP
		// DNS permit, NRPT catch-all policy, OS DNS cache, IPv6 guard, and
		// forwarding guard inside networkRunner.DoPriority so startRouteWatch
		// cannot race and reinstall them.
		dataRoot := a.engine.Store.Root
		a.operation(operationScheme, "关闭透明网关并还原网络", func() error {
			return a.networkRunner.DoPriority("关闭透明网关并还原网络", func() error {
				var errs []error
				stopGatewayRuntime(dataRoot)
				cleanupGatewayOrphanState()
				fresh, snapErr := a.engine.Net.Snapshot()
				if snapErr == nil && fresh.Elevated {
					if err := reconcileIPv6EgressGuard(dataRoot, false, nil, platformIPv6EgressOps()); err != nil {
						errs = append(errs, err)
					}
					if _, exists, fErr := loadForwardingGuardState(filepath.Join(dataRoot, forwardingGuardFileName)); fErr == nil && exists {
						if err := reconcileForwardingGuard(dataRoot, false, network.Adapter{}, physicalForwarding); err != nil {
							errs = append(errs, err)
						}
					}
					if scheme, loadErr := a.schemeStore.Load(); loadErr == nil && scheme != nil {
						effective := resolveSchemeAdapters(*scheme, fresh)
						effective.Mode, _ = a.resolveEffectiveMode(effective, fresh, saved)
						if _, syncErr := a.syncConfigurationLocked(effective, fresh, false, scheme.Mode, false); syncErr != nil {
							errs = append(errs, syncErr)
						}
					}
				}
				return errors.Join(errs...)
			})
		})
		return
	}

	mode := "split"
	if a.scheme != nil && (a.scheme.Mode == "split" || a.scheme.Mode == "wired") {
		mode = a.scheme.Mode
	}
	a.applyMode(mode)
}

func (a *App) saveGatewayUpstreamProxy(raw string) {
	if a.busy {
		return
	}
	normalized, _, err := normalizeGatewayUpstreamProxy(raw)
	if err != nil {
		a.status = err.Error()
		return
	}
	saved, saveErr := a.appSettingsStore.Update(func(s *AppSettings) error {
		s.GatewayUpstreamProxy = normalized
		return nil
	})
	if saveErr != nil {
		a.status = "保存上游代理地址失败：" + saveErr.Error()
		return
	}
	a.applyAppSettings(saved)
	a.status = "已保存透明网关上游代理地址"
	if saved.GatewayEnabled {
		mode := "split"
		if a.scheme != nil && (a.scheme.Mode == "split" || a.scheme.Mode == "wired") {
			mode = a.scheme.Mode
		}
		a.applyMode(mode)
	}
}

func (a *App) applyWiredMode() {
	a.applyMode("wired")
}

func (a *App) wifiAdapterForMode(mode string) (network.Adapter, error) {
	wifi, err := a.named(a.wifi)
	if err == nil {
		return wifi, nil
	}
	if mode == "wired" && !a.manualSingleNIC && a.scheme != nil && a.scheme.WifiID != "" {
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

func shouldValidateSplitPriority(snapshot network.Snapshot, wiredID, wifiID string, autoFallback bool) bool {
	if strings.TrimSpace(wiredID) == "" || strings.TrimSpace(wifiID) == "" || wiredID == wifiID {
		return false
	}
	return adapterCarriesTraffic(snapshot, wiredID) &&
		(adapterCarriesTraffic(snapshot, wifiID) || !autoFallback)
}

func (a *App) applyMode(mode string) {
	if a.busy {
		return
	}
	// The temporary wireless mode is never stored as the user's selection.
	persistedMode := mode
	if persistedMode == "wifi" {
		persistedMode = "split"
		if a.scheme != nil && (a.scheme.Mode == "split" || a.scheme.Mode == "wired") {
			persistedMode = a.scheme.Mode
		}
	}
	if a.wired == "" {
		if topo := DetectNetworkTopology(a.snapshot); topo.HasPrimary {
			a.wired = topo.Primary.Name
			if !a.manualSingleNIC && topo.HasSecondary && topo.Secondary.Name != a.wired {
				a.wifi = topo.Secondary.Name
			}
			a.syncAdapterChoices()
		}
	}
	wired, wiredErr := a.wiredAdapterForApply()
	a.refreshCompanyDNSDisplay()
	wifi, wifiErr := a.wifiAdapterForMode(persistedMode)
	if wiredErr != nil {
		if wifiErr == nil {
			wired, wiredErr = wifi, nil
			wifi, wifiErr = network.Adapter{}, errors.New("single nic")
		} else if active, ok := defaultPhysicalEgressAdapter(a.snapshot); ok {
			wired, wiredErr = active, nil
		}
	}
	if wiredErr != nil {
		a.status = wiredErr.Error()
		return
	}
	if wifiErr != nil || wifi.ID == wired.ID {
		wifi = network.Adapter{}
	}
	egressOrder := a.egressAppliedOrderForSave(a.snapshot)
	if persistedMode == "split" && wifi.ID != "" && len(egressOrder) == 0 {
		// Validate legacy dual-NIC priority only when DefaultEgress is not active;
		// when DefaultEgress is populated, ApplyDefaultEgress ranks all eligible
		// adapters together so promoting #2 above a Metric=1 #1 is valid.
		if shouldValidateSplitPriority(a.snapshot, wired.ID, wifi.ID, a.autoFallback) {
			if _, err := network.MakePriorityPlan(a.snapshot, wired.ID, wifi.ID); err != nil {
				if a.proxyCoreDisabled {
					a.status = "当前网络不能应用路由方案：" + err.Error()
				} else {
					a.status = "当前网络不能启用智能分流：" + err.Error()
				}
				return
			}
		}
	}
	savedSubscriptions := a.schemeSubscriptionsForSave()
	profileMode := "local"
	if primary := primarySubscriptionSource(savedSubscriptions); primary != nil && primary.URL != "" {
		profileMode = "subscription"
	}
	schemeName := modeName(persistedMode)
	if a.proxyCoreDisabled {
		schemeName = "通用网络路由"
	}
	autoAdapt := !a.manualSingleNIC
	if len(egressOrder) > 0 {
		autoAdapt = false
	}
	scheme := DesktopScheme{
		ID: "default", Name: schemeName, Mode: persistedMode, Enabled: true,
		WiredID: wired.ID, WiredName: wired.Name, WifiID: wifi.ID, WifiName: wifi.Name,
		ProfileMode: profileMode, SubscriptionURL: a.subscriptionURL, ProfileSource: a.source,
		Subscriptions: append([]SubscriptionSource(nil), savedSubscriptions...),
		CompanyDNS:    a.companyDNS, CompanyDNSManual: a.companyDNSManual, ProfileExclusions: a.exclusions, FailoverToWired: true, StartOnLogin: a.autoApply,
		AutoAdaptNICs: autoAdapt,
		DefaultEgress: egressOrder,
	}
	if !a.snapshot.Elevated {
		if a.busy {
			return
		}
		a.busy = true
		a.status = "正在保存网络方案…"
		dataRoot := a.engine.Store.Root
		go func(s DesktopScheme) {
			saveErr := a.saveSchemeQueued(s)
			a.postUI(func() {
				a.busy = false
				if saveErr != nil {
					a.status = "保存网络方案失败：" + saveErr.Error()
					return
				}
				args := []string{"--tray", "--force-apply", "--data-dir", dataRoot}
				if elevErr := requestElevationArgs(args...); elevErr != nil {
					a.status = "方案已保存，但未启动管理员进程：" + elevErr.Error()
					return
				}
				a.status = "方案已保存；请在 UAC 中确认管理员授权"
				a.quit()
			})
		}(scheme)
		return
	}
	a.cancelAutoApplyRetry("用户手动应用")
	a.operation(operationScheme, "应用"+scheme.Name, func() error {
		err := a.networkRunner.DoPriority("应用网络方案", func() error {
			if err := a.saveConfigurationHistoryBeforeApplyLocked("网络方案"); err != nil {
				return fmt.Errorf("保存网络方案失败：%w", err)
			}
			if err := a.schemeStore.Save(scheme); err != nil {
				return fmt.Errorf("保存网络方案失败：%w", err)
			}
			saved := scheme
			a.postUI(func() { a.scheme = &saved })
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
			// Manual apply explicitly requests recovery: clear stale breaker,
			// cached outage flags, and idle DoH sockets pinned to previous egress.
			flClashCircuitBreaker.reset()
			resetManagedDoHConnections()
			a.lineGateways.reset()
			effective.Mode, _ = a.resolveEffectiveMode(effective, snapshot, settings)
			sync := func() error {
				// Decouple mode switching from remote subscription downloads: reuse
				// cached subscription on one-click switch (missing cache still fetches).
				_, syncErr := a.syncConfigurationLocked(effective, snapshot, false, scheme.Mode, settings.ForceReloadUnchanged)
				return syncErr
			}
			// The temporary wireless mode leaves NIC metrics untouched so the
			// persisted mode can resume once the wired line recovers.
			if applyErr := a.applyModeMetrics(scheme, snapshot, effective.Mode, sync); applyErr != nil {
				return applyErr
			}
			fp := networkFingerprint(resolveSchemeAdapters(effective, snapshot), snapshot, effective.Mode, "")
			a.networkRecovery.complete(time.Now(), fp, "已手动应用"+scheme.Name)
			return nil
		})
		// A failed first sync must still leave recovery active. The watcher
		// retries when the missing line, tunnel or DNS comes back.
		a.startRouteWatch()
		return err
	})
}

// applyModeMetrics 应用当前线路优先级，配置同步失败时恢复原有跃点。
func (a *App) applyModeMetrics(scheme DesktopScheme, snapshot network.Snapshot, mode string, sync func() error) error {
	scheme = resolveSchemeAdapters(scheme, snapshot)
	switch mode {
	case "wifi":
		if len(scheme.DefaultEgress) > 0 {
			wiredDown, _ := a.lineGateways.unavailable(snapshot, scheme)
			if !wiredDown {
				// Primary is offline/unplugged; applying the ordered egress list
				// automatically skips offline slots and assigns metrics 2, 3, ...
				// to remaining online adapters in the user's exact priority order.
				err := a.applyEgressOrderInternal(scheme.DefaultEgress, snapshot, sync, true, true)
				if err == nil {
					a.tempFailoverMetric.clear()
				}
				return err
			}
			// Primary has a dead gateway (fake-online): rank healthy physical
			// slots ahead of dead-gateway slots temporarily WITHOUT overwriting
			// the user's saved egressEdit order.
			reordered := a.egressOrderDemotingDeadGateways(scheme, snapshot)
			if len(reordered) > 0 {
				result, err := ApplyDefaultEgressWithEngine(a.engine, snapshot, reordered, sync)
				if err == nil {
					for _, change := range result.Changes {
						if change.Adapter.ID == scheme.WiredID {
							a.tempFailoverMetric.record(change.Adapter, change.ToMetric)
							break
						}
					}
				}
				return err
			}
		}
		return a.applyWifiGatewayMetrics(scheme, snapshot, sync)
	case "wired":
		var err error
		if len(scheme.DefaultEgress) > 0 {
			// The cable the user picked must keep metric 1 even when a VPN was
			// ranked first for split mode; do not overwrite egressEdit when
			// temporarily pinning wired first.
			if order := EgressOrderWithFirst(scheme.DefaultEgress, scheme.WiredID); len(order) > 0 {
				adopt := egressIDsEqual(order, scheme.DefaultEgress)
				err = a.applyEgressOrderInternal(order, snapshot, sync, false, adopt)
				if err == nil {
					a.tempFailoverMetric.clear()
				}
				return err
			}
		}
		original, err := snapshot.Adapter(scheme.WiredID)
		if err != nil {
			return err
		}
		err = applyWithMetricRollback(original, a.engine.Net.SetMetric, func() error {
			if metricErr := a.engine.ApplyAdapterMetric(scheme.WiredID, 1); metricErr != nil {
				return metricErr
			}
			return sync()
		}, a.engine.Store)
		if err == nil {
			a.tempFailoverMetric.clear()
		}
		return err
	default:
		if len(scheme.DefaultEgress) > 0 {
			err := a.applyEgressOrder(scheme.DefaultEgress, snapshot, sync)
			if err == nil {
				a.tempFailoverMetric.clear()
			}
			return err
		}
		original, err := snapshot.Adapter(scheme.WiredID)
		if err != nil {
			return err
		}
		if _, _, dualNIC := splitProxyAdapter(scheme, snapshot); !dualNIC {
			// Single-NIC split mode: primary adapter verified, no secondary
			// physical adapter to rank against.
			err = sync()
			if err == nil {
				a.tempFailoverMetric.clear()
			}
			return err
		}
		// Build the plan before the rollback wrapper: a plan that cannot be
		// built leaves the network untouched, so the retry loop must not write
		// the original metric back on every attempt.
		plan, err := network.MakePriorityPlan(snapshot, scheme.WiredID, scheme.WifiID)
		if err != nil {
			return err
		}
		err = applyWithMetricRollback(original, a.engine.Net.SetMetric, func() error {
			if metricErr := a.engine.ApplyPriority(plan); metricErr != nil {
				return metricErr
			}
			return sync()
		}, a.engine.Store)
		if err == nil {
			a.tempFailoverMetric.clear()
		}
		return err
	}
}

// applyEgressOrder writes the user's default-egress priority and commits the
// matching draft only after the metric changes and the configuration sync both
// succeed. Entries that cannot take part (offline, removed, no default route)
// keep their slot so they return to the same position once reachable again.
func (a *App) applyEgressOrder(order []EgressPreference, snapshot network.Snapshot, sync func() error) error {
	return a.applyEgressOrderInternal(order, snapshot, sync, false, true)
}

func (a *App) applyEgressOrderQuiet(order []EgressPreference, snapshot network.Snapshot, sync func() error, quietSkipped bool) error {
	return a.applyEgressOrderInternal(order, snapshot, sync, quietSkipped, true)
}

func (a *App) applyEgressOrderInternal(order []EgressPreference, snapshot network.Snapshot, sync func() error, quietSkipped, adoptDraft bool) error {
	result, err := ApplyDefaultEgressWithEngine(a.engine, snapshot, order, sync)
	if err != nil {
		return err
	}
	appliedOrder := append([]EgressPreference(nil), order...)
	skipped := append([]EgressApplySkip(nil), result.Skipped...)
	a.postUI(func() {
		if adoptDraft && a.egressEdit != nil {
			if adoptErr := a.egressEdit.AdoptApplied(appliedOrder); adoptErr != nil {
				a.status = "默认出口顺序已生效，但草稿清理失败：" + adoptErr.Error()
				return
			}
		}
		if !quietSkipped && len(skipped) > 0 {
			notes := make([]string, 0, len(skipped))
			for _, skip := range skipped {
				notes = append(notes, egressLabel(skip.Preference)+"："+skip.Reason)
			}
			a.status = "默认出口顺序已应用；本次跳过 " + strings.Join(notes, "；")
		}
	})
	return nil
}

// egressOrderDemotingDeadGateways keeps all healthy adapters in the user's
// relative order ahead of adapters confirmed down by gateway/upstream probes.
func (a *App) egressOrderDemotingDeadGateways(scheme DesktopScheme, snapshot network.Snapshot) []EgressPreference {
	effective := EffectiveEgressOrder(snapshot, scheme.DefaultEgress)
	if len(effective) == 0 {
		return nil
	}
	healthy := make([]EgressPreference, 0, len(effective))
	dead := make([]EgressPreference, 0, len(effective))
	for _, pref := range effective {
		if a.lineGateways.isAdapterDown(snapshot, scheme, pref.ID) {
			dead = append(dead, pref)
		} else {
			healthy = append(healthy, pref)
		}
	}
	if len(dead) == 0 || len(healthy) == 0 {
		return nil
	}
	return append(healthy, dead...)
}

// egressAppliedOrderForSave persists the user-ranked order, appending newly
// attached physical adapters so the next start shows what is really in effect.
func (a *App) egressAppliedOrderForSave(snapshot network.Snapshot) []EgressPreference {
	if a.egressEdit == nil {
		return nil
	}
	return a.egressEdit.AppliedOrderForSave(snapshot)
}

func (a *App) sleepOrStop(d time.Duration) bool {
	if a.stopCh == nil {
		time.Sleep(d)
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-a.stopCh:
		return false
	case <-timer.C:
		return true
	}
}

func (a *App) waitAndApplyScheme() {
	logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用开始")
	if a.autoApplying {
		return
	}
	a.autoApplying = true
	a.startupWifiAttempted = false
	defer func() { a.autoApplying = false }()
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		if a.stopCh != nil {
			select {
			case <-a.stopCh:
				return
			default:
			}
		}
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
			a.setAutoStatus("没有已启用的网络方案", false)
			return
		}
		if !scheme.Enabled {
			logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用方案处于停用状态")
			a.setAutoStatus("没有已启用的网络方案", false)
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
					if !isElevated() {
						// An unelevated instance can never apply, and it is also
						// the reason the wireless line cannot be brought up.
						logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用需要管理员权限：当前进程没有管理员令牌")
						a.setAutoStatus("自动应用需要管理员权限：请以管理员身份运行，或使用管理员账户登录", false)
						a.startRouteWatch()
						return
					}
					logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用：暂无可承载流量的网络，等待恢复")
					a.setAutoStatus("暂无可用网络，等待网络恢复后自动应用", false)
					if !a.sleepOrStop(2 * time.Second) {
						return
					}
					continue
				}
			}
			if err == nil {
				// Publish managed DNS answers before the apply takes the queue:
				// the kernel already points at our listener on restart, so the
				// first cold query must not wait out a full apply (or fail).
				if !settings.ProxyCoreDisabled && settings.ManagedDNS.Enabled {
					a.prewarmManagedDNS()
				}
				// Metrics and sync run as one serial command so a network-event
				// inspection cannot interleave its own metric changes, and both
				// resolve effective.Mode from the same fresh snapshot.
				var result ConfigurationSyncResult
				err = a.networkRunner.Do("启动应用网络方案", func() error {
					fresh, snapErr := a.engine.Net.Snapshot()
					if snapErr != nil {
						return snapErr
					}
					if !hasUsableLine(fresh, *scheme) {
						return network.ErrPriorityLineUnavailable
					}
					effective = resolveSchemeAdapters(*scheme, fresh)
					var fallbackReason string
					effective.Mode, fallbackReason = a.resolveEffectiveMode(effective, fresh, settings)
					if fallbackReason != "" {
						logging.AppendRuntimeLog(a.engine.Store.Root, "自动回退："+fallbackReason)
					}
					if applyErr := a.applyModeMetrics(effective, fresh, effective.Mode, func() error {
						var syncErr error
						result, syncErr = a.syncConfigurationLocked(effective, fresh, false, scheme.Mode, false)
						return syncErr
					}); applyErr != nil {
						return applyErr
					}
					fp := networkFingerprint(effective, fresh, effective.Mode, fallbackReason)
					a.networkRecovery.complete(time.Now(), fp, "启动自动应用完成")
					return nil
				})
				if err == nil {
					modeNote := scheme.Name
					if effective.Mode != scheme.Mode {
						modeNote = modeName(effective.Mode) + "（自动回退）"
					}
					a.runtimeStateMu.Lock()
					a.effectiveMode = effective.Mode
					a.runtimeStateMu.Unlock()
					logging.AppendRuntimeLog(a.engine.Store.Root, fmt.Sprintf("自动应用完成：%s，路由=%d", modeNote, result.ManagedRoutes))
					note := "启动自动应用完成：" + modeNote
					if result.GatewayRunning {
						if result.GatewayUpstream != "" {
							note += "；透明网关已接管（上游 " + result.GatewayUpstream + "）"
						} else {
							note += "；透明网关已接管"
						}
					} else if result.Generated {
						if result.FlClashApplied {
							note += "；FlClash 运行配置已按当前订阅同步"
						} else {
							note += "；FlClash 运行配置已生成，但尚未成功加载"
						}
					}
					if len(result.Warnings) > 0 {
						note += "；" + result.Warnings[0]
					}
					a.setAutoStatus(note, true)
					a.resetAutoApplyRetry()
					a.startRouteWatch()
					return
				}
				logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用同步失败："+err.Error())
				if transientStartupError(err) {
					a.setAutoStatus("启动自动应用等待网络就绪："+err.Error(), false)
					if !a.sleepOrStop(2 * time.Second) {
						return
					}
					continue
				}
			}
		}
		if !errors.Is(err, ErrElevationRequired) && s.Elevated {
			logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用失败："+err.Error())
			a.setAutoStatus("自动应用失败："+err.Error(), false)
			// Health inspection must start even when the first apply failed:
			// otherwise the process stays idle with no line and no retry.
			a.startRouteWatch()
			a.scheduleAutoApplyRetry(err)
			return
		}
		if errors.Is(err, ErrElevationRequired) {
			// The task can run without an administrator token (a standard user's
			// HighestAvailable task), but applying routes never can. Say so
			// instead of reporting a network timeout two minutes later.
			logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用需要管理员权限：当前进程没有管理员令牌")
			a.startRouteWatch()
			a.setAutoStatus("自动应用需要管理员权限：请以管理员身份运行，或使用管理员账户登录", false)
			return
		}
		if !a.sleepOrStop(2 * time.Second) {
			return
		}
	}
	logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用等待网络超时")
	// Keep watching: the network may come back after the startup window and
	// the inspection applies the saved scheme as soon as a line is usable.
	a.startRouteWatch()
	a.setAutoStatus("启动自动应用等待超时：请连接网络后重试", false)
	a.scheduleAutoApplyRetry(errors.New("启动自动应用等待网络超时"))
}

// fixWifiLocationAccess grants desktop applications the location permission
// that the network shell needs before it may join a wireless profile.
func (a *App) fixWifiLocationAccess() {
	if !isElevated() {
		marker, err := beginDesktopLocationRepair(a.engine.Store.Root)
		if err != nil {
			a.status = "修复无线网络权限失败：" + err.Error()
			return
		}
		a.status = "已请求管理员权限，正在修复无线网络连接权限"
		// Waiting for the elevated helper would freeze the window for as long as
		// the user takes to answer UAC, so the result is applied asynchronously.
		go func() {
			repairErr := waitForDesktopLocationMarker(marker)
			a.setWifiLocationRepairResult(repairErr)
		}()
		return
	}
	if err := enableDesktopLocationAccess(a.engine.Store.Root); err != nil {
		a.status = "修复无线网络权限失败：" + err.Error()
		return
	}
	a.wifiLocationAllowed = wifiLocationUsable()
	if !a.wifiLocationAllowed {
		a.status = "已写入位置服务设置；Windows 的位置开关需要重启后生效，请重启电脑再验证自动连接"
		return
	}
	a.status = "已写入位置服务设置并重启无线服务；若自动连接仍失败，请重启电脑后重试"
}

// setWifiLocationRepairResult applies the outcome of a repair that finished on
// another thread, so the status and the "位置服务未开启" hint refresh without a
// manual reopen.
func (a *App) setWifiLocationRepairResult(repairErr error) {
	apply := func() {
		if repairErr != nil {
			a.status = "修复无线网络权限失败：" + repairErr.Error()
			return
		}
		a.wifiLocationAllowed = wifiLocationUsable()
		if !a.wifiLocationAllowed {
			a.status = "已写入位置服务设置；Windows 的位置开关需要重启后生效，请重启电脑再验证自动连接"
			return
		}
		a.status = "已写入位置服务设置并重启无线服务；若自动连接仍失败，请重启电脑后重试"
	}
	if a.win == nil {
		apply()
		return
	}
	a.win.Update(apply)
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
	scheme = resolveSchemeAdapters(scheme, snapshot)
	if !startupNeedsWifi(scheme, snapshot) {
		return snapshot
	}
	if ssid := strings.TrimSpace(settings.WifiAutoConnectSSID); settings.AutoConnectWifi && ssid != "" && scheme.WifiID != "" && !a.startupWifiAttempted && hasPhysicalWifiAdapter(snapshot, scheme) {
		adapter, adapterErr := snapshot.Adapter(scheme.WifiID)
		if adapterErr != nil || !adapter.Up {
			a.startupWifiAttempted = true
			logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用尝试连接无线网络："+ssid)
			if err := connectWifiProfile(ssid, scheme.WifiID); err != nil {
				logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用连接无线网络失败："+err.Error())
			} else if !adapterCarriesTraffic(snapshot, scheme.WiredID) {
				// Wired cannot carry traffic yet: wait for Wi-Fi to associate.
				if waitForWifiAdapter(scheme.WifiID, 45*time.Second) {
					logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用：无线网络已连接")
					if refreshed, err := a.engine.Net.Snapshot(); err == nil {
						snapshot = refreshed
					}
				}
			}
			// When wired already carries traffic, do not block 45s waiting for
			// Wi-Fi; routeWatch will promote to split mode once Wi-Fi connects.
		}
	}
	if !settings.ProxyCoreDisabled && settings.AutoStartFlClash {
		path, err := ensureFlClashRunning(a.engine.Store.Root, flClashLaunchTimeout)
		if err != nil {
			logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用启动 FlClash 失败："+err.Error())
		} else if path != "" {
			logging.AppendRuntimeLog(a.engine.Store.Root, "自动应用已启动 FlClash："+path)
			WaitForProxyTunnel(a.engine.Store.Root, settings, 20*time.Second)
			if refreshed, refreshErr := a.engine.Net.Snapshot(); refreshErr == nil {
				snapshot = refreshed
			}
		}
	}
	return snapshot
}

// forwardingGuardSettings decides how inspection handles the egress guard for
// the effective mode. Both wired and Wi-Fi adapters used by FlClash's
// interface-name need IPv4 forwarding disabled so Windows does not bounce
// IP_UNICAST_IF sockets back into TUN (mihomo #3186). Only skip when the active
// mode's required egress adapter is currently absent from the snapshot.
func forwardingGuardSettings(settings AppSettings, scheme DesktopScheme, snapshot network.Snapshot, mode string) (AppSettings, bool) {
	if !settings.ProtectProxyEgress {
		return settings, false
	}
	if mode == "wifi" {
		if _, err := snapshot.Adapter(scheme.WifiID); err != nil {
			return settings, true
		}
		return settings, false
	}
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
		gatewayTicker := time.NewTicker(gatewayProbeInterval)
		defer gatewayTicker.Stop()
		initial := time.NewTimer(0)
		defer initial.Stop()
		const offlineStatus = "暂无可用网络，等待网络恢复"
		// An inspection changes routes and may reload FlClash, which itself
		// raises route events. Keep event-driven inspections at least this far
		// apart so they cannot keep re-triggering each other.
		const minEventInterval = 10 * time.Second
		lastHealthError := ""
		lastUIFingerprint := ""
		nextWifiAttempt := time.Time{}
		nextProxyAttempt := time.Time{}
		lastInspection := time.Time{}
		stopCh := a.stopCh
		for {
			gatewayOnly := false
			select {
			case <-stopCh:
				return
			case <-initial.C:
			case <-ticker.C:
			case <-gatewayTicker.C:
				gatewayOnly = true
			case <-events:
				wait := 1500 * time.Millisecond
				if remaining := minEventInterval - time.Since(lastInspection); remaining > wait {
					wait = remaining
				}
				if !a.sleepOrStop(wait) {
					return
				}
			drainEvents:
				for {
					select {
					case <-stopCh:
						return
					case <-events:
					default:
						break drainEvents
					}
				}
			}
			now := time.Now()
			heartbeatCadence := interval
			if gatewayProbeInterval < heartbeatCadence {
				heartbeatCadence = gatewayProbeInterval
			}
			woke := a.networkRecovery.heartbeat(now, heartbeatCadence)
			if woke {
				// 睡眠恢复后清空休眠前网关探测状态并立即重试连接。
				a.lineGateways.reset()
				flClashCircuitBreaker.reset()
				resetManagedDoHConnections()
				nextWifiAttempt = time.Time{}
				nextProxyAttempt = time.Time{}
			}
			// Run slow ARP and upstream probes outside networkRunner so user
			// actions and route updates are never stalled behind probe timeouts.
			gatewayChanged := false
			var preSnapshot network.Snapshot
			var preSnapshotAt time.Time
			if snap, snapErr := a.engine.Net.Snapshot(); snapErr == nil {
				preSnapshot = snap
				preSnapshotAt = time.Now()
				if preSnapshot.Elevated {
					if preScheme, schemeErr := a.schemeStore.Load(); schemeErr == nil && preScheme != nil && preScheme.Enabled {
						preSettings, _ := a.appSettingsStore.Load()
						gatewayChanged = a.lineGateways.observe(now, preSnapshot, resolveSchemeAdapters(*preScheme, preSnapshot), preSettings)
					}
				}
			}
			if gatewayChanged {
				flClashCircuitBreaker.reset()
				resetManagedDoHConnections()
			}
			if gatewayOnly && !gatewayChanged && !woke {
				continue
			}
			modified := false
			pendingWifiSSID := ""
			pendingWifiID := ""
			pendingWifiOffline := false
			pendingProxyRestart := false
			func() {
				_ = a.networkRunner.Do("网络巡检", func() error {
					now := time.Now()
					publicationState, stateErr := readHealthPublicationState(a.engine.Store.Root)
					if stateErr != nil {
						logging.AppendRuntimeLog(a.engine.Store.Root, "网络巡检读取发布状态失败："+stateErr.Error())
						return nil
					}
					var snapshot network.Snapshot
					var err error
					if !preSnapshotAt.IsZero() && time.Since(preSnapshotAt) < 2*time.Second {
						snapshot = preSnapshot
					} else {
						snapshot, err = a.engine.Net.Snapshot()
						if err != nil {
							return nil
						}
					}
					settings, settingsErr := a.appSettingsStore.Load()
					var envProbe ProxyEnvironmentProbe
					if settingsErr == nil {
						envProbe = ProbeProxyEnvironment(a.engine.Store.Root, settings)
					}
					scheme, schemeErr := a.schemeStore.Load()
					// Passive environment monitor mode: before the user enables a scheme
					// (or when running non-elevated), keep the UI's topology and proxy
					// environment live without mutating Windows routes or raising errors.
					if !snapshot.Elevated || (schemeErr == nil && (scheme == nil || !scheme.Enabled)) {
						env := EvaluateNetworkEnvironment(a.engine.Store.Root, snapshot, settings, envProbe)
						uiKey := fmt.Sprintf("passive|%s|%s:%t|%s:%t|%s|sync=%t:%t:%s|vpn=%d|n=%d",
							env.Topology, env.PrimaryAdapter.ID, env.PrimaryActive, env.SecondaryAdapter.ID, env.SecondaryActive, env.ProxyState, envProbe.RuntimeChecked, envProbe.RuntimeSynced, envProbe.RuntimeMismatch, env.VPNCount, len(snapshot.Adapters))
						if uiKey != lastUIFingerprint {
							lastUIFingerprint = uiKey
							if a.win != nil {
								a.postUI(func() {
									a.setSnapshot(snapshot)
									a.envProbe = envProbe
									a.proxyTunnelCacheKey = ""
									a.lastRefresh = time.Now().Format("15:04:05")
									if a.scheme == nil {
										if env.HasPrimary {
											a.wired = env.PrimaryAdapter.Name
										}
										if !a.manualSingleNIC {
											if env.HasSecondary && !strings.EqualFold(env.SecondaryAdapter.Name, a.wired) {
												a.wifi = env.SecondaryAdapter.Name
											} else {
												a.wifi = ""
											}
										}
										a.syncAdapterChoices()
									}
									if a.onboarding.Open {
										a.refreshOnboardingOrder()
									}
									a.refreshIPv6GuardStatus()
								})
							}
						}
						return nil
					}
					// 复用本次快照，补做因发布状态变化或忙碌而跳过的目标保护刷新。
					a.retryPendingTargetGuardRefresh(snapshot)
					env := EvaluateNetworkEnvironment(a.engine.Store.Root, snapshot, settings, envProbe)
					tunnelOnline := settingsErr == nil && env.UseProxyCore
					if tunnelOnline && !settings.GatewayEnabled {
						a.observeProxySelections(now)
					}
					if schemeErr != nil {
						err = schemeErr
					} else if settingsErr != nil {
						err = settingsErr
					}
					if err == nil {
						resolvedScheme := resolveSchemeAdapters(*scheme, snapshot)
						wiredDown, wifiDown := a.lineGateways.unavailable(snapshot, resolvedScheme)
						if (wiredDown || !adapterCarriesTraffic(snapshot, resolvedScheme.WiredID)) &&
							(wifiDown || !adapterCarriesTraffic(snapshot, resolvedScheme.WifiID)) {
							// Neither line can carry traffic. Reconnecting Wi-Fi is
							// the only local remedy; applying a configuration now
							// would only produce misleading failures.
							a.networkRecovery.wait(now, offlineStatus)
							if settings.AutoConnectWifi && strings.TrimSpace(settings.WifiAutoConnectSSID) != "" &&
								resolvedScheme.WifiID != "" && hasPhysicalWifiAdapter(snapshot, resolvedScheme) &&
								time.Now().After(nextWifiAttempt) {
								nextWifiAttempt = time.Now().Add(60 * time.Second)
								pendingWifiSSID = settings.WifiAutoConnectSSID
								pendingWifiID = resolvedScheme.WifiID
								pendingWifiOffline = true
								a.networkRecovery.wait(now, "正在重新连接无线网络："+pendingWifiSSID)
							}
							if offlineStatus != lastHealthError {
								lastHealthError = offlineStatus
								a.setAutoStatus(offlineStatus, false)
							}
							offlineUIKey := fmt.Sprintf("offline|%s|%s|n=%d", env.Topology, env.ProxyState, len(snapshot.Adapters))
							if offlineUIKey != lastUIFingerprint {
								lastUIFingerprint = offlineUIKey
								if a.win != nil {
									a.postUI(func() {
										a.setSnapshot(snapshot)
										a.envProbe = envProbe
										a.proxyTunnelCacheKey = ""
										a.lastRefresh = time.Now().Format("15:04:05")
										a.refreshIPv6GuardStatus()
									})
								}
							}
							return nil
						}
						desiredMode, fallbackReason := a.resolveEffectiveMode(resolvedScheme, snapshot, settings)
						// Startup is not the only time FlClash can hang. When a live
						// split scheme has fallen back to wired while a line is available,
						// retry its owned proxy process at a bounded cadence.
						if !settings.GatewayEnabled && env.ProxyState != EnvProxyNotInstalled && proxyRestartDue(resolvedScheme, snapshot, settings, desiredMode, now, nextProxyAttempt) {
							nextProxyAttempt = now.Add(5 * time.Minute)
							pendingProxyRestart = true
						}
						guardSettings, skipGuard := forwardingGuardSettings(settings, resolvedScheme, snapshot, desiredMode)
						if !skipGuard {
							if guardErr := protectConfiguredEgressForMode(a.engine.Store.Root, guardSettings, resolvedScheme, snapshot, desiredMode); guardErr != nil {
								a.setAutoStatus(guardErr.Error(), false)
								return nil
							}
						}
						if guardErr := protectIPv6EgressFor(a.engine.Store.Root, settings, desiredMode, resolvedScheme.Mode, resolvedScheme, snapshot); guardErr != nil {
							a.setAutoStatus(guardErr.Error(), false)
							return nil
						}
						if wifiReconnectDue(resolvedScheme, snapshot, settings, now, nextWifiAttempt) {
							nextWifiAttempt = now.Add(60 * time.Second)
							pendingWifiSSID = settings.WifiAutoConnectSSID
							pendingWifiID = resolvedScheme.WifiID
							a.networkRecovery.wait(now, "正在重新连接无线网络："+pendingWifiSSID)
						}
						previousMode := a.currentEffectiveMode()
						routeMissing := managedRoutesMissing(a.engine.Store.Root, snapshot)
						effectiveForFingerprint := resolvedScheme
						effectiveForFingerprint.Mode = desiredMode
						effectiveForFingerprint = effectiveSplitSchemeForGateways(effectiveForFingerprint, snapshot, wiredDown, wifiDown)
						fingerprint := networkFingerprint(effectiveForFingerprint, snapshot, desiredMode, fallbackReason)
						needRuntime := a.networkRecovery.needsRecovery(fingerprint)
						modeChanged := desiredMode != previousMode
						forceApply := a.networkRecovery.needsForceApply()
						// FlClash can revert to its own profile at any time. Without
						// this trigger a fake answer would persist until the routes
						// themselves disappear.
						if paused, pauseReason := a.networkRecovery.pausedNetworkApply(); paused {
							// A restored configuration waits for the user's
							// explicit apply. Keep guards and reconnect logic
							// active, but do not change routes or FlClash.
							a.networkRecovery.wait(now, pauseReason)
							return nil
						}
						if !a.networkRecovery.readyFor(now, fingerprint) && !gatewayChanged && !woke && !forceApply {
							// A failed recovery is retried after a short delay;
							// polling must not replay the same failed apply,
							// unless the network state or line health actually changed.
							logging.AppendRuntimeLog(a.engine.Store.Root, "网络巡检等待上一轮恢复的重试窗口")
							return nil
						}
						if modeChanged || gatewayChanged {
							flClashCircuitBreaker.reset()
							resetManagedDoHConnections()
						}
						dnsStale := !settings.GatewayEnabled && tunnelOnline && (desiredMode == "split" || desiredMode == "wifi") && a.ruleDomainDNSStale()
						gatewayMissing := settings.GatewayEnabled && snapshot.Elevated &&
							(!activeGatewayStats(a.engine.Store.Root).Running || !gatewayRoutesHealthy(a.engine.Store.Root, snapshot))
						if modeChanged || routeMissing || needRuntime || forceApply || dnsStale || gatewayMissing {
							logging.AppendRuntimeLog(a.engine.Store.Root, fmt.Sprintf(
								"网络巡检重新同步：出口=%s（上一轮 %s，原因=%s），路由缺失=%t，运行时变化=%t，DNS=%t，网关恢复=%t，强制=%t",
								desiredMode, previousMode, fallbackReason, routeMissing, needRuntime, dnsStale, gatewayMissing, forceApply))
							a.networkRecovery.begin(now, recoveryEventReason(recoveryEvent{
								previousMode: previousMode, desiredMode: desiredMode, fallbackReason: fallbackReason,
								routeMissing: routeMissing, woke: woke, forceApply: forceApply,
							}))
						}
						if modeChanged || routeMissing || forceApply || needRuntime || dnsStale || gatewayMissing {
							var result ConfigurationSyncResult
							var syncErr error
							// Resolve effective mode once from a single fresh snapshot and
							// use it for both metric updates and configuration sync.
							fresh, snapErr := a.engine.Net.Snapshot()
							if snapErr != nil {
								fresh = snapshot
							}
							effective := resolveSchemeAdapters(*scheme, fresh)
							effectiveMode, effectiveFallback := a.resolveEffectiveMode(effective, fresh, settings)
							effective.Mode = effectiveMode
							effective = a.applyGatewayHealthToScheme(effective, fresh)
							desiredMode = effectiveMode
							fallbackReason = effectiveFallback
							fingerprint = networkFingerprint(effective, fresh, desiredMode, fallbackReason)
							sync := func() error {
								var innerErr error
								result, innerErr = a.syncConfigurationLocked(effective, fresh, false, scheme.Mode, false)
								if effectiveFallback != "" && result.FallbackReason == "" {
									if effectiveMode != scheme.Mode {
										result.FallbackReason = formatFallbackNotice(fresh, effective, settings, scheme.Mode, effectiveMode, effectiveFallback)
									} else {
										result.FallbackReason = effectiveFallback
									}
								}
								// Keep non-fatal proxy core load warnings from rolling back
								// Windows routes/metrics or triggering an endless 30s retry loop.
								return innerErr
							}
							if modeChanged || needRuntime || forceApply || effectiveMode != previousMode {
								syncErr = a.applyModeMetrics(effective, fresh, effectiveMode, sync)
							} else {
								syncErr = sync()
							}
							modified = true
							err = syncErr
							if err == nil {
								lastHealthError = ""
								a.resetAutoApplyRetry()
								message := fmt.Sprintf("网络变化后已重新计算并应用 %d 条专用路由", result.ManagedRoutes)
								switch {
								case result.FallbackReason != "":
									message = result.FallbackReason
								case previousMode == "wifi" && desiredMode != "wifi":
									primaryName := fallbackText(settings.AdapterLabel(effective.WiredID, effective.WiredName), "主线路")
									message = fmt.Sprintf("主线路（%s）已恢复，已回到%s", primaryName, modeNameForSettings(desiredMode, settings))
								case len(result.Warnings) > 0:
									message = result.Warnings[0]
								}
								a.networkRecovery.complete(time.Now(), fingerprint, message)
								a.setAutoStatus(message, false)
							} else {
								a.networkRecovery.failFor(time.Now(), fingerprint, "恢复网络配置失败："+err.Error())
							}
						} else {
							var repaired int
							err = withHealthPublication(a.engine.Store.Root, snapshot, publicationState, validateHealthAdapterIdentities, func() error {
								var repairErr error
								repaired, repairErr = EnsureManagedRoutes(a.engine.Store.Root, snapshot)
								return repairErr
							})
							if errors.Is(err, errHealthInspectionSkipped) {
								if lastHealthError != err.Error() {
									logging.AppendRuntimeLog(a.engine.Store.Root, "网络巡检本轮跳过："+err.Error())
									lastHealthError = err.Error()
								}
								return nil
							}
							if err == nil && repaired > 0 {
								modified = true
								lastHealthError = ""
								a.resetAutoApplyRetry()
								message := fmt.Sprintf("已自动恢复 %d 条网络专用路由", repaired)
								a.networkRecovery.complete(time.Now(), fingerprint, message)
								a.setAutoStatus(message, false)
							} else if err == nil && lastHealthError == offlineStatus {
								// The network came back in the same mode; clear the
								// stale "no network" status.
								lastHealthError = ""
								a.resetAutoApplyRetry()
								message := "网络已恢复，" + modeNameForSettings(desiredMode, settings) + "继续运行"
								a.networkRecovery.complete(time.Now(), fingerprint, message)
								a.setAutoStatus(message, false)
							}
							if err != nil {
								a.networkRecovery.fail(time.Now(), "恢复专用路由失败："+err.Error())
							}
							if err == nil && needRuntime && repaired == 0 {
								a.resetAutoApplyRetry()
								message := "网络已恢复，" + modeNameForSettings(desiredMode, settings) + "继续运行"
								if fallbackReason != "" {
									message = formatFallbackNotice(snapshot, resolvedScheme, settings, scheme.Mode, desiredMode, fallbackReason)
								}
								a.networkRecovery.complete(time.Now(), fingerprint, message)
								a.setAutoStatus(message, false)
							}
						}
						uiKey := fmt.Sprintf("%s|%s|%s|tun=%t|sync=%t:%t:%s|n=%d", fingerprint, env.Topology, env.ProxyState, tunnelOnline, envProbe.RuntimeChecked, envProbe.RuntimeSynced, envProbe.RuntimeMismatch, len(snapshot.Adapters))
						if modified || uiKey != lastUIFingerprint {
							lastUIFingerprint = uiKey
							uiSnap := snapshot
							if modified {
								if refreshed, snapErr := a.engine.Net.Snapshot(); snapErr == nil {
									uiSnap = refreshed
								}
							}
							adaptedWired, adaptedWifi := resolvedScheme.WiredName, resolvedScheme.WifiName
							adaptNICs := resolvedScheme.AutoAdaptNICs || len(resolvedScheme.DefaultEgress) > 0
							if a.win != nil {
								a.postUI(func() {
									a.setSnapshot(uiSnap)
									a.envProbe = envProbe
									a.proxyTunnelCacheKey = ""
									a.lastRefresh = time.Now().Format("15:04:05")
									if adaptNICs && (!a.manualSingleNIC || len(resolvedScheme.DefaultEgress) > 0) {
										if adaptedWired != "" {
											a.wired = adaptedWired
										}
										if adaptedWifi != "" && !strings.EqualFold(adaptedWifi, adaptedWired) {
											a.wifi = adaptedWifi
										} else {
											a.wifi = ""
										}
										a.syncAdapterChoices()
									}
									a.refreshIPv6GuardStatus()
								})
							}
						}
						if err == nil && fallbackReason != "" && desiredMode != scheme.Mode && lastHealthError != fallbackReason {
							lastHealthError = fallbackReason
							message := formatFallbackNotice(snapshot, resolvedScheme, settings, scheme.Mode, desiredMode, fallbackReason)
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
			if modified {
				lastInspection = time.Now()
			}
			// Run Wi-Fi connect outside networkRunner so a 15s netsh/WLAN call
			// never blocks user operations or route updates.
			if pendingWifiSSID != "" {
				if connectErr := connectWifiProfile(pendingWifiSSID, pendingWifiID); connectErr != nil {
					if pendingWifiOffline {
						a.networkRecovery.wait(time.Now(), "无线网络重连失败："+connectErr.Error())
					}
					logging.AppendRuntimeLog(a.engine.Store.Root, "自动巡检连接无线网络失败："+connectErr.Error())
				} else if pendingWifiOffline {
					a.networkRecovery.wait(time.Now(), "无线网络已连接，等待线路就绪："+pendingWifiSSID)
				}
			}
			// Run proxy core restart outside networkRunner so a slow or hung
			// launcher never blocks user switches or route reconciliations.
			if pendingProxyRestart {
				if _, startErr := ensureFlClashRunning(a.engine.Store.Root, flClashLaunchTimeout); startErr != nil {
					logging.AppendRuntimeLog(a.engine.Store.Root, "网络巡检恢复代理程序失败："+startErr.Error())
				}
			}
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
		stopCh := a.stopCh
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				if a.win == nil || a.activePage.Load() != pageDiagnostics {
					continue
				}
				a.win.Update(func() {
					if a.page == pageDiagnostics && !a.proxyCoreDisabled && !a.gatewayEnabled && a.proxyTunnelUp() && !a.topologyRefreshing && !a.busy {
						a.refreshTopology()
					}
				})
			}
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

func (a *App) verifyAndReloadFlClashRuntime(snapshot network.Snapshot, settings AppSettings, mode string) error {
	if settings.ProxyCoreDisabled || settings.GatewayEnabled {
		return nil
	}
	// Only touch the runtime while the managed tunnel is actually online; an
	// unrecognised or offline tunnel keeps the previous runtime untouched.
	if !ResolveProxyTunnel(a.engine.Store.Root, snapshot, settings).Online() {
		return nil
	}
	scheme, err := a.schemeStore.Load()
	if err != nil || scheme == nil || !proxyCoreActive(settings, *scheme) {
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

// probeSubscriptionLocked downloads and merges the enabled sources without
// touching the applied cache, rollback slot or runtime, and stages the merged
// profile for the apply that follows so the sources are fetched only once. The
// bool reports whether at least one source returned a fresh document: a
// partially successful probe still yields a usable profile, while a probe that
// only replayed caches must not trigger a full reapply.
func (a *App) probeSubscriptionLocked(scheme DesktopScheme) (bool, error) {
	_, fresh, err := inspectSubscriptionsForApply(a.engine.Store.Root, scheme)
	return fresh, err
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
	mode, fallbackReason := a.resolveEffectiveMode(effective, snapshot, settings)
	effective.Mode = mode
	effective = a.applyGatewayHealthToScheme(effective, snapshot)
	result, err := a.syncConfigurationLocked(effective, snapshot, forceFetch, scheme.Mode, forceFlClashReload)
	if fallbackReason != "" {
		result.FallbackReason = formatFallbackNotice(snapshot, effective, settings, scheme.Mode, mode, fallbackReason)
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
	result, err := func() (ConfigurationSyncResult, error) {
		a.startupMu.Lock()
		defer a.startupMu.Unlock()
		return SyncConfigurationWithOptions(a.engine.Store.Root, scheme, snapshot, forceFetch, persistedMode, forceFlClashReload)
	}()
	a.postUI(func() {
		a.refreshIPv6GuardStatus()
		a.syncStartupMenu()
	})
	if err == nil {
		a.runtimeStateMu.Lock()
		a.effectiveMode = scheme.Mode
		a.runtimeStateMu.Unlock()
	}
	if persistedMode != "" && scheme.Mode != persistedMode {
		settings := schemeSettingsOrDefault(a.engine.Store.Root)
		result.FallbackReason = formatFallbackNotice(snapshot, scheme, settings, persistedMode, scheme.Mode, "")
	}
	if result.CompletedAt != "" {
		a.postUI(func() {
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

// ruleDomainDNSStale reports whether the live core answers a rule domain with a
// fake address. The periodic inspector uses it so a core that reverted to its
// own profile is reloaded even while every route still exists.
func (a *App) ruleDomainDNSStale() bool {
	rules, err := (RouteRuleStore{Root: a.engine.Store.Root}).LoadOrRepair()
	if err != nil {
		return false
	}
	return flClashDomainDNSStale(a.engine.Store.Root, flClashRuntimeName(a.currentEffectiveMode()), rules)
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
	if a.proxyCoreDisabled {
		a.status = "未启用代理内核联动，无需生成代理配置"
		return
	}
	scheme, err := a.currentSchemeFromForm()
	if err != nil {
		a.status = err.Error()
		return
	}
	a.operation(operationSubscription, "同步订阅和路由", func() error {
		if err := a.saveSchemeQueued(scheme); err != nil {
			return err
		}
		snapshot, err := a.engine.Net.Snapshot()
		if err != nil {
			return err
		}
		settings, err := a.appSettingsStore.Load()
		if err != nil {
			return err
		}
		preferredMode := scheme.Mode
		scheme.Mode, _ = a.resolveEffectiveMode(scheme, snapshot, settings)
		scheme = a.applyGatewayHealthToScheme(scheme, snapshot)
		result, err := a.runConfigurationSync(scheme, snapshot, true, preferredMode, true)
		if err != nil {
			return err
		}
		if !result.Generated {
			return errors.New("路由已更新，但没有生成代理内核运行配置，请检查订阅")
		}
		if !result.FlClashApplied {
			return errors.New("运行配置已生成，但代理内核未成功加载；请确认代理内核正在运行")
		}
		a.postUI(func() {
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

func modeNameForSettings(mode string, settings AppSettings) string {
	if settings.ProxyCoreDisabled {
		if mode == "wifi" {
			return "备用线路"
		}
		return "通用网络路由"
	}
	return modeName(mode)
}

func formatFallbackNotice(snapshot network.Snapshot, resolved DesktopScheme, settings AppSettings, persistedMode, effectiveMode, fallbackReason string) string {
	switch effectiveMode {
	case "wifi":
		if !settings.ProxyCoreDisabled {
			pAd, pErr := snapshot.Adapter(resolved.WiredID)
			sAd, sErr := snapshot.Adapter(resolved.WifiID)
			classic := (pErr != nil || pAd.Kind == "Ethernet") && (sErr != nil || sAd.Kind == "Wi-Fi")
			if classic {
				return wifiFallbackMessage(persistedMode)
			}
		}
		if strings.TrimSpace(fallbackReason) != "" {
			return fallbackReason
		}
		customResolved := resolved
		customResolved.WiredName = settings.AdapterLabel(resolved.WiredID, resolved.WiredName)
		customResolved.WifiName = settings.AdapterLabel(resolved.WifiID, resolved.WifiName)
		return primaryFailoverReason(snapshot, customResolved, false, false)
	case "wired":
		if settings.ProxyCoreDisabled {
			if strings.TrimSpace(fallbackReason) != "" {
				return fallbackReason
			}
			return "已由主线路承载流量"
		}
		if strings.TrimSpace(fallbackReason) != "" {
			return "智能分流暂时不可用，主线路正在临时承载：" + fallbackReason
		}
		return "智能分流暂时不可用，主线路正在临时承载"
	default:
		if strings.TrimSpace(fallbackReason) != "" {
			return fallbackReason
		}
		if settings.ProxyCoreDisabled {
			return "已恢复到通用网络路由模式"
		}
		return "已恢复到用户配置的智能分流模式"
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

func (a *App) saveSchemeQueued(scheme DesktopScheme) error {
	save := func() error {
		if err := a.saveConfigurationHistoryBeforeApplyLocked("网络方案"); err != nil {
			return err
		}
		return a.schemeStore.Save(scheme)
	}
	var err error
	if a.networkRunner != nil {
		err = a.networkRunner.Do("保存网络方案", save)
	} else {
		err = save()
	}
	if err != nil {
		return err
	}
	saved := scheme
	a.postUI(func() { a.scheme = &saved })
	return nil
}

func (a *App) saveCurrentSchemeSettings() (DesktopScheme, error) {
	scheme, err := a.currentSchemeFromForm()
	if err != nil {
		return DesktopScheme{}, err
	}
	saved := scheme
	a.scheme = &saved
	if a.networkRunner != nil {
		go func(s DesktopScheme) {
			if saveErr := a.saveSchemeQueued(s); saveErr != nil {
				logging.AppendRuntimeLog(a.engine.Store.Root, "后台保存网络方案失败："+saveErr.Error())
			}
		}(scheme)
		return scheme, nil
	}
	if err := a.saveSchemeQueued(scheme); err != nil {
		return DesktopScheme{}, err
	}
	return scheme, nil
}

// currentSchemeFromForm builds the scheme from the form without saving it.
func (a *App) currentSchemeFromForm() (DesktopScheme, error) {
	wired, wiredErr := a.wiredAdapterForApply()
	wifi, wifiErr := a.named(a.wifi)
	if wiredErr != nil {
		if wifiErr == nil {
			wired, wiredErr = wifi, nil
			wifi, wifiErr = network.Adapter{}, errors.New("single nic")
		} else if active, ok := defaultPhysicalEgressAdapter(a.snapshot); ok {
			wired, wiredErr = active, nil
		}
	}
	if wiredErr != nil {
		return DesktopScheme{}, fmt.Errorf("请选择有效的可用网卡：%w", wiredErr)
	}
	if wifiErr != nil || wifi.ID == wired.ID {
		wifi = network.Adapter{}
	}
	// Build from a copy: a preview must not change the active scheme.
	current := a.scheme
	if current == nil {
		schemeName := "智能分流"
		if a.proxyCoreDisabled {
			schemeName = "通用网络路由"
		}
		current = &DesktopScheme{
			ID: "default", Name: schemeName, Mode: "split", Enabled: true,
			WiredID: wired.ID, WiredName: wired.Name, WifiID: wifi.ID, WifiName: wifi.Name,
			CompanyDNS: a.companyDNS, CompanyDNSManual: a.companyDNSManual, ProfileExclusions: a.exclusions, FailoverToWired: true, StartOnLogin: a.autoApply,
			AutoAdaptNICs: !a.manualSingleNIC,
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
	scheme.WifiID, scheme.WifiName = wifi.ID, wifi.Name
	scheme.AutoAdaptNICs = !a.manualSingleNIC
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
	scheme, err := a.currentSchemeFromForm()
	if err != nil {
		a.status = err.Error()
		return
	}
	a.busy = true
	a.status = "正在下载并检查订阅…"
	go func() {
		if saveErr := a.saveSchemeQueued(scheme); saveErr != nil {
			a.postUI(func() {
				a.busy = false
				a.status = "保存网络方案失败：" + saveErr.Error()
			})
			return
		}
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
		a.postUI(func() {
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
	if a.busy {
		return
	}
	scheme, err := a.currentSchemeFromForm()
	if err != nil {
		a.status = err.Error()
		return
	}
	a.busy = true
	go func() {
		if saveErr := a.saveSchemeQueued(scheme); saveErr != nil {
			a.postUI(func() {
				a.busy = false
				a.status = "导出失败：" + saveErr.Error()
			})
			return
		}
		prepared, err := a.prepareSubscriptionsForAction(scheme)
		if err != nil && prepared.Path == "" {
			a.postUI(func() {
				a.busy = false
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
		a.postUI(func() {
			a.busy = false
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
	rules, err := a.ruleStore.LoadOrRepair()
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
		Mode:       mode,
		Wifi:       proxyBindInterfaceName(scheme.WifiID, scheme.WifiName),
		Wired:      proxyBindInterfaceName(scheme.WiredID, scheme.WiredName),
		CompanyDNS: companyDNS,
		Exclusions: mergeTunnelExclusions(scheme.ProfileExclusions, snapshot, func(adapter network.Adapter) bool {
			return IsManagedProxyTunnelAdapter(a.engine.Store.Root, snapshot, settings, adapter)
		}),
		RouteRules:            enabledRouteRules(rules),
		DirectDomains:         policy.DirectDomains,
		Programs:              policy.Programs,
		DomainRules:           policy.DomainRules,
		ProfileOverrides:      overrides,
		HostOverrides:         pinnedHostOverrides(settings),
		ProviderDataDirectory: strings.TrimSpace(settings.ProxyDataDirectory),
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
	if query == "" {
		return a.routeRules
	}
	out := make([]RouteRule, 0, len(a.routeRules))
	for _, rule := range a.routeRules {
		label := strings.ToLower(rule.Match + " " + a.displayAdapterName(rule.TargetName) + " " + rule.DNS)
		if strings.Contains(label, query) {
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
	scheme := schemeOrDefault(a.scheme)
	settings := a.appSettings
	go func() {
		snapshot, err := a.engine.Net.Snapshot()
		if err != nil {
			a.postUI(func() {
				a.busy = false
				a.status = "读取当前网络失败：" + err.Error()
			})
			return
		}
		rules, err := a.ruleStore.LoadOrRepair()
		if err == nil {
			resolvedScheme := resolveSchemeAdapters(scheme, snapshot)
			mode := a.currentModeOrDefault(resolvedScheme)
			rules = bindBuiltInRules(rules, snapshot, resolvedScheme)
			fallbackDNS := effectiveCompanyDNS(resolvedScheme, snapshot, mode)
			rules = applyDefaultRuleDNS(rules, fallbackDNS, snapshot)
			endpoints := []string{}
			if !settings.ProxyCoreDisabled {
				state := peekProxyRouteState(filepath.Join(a.engine.Store.Root, proxyRoutesFileName))
				for _, route := range state.Routes {
					if route.Scope == "proxy" || route.Scope == "" {
						endpoints = append(endpoints, route.Prefix)
					}
				}
			}
			policy, policyErr := a.routingPolicyStore.Load()
			if policyErr != nil {
				err = policyErr
			}
			var decisions []RouteDecision
			if err == nil {
				queryPolicy := RouteQueryPolicy{
					DomainRules: policy.DomainRules,
					DirectDNS:   fallbackDNS,
				}
				if settings.ProxyCoreDisabled {
					queryPolicy.DomainRules = nil
					queryPolicy.ManagedTunnel = func(network.Adapter) bool { return false }
				} else {
					if mode == "split" {
						_, queryPolicy.ProxyUplink, _ = splitProxyAdapter(resolvedScheme, snapshot)
					} else {
						queryPolicy.ProxyUplink = proxyUplinkName(resolvedScheme, mode)
					}
					queryPolicy.ManagedTunnel = func(adapter network.Adapter) bool {
						return IsManagedProxyTunnelAdapter(a.engine.Store.Root, snapshot, settings, adapter)
					}
				}
				decisions, err = DecideRouteWithPolicy(snapshot, target, rules, queryPolicy, endpoints, nil)
			}
			if err == nil {
				a.postUI(func() {
					a.setSnapshot(snapshot)
					a.queryResults = decisions
					a.querySummary = fmt.Sprintf("已解析 %d 个 IPv4 地址", len(decisions))
				})
			}
		}
		a.postUI(func() {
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
