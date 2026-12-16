package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"net-router/internal/logging"
	"net-router/internal/netmon"
	"net-router/internal/storage"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

const appSettingsFileName = "app-settings.json"

const appSettingsVersion = 15

const defaultConfigurationHistoryLimit = 50

const (
	tableDensityCompact     = "compact"
	tableDensityComfortable = "comfortable"
	defaultTableDensity     = tableDensityComfortable
)

type AppSettings struct {
	Version                     int
	WiredDisplayName            string
	WifiDisplayName             string
	// AdapterDisplayNames 为每块网卡保存独立的自定义显示名称（按网卡 ID 索引）。
	// 留空或未设置时默认展示操作系统网卡名称，改名后在拓扑、顶栏、设置和诊断中统一生效。
	AdapterDisplayNames         map[string]string `json:"AdapterDisplayNames,omitempty"`
	ControllerURL               string
	ControllerSecret            string
	DefaultProxyGroup           string
	AutoFallback                bool
	AutoUpdateSubscription      bool
	ForceReloadUnchanged        bool
	ProtectProxyEgress          bool
	BlockIPv6Egress             bool
	AutoStartFlClash            bool
	// ProxyCoreDisabled 为 true 时关闭本地代理内核（Mihomo/Clash API）联动，
	// Net Router 以纯系统路由/网卡/DNS/保护模式独立运行，不依赖 FlClash。
	ProxyCoreDisabled           bool
	// GatewayEnabled 为 true 时启用 Net Router 高优先级透明网关（独立 WinTUN /1 路由 +
	// 内置规则分流真实 IP DNS + Windows NRPT），不修改外部代理客户端配置，允许代理保持 TUN 开启。
	GatewayEnabled              bool
	// GatewayUpstreamProxy 可选指定透明网关上游代理监听地址（如 127.0.0.1:7890）；
	// 留空时自动从本机代理客户端只读识别 mixed-port / socks-port。
	GatewayUpstreamProxy        string
	FlClashExePath              string
	AutoConnectWifi             bool
	WifiAutoConnectSSID         string
	SubscriptionIntervalMinutes int
	ConfigurationHistoryLimit   int
	ProfileOverrides            string
	AdditionalDirectExclusions  string
	// ProxyTunnelInterface 固定受管代理隧道使用的网卡（GUID、十进制 LUID 或连接名）。
	// 留空时按网卡类型与 fake-IP 网段自动识别，识别不到时保持当前模式而不切默认出口。
	ProxyTunnelInterface string
	// ProxyExecutablePath 是代理程序可执行文件的绝对路径；留空时按运行进程与
	// 系统应用路径发现，找不到时给出提示。
	ProxyExecutablePath string
	// ProxyExecutableName 是发现代理程序时使用的可执行文件名（只写文件名），
	// 留空时按开源代理目录自动发现本机已安装或运行中的兼容代理程序。
	ProxyExecutableName string
	// ProxyClientID 是用户在「开源代理管理」中选定的兼容代理客户端 ID（如 flclash、clash-verge），
	// 留空表示自动发现。
	ProxyClientID string
	// GitHubMirrorPrefix 是可选的自定义 GitHub 下载加速前缀（留空直连 GitHub 官方，不内置第三方镜像）。
	GitHubMirrorPrefix string
	// ProxyDataDirectory 是代理程序自身的数据目录；订阅里的 proxy-providers
	// 写相对路径时先在这里查文件。留空时只查本程序数据目录与内置兼容目录。
	ProxyDataDirectory string
	// DiagnosticsDNSHost 是网络诊断里解析测试使用的域名，留空用内置默认。
	DiagnosticsDNSHost string
	// DiagnosticsDelayURL 是代理延迟测试的目标地址，留空用内置默认。
	DiagnosticsDelayURL string
	// DiagnosticsMTUHost 是路径 MTU 诊断的默认目标主机，留空用内置默认。
	DiagnosticsMTUHost string
	// DiagnosticsSpeedURL 是下载测速地址，留空用内置默认。
	DiagnosticsSpeedURL string
	// LineProbeTargets 是物理线路外网连通性探测的 IPv4 host:port 列表；
	// 留空使用内置可覆盖默认值，用于识别“网关通但外网不通”的假在线状态。
	LineProbeTargets []string
	// LineProbeDisabled 为 true 时关闭线路外网探测，仅依赖局域网网关 ARP 探测。
	LineProbeDisabled bool
	DNS               *DNSSettings
	ManagedDNS          ManagedDNSSettings
	// FakeIPRanges 是额外需要拒绝的 fake-IP 网段；内置 198.18.0.0/15 始终生效。
	// 留空只使用内置范围，避免把特殊环境配置固化进代码。
	FakeIPRanges []string
	TunMTU       int
	TunStack     string
	// UIOverlayOpacity 是内容区覆盖层的不透明度，1 为完全不透明；
	// 越低，窗口的毛玻璃材质透出越多。
	UIOverlayOpacity float64
	// UITheme 是皮肤标识（见 skins），未知值回退默认皮肤。
	UITheme string
	// UIFont 是界面字体预设标识（见 uiFonts），未知值回退系统默认。
	UIFont string
	// HighContrastBackground 提高卡片、输入框和状态条背景的不透明度，
	// 便于在亮色桌面或低毛玻璃透明度下阅读；不影响透明度滑块范围。
	HighContrastBackground bool
	// TableDensity controls data-table row spacing: compact or comfortable.
	TableDensity string
	// TargetGuardEnabled 决定是否为访问规则安装持久 WFP 断线保护过滤器。
	// 该过滤器会跨进程存活，网卡重建后可能切断仍可用的隧道，因此默认关闭。
	TargetGuardEnabled bool
	// AutoApplyOnStart 为 true 时启动程序后自动应用已保存的网络方案；
	// 与 Windows「开机自启」计划任务相互独立，可分别开关。
	AutoApplyOnStart bool
	// SilentStart 为 true 时启动程序后直接隐藏主窗口到系统托盘，不自动弹出窗口。
	SilentStart bool
	// SetupCompleted 标记用户已完成（或跳过）首次安装引导向导。
	SetupCompleted bool
	// NetMonitorAutoStart 为 true 时启动程序后自动开启本地程序网络请求监控。
	NetMonitorAutoStart bool
	// NetMonitorSNIEnabled 为 true 时启用 Windows 内置旁路 SNI/HTTP 深度域名识别。
	NetMonitorSNIEnabled bool
	// NetMonitorRetentionDays 控制本地网络请求监控历史记录的保留天数（1–90）。
	NetMonitorRetentionDays int
	// 窗口最后的位置和大小（DIP）；全部为零表示首次启动，由显示器工作区决定。
	WindowX      int
	WindowY      int
	WindowWidth  int
	WindowHeight int
}

type AppSettingsStore struct {
	Root string
}

func (s AppSettingsStore) Path() string {
	return filepath.Join(s.Root, appSettingsFileName)
}

type cachedAppSettingsEntry struct {
	size     int64
	modTime  int64
	settings AppSettings
}

const maxCachedAppSettingsEntries = 64

var (
	appSettingsCacheMu  sync.RWMutex
	appSettingsCache    = make(map[string]cachedAppSettingsEntry)
	appSettingsCacheGen = make(map[string]uint64)
)

func cloneAppSettings(s AppSettings) AppSettings {
	s.AdapterDisplayNames = cloneStringMap(s.AdapterDisplayNames)
	if len(s.LineProbeTargets) > 0 {
		s.LineProbeTargets = append([]string(nil), s.LineProbeTargets...)
	}
	if len(s.FakeIPRanges) > 0 {
		s.FakeIPRanges = append([]string(nil), s.FakeIPRanges...)
	}
	if s.DNS != nil {
		dnsCopy := *s.DNS
		s.DNS = &dnsCopy
	}
	return s
}

func invalidateAppSettingsCache(path string) {
	cleanPath := filepath.Clean(path)
	appSettingsCacheMu.Lock()
	delete(appSettingsCache, cleanPath)
	appSettingsCacheGen[cleanPath]++
	appSettingsCacheMu.Unlock()
}

func putAppSettingsCache(cleanPath string, expectedGen uint64, entry cachedAppSettingsEntry) {
	appSettingsCacheMu.Lock()
	if appSettingsCacheGen[cleanPath] != expectedGen {
		appSettingsCacheMu.Unlock()
		return
	}
	if len(appSettingsCache) >= maxCachedAppSettingsEntries {
		if _, exists := appSettingsCache[cleanPath]; !exists {
			for k := range appSettingsCache {
				delete(appSettingsCache, k)
				break
			}
		}
	}
	appSettingsCache[cleanPath] = entry
	appSettingsCacheMu.Unlock()
}

func defaultAppSettings() AppSettings {
	return AppSettings{
		Version: appSettingsVersion, WiredDisplayName: "主线路", WifiDisplayName: "备用线路",
		SubscriptionIntervalMinutes: 30,
		ConfigurationHistoryLimit:   defaultConfigurationHistoryLimit,
		AutoFallback:                true,
		ProxyCoreDisabled:           true,
		AutoStartFlClash:            false,
		BlockIPv6Egress:             true,
		UIOverlayOpacity:            defaultOverlayOpacity,
		UITheme:                     defaultSkinID,
		UIFont:                      defaultFontID,
		TableDensity:                defaultTableDensity,
		AutoApplyOnStart:            true,
		SetupCompleted:              false,
		NetMonitorAutoStart:         true,
		NetMonitorSNIEnabled:        true,
		NetMonitorRetentionDays:     netmon.DefaultRetentionDays,
	}
}

func parseAppSettingsBytes(raw []byte) (AppSettings, error) {
	var settings AppSettings
	if err := json.Unmarshal(raw, &settings); err != nil {
		return AppSettings{}, errAppSettingsCorrupt
	}
	if settings.Version < 1 || settings.Version > appSettingsVersion {
		return AppSettings{}, errors.New("应用设置版本不受支持")
	}
	if settings.Version < 2 {
		settings.AutoStartFlClash = true
	}
	if settings.Version < 3 {
		settings.AutoConnectWifi = true
	}
	if settings.Version < 4 {
		settings.BlockIPv6Egress = true
	}
	if settings.Version < 5 {
		settings.UIOverlayOpacity = defaultOverlayOpacity
	}
	if settings.Version < 6 {
		settings.UITheme = defaultSkinID
	}
	if settings.Version < 7 {
		settings.HighContrastBackground = false
	}
	if settings.Version < 8 {
		if settings.ConfigurationHistoryLimit < 1 {
			settings.ConfigurationHistoryLimit = defaultConfigurationHistoryLimit
		}
	}
	if settings.Version < 9 {
		settings.TableDensity = defaultTableDensity
	}
	if settings.Version < 10 {
		settings.AutoApplyOnStart = true
	}
	if settings.Version < 11 {
		// Existing installations upgrading from v1–v10 already configured the
		// app and preserve their prior proxy linkage setting without forcing
		// the fresh-install onboarding wizard.
		settings.SetupCompleted = true
	}
	if settings.Version < 12 {
		settings.NetMonitorAutoStart = true
		settings.NetMonitorSNIEnabled = true
		settings.NetMonitorRetentionDays = netmon.DefaultRetentionDays
	}
	if settings.Version < 13 {
		// ProxyClientID and GitHubMirrorPrefix default to empty (auto-detect & direct GitHub).
	}
	if settings.Version < 14 {
		// GatewayEnabled defaults to false; GatewayUpstreamProxy defaults to empty (auto-detect).
	}
	if settings.Version < 15 {
		// Subscriptions, FlClash YAML pushing, and legacy ManagedDNS are retired;
		// transparent gateway is now the unified proxy-routing mode.
		settings.AutoUpdateSubscription = false
		settings.ManagedDNS.Enabled = false
		settings.GatewayEnabled = !settings.ProxyCoreDisabled
	}
	settings.Version = appSettingsVersion
	settings, err := normalizeAppSettings(settings)
	if err != nil {
		return AppSettings{}, err
	}
	return settings, nil
}

func (s AppSettingsStore) Load() (AppSettings, error) {
	cleanPath := filepath.Clean(s.Path())
	appSettingsCacheMu.RLock()
	genBefore := appSettingsCacheGen[cleanPath]
	appSettingsCacheMu.RUnlock()

	info, statErr := os.Stat(cleanPath)
	if errors.Is(statErr, os.ErrNotExist) {
		invalidateAppSettingsCache(cleanPath)
		return defaultAppSettings(), nil
	}
	if statErr != nil {
		return AppSettings{}, statErr
	}
	size := info.Size()
	modTime := info.ModTime().UnixNano()

	appSettingsCacheMu.RLock()
	if cached, ok := appSettingsCache[cleanPath]; ok && cached.size == size && cached.modTime == modTime {
		out := cloneAppSettings(cached.settings)
		appSettingsCacheMu.RUnlock()
		return out, nil
	}
	appSettingsCacheMu.RUnlock()

	raw, err := os.ReadFile(cleanPath)
	if errors.Is(err, os.ErrNotExist) {
		invalidateAppSettingsCache(cleanPath)
		return defaultAppSettings(), nil
	}
	if err != nil {
		return AppSettings{}, err
	}
	settings, err := parseAppSettingsBytes(raw)
	if err != nil {
		return AppSettings{}, err
	}
	if int64(len(raw)) == size {
		putAppSettingsCache(cleanPath, genBefore, cachedAppSettingsEntry{
			size:     size,
			modTime:  modTime,
			settings: cloneAppSettings(settings),
		})
	}
	return settings, nil
}

func (s AppSettingsStore) saveAndNormalize(settings AppSettings) (AppSettings, error) {
	settings.Version = appSettingsVersion
	settings, err := normalizeAppSettings(settings)
	if err != nil {
		return AppSettings{}, err
	}
	raw, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return AppSettings{}, err
	}
	cleanPath := filepath.Clean(s.Path())
	appSettingsCacheMu.Lock()
	delete(appSettingsCache, cleanPath)
	appSettingsCacheGen[cleanPath]++
	genBeforeWrite := appSettingsCacheGen[cleanPath]
	appSettingsCacheMu.Unlock()
	if err := storage.WritePrivateFileAtomic(cleanPath, raw); err != nil {
		return AppSettings{}, err
	}
	appSettingsCacheMu.Lock()
	intervening := appSettingsCacheGen[cleanPath] != genBeforeWrite
	appSettingsCacheGen[cleanPath]++
	genAfterWrite := appSettingsCacheGen[cleanPath]
	appSettingsCacheMu.Unlock()
	if !intervening {
		if info, statErr := os.Stat(cleanPath); statErr == nil && info.Size() == int64(len(raw)) {
			putAppSettingsCache(cleanPath, genAfterWrite, cachedAppSettingsEntry{
				size:     info.Size(),
				modTime:  info.ModTime().UnixNano(),
				settings: cloneAppSettings(settings),
			})
		}
	}
	return settings, nil
}

func (s AppSettingsStore) Save(settings AppSettings) error {
	appSettingsWriteMu.Lock()
	defer appSettingsWriteMu.Unlock()
	_, err := s.saveAndNormalize(settings)
	return err
}

// appSettingsWriteMu serializes whole read-modify-write cycles on the settings
// file. The window tracker saves on the UI thread while DNS, history and form
// saves run on the network runner; without one lock, a save built from a stale
// snapshot could silently revert a concurrent change.
var appSettingsWriteMu sync.Mutex

// errAppSettingsCorrupt marks a settings file that cannot be decoded. Update
// quarantines it so one damaged file cannot block every later save.
var errAppSettingsCorrupt = errors.New("应用设置文件损坏")

// Update reads the settings from disk, applies mutate to that fresh copy and
// writes the result. Partial updates (window bounds, appearance, DNS) must use
// it instead of Save so they never overwrite unrelated fields.
func (s AppSettingsStore) Update(mutate func(*AppSettings) error) (AppSettings, error) {
	appSettingsWriteMu.Lock()
	defer appSettingsWriteMu.Unlock()
	settings, err := s.Load()
	repaired := false
	if errors.Is(err, errAppSettingsCorrupt) {
		// Keep the damaged copy for manual recovery and rebuild from defaults.
		// Reads never rename state, so this repair only happens on a save. A file
		// no save can replace would leave the program unconfigurable, and the
		// values it held are unrecoverable once decoding failed.
		if _, quarantineErr := quarantineStateFile(s.Path()); quarantineErr == nil || errors.Is(quarantineErr, os.ErrNotExist) {
			invalidateAppSettingsCache(s.Path())
			repaired = true
			logging.AppendRuntimeLog(s.Root, "应用设置文件损坏，已隔离并将按默认值重建")
			settings, err = s.Load()
		} else {
			err = fmt.Errorf("%w（无法隔离损坏文件：%v）", errAppSettingsCorrupt, quarantineErr)
		}
	}
	if err != nil {
		return AppSettings{}, err
	}
	if err := mutate(&settings); err != nil {
		return AppSettings{}, err
	}
	saved, err := s.saveAndNormalize(settings)
	if err != nil {
		if repaired {
			return AppSettings{}, fmt.Errorf("应用设置已隔离，但重建失败：%w", err)
		}
		return AppSettings{}, err
	}
	return cloneAppSettings(saved), nil
}

func normalizeAppSettings(settings AppSettings) (AppSettings, error) {
	managedDNS, err := normalizeManagedDNSSettings(settings.ManagedDNS)
	if err != nil {
		return AppSettings{}, err
	}
	settings.ManagedDNS = managedDNS
	settings.AdditionalDirectExclusions, err = normalizeAdditionalDirectExclusions(settings.AdditionalDirectExclusions)
	if err != nil {
		return AppSettings{}, err
	}
	settings, err = normalizeProxyTunnelSettings(settings)
	if err != nil {
		return AppSettings{}, err
	}
	settings, err = normalizeDiagnosticsSettings(settings)
	if err != nil {
		return AppSettings{}, err
	}
	settings, err = normalizeLineProbeSettings(settings)
	if err != nil {
		return AppSettings{}, err
	}
	if err := migrateDNSSettings(&settings); err != nil {
		return AppSettings{}, err
	}
	settings.WiredDisplayName = strings.TrimSpace(settings.WiredDisplayName)
	settings.WifiDisplayName = strings.TrimSpace(settings.WifiDisplayName)
	if len(settings.AdapterDisplayNames) > 0 {
		cleaned := make(map[string]string, len(settings.AdapterDisplayNames))
		for rawID, rawName := range settings.AdapterDisplayNames {
			id := strings.TrimSpace(rawID)
			name := strings.TrimSpace(rawName)
			if id == "" || name == "" {
				continue
			}
			if utf8.RuneCountInString(name) > 80 {
				return AppSettings{}, errors.New("网卡显示名称不能超过 80 个字符")
			}
			if strings.ContainsAny(name, "\r\n") {
				return AppSettings{}, errors.New("网卡显示名称不能包含换行")
			}
			cleaned[id] = name
		}
		if len(cleaned) > 0 {
			settings.AdapterDisplayNames = cleaned
		} else {
			settings.AdapterDisplayNames = nil
		}
	} else {
		settings.AdapterDisplayNames = nil
	}
	settings.ControllerURL = strings.TrimSpace(settings.ControllerURL)
	settings.ControllerSecret = strings.TrimSpace(settings.ControllerSecret)
	if normalizedUpstream, _, err := normalizeGatewayUpstreamProxy(settings.GatewayUpstreamProxy); err != nil {
		return AppSettings{}, err
	} else {
		settings.GatewayUpstreamProxy = normalizedUpstream
	}
	// Retired features: never auto-fetch subscriptions or run legacy ManagedDNS alongside Gateway.
	settings.AutoUpdateSubscription = false
	if settings.ProxyCoreDisabled {
		settings.GatewayEnabled = false
	} else if settings.GatewayEnabled {
		settings.ManagedDNS.Enabled = false
	}
	// Register the value before anything can log it: error strings and journal
	// details are redacted by value, not only by Authorization/URL shape.
	logging.RememberSecret(settings.ControllerSecret)
	settings.DefaultProxyGroup = strings.TrimSpace(settings.DefaultProxyGroup)
	settings.ProfileOverrides = strings.TrimSpace(settings.ProfileOverrides)
	settings.FlClashExePath = strings.TrimSpace(settings.FlClashExePath)
	settings.ProxyClientID = strings.ToLower(strings.TrimSpace(settings.ProxyClientID))
	if settings.ProxyClientID != "" {
		if _, ok := proxyClientByID(settings.ProxyClientID); !ok {
			settings.ProxyClientID = ""
		}
	}
	mirrorPrefix, err := normalizeGitHubMirrorPrefix(settings.GitHubMirrorPrefix)
	if err != nil {
		return AppSettings{}, err
	}
	settings.GitHubMirrorPrefix = mirrorPrefix
	settings.WifiAutoConnectSSID = strings.TrimSpace(settings.WifiAutoConnectSSID)
	if skinByID(settings.UITheme).ID != settings.UITheme {
		settings.UITheme = defaultSkinID
	}
	settings.UIFont = fontPresetByID(settings.UIFont).ID
	switch settings.TableDensity {
	case tableDensityCompact, tableDensityComfortable:
	default:
		settings.TableDensity = defaultTableDensity
	}
	if settings.NetMonitorRetentionDays < netmon.MinRetentionDays {
		settings.NetMonitorRetentionDays = netmon.DefaultRetentionDays
	} else if settings.NetMonitorRetentionDays > netmon.MaxRetentionDays {
		settings.NetMonitorRetentionDays = netmon.MaxRetentionDays
	}
	// Count characters, not UTF-8 bytes: the settings form validates user-facing
	// names by rune count, so a Chinese label that fits on screen must not make
	// Save fail after validation already accepted it.
	if utf8.RuneCountInString(settings.WiredDisplayName) > 80 || utf8.RuneCountInString(settings.WifiDisplayName) > 80 {
		return AppSettings{}, errors.New("网卡显示名称不能超过 80 个字符")
	}
	if strings.ContainsAny(settings.WiredDisplayName+settings.WifiDisplayName, "\r\n") {
		return AppSettings{}, errors.New("网卡显示名称不能包含换行")
	}
	if utf8.RuneCountInString(settings.DefaultProxyGroup) > 200 {
		return AppSettings{}, errors.New("代理组名称不能超过 200 个字符")
	}
	if len(settings.ProfileOverrides) > 1024*1024 {
		return AppSettings{}, errors.New("配置覆盖内容超过 1 MB")
	}
	if err := validateProfileOverridesYAML(settings.ProfileOverrides); err != nil {
		return AppSettings{}, err
	}
	if utf8.RuneCountInString(settings.FlClashExePath) > 1024 {
		return AppSettings{}, errors.New("代理程序路径过长")
	}
	if utf8.RuneCountInString(settings.WifiAutoConnectSSID) > 80 {
		return AppSettings{}, errors.New("无线网络名称过长")
	}
	if strings.ContainsAny(settings.WifiAutoConnectSSID, "\r\n") {
		return AppSettings{}, errors.New("无线网络名称不能包含换行")
	}
	if settings.WifiAutoConnectSSID == "" {
		settings.AutoConnectWifi = false
	}
	if settings.ControllerURL != "" {
		normalized, err := validateControllerURL(settings.ControllerURL)
		if err != nil {
			return AppSettings{}, err
		}
		settings.ControllerURL = normalized
	}
	if configured, err := normalizeFakeIPRanges(settings.FakeIPRanges); err != nil {
		return AppSettings{}, errors.New("fake-IP 地址范围无效：" + err.Error())
	} else if len(configured) > 0 {
		settings.FakeIPRanges = fakeIPRangeStrings(configured)
	} else {
		settings.FakeIPRanges = nil
	}
	if settings.SubscriptionIntervalMinutes < 5 {
		settings.SubscriptionIntervalMinutes = 30
	}
	if settings.SubscriptionIntervalMinutes > 1440 {
		return AppSettings{}, errors.New("订阅更新间隔不能超过 1440 分钟")
	}
	if settings.ConfigurationHistoryLimit < 1 {
		settings.ConfigurationHistoryLimit = defaultConfigurationHistoryLimit
	}
	if settings.ConfigurationHistoryLimit > 1000 {
		settings.ConfigurationHistoryLimit = 1000
	}
	if settings.WindowWidth <= 0 || settings.WindowHeight <= 0 {
		settings.WindowX, settings.WindowY = 0, 0
		settings.WindowWidth, settings.WindowHeight = 0, 0
	}
	settings.TunStack = strings.ToLower(strings.TrimSpace(settings.TunStack))
	switch settings.TunStack {
	case "", "system", "gvisor", "mixed":
	default:
		return AppSettings{}, errors.New("TUN 栈只能是 system、gvisor 或 mixed")
	}
	if settings.TunMTU != 0 && (settings.TunMTU < 576 || settings.TunMTU > 9000) {
		return AppSettings{}, errors.New("TUN MTU 须在 576–9000 之间，或留空使用配置原值")
	}
	return settings, nil
}

func (s AppSettings) WiredLabel(actual string) string {
	if name := strings.TrimSpace(s.WiredDisplayName); name != "" {
		return name
	}
	return actual
}

func (s AppSettings) WifiLabel(actual string) string {
	if name := strings.TrimSpace(s.WifiDisplayName); name != "" {
		return name
	}
	return actual
}

func (s AppSettings) AdapterLabel(id, actual string) string {
	if name := strings.TrimSpace(s.AdapterDisplayNames[strings.TrimSpace(id)]); name != "" {
		return name
	}
	return actual
}

func cloneStringMap(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

var errYAMLOverrideNeedsFullDecode = errors.New("yaml override requires full decode")

func validateYAMLOverrideTree(node *yaml.Node, depth int) error {
	if node == nil {
		return errors.New("配置覆盖包含重复键或无效结构")
	}
	if depth > 64 || node.Kind == yaml.AliasNode || node.Style&yaml.TaggedStyle != 0 {
		return errYAMLOverrideNeedsFullDecode
	}
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, child := range node.Content {
			if err := validateYAMLOverrideTree(child, depth+1); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		switch node.ShortTag() {
		case "!!str", "!!bool", "!!int", "!!float", "!!null":
			return nil
		default:
			return errYAMLOverrideNeedsFullDecode
		}
	case yaml.MappingNode:
		n := len(node.Content)
		if n%2 != 0 {
			return errors.New("配置覆盖包含重复键或无效结构")
		}
		for i := 0; i < n; i += 2 {
			ki := node.Content[i]
			if ki == nil || ki.Kind != yaml.ScalarNode || ki.Style&yaml.TaggedStyle != 0 || ki.ShortTag() != "!!str" {
				return errYAMLOverrideNeedsFullDecode
			}
		}
		if n > 2 {
			if n <= 16 {
				for i := 0; i < n; i += 2 {
					vi := node.Content[i].Value
					for j := i + 2; j < n; j += 2 {
						if vi == node.Content[j].Value {
							return errors.New("配置覆盖包含重复键或无效结构")
						}
					}
				}
			} else {
				seen := make(map[string]struct{}, n/2)
				for i := 0; i < n; i += 2 {
					v := node.Content[i].Value
					if _, dup := seen[v]; dup {
						return errors.New("配置覆盖包含重复键或无效结构")
					}
					seen[v] = struct{}{}
				}
			}
		}
		for i := 1; i < n; i += 2 {
			if err := validateYAMLOverrideTree(node.Content[i], depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateProfileOverridesYAML(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(trimmed), &document); err != nil {
		return fmt.Errorf("配置覆盖 YAML 语法无效：%v", err)
	}
	if len(document.Content) == 0 {
		return nil
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return errors.New("配置覆盖根节点必须为映射结构（key: value）")
	}
	err := validateYAMLOverrideTree(document.Content[0], 0)
	if errors.Is(err, errYAMLOverrideNeedsFullDecode) {
		var check map[string]any
		if decodeErr := document.Content[0].Decode(&check); decodeErr != nil {
			return fmt.Errorf("配置覆盖包含重复键或无效结构：%v", decodeErr)
		}
		return nil
	}
	return err
}

func validateControllerURL(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", fmt.Errorf("控制地址格式无效")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("控制地址不能包含账号、查询参数或片段")
	}
	return strings.TrimRight(parsed.String(), "/"), nil
}
