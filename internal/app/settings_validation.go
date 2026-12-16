package app

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/egoist/mygo/ui"
)

// normalizeAdditionalDirectExclusions validates before saving, preserving the
// original line numbers in errors. Blank lines are allowed; wildcards/URLs are not.
func normalizeAdditionalDirectExclusions(value string) (string, error) {
	entries := []string{}
	for index, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		invalid := func() (string, error) {
			return "", fmt.Errorf("第 %d 行：请填写有效 IP、CIDR 或域名；不支持默认路由及 /1 超宽网段", index+1)
		}
		if addr, err := netip.ParseAddr(line); err == nil {
			if !usableDirectAddress(addr) || addr.Zone() != "" {
				return invalid()
			}
			addr = addr.Unmap()
			line = netip.PrefixFrom(addr, addr.BitLen()).String()
		} else if prefix, err := netip.ParsePrefix(line); err == nil {
			if prefix.Bits() <= 1 || !usableDirectAddress(prefix.Addr()) || prefix.Addr().Is4In6() {
				return invalid()
			}
			line = prefix.Masked().String()
		} else {
			domain, err := normalizeDomainMatch(line)
			if err != nil || len(domain) > 253 || strings.Contains(line, "*") || strings.ContainsAny(line, ":/\\\t") {
				return invalid()
			}
			// An invalid dotted IP must not silently become a DNS query.
			if strings.Trim(domain, "0123456789.") == "" {
				return invalid()
			}
			line = domain
		}
		entries = append(entries, line)
	}
	return strings.Join(uniqueStrings(entries), "\n"), nil
}

// normalizeProxyTunnelSettings validates the operator-facing proxy discovery
// fields. Shape checks only: whether the file exists is a runtime condition, so
// a moved or not yet installed program must not make saved settings unloadable.
func normalizeProxyTunnelSettings(settings AppSettings) (AppSettings, error) {
	settings.ProxyTunnelInterface = strings.TrimSpace(settings.ProxyTunnelInterface)
	if len([]rune(settings.ProxyTunnelInterface)) > 128 {
		return AppSettings{}, errors.New("代理隧道接口不能超过 128 个字符")
	}
	if strings.ContainsAny(settings.ProxyTunnelInterface, "\r\n\t") {
		return AppSettings{}, errors.New("代理隧道接口不能包含换行或制表符")
	}
	settings.ProxyExecutableName = strings.TrimSpace(settings.ProxyExecutableName)
	if name := settings.ProxyExecutableName; name != "" {
		if strings.ContainsAny(name, `\/:*?"<>|`) || strings.HasSuffix(name, ".") {
			return AppSettings{}, errors.New("代理程序文件名只能写文件名，不能包含路径")
		}
		if runtime.GOOS == "windows" && !strings.EqualFold(filepath.Ext(name), ".exe") {
			return AppSettings{}, errors.New("代理程序文件名必须以 .exe 结尾")
		}
	}
	settings.ProxyExecutablePath = strings.TrimSpace(settings.ProxyExecutablePath)
	if path := settings.ProxyExecutablePath; path != "" {
		if !filepath.IsAbs(path) {
			return AppSettings{}, errors.New("代理程序路径必须是绝对路径")
		}
		if runtime.GOOS == "windows" && !strings.EqualFold(filepath.Ext(path), ".exe") {
			return AppSettings{}, errors.New("代理程序路径必须以 .exe 结尾")
		}
		if len([]rune(path)) > 260 {
			return AppSettings{}, errors.New("代理程序路径过长")
		}
	}
	settings.ProxyDataDirectory = strings.TrimSpace(settings.ProxyDataDirectory)
	if dir := settings.ProxyDataDirectory; dir != "" {
		if strings.ContainsAny(dir, "\r\n\t") {
			return AppSettings{}, errors.New("代理程序数据目录不能包含换行或制表符")
		}
		if !filepath.IsAbs(dir) {
			return AppSettings{}, errors.New("代理程序数据目录必须是绝对路径")
		}
		if len([]rune(dir)) > 260 {
			return AppSettings{}, errors.New("代理程序数据目录过长")
		}
	}
	return settings, nil
}

// normalizeDiagnosticsSettings validates the diagnostic targets. They are
// operator-configurable because the built-in hosts are only convenient
// defaults and may be blocked in some networks.
func normalizeDiagnosticsSettings(settings AppSettings) (AppSettings, error) {
	settings.DiagnosticsDNSHost = strings.TrimSpace(settings.DiagnosticsDNSHost)
	settings.DiagnosticsMTUHost = strings.TrimSpace(settings.DiagnosticsMTUHost)
	for _, host := range []string{settings.DiagnosticsDNSHost, settings.DiagnosticsMTUHost} {
		if host == "" {
			continue
		}
		if strings.ContainsAny(host, "/\\ \t\r\n") || strings.Contains(host, "://") {
			return AppSettings{}, errors.New("诊断目标主机只填写域名或 IP，不要包含协议、路径或空格")
		}
		if len([]rune(host)) > 253 {
			return AppSettings{}, errors.New("诊断目标主机过长")
		}
	}
	for key, value := range map[string]*string{
		"代理延迟测试地址": &settings.DiagnosticsDelayURL,
		"测速地址":     &settings.DiagnosticsSpeedURL,
	} {
		*value = strings.TrimSpace(*value)
		if *value == "" {
			continue
		}
		parsed, err := url.Parse(*value)
		if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			return AppSettings{}, errors.New(key + "必须是 http 或 https 地址")
		}
	}
	return settings, nil
}

// normalizeLineProbeSettings validates optional IPv4 host:port endpoints used
// to verify that a physical line can actually reach upstream beyond its gateway.
func normalizeLineProbeSettings(settings AppSettings) (AppSettings, error) {
	if len(settings.LineProbeTargets) == 0 {
		settings.LineProbeTargets = nil
		return settings, nil
	}
	out := make([]string, 0, len(settings.LineProbeTargets))
	seen := make(map[string]bool, len(settings.LineProbeTargets))
	for _, raw := range settings.LineProbeTargets {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		addrPort, err := netip.ParseAddrPort(entry)
		if err != nil || !addrPort.Addr().Is4() || addrPort.Addr().IsLoopback() ||
			addrPort.Addr().IsUnspecified() || addrPort.Addr().IsMulticast() || addrPort.Port() == 0 {
			return AppSettings{}, fmt.Errorf("线路外网探测目标无效：%s（请填写 IPv4:端口）", entry)
		}
		canonical := addrPort.String()
		if !seen[canonical] {
			seen[canonical] = true
			out = append(out, canonical)
		}
	}
	if len(out) == 0 {
		settings.LineProbeTargets = nil
	} else {
		settings.LineProbeTargets = out
	}
	return settings, nil
}

// settingsIssue is one inline validation problem on the settings page.
type settingsIssue struct {
	Key     string
	Label   string
	Message string
}

func (a *App) effectiveTableDensity() string {
	if a.tableDensity == tableDensityCompact {
		return tableDensityCompact
	}
	return tableDensityComfortable
}

func (a *App) setTableDensity(density string) {
	if density != tableDensityCompact && density != tableDensityComfortable {
		density = tableDensityComfortable
	}
	if a.tableDensity == density {
		return
	}
	a.tableDensity = density
	a.scheduleAppearanceSave()
}

// settingsDraft collects the editable fields without side effects. It is
// used both for the dirty comparison and for saving.
func (a *App) settingsDraft() AppSettings {
	draft := a.appSettings
	draft.Version = appSettingsVersion
	draft.WiredDisplayName = strings.TrimSpace(a.wiredDisplayName)
	draft.WifiDisplayName = strings.TrimSpace(a.wifiDisplayName)
	draft.AdapterDisplayNames = cloneStringMap(a.customAdapterNames)
	draft.ControllerURL = strings.TrimSpace(a.controllerURL)
	if normalized, err := validateControllerURL(draft.ControllerURL); err == nil {
		draft.ControllerURL = normalized
	}
	draft.ControllerSecret = strings.TrimSpace(a.controllerSecret)
	draft.DefaultProxyGroup = strings.TrimSpace(a.defaultProxyGroup)
	draft.AutoFallback = a.autoFallback
	draft.AutoUpdateSubscription = a.autoUpdateSubscription
	draft.ForceReloadUnchanged = a.forceReloadUnchanged
	draft.ProtectProxyEgress = a.protectProxyEgress
	draft.BlockIPv6Egress = a.blockIPv6Egress
	draft.TargetGuardEnabled = a.targetGuard
	managedDNS := draft.ManagedDNS
	managedDNS.Enabled = a.managedDNS
	managedDNS.ListenAddress = strings.TrimSpace(a.managedDNSListen)
	if managedDNS.Enabled {
		if managedDNS.QueryTimeoutMilliseconds <= 0 {
			managedDNS.QueryTimeoutMilliseconds = 3000
		}
		if managedDNS.MaxConcurrent <= 0 {
			managedDNS.MaxConcurrent = 64
		}
		if managedDNS.MaxPublishedAddresses <= 0 {
			managedDNS.MaxPublishedAddresses = 1024
		}
	}
	draft.ManagedDNS = managedDNS
	draft.ProxyCoreDisabled = a.proxyCoreDisabled
	draft.AutoStartFlClash = a.autoStartFlClash
	draft.FlClashExePath = strings.TrimSpace(a.flClashExePath)
	draft.AutoConnectWifi = a.autoConnectWifi
	draft.WifiAutoConnectSSID = strings.TrimSpace(a.wifiAutoConnectSSID)
	if minutes, err := strconv.Atoi(strings.TrimSpace(a.subscriptionInterval)); err == nil {
		draft.SubscriptionIntervalMinutes = minutes
	}
	if limit, err := strconv.Atoi(strings.TrimSpace(a.configurationHistoryLimit)); err == nil {
		draft.ConfigurationHistoryLimit = limit
	} else if strings.TrimSpace(a.configurationHistoryLimit) != "" {
		draft.ConfigurationHistoryLimit = -1
	}
	draft.ProfileOverrides = strings.TrimSpace(a.profileOverrides)
	draft.AdditionalDirectExclusions = a.additionalDirectExclusions
	if normalized, err := normalizeAdditionalDirectExclusions(draft.AdditionalDirectExclusions); err == nil {
		draft.AdditionalDirectExclusions = normalized
	}
	draft.ProxyTunnelInterface = strings.TrimSpace(a.proxyTunnelInterface)
	draft.ProxyExecutablePath = strings.TrimSpace(a.proxyExecutablePath)
	draft.ProxyExecutableName = strings.TrimSpace(a.proxyExecutableName)
	draft.ProxyDataDirectory = strings.TrimSpace(a.proxyDataDirectory)
	draft.DiagnosticsDNSHost = strings.TrimSpace(a.diagnosticsDNSHost)
	draft.DiagnosticsDelayURL = strings.TrimSpace(a.diagnosticsDelayURL)
	if _, err := normalizeDiagnosticsSettings(AppSettings{DiagnosticsMTUHost: a.mtuHost}); err == nil {
		draft.DiagnosticsMTUHost = strings.TrimSpace(a.mtuHost)
	}
	if _, err := normalizeDiagnosticsSettings(AppSettings{DiagnosticsSpeedURL: a.speedURL}); err == nil {
		draft.DiagnosticsSpeedURL = strings.TrimSpace(a.speedURL)
	}
	draft.TunMTU = 0
	if raw := strings.TrimSpace(a.tunMTU); raw != "" {
		if mtu, err := strconv.Atoi(raw); err == nil {
			draft.TunMTU = mtu
		} else {
			draft.TunMTU = -1
		}
	}
	draft.TunStack = strings.ToLower(strings.TrimSpace(a.tunStack))
	draft.UIOverlayOpacity = a.uiOpacity
	draft.UITheme = a.uiTheme
	draft.UIFont = fontPresetByID(a.uiFont).ID
	draft.HighContrastBackground = a.highContrastBackground()
	draft.TableDensity = a.effectiveTableDensity()
	draft.AutoApplyOnStart = a.autoApplyOnStart
	draft.SilentStart = a.silentStart
	// When proxy core linkage is disabled, proxy-only inputs are hidden and
	// excluded from validation; preserve saved baseline values so hidden
	// unvalidated edits never make normalizeAppSettings reject the save.
	if a.proxyCoreDisabled && a.settingsBaselineSet {
		base := a.settingsBaseline
		draft.ControllerURL = base.ControllerURL
		draft.ControllerSecret = base.ControllerSecret
		draft.DefaultProxyGroup = base.DefaultProxyGroup
		draft.AutoUpdateSubscription = base.AutoUpdateSubscription
		draft.ForceReloadUnchanged = base.ForceReloadUnchanged
		draft.AutoStartFlClash = base.AutoStartFlClash
		draft.FlClashExePath = base.FlClashExePath
		draft.SubscriptionIntervalMinutes = base.SubscriptionIntervalMinutes
		draft.ProfileOverrides = base.ProfileOverrides
		draft.AdditionalDirectExclusions = base.AdditionalDirectExclusions
		draft.ProxyTunnelInterface = base.ProxyTunnelInterface
		draft.ProxyExecutablePath = base.ProxyExecutablePath
		draft.ProxyExecutableName = base.ProxyExecutableName
		draft.ProxyDataDirectory = base.ProxyDataDirectory
		draft.TunMTU = base.TunMTU
		draft.TunStack = base.TunStack
		draft.ManagedDNS = base.ManagedDNS
	}
	return draft
}

// settingsValidationCacheKey captures every input read by settingsValidation
// so steady-state 60fps Settings frames return cached issues with 0 allocs
// while direct field mutations in tests or UI inputs invalidate immediately.
type settingsValidationCacheKey struct {
	proxyCoreDisabled          bool
	additionalDirectExclusions string
	proxyTunnelInterface       string
	proxyExecutablePath        string
	proxyExecutableName        string
	proxyDataDirectory         string
	wiredDisplayName           string
	wifiDisplayName            string
	wifiAutoConnectSSID        string
	controllerURL              string
	defaultProxyGroup          string
	flClashExePath             string
	subscriptionInterval       string
	configurationHistoryLimit  string
	profileOverrides           string
	diagnosticsDNSHost         string
	diagnosticsDelayURL        string
	managedDNS                 bool
	managedDNSListen           string
	appManagedDNS              ManagedDNSSettings
	managedDNSActiveAddr       string
	managedDNSPortProbeEpoch   uint64
	companyDNSManual           bool
	companyDNS                 string
	tunMTU                     string
	tunStack                   string
}

type settingsComparableSnapshot struct {
	Version                     int
	WiredDisplayName            string
	WifiDisplayName             string
	ControllerURL               string
	ControllerSecret            string
	DefaultProxyGroup           string
	AutoFallback                bool
	AutoUpdateSubscription      bool
	ForceReloadUnchanged        bool
	ProtectProxyEgress          bool
	BlockIPv6Egress             bool
	AutoStartFlClash            bool
	ProxyCoreDisabled           bool
	FlClashExePath              string
	AutoConnectWifi             bool
	WifiAutoConnectSSID         string
	SubscriptionIntervalMinutes int
	ConfigurationHistoryLimit   int
	ProfileOverrides            string
	AdditionalDirectExclusions  string
	ProxyTunnelInterface        string
	ProxyExecutablePath         string
	ProxyExecutableName         string
	ProxyDataDirectory          string
	ProxyClientID               string
	GitHubMirrorPrefix          string
	DiagnosticsDNSHost          string
	DiagnosticsDelayURL         string
	LineProbeDisabled           bool
	HasDNS                      bool
	DNS                         DNSSettings
	ManagedDNS                  ManagedDNSSettings
	TunMTU                      int
	TunStack                    string
	TableDensity                string
	TargetGuardEnabled          bool
	NetMonitorAutoStart         bool
	NetMonitorSNIEnabled        bool
	NetMonitorRetentionDays     int
}

func comparableSettingsSnapshot(s AppSettings) settingsComparableSnapshot {
	snap := settingsComparableSnapshot{
		Version:                     s.Version,
		WiredDisplayName:            s.WiredDisplayName,
		WifiDisplayName:             s.WifiDisplayName,
		ControllerURL:               s.ControllerURL,
		ControllerSecret:            s.ControllerSecret,
		DefaultProxyGroup:           s.DefaultProxyGroup,
		AutoFallback:                s.AutoFallback,
		AutoUpdateSubscription:      s.AutoUpdateSubscription,
		ForceReloadUnchanged:        s.ForceReloadUnchanged,
		ProtectProxyEgress:          s.ProtectProxyEgress,
		BlockIPv6Egress:             s.BlockIPv6Egress,
		AutoStartFlClash:            s.AutoStartFlClash,
		ProxyCoreDisabled:           s.ProxyCoreDisabled,
		FlClashExePath:              s.FlClashExePath,
		AutoConnectWifi:             s.AutoConnectWifi,
		WifiAutoConnectSSID:         s.WifiAutoConnectSSID,
		SubscriptionIntervalMinutes: s.SubscriptionIntervalMinutes,
		ConfigurationHistoryLimit:   s.ConfigurationHistoryLimit,
		ProfileOverrides:            s.ProfileOverrides,
		AdditionalDirectExclusions:  s.AdditionalDirectExclusions,
		ProxyTunnelInterface:        s.ProxyTunnelInterface,
		ProxyExecutablePath:         s.ProxyExecutablePath,
		ProxyExecutableName:         s.ProxyExecutableName,
		ProxyDataDirectory:          s.ProxyDataDirectory,
		ProxyClientID:               s.ProxyClientID,
		GitHubMirrorPrefix:          s.GitHubMirrorPrefix,
		DiagnosticsDNSHost:          s.DiagnosticsDNSHost,
		DiagnosticsDelayURL:         s.DiagnosticsDelayURL,
		LineProbeDisabled:           s.LineProbeDisabled,
		ManagedDNS:                  s.ManagedDNS,
		TunMTU:                      s.TunMTU,
		TunStack:                    s.TunStack,
		TableDensity:                s.TableDensity,
		TargetGuardEnabled:          s.TargetGuardEnabled,
		NetMonitorAutoStart:         s.NetMonitorAutoStart,
		NetMonitorSNIEnabled:        s.NetMonitorSNIEnabled,
		NetMonitorRetentionDays:     s.NetMonitorRetentionDays,
	}
	if s.DNS != nil {
		snap.HasDNS = true
		snap.DNS = *s.DNS
	}
	return snap
}

type settingsDirtyCacheKey struct {
	wiredDisplayName           string
	wifiDisplayName            string
	controllerURL              string
	controllerSecret           string
	defaultProxyGroup          string
	autoFallback               bool
	autoUpdateSubscription     bool
	forceReloadUnchanged       bool
	protectProxyEgress         bool
	blockIPv6Egress            bool
	targetGuard                bool
	managedDNS                 bool
	managedDNSListen           string
	proxyCoreDisabled          bool
	autoStartFlClash           bool
	flClashExePath             string
	autoConnectWifi            bool
	wifiAutoConnectSSID        string
	subscriptionInterval       string
	configurationHistoryLimit  string
	profileOverrides           string
	additionalDirectExclusions string
	proxyTunnelInterface       string
	proxyExecutablePath        string
	proxyExecutableName        string
	proxyDataDirectory         string
	diagnosticsDNSHost         string
	diagnosticsDelayURL        string
	tunMTU                     string
	tunStack                   string
	tableDensity               string
	appSnap                    settingsComparableSnapshot
	baseSnap                   settingsComparableSnapshot
	hasScheme                  bool
	exclusions                 string
	schemeExclusions           string
	companyDNSManual           bool
	schemeCompanyDNSManual     bool
	companyDNS                 string
	schemeCompanyDNS           string
}

// settingsValidation returns field-level problems in display order. A nil
// result means the settings have not been loaded yet or are valid.
func (a *App) settingsValidation() []settingsIssue {
	if !a.settingsBaselineSet {
		return nil
	}
	needTimedTTL := false
	ttlWindow := proxyExeStatTTL
	activeManagedDNSAddr := ""
	var probeEpoch uint64
	if !a.proxyCoreDisabled && a.managedDNS {
		needTimedTTL = true
		ttlWindow = managedDNSPortProbeTTL
		probeEpoch = managedDNSPortProbeEpoch.Load()
		if active, _, _, ok := activeManagedDNSPolicy(a.engine.Store.Root); ok {
			activeManagedDNSAddr = active.ManagedDNS.ListenAddress
		}
	}
	if !a.proxyCoreDisabled && strings.TrimSpace(a.proxyExecutablePath) != "" {
		needTimedTTL = true
	}
	key := settingsValidationCacheKey{
		proxyCoreDisabled:          a.proxyCoreDisabled,
		additionalDirectExclusions: a.additionalDirectExclusions,
		proxyTunnelInterface:       a.proxyTunnelInterface,
		proxyExecutablePath:        a.proxyExecutablePath,
		proxyExecutableName:        a.proxyExecutableName,
		proxyDataDirectory:         a.proxyDataDirectory,
		wiredDisplayName:           a.wiredDisplayName,
		wifiDisplayName:            a.wifiDisplayName,
		wifiAutoConnectSSID:        a.wifiAutoConnectSSID,
		controllerURL:              a.controllerURL,
		defaultProxyGroup:          a.defaultProxyGroup,
		flClashExePath:             a.flClashExePath,
		subscriptionInterval:       a.subscriptionInterval,
		configurationHistoryLimit:  a.configurationHistoryLimit,
		profileOverrides:           a.profileOverrides,
		diagnosticsDNSHost:         a.diagnosticsDNSHost,
		diagnosticsDelayURL:        a.diagnosticsDelayURL,
		managedDNS:                 a.managedDNS,
		managedDNSListen:           a.managedDNSListen,
		appManagedDNS:              a.appSettings.ManagedDNS,
		managedDNSActiveAddr:       activeManagedDNSAddr,
		managedDNSPortProbeEpoch:   probeEpoch,
		companyDNSManual:           a.companyDNSManual,
		companyDNS:                 a.companyDNS,
		tunMTU:                     a.tunMTU,
		tunStack:                   a.tunStack,
	}
	if a.settingsValCacheValid && a.settingsValCacheKey == key && (!needTimedTTL || time.Since(a.settingsValCacheAt) < ttlWindow) {
		return a.settingsValCache
	}

	issues := []settingsIssue{}
	add := func(key, label, message string) {
		issues = append(issues, settingsIssue{Key: key, Label: label, Message: message})
	}
	checkName := func(key, label, value string) {
		value = strings.TrimSpace(value)
		if strings.ContainsAny(value, "\r\n") {
			add(key, label, "不能包含换行")
		} else if utf8.RuneCountInString(value) > 80 {
			add(key, label, "不能超过 80 个字符")
		}
	}
	if !a.proxyCoreDisabled {
		if _, err := normalizeAdditionalDirectExclusions(a.additionalDirectExclusions); err != nil {
			add("additionalDirectExclusions", "额外直连排除", err.Error())
		}
	}
	if !a.proxyCoreDisabled {
		if _, err := normalizeProxyTunnelSettings(AppSettings{
			ProxyTunnelInterface: a.proxyTunnelInterface,
			ProxyExecutablePath:  a.proxyExecutablePath,
			ProxyExecutableName:  a.proxyExecutableName,
			ProxyDataDirectory:   a.proxyDataDirectory,
		}); err != nil {
			add("proxyDiscovery", "代理隧道与程序", err.Error())
		} else if path := strings.TrimSpace(a.proxyExecutablePath); path != "" {
			if !proxyExecutableExists(path) {
				add("proxyDiscovery", "代理隧道与程序", "指定的代理程序不存在："+filepath.Base(path))
			}
		}
	}
	checkName("wiredName", "主线路显示名称", a.wiredDisplayName)
	checkName("wifiName", "备用线路显示名称", a.wifiDisplayName)
	checkName("wifiSSID", "自动连接 SSID", a.wifiAutoConnectSSID)
	if !a.proxyCoreDisabled {
		if _, err := validateControllerURL(a.controllerURL); err != nil {
			add("controllerURL", "代理内核控制地址", err.Error())
		}
		if utf8.RuneCountInString(strings.TrimSpace(a.defaultProxyGroup)) > 200 {
			add("proxyGroup", "默认代理组", "不能超过 200 个字符")
		}
		if utf8.RuneCountInString(a.flClashExePath) > 1024 {
			add("flclashPath", "代理程序路径", "不能超过 1024 个字符")
		}
		interval, err := strconv.Atoi(strings.TrimSpace(a.subscriptionInterval))
		if err != nil {
			add("subscriptionInterval", "订阅更新间隔", "请填写整数分钟")
		} else if interval < 5 || interval > 1440 {
			add("subscriptionInterval", "订阅更新间隔", "需在 5 到 1440 分钟之间")
		}
	}
	if limitRaw := strings.TrimSpace(a.configurationHistoryLimit); limitRaw != "" {
		limit, err := strconv.Atoi(limitRaw)
		if err != nil || limit < 1 || limit > 1000 {
			add("historyLimit", "配置历史保留数量", "需为 1 到 1000 的整数")
		}
	}
	if !a.proxyCoreDisabled {
		if len(a.profileOverrides) > 1<<20 {
			add("profileOverrides", "配置覆盖 YAML", "不能超过 1 MiB")
		} else {
			if !a.profileOverridesCacheValid || a.profileOverridesCacheInput != a.profileOverrides {
				a.profileOverridesCacheInput = a.profileOverrides
				a.profileOverridesCacheErr = validateProfileOverridesYAML(a.profileOverrides)
				a.profileOverridesCacheValid = true
			}
			if a.profileOverridesCacheErr != nil {
				add("profileOverrides", "配置覆盖 YAML", a.profileOverridesCacheErr.Error())
			}
		}
	}
	if _, err := normalizeDiagnosticsSettings(AppSettings{
		DiagnosticsDNSHost:  a.diagnosticsDNSHost,
		DiagnosticsDelayURL: a.diagnosticsDelayURL,
	}); err != nil {
		add("diagnosticsTargets", "诊断目标", err.Error())
	}
	if !a.proxyCoreDisabled && a.managedDNS {
		draft := a.appSettings.ManagedDNS
		draft.Enabled = true
		draft.ListenAddress = strings.TrimSpace(a.managedDNSListen)
		if draft.QueryTimeoutMilliseconds <= 0 {
			draft.QueryTimeoutMilliseconds = 3000
		}
		if draft.MaxConcurrent <= 0 {
			draft.MaxConcurrent = 64
		}
		if draft.MaxPublishedAddresses <= 0 {
			draft.MaxPublishedAddresses = 1024
		}
		if _, err := normalizeManagedDNSSettings(draft); err != nil {
			add("managedDNSListen", "监听地址", managedDNSListenMessage(draft.ListenAddress))
		} else if a.managedDNSListenConflicts(draft.ListenAddress) {
			_, port, _ := net.SplitHostPort(draft.ListenAddress)
			add("managedDNSListen", "监听地址", "端口 "+port+" 已被占用")
		}
	}
	if a.companyDNSManual {
		if value := strings.TrimSpace(a.companyDNS); value != "" {
			addr, err := netip.ParseAddr(value)
			if err != nil || !addr.Is4() {
				add("companyDNS", "回退 DNS", "无效的 IPv4 地址")
			}
		}
	}
	if !a.proxyCoreDisabled {
		if raw := strings.TrimSpace(a.tunMTU); raw != "" {
			mtu, err := strconv.Atoi(raw)
			if err != nil {
				add("tunMTU", "TUN MTU", "请填写整数")
			} else if mtu < 576 || mtu > 9000 {
				add("tunMTU", "TUN MTU", "需在 576 到 9000 之间")
			}
		}
		switch strings.ToLower(strings.TrimSpace(a.tunStack)) {
		case "", "system", "gvisor", "mixed":
		default:
			add("tunStack", "TUN 协议栈", "可选 system、gvisor、mixed 或留空")
		}
	}
	a.settingsValCacheKey = key
	a.settingsValCache = issues
	a.settingsValCacheValid = true
	if needTimedTTL {
		a.settingsValCacheAt = time.Now()
	}
	return issues
}

func (a *App) settingsDirtyGiven(issues []settingsIssue) bool {
	if !a.settingsBaselineSet {
		return false
	}
	if len(issues) > 0 {
		return true
	}
	key := settingsDirtyCacheKey{
		wiredDisplayName:           a.wiredDisplayName,
		wifiDisplayName:            a.wifiDisplayName,
		controllerURL:              a.controllerURL,
		controllerSecret:           a.controllerSecret,
		defaultProxyGroup:          a.defaultProxyGroup,
		autoFallback:               a.autoFallback,
		autoUpdateSubscription:     a.autoUpdateSubscription,
		forceReloadUnchanged:       a.forceReloadUnchanged,
		protectProxyEgress:         a.protectProxyEgress,
		blockIPv6Egress:            a.blockIPv6Egress,
		targetGuard:                a.targetGuard,
		managedDNS:                 a.managedDNS,
		managedDNSListen:           a.managedDNSListen,
		proxyCoreDisabled:          a.proxyCoreDisabled,
		autoStartFlClash:           a.autoStartFlClash,
		flClashExePath:             a.flClashExePath,
		autoConnectWifi:            a.autoConnectWifi,
		wifiAutoConnectSSID:        a.wifiAutoConnectSSID,
		subscriptionInterval:       a.subscriptionInterval,
		configurationHistoryLimit:  a.configurationHistoryLimit,
		profileOverrides:           a.profileOverrides,
		additionalDirectExclusions: a.additionalDirectExclusions,
		proxyTunnelInterface:       a.proxyTunnelInterface,
		proxyExecutablePath:        a.proxyExecutablePath,
		proxyExecutableName:        a.proxyExecutableName,
		proxyDataDirectory:         a.proxyDataDirectory,
		diagnosticsDNSHost:         a.diagnosticsDNSHost,
		diagnosticsDelayURL:        a.diagnosticsDelayURL,
		tunMTU:                     a.tunMTU,
		tunStack:                   a.tunStack,
		tableDensity:               a.tableDensity,
		appSnap:                    comparableSettingsSnapshot(a.appSettings),
		baseSnap:                   comparableSettingsSnapshot(a.settingsBaseline),
	}
	if a.scheme != nil {
		key.hasScheme = true
		key.exclusions = a.exclusions
		key.schemeExclusions = a.scheme.ProfileExclusions
		key.companyDNSManual = a.companyDNSManual
		key.schemeCompanyDNSManual = a.scheme.CompanyDNSManual
		key.companyDNS = a.companyDNS
		key.schemeCompanyDNS = a.scheme.CompanyDNS
	}
	if a.settingsDirtyCacheValid &&
		a.settingsDirtyCacheKey == key &&
		stringSlicesEqual(a.settingsDirtyCacheAppLineProbe, a.appSettings.LineProbeTargets) &&
		stringSlicesEqual(a.settingsDirtyCacheAppFakeIPs, a.appSettings.FakeIPRanges) &&
		stringSlicesEqual(a.settingsDirtyCacheBaseLineProbe, a.settingsBaseline.LineProbeTargets) &&
		stringSlicesEqual(a.settingsDirtyCacheBaseFakeIPs, a.settingsBaseline.FakeIPRanges) {
		return a.settingsDirtyCacheVal
	}

	dirty := false
	draft, baseline := a.settingsDraft(), a.settingsBaseline
	draft.WindowX, draft.WindowY, draft.WindowWidth, draft.WindowHeight = 0, 0, 0, 0
	baseline.WindowX, baseline.WindowY, baseline.WindowWidth, baseline.WindowHeight = 0, 0, 0, 0
	// Instant-apply visual skin/opacity/contrast changes persist immediately
	// without requiring the manual "保存设置" button, and diagnostics-only
	// fields (speed URL, MTU host) are edited on the Diagnostics page rather
	// than on Settings.
	draft.UITheme, baseline.UITheme = "", ""
	draft.UIFont, baseline.UIFont = "", ""
	draft.UIOverlayOpacity, baseline.UIOverlayOpacity = 0, 0
	draft.HighContrastBackground, baseline.HighContrastBackground = false, false
	draft.AutoApplyOnStart, baseline.AutoApplyOnStart = false, false
	draft.SilentStart, baseline.SilentStart = false, false
	draft.SetupCompleted, baseline.SetupCompleted = false, false
	draft.AdapterDisplayNames, baseline.AdapterDisplayNames = nil, nil
	draft.DiagnosticsSpeedURL, baseline.DiagnosticsSpeedURL = "", ""
	draft.DiagnosticsMTUHost, baseline.DiagnosticsMTUHost = "", ""
	if len(draft.LineProbeTargets) == 0 {
		draft.LineProbeTargets = nil
	}
	if len(baseline.LineProbeTargets) == 0 {
		baseline.LineProbeTargets = nil
	}
	if len(draft.FakeIPRanges) == 0 {
		draft.FakeIPRanges = nil
	}
	if len(baseline.FakeIPRanges) == 0 {
		baseline.FakeIPRanges = nil
	}
	if !reflect.DeepEqual(draft, baseline) {
		dirty = true
	} else if a.scheme != nil {
		if strings.TrimSpace(a.exclusions) != strings.TrimSpace(a.scheme.ProfileExclusions) ||
			a.companyDNSManual != a.scheme.CompanyDNSManual ||
			(a.companyDNSManual && strings.TrimSpace(a.companyDNS) != strings.TrimSpace(a.scheme.CompanyDNS)) {
			dirty = true
		}
	}
	a.settingsDirtyCacheKey = key
	a.settingsDirtyCacheVal = dirty
	a.settingsDirtyCacheValid = true
	a.settingsDirtyCacheAppLineProbe = append(a.settingsDirtyCacheAppLineProbe[:0], a.appSettings.LineProbeTargets...)
	a.settingsDirtyCacheAppFakeIPs = append(a.settingsDirtyCacheAppFakeIPs[:0], a.appSettings.FakeIPRanges...)
	a.settingsDirtyCacheBaseLineProbe = append(a.settingsDirtyCacheBaseLineProbe[:0], a.settingsBaseline.LineProbeTargets...)
	a.settingsDirtyCacheBaseFakeIPs = append(a.settingsDirtyCacheBaseFakeIPs[:0], a.settingsBaseline.FakeIPRanges...)
	return dirty
}

func (a *App) settingsDirty() bool {
	return a.settingsDirtyGiven(a.settingsValidation())
}

// settingsFieldHint returns the inline message for a field key.
func settingsIssueFor(issues []settingsIssue, key string) string {
	for _, issue := range issues {
		if issue.Key == key {
			return issue.Message
		}
	}
	return ""
}

// settingsInput keeps the existing compact label style while adding an
// inline validation message below the control.
func settingsInput(c *ui.Context, value *string, label, example string, width float32, message string) ui.Element {
	column := ui.Column(c).Gap(4)
	if width > 0 {
		column.Width(width)
	} else {
		column.Grow(1).MinWidth(100)
	}
	var input ui.Element
	column.Children(func() {
		ui.Text(c, label).FontSize(fontCaption).TextColor(muted)
		input = ui.TextInput(c, value).Label(label).Placeholder(example)
		if width > 0 {
			input.Width(width)
		} else {
			input.FillWidth()
		}
		if message != "" {
			ui.Text(c, message).FontSize(fontCaption).TextColor(danger).Tooltip(label + "：" + message)
		}
	})
	if message != "" {
		input.Tooltip(label + "：" + message)
	}
	return input
}

func settingsSelect(c *ui.Context, value *string, label string, options []string, width float32, message string) ui.Element {
	column := ui.Column(c).Gap(4)
	if width > 0 {
		column.Width(width)
	} else {
		column.Grow(1).MinWidth(100)
	}
	var selectElement ui.Element
	column.Children(func() {
		ui.Text(c, label).FontSize(fontCaption).TextColor(muted)
		selectElement = ui.Select(c, value, options).Label(label)
		if width > 0 {
			selectElement.Width(width)
		} else {
			selectElement.FillWidth()
		}
		if message != "" {
			ui.Text(c, message).FontSize(fontCaption).TextColor(danger).Tooltip(label + "：" + message)
		}
	})
	return selectElement
}

// settingsSummary renders a single compact clickable jump bar only when an
// issue belongs to another tab, avoiding redundant banner noise when the user
// is already looking directly at the offending field.
func (a *App) settingsSummary(c *ui.Context, issues []settingsIssue) {
	if len(issues) == 0 {
		return
	}
	var offTab *settingsIssue
	for i := range issues {
		if settingsIssueTab(issues[i].Key) != a.settingsTab {
			offTab = &issues[i]
			break
		}
	}
	if offTab == nil {
		return
	}
	targetTab := settingsIssueTab(offTab.Key)
	summary := fmt.Sprintf("%d 项设置需要修正：%s（%s）", len(issues), offTab.Label, offTab.Message)
	if len(issues) > 1 {
		summary += fmt.Sprintf(" 等 %d 项", len(issues))
	}
	ui.Row(c).FillWidth().Shrink(0).Padding(6, 10).Gap(7).Radius(8).
		Background(danger.Alpha(0.08)).Border(1, danger.Alpha(0.30)).
		AlignItems(ui.Center).Cursor(ui.CursorPointer).
		OnClick(func() {
			a.settingsTab = targetTab
			a.pageScroll.Y = 0
		}).Children(func() {
		ui.Icon(c, iconWarning).Size(14, 14).TextColor(danger).Shrink(0)
		ui.Text(c, summary).FontSize(fontCaption).TextColor(danger).Grow(1).MinWidth(0).SingleLine().Tooltip(summary)
		ui.Text(c, "前往 →").FontSize(fontCaption).TextColor(danger).Shrink(0)
	})
}

// tableCell renders one consistent data-table cell. Compact mode keeps the
// framework's minimum row height; comfortable mode adds vertical breathing
// room so both densities are visibly distinct.
func (a *App) tableCell(c *ui.Context, text string) {
	size, padding := fontBody, float32(9)
	if a.effectiveTableDensity() == tableDensityCompact {
		size, padding = fontSmall, 0
	}
	ui.Text(c, text).FontSize(size).Padding(padding, 0).SingleLine().Tooltip(text).Selectable()
}

func (a *App) tableCellColored(c *ui.Context, text string, color ui.Color) {
	size, padding := fontBody, float32(9)
	if a.effectiveTableDensity() == tableDensityCompact {
		size, padding = fontSmall, 0
	}
	ui.Text(c, text).FontSize(size).Padding(padding, 0).TextColor(color).SingleLine().Tooltip(text).Selectable()
}

// managedDNSListenMessage turns a normalizeManagedDNSSettings failure into
// actionable Chinese copy. The validator itself stays English for logs; the
// settings page only ever shows this message.
func managedDNSListenMessage(address string) string {
	address = strings.TrimSpace(address)
	if address == "" {
		return "请填写监听地址，例如 127.0.0.1:5359"
	}
	parsed, err := netip.ParseAddrPort(address)
	if err != nil {
		return "请填写 IPv4 回环地址和固定端口，例如 127.0.0.1:5359"
	}
	if !parsed.Addr().Is4() || !parsed.Addr().IsLoopback() {
		return "监听地址必须是本机 IPv4 回环地址（如 127.0.0.1）"
	}
	if parsed.Port() == 0 {
		return "端口不能为 0，请填写 1-65535 的固定端口"
	}
	return "监听地址无效，请填写 IPv4 回环地址和固定端口"
}

// managedDNSListenConflicts reports whether the requested listen address is
// already held by someone else on this machine. Our own managed DNS runtime is
// not a conflict, so a saved address is skipped while it is listening.
func (a *App) managedDNSListenConflicts(address string) bool {
	address = strings.TrimSpace(address)
	if address == "" {
		return false
	}
	if active, _, _, ok := activeManagedDNSPolicy(a.engine.Store.Root); ok {
		if strings.EqualFold(active.ManagedDNS.ListenAddress, address) {
			return false
		}
	}
	return managedDNSPortBusy(address)
}

const managedDNSPortProbeTTL = 5 * time.Second

var managedDNSPortProbes = struct {
	sync.Mutex
	at      time.Time
	address string
	busy    bool
}{}

func managedDNSPortBusy(address string) bool {
	managedDNSPortProbes.Lock()
	if managedDNSPortProbes.address == address && time.Since(managedDNSPortProbes.at) < managedDNSPortProbeTTL {
		busy := managedDNSPortProbes.busy
		managedDNSPortProbes.Unlock()
		return busy
	}
	managedDNSPortProbes.Unlock()
	busy := probeManagedDNSPort(address)
	managedDNSPortProbes.Lock()
	managedDNSPortProbes.at = time.Now()
	managedDNSPortProbes.address = address
	managedDNSPortProbes.busy = busy
	managedDNSPortProbes.Unlock()
	return busy
}

// probeManagedDNSPort binds TCP and UDP like the managed DNS server does, so a
// half-occupied port is reported too.
func probeManagedDNSPort(address string) bool {
	addr, err := netip.ParseAddrPort(address)
	if err != nil {
		return false
	}
	tcp, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
	if err != nil {
		return true
	}
	defer tcp.Close()
	udp, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return true
	}
	udp.Close()
	return false
}

const proxyExeStatTTL = 5 * time.Second

var proxyExeStatCache = struct {
	sync.Mutex
	at     time.Time
	path   string
	exists bool
}{}

func proxyExecutableExists(path string) bool {
	proxyExeStatCache.Lock()
	if proxyExeStatCache.path == path && time.Since(proxyExeStatCache.at) < proxyExeStatTTL {
		exists := proxyExeStatCache.exists
		proxyExeStatCache.Unlock()
		return exists
	}
	proxyExeStatCache.Unlock()
	info, err := os.Stat(path)
	exists := err == nil && !info.IsDir()
	proxyExeStatCache.Lock()
	proxyExeStatCache.at = time.Now()
	proxyExeStatCache.path = path
	proxyExeStatCache.exists = exists
	proxyExeStatCache.Unlock()
	return exists
}

var managedDNSPortProbeEpoch atomic.Uint64

func resetManagedDNSPortProbeCache() {
	managedDNSPortProbes.Lock()
	managedDNSPortProbes.at = time.Time{}
	managedDNSPortProbes.address = ""
	managedDNSPortProbes.busy = false
	managedDNSPortProbes.Unlock()
	managedDNSPortProbeEpoch.Add(1)
}
