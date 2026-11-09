package app

import (
	"fmt"
	"net-router/internal/network"
	"net/netip"
	"path/filepath"
	"strings"
	"time"
)

type ConfigurationSyncResult struct {
	Summary         ProfileSummary
	ProxyEndpoints  []string
	Warnings        []string
	Subscription    SubscriptionResult
	Generated       bool
	ManagedRoutes   int
	CompletedAt     string
	ResolvedRules   []ResolvedRouteRule
	EffectiveMode   string
	DidFetchProfile bool
	FlClashApplied  bool
	FallbackReason  string
}

func SyncConfiguration(dataRoot string, scheme DesktopScheme, snapshot network.Snapshot, forceSubscription bool, persistedMode string) (ConfigurationSyncResult, error) {
	return SyncConfigurationWithOptions(dataRoot, scheme, snapshot, forceSubscription, persistedMode, false)
}

func SyncConfigurationWithOptions(dataRoot string, scheme DesktopScheme, snapshot network.Snapshot, forceSubscription bool, persistedMode string, forceFlClashReload bool) (ConfigurationSyncResult, error) {
	result := ConfigurationSyncResult{EffectiveMode: scheme.Mode, CompletedAt: time.Now().Format(time.RFC3339)}
	if result.EffectiveMode == "" {
		result.EffectiveMode = "split"
	}
	rules, err := (RouteRuleStore{Root: dataRoot}).Load()
	if err != nil {
		return result, err
	}
	rules = bindBuiltInRules(rules, snapshot, scheme)
	rules = applyDefaultRuleDNS(rules, scheme.CompanyDNS, snapshot)
	result.ResolvedRules, result.Warnings = ResolveRouteRules(snapshot, rules, nil)
	networkPolicy, policyErr := (RoutingPolicyStore{Root: dataRoot}).Load()
	if policyErr != nil {
		return result, fmt.Errorf("网络直连策略读取失败：%w", policyErr)
	}
	settings, settingsErr := (AppSettingsStore{Root: dataRoot}).Load()
	if settingsErr != nil {
		return result, fmt.Errorf("应用设置读取失败：%w", settingsErr)
	}
	if err := protectConfiguredEgress(dataRoot, settings, scheme, snapshot); err != nil {
		return result, err
	}
	if err := protectIPv6Egress(dataRoot, settings, result.EffectiveMode, scheme, snapshot); err != nil {
		return result, err
	}
	options := ProfileOptions{
		Mode:             result.EffectiveMode,
		Wifi:             scheme.WifiName,
		Wired:            scheme.WiredName,
		CompanyDNS:       scheme.CompanyDNS,
		Exclusions:       mergeTunnelExclusions(scheme.ProfileExclusions, snapshot),
		RouteRules:       enabledRouteRules(rules),
		DirectDomains:    networkPolicy.DirectDomains,
		Programs:         networkPolicy.Programs,
		DomainRules:      networkPolicy.DomainRules,
		ProfileOverrides: settings.ProfileOverrides,
	}
	for _, resolved := range result.ResolvedRules {
		options.RulePrefixes = append(options.RulePrefixes, resolved.Prefixes...)
	}
	options.RulePrefixes = uniqueSortedPrefixes(options.RulePrefixes)
	if profileConfigured(scheme) {
		subscription, prepErr := prepareSubscription(dataRoot, scheme.SubscriptionURL, scheme.ProfileSource, forceSubscription)
		result.Subscription, result.DidFetchProfile = subscription, !subscription.FromCache && subscription.Path != ""
		if prepErr != nil {
			result.Warnings = append(result.Warnings, prepErr.Error())
		}
		if subscription.Path != "" {
			var splitOptions ProfileOptions
			splitErr := fmt.Errorf("未配置备用无线网卡，已跳过智能分流配置")
			if scheme.WifiID != "" && scheme.WifiName != "" {
				splitOptions, splitErr = profileOptionsForMode(settings, scheme, snapshot, options, "split")
			}
			wiredOptions, wiredErr := profileOptionsForMode(settings, scheme, snapshot, options, "wired")
			var splitSummary, wiredSummary ProfileSummary
			var endpoints []string
			if splitErr == nil {
				splitSummary, endpoints, splitErr = generateFlClashProfile(dataRoot, subscription.Path, splitOptions)
			}
			if wiredErr == nil {
				wiredSummary, _, wiredErr = generateFlClashProfile(dataRoot, subscription.Path, wiredOptions)
			}
			if result.EffectiveMode == "split" {
				result.Summary, result.ProxyEndpoints = splitSummary, endpoints
				result.Generated = splitErr == nil
			} else {
				result.Summary = wiredSummary
				result.Generated = wiredErr == nil
			}
			if splitErr != nil {
				result.Warnings = append(result.Warnings, "智能分流配置生成失败："+splitErr.Error())
			}
			if wiredErr != nil {
				result.Warnings = append(result.Warnings, "有线应急配置生成失败："+wiredErr.Error())
			}
			if result.Generated {
				runtimeName := "flclash-split-runtime.yaml"
				if result.EffectiveMode == "wired" {
					runtimeName = "flclash-wired-runtime.yaml"
				}
				if applyErr := applyFlClashRuntimeWithForce(filepath.Join(dataRoot, runtimeName), forceFlClashReload); applyErr != nil {
					result.Warnings = append(result.Warnings, "FlClash 自动加载失败："+applyErr.Error()+"；请确认 FlClash 已启动")
				} else {
					result.FlClashApplied = true
				}
			}
		}
	}
	if result.EffectiveMode == "wired" {
		result.ProxyEndpoints = nil
	}
	preserveProxyRoutes := result.EffectiveMode == "split"
	routeWarnings, routeErr := ReconcileManagedRoutes(dataRoot, snapshot, scheme.WifiName, scheme.WiredName, result.ProxyEndpoints, result.ResolvedRules, preserveProxyRoutes)
	result.Warnings = uniqueStrings(append(result.Warnings, routeWarnings...))
	result.ManagedRoutes = countManagedRoutes(dataRoot)
	if routeErr != nil {
		return result, fmt.Errorf("应用 Windows 专用路由失败：%w", routeErr)
	}
	if scheme.WiredID != "" {
		profileSyncedAt := scheme.LastProfileSync
		if result.DidFetchProfile {
			profileSyncedAt = result.Subscription.UpdatedAt
		}
		if err = saveSchemeSyncMetadata(SchemeStore{Root: dataRoot}, scheme, persistedMode, profileSyncedAt); err != nil {
			result.Warnings = append(result.Warnings, "方案已应用，但同步时间保存失败："+err.Error())
		}
	}
	return result, nil
}

func saveSchemeSyncMetadata(store SchemeStore, effective DesktopScheme, persistedMode, completedAt string) error {
	persisted := effective
	switch persistedMode {
	case "split", "wired":
		persisted.Mode = persistedMode
	default:
		persisted.Mode = effective.Mode
	}
	persisted.LastProfileSync = completedAt
	return store.Save(persisted)
}

func applyDefaultRuleDNS(rules []RouteRule, fallbackDNS string, snapshot network.Snapshot) []RouteRule {
	next := append([]RouteRule(nil), rules...)
	for i := range next {
		if next[i].Kind != "domain" || next[i].DNS != "" {
			continue
		}
		target, err := adapterByIDOrName(snapshot, next[i].TargetID, next[i].TargetName)
		if err == nil {
			for _, address := range target.DNS {
				parsed, parseErr := netip.ParseAddr(address)
				if parseErr == nil && parsed.Is4() && !parsed.IsUnspecified() && !parsed.IsLoopback() {
					next[i].DNS = parsed.String()
					break
				}
			}
		}
		if next[i].DNS == "" && strings.TrimSpace(fallbackDNS) != "" {
			next[i].DNS = strings.TrimSpace(fallbackDNS)
		}
	}
	return next
}

func profileConfigured(scheme DesktopScheme) bool {
	return strings.TrimSpace(scheme.SubscriptionURL) != "" || strings.TrimSpace(scheme.ProfileSource) != ""
}

func bindBuiltInRules(rules []RouteRule, snapshot network.Snapshot, scheme DesktopScheme) []RouteRule {
	targetID, targetName := scheme.WiredID, scheme.WiredName
	if targetID == "" {
		targetName = ""
		for _, adapter := range snapshot.Adapters {
			if adapter.Kind == "Ethernet" && adapter.Up {
				targetID, targetName = adapter.ID, adapter.Name
				break
			}
		}
	}
	next := append([]RouteRule(nil), rules...)
	for i := range next {
		if !next[i].BuiltIn {
			continue
		}
		if targetID != "" {
			next[i].TargetID = targetID
		}
		if targetName != "" {
			next[i].TargetName = targetName
		}
	}
	return next
}

func enabledRouteRules(rules []RouteRule) []RouteRule {
	out := make([]RouteRule, 0, len(rules))
	for _, rule := range rules {
		if rule.Enabled {
			out = append(out, rule)
		}
	}
	return out
}

func countManagedRoutes(dataRoot string) int {
	return len(loadProxyRouteState(filepath.Join(dataRoot, proxyRoutesFileName)).Routes)
}
