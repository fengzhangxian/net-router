package app

import (
	"fmt"
	"net-router/internal/logging"
	"net-router/internal/network"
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

type configurationContext struct {
	Settings AppSettings
	Rules    []RouteRule
	Resolved []ResolvedRouteRule
	Policy   NetworkPolicy
	Options  ProfileOptions
	Warnings []string
}

func loadConfigurationContext(dataRoot string, scheme DesktopScheme, snapshot network.Snapshot, effectiveMode string) (configurationContext, error) {
	ctx := configurationContext{}
	rules, err := (RouteRuleStore{Root: dataRoot}).Load()
	if err != nil {
		return ctx, err
	}
	rules = bindBuiltInRules(rules, snapshot, scheme)
	companyDNS := effectiveCompanyDNS(scheme, snapshot, effectiveMode)
	rules = applyDefaultRuleDNS(rules, companyDNS, snapshot)
	ctx.Rules = rules
	ctx.Resolved, ctx.Warnings = ResolveRouteRules(snapshot, rules, nil)
	policy, err := (RoutingPolicyStore{Root: dataRoot}).Load()
	if err != nil {
		return ctx, fmt.Errorf("网络直连策略读取失败：%w", err)
	}
	ctx.Policy = policy
	settings, err := (AppSettingsStore{Root: dataRoot}).Load()
	if err != nil {
		return ctx, fmt.Errorf("应用设置读取失败：%w", err)
	}
	ctx.Settings = settings
	ctx.Options = ProfileOptions{
		Mode:             effectiveMode,
		Wifi:             scheme.WifiName,
		Wired:            scheme.WiredName,
		CompanyDNS:       companyDNS,
		Exclusions:       mergeTunnelExclusions(scheme.ProfileExclusions, snapshot),
		RouteRules:       enabledRouteRules(rules),
		DirectDomains:    policy.DirectDomains,
		Programs:         policy.Programs,
		DomainRules:      policy.DomainRules,
		ProfileOverrides: settings.ProfileOverrides,
		TunMTU:           settings.TunMTU,
		TunStack:         settings.TunStack,
	}
	for _, resolved := range ctx.Resolved {
		ctx.Options.RulePrefixes = append(ctx.Options.RulePrefixes, resolved.Prefixes...)
	}
	ctx.Options.RulePrefixes = uniqueSortedPrefixes(ctx.Options.RulePrefixes)
	return ctx, nil
}

func applyTransactionFiles() []string {
	return []string{
		proxyRoutesFileName,
		routeRulesFileName,
		forwardingGuardFileName,
		ipv6EgressGuardFileName,
		flClashAppliedRuntimeFileName,
		"flclash-split-runtime.yaml",
		"flclash-wired-runtime.yaml",
		"flclash-wifi-runtime.yaml",
		subscriptionCacheFileName,
		subscriptionSourceFileName,
		subscriptionPreviousFileName,
		subscriptionPreviousIdentityFileName,
		subscriptionPinFileName,
	}
}

func SyncConfigurationWithOptions(dataRoot string, scheme DesktopScheme, snapshot network.Snapshot, forceSubscription bool, persistedMode string, forceFlClashReload bool) (ConfigurationSyncResult, error) {
	result := ConfigurationSyncResult{EffectiveMode: scheme.Mode, CompletedAt: time.Now().Format(time.RFC3339)}
	if result.EffectiveMode == "" {
		result.EffectiveMode = "split"
	}
	persisted := persistedMode
	if persisted != "split" && persisted != "wired" {
		persisted = scheme.Mode
	}
	if persisted != "split" && persisted != "wired" {
		persisted = "split"
	}
	directOnly := effectiveModeDirect(persisted, result.EffectiveMode)
	ctx, err := loadConfigurationContext(dataRoot, scheme, snapshot, result.EffectiveMode)
	if err != nil {
		return result, err
	}
	ctx.Options.DirectOnly = directOnly
	result.ResolvedRules, result.Warnings = ctx.Resolved, ctx.Warnings
	settings := ctx.Settings
	previousMode := persistedMode
	if previousMode == "" {
		previousMode = scheme.Mode
	}
	rollbackContext := newApplyRollbackContext(dataRoot, scheme, settings, previousMode, result.EffectiveMode, snapshot)
	tx, err := beginApplyTransaction(dataRoot, applyTransactionFiles())
	if err != nil {
		return result, fmt.Errorf("创建应用事务失败：%w", err)
	}
	fail := func(cause error) (ConfigurationSyncResult, error) {
		return result, tx.Rollback(cause)
	}
	err = applyConfigurationWithTargetGuard(tx, settings.TargetGuardEnabled, targetGuardActions{
		Reconcile: func() (func() error, error) { return ReconcileTargetGuards(snapshot, ctx.Rules, ctx.Resolved) },
		Cleanup:   CleanupTargetGuards,
	}, func() error {
		tx.OnRollback(func() error { rollbackContext.captureAppliedState(); return nil })
		tx.OnRestore(func() error { return rollbackContext.restore() })
		if err = tx.Step("有线出口保护", func() error {
			guardSettings, skip := forwardingGuardSettings(settings, scheme, snapshot, result.EffectiveMode)
			if skip {
				result.Warnings = append(result.Warnings, "有线网卡不可用，暂时保留原出口保护状态")
				return nil
			}
			return protectConfiguredEgress(dataRoot, guardSettings, scheme, snapshot)
		}); err != nil {
			return err
		}
		if err = tx.Step("IPv6 出口保护", func() error {
			return protectIPv6EgressFor(dataRoot, settings, result.EffectiveMode, persisted, scheme, snapshot)
		}); err != nil {
			return err
		}
		options := ctx.Options
		subscription := SubscriptionResult{}
		if profileConfigured(scheme) {
			if err = tx.Step("准备订阅", func() error {
				prepared, prepErr := prepareSubscriptions(dataRoot, scheme, forceSubscription)
				subscription = prepared
				result.Subscription = prepared
				result.DidFetchProfile = !prepared.FromCache && prepared.Path != ""
				// An unavailable subscription must not block route and rule
				// changes; FlClash keeps its current runtime.
				if prepErr != nil {
					result.Warnings = append(result.Warnings, prepErr.Error())
				}
				return nil
			}); err != nil {
				return err
			}
			if subscription.Path != "" {
				var splitOptions, wiredOptions ProfileOptions
				wifiOptions, wifiErr := profileOptionsForMode(settings, scheme, snapshot, options, "wifi")
				var wifiSummary ProfileSummary
				var wifiEndpoints []string
				splitErr := fmt.Errorf("未配置备用无线网卡，已跳过智能分流配置")
				if scheme.WifiID != "" && scheme.WifiName != "" {
					splitOptions, splitErr = profileOptionsForMode(settings, scheme, snapshot, options, "split")
				}
				wiredOptions, wiredErr := profileOptionsForMode(settings, scheme, snapshot, options, "wired")
				var splitSummary, wiredSummary ProfileSummary
				var endpoints []string
				if err = tx.Step("生成运行配置", func() error {
					// 仅无线模式不会加载智能分流配置，生成它只会在每次巡检多解析
					// 一遍节点和代理提供者；切回分流时这里会重新生成。
					if splitErr == nil && result.EffectiveMode != "wifi" {
						splitSummary, endpoints, splitErr = generateFlClashProfile(dataRoot, subscription.Path, splitOptions)
					}
					if wiredErr == nil {
						wiredSummary, _, wiredErr = generateFlClashProfile(dataRoot, subscription.Path, wiredOptions)
					}
					if result.EffectiveMode == "wifi" && wifiErr == nil {
						wifiSummary, wifiEndpoints, wifiErr = generateFlClashProfile(dataRoot, subscription.Path, wifiOptions)
					}
					if result.EffectiveMode == "wifi" {
						result.Summary = wifiSummary
						result.Generated = wifiErr == nil
						result.Warnings = append(result.Warnings, wifiSummary.Warnings...)
						// 与智能分流一致：配置生成失败不能让整次同步回滚。回滚只会
						// 把失效有线网关的旧配置和路由装回去，下一轮巡检仍会失败。
						if wifiErr != nil {
							result.Warnings = append(result.Warnings, "仅无线运行配置生成失败："+wifiErr.Error())
							return nil
						}
						if !directOnly {
							result.ProxyEndpoints = wifiEndpoints
						}
					} else if result.EffectiveMode == "split" {
						// A profile failure is reported as a warning so routes and
						// rules still apply, matching the behavior before 0.4.0.
						result.Summary, result.ProxyEndpoints = splitSummary, endpoints
						result.Generated = splitErr == nil
						result.Warnings = append(result.Warnings, splitSummary.Warnings...)
					} else {
						result.Summary = wiredSummary
						result.Generated = wiredErr == nil
						result.Warnings = append(result.Warnings, wiredSummary.Warnings...)
					}
					if splitErr != nil && result.EffectiveMode != "wifi" {
						result.Warnings = append(result.Warnings, "智能分流配置生成失败："+splitErr.Error())
					}
					if wiredErr != nil && result.EffectiveMode != "wifi" {
						result.Warnings = append(result.Warnings, "有线应急配置生成失败："+wiredErr.Error())
					}
					return nil
				}); err != nil {
					return err
				}
				if result.Generated {
					if err = tx.Step("加载 FlClash 运行配置", func() error {
						runtimeName := flClashRuntimeName(result.EffectiveMode)
						rollbackContext.flClashTouched = true
						if applyErr := applyFlClashRuntimeWithForce(filepath.Join(dataRoot, runtimeName), forceFlClashReload); applyErr != nil {
							// Keep routes and guards consistent with the wireless line
							// and report the failure. A fatal error here would roll
							// everything back and make the inspection retry in a loop.
							result.Warnings = append(result.Warnings, "FlClash 自动加载失败："+applyErr.Error()+"；已保留生成配置与专用路由，请确认 FlClash 正在运行")
							return nil
						}
						result.FlClashApplied = true
						return nil
					}); err != nil {
						return err
					}
				}
			}
		}
		if result.EffectiveMode == "wired" {
			result.ProxyEndpoints = nil
		}
		preserveProxyRoutes := result.EffectiveMode == "split"
		if err = tx.Step("重建专用路由", func() error {
			routeWarnings, routeErr := ReconcileManagedRoutes(dataRoot, snapshot, result.EffectiveMode, scheme.WifiName, scheme.WiredName, result.ProxyEndpoints, result.ResolvedRules, preserveProxyRoutes)
			result.Warnings = uniqueStrings(append(result.Warnings, routeWarnings...))
			if routeErr != nil {
				return fmt.Errorf("应用 Windows 专用路由失败：%w", routeErr)
			}
			return nil
		}); err != nil {
			return err
		}
		if err = tx.Step("保存目标解析地址", func() error {
			return (RouteRuleStore{Root: dataRoot}).Save(ctx.Rules)
		}); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return fail(err)
	}
	result.ManagedRoutes = countManagedRoutes(dataRoot)
	if err = tx.Complete(); err != nil {
		return fail(err)
	}
	if scheme.WiredID != "" {
		profileSyncedAt := scheme.LastProfileSync
		if result.DidFetchProfile {
			profileSyncedAt = result.Subscription.UpdatedAt
		}
		if err = saveSchemeSyncMetadata(SchemeStore{Root: dataRoot}, scheme, persisted, profileSyncedAt); err != nil {
			result.Warnings = append(result.Warnings, "方案已应用，但同步时间保存失败："+err.Error())
		}
	}
	return result, nil
}

type targetGuardActions struct {
	Reconcile func() (func() error, error)
	Cleanup   func() error
}

// The protected changes include runtime publication, route writes and saving
// resolved addresses. A guard failure must prevent all of them.
func applyConfigurationWithTargetGuard(tx *applyTransaction, enabled bool, guards targetGuardActions, apply func() error) error {
	if err := tx.Step("目标断线保护", func() error {
		if !enabled {
			if err := guards.Cleanup(); err != nil {
				logging.AppendRuntimeLog(tx.root, "移除目标断线保护失败："+err.Error())
				return fmt.Errorf("移除目标断线保护失败：%w", err)
			}
			return nil
		}
		undo, err := guards.Reconcile()
		if err != nil {
			return fmt.Errorf("更新目标断线保护失败：%w", err)
		}
		tx.OnRestored(undo)
		return nil
	}); err != nil {
		return err
	}
	return apply()
}

func saveSchemeSyncMetadata(store SchemeStore, effective DesktopScheme, persistedMode, completedAt string) error {
	persisted := effective
	// The startup setting may have changed after the caller read the scheme.
	current, err := store.Load()
	if err != nil {
		return err
	}
	if current != nil {
		// Keep fields the UI may have changed while this sync ran; the sync
		// only owns the mode and the profile sync time.
		persisted.StartOnLogin = current.StartOnLogin
		persisted.Subscriptions = current.Subscriptions
		persisted.SubscriptionURL = current.SubscriptionURL
		persisted.ProfileSource = current.ProfileSource
		persisted.ProfileMode = current.ProfileMode
		persisted.CompanyDNS = current.CompanyDNS
		persisted.CompanyDNSManual = current.CompanyDNSManual
		persisted.ProfileExclusions = current.ProfileExclusions
	}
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
			if address := firstUsableIPv4DNS(target.DNS); address != "" {
				next[i].DNS = address
			}
		}
		if next[i].DNS == "" && strings.TrimSpace(fallbackDNS) != "" {
			next[i].DNS = strings.TrimSpace(fallbackDNS)
		}
	}
	return next
}

func profileConfigured(scheme DesktopScheme) bool {
	for _, source := range schemeSubscriptionSources(scheme, true) {
		if source.URL != "" || strings.TrimSpace(source.ProfileSource) != "" {
			return true
		}
	}
	return false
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
	return len(peekProxyRouteState(filepath.Join(dataRoot, proxyRoutesFileName)).Routes)
}
