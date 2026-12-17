package app

import (
	"context"
	"errors"
	"fmt"
	"net-router/internal/logging"
	"net-router/internal/network"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type ConfigurationSyncResult struct {
	ProxyEndpoints       []string
	Warnings             []string
	Generated            bool
	ManagedRoutes        int
	CompletedAt          string
	ResolvedRules        []ResolvedRouteRule
	EffectiveMode        string
	DidFetchProfile      bool
	FlClashApplied       bool
	GatewayRunning       bool
	GatewayUpstream      string
	ProxyCoreAutoSkipped bool
	FallbackReason       string
}

func SyncConfiguration(dataRoot string, scheme DesktopScheme, snapshot network.Snapshot, forceSubscription bool, persistedMode string) (ConfigurationSyncResult, error) {
	return SyncConfigurationWithOptions(dataRoot, scheme, snapshot, forceSubscription, persistedMode, false)
}

func managedDNSCachedLookup(rules []RouteRule) DomainLookup {
	answers := make(map[string][]netip.Addr)
	for _, rule := range rules {
		if rule.Enabled && rule.Kind == "domain" {
			for _, value := range rule.LastAddress {
				if prefix, err := netip.ParsePrefix(value); err == nil && prefix.Bits() == 32 {
					key := rule.Match + "\x00" + rule.DNS
					answers[key] = append(answers[key], prefix.Addr())
				}
			}
		}
	}
	return func(_ context.Context, domain, dns string) ([]netip.Addr, error) {
		return answers[domain+"\x00"+dns], nil
	}
}

type configurationContext struct {
	Settings   AppSettings
	Rules      []RouteRule
	Resolved   []ResolvedRouteRule
	Policy     NetworkPolicy
	CompanyDNS string
	Warnings   []string
}

// loadConfigurationContext reads the persisted inputs of an apply. repair is
// false for previews: renaming a damaged route inventory there would forget the
// routes this program still owns and leave them behind.
func loadConfigurationContext(dataRoot string, scheme DesktopScheme, snapshot network.Snapshot, effectiveMode string, repair bool) (configurationContext, error) {
	scheme = resolveSchemeAdapters(scheme, snapshot)
	ctx := configurationContext{}
	rules, err := (RouteRuleStore{Root: dataRoot}).Load()
	if err != nil {
		return ctx, err
	}
	rules = bindBuiltInRules(rules, snapshot, scheme)
	companyDNS := effectiveCompanyDNS(scheme, snapshot, effectiveMode)
	rules = applyDefaultRuleDNS(rules, companyDNS, snapshot)
	ctx.Rules = rules
	ctx.CompanyDNS = companyDNS
	settings, err := (AppSettingsStore{Root: dataRoot}).Load()
	if err != nil {
		return ctx, fmt.Errorf("应用设置读取失败：%w", err)
	}
	ctx.Settings = settings
	ruleFakeRanges := append([]string(nil), settings.FakeIPRanges...)
	previousRoutes := peekProxyRouteState(filepath.Join(dataRoot, proxyRoutesFileName)).Routes
	if repair {
		previousRoutes = loadProxyRouteState(filepath.Join(dataRoot, proxyRoutesFileName)).Routes
	}
	gatewayMode := settings.GatewayEnabled && !settings.ProxyCoreDisabled && snapshot.Elevated
	if !gatewayMode {
		prepareDomainRouteRetention(snapshot, rules, previousRoutes, ruleFakeRanges)
	}
	// In transparent-gateway mode, SkipDomainRules keeps adapter-binding healing
	// and cached fake-IP sanitization in place on ctx.Rules while skipping OS DNS
	// lookups and /32 route generation (Gateway DNS + IPDomainCache + WinTUN /1
	// route domain rules dynamically with real IPs).
	ctx.Resolved, ctx.Warnings = ResolveRouteRulesWithOptions(snapshot, rules, nil, RouteResolutionOptions{
		FakeIPRanges:    ruleFakeRanges,
		SkipDomainRules: gatewayMode,
	})
	policy, err := (RoutingPolicyStore{Root: dataRoot}).Load()
	if err != nil {
		return ctx, fmt.Errorf("网络直连策略读取失败：%w", err)
	}
	ctx.Policy = policy
	return ctx, nil
}

func filterRulesForTargetGuard(rules []RouteRule, gatewayMode bool) []RouteRule {
	if !gatewayMode || len(rules) == 0 {
		return rules
	}
	filtered := make([]RouteRule, 0, len(rules))
	for _, r := range rules {
		if r.Kind != "domain" {
			filtered = append(filtered, r)
		}
	}
	return filtered
}

func applyTransactionFiles() []string {
	return []string{
		proxyRoutesFileName,
		routeRulesFileName,
		forwardingGuardFileName,
		ipv6EgressGuardFileName,
	}
}

// mergedRuntimeFakeIPRanges returns a copy of extra configured fake-IP ranges.
func mergedRuntimeFakeIPRanges(_ string, extra []string) []string {
	return append([]string(nil), extra...)
}

func SyncConfigurationWithOptions(dataRoot string, scheme DesktopScheme, snapshot network.Snapshot, forceSubscription bool, persistedMode string, forceFlClashReload bool) (ConfigurationSyncResult, error) {
	scheme = resolveSchemeAdapters(scheme, snapshot)
	result := ConfigurationSyncResult{EffectiveMode: scheme.Mode, CompletedAt: time.Now().Format(time.RFC3339)}
	if err := requireNetworkResourceWriter(); err != nil {
		return result, err
	}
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
	// Repair a damaged rules file here, where the apply owns the data directory,
	// and tell the user their custom rules were replaced. Previews stay
	// read-only and must not rename anything.
	if _, rulesErr := (RouteRuleStore{Root: dataRoot}).Load(); errors.Is(rulesErr, errRouteRulesCorrupt) {
		if _, repairErr := (RouteRuleStore{Root: dataRoot}).LoadOrRepair(); repairErr != nil {
			return result, repairErr
		}
		result.Warnings = append(result.Warnings, "访问规则文件损坏，已恢复内置规则；请重新添加自定义规则")
	}
	if _, settingsErr := (AppSettingsStore{Root: dataRoot}).Load(); errors.Is(settingsErr, errAppSettingsCorrupt) {
		// Same treatment as the rules file: an undecodable settings file must
		// not block every apply, and the user has to learn about the reset.
		if _, repairErr := (AppSettingsStore{Root: dataRoot}).Update(func(*AppSettings) error { return nil }); repairErr != nil {
			return result, repairErr
		}
		result.Warnings = append(result.Warnings, "应用设置文件损坏，已恢复默认设置；请重新检查代理程序与 DNS 设置")
	}
	// The listener policy is switched while loading the new context. Keep the
	// previous one so a failed apply restores the answers clients already use.
	previousDNS, previousDNSRules, previousDNSCompany, hadManagedDNS := activeManagedDNSPolicy(dataRoot)
	ctx, err := loadConfigurationContext(dataRoot, scheme, snapshot, result.EffectiveMode, true)
	if err != nil {
		return result, err
	}
	// Prepare the listener and the answers it may publish before the apply takes
	// the publication gate: the core will be pointed at this listener by the
	// profile, so every rule root must already have protection and routes.
	// When local proxy core linkage is disabled, no core queries the listener,
	// so keep managed DNS disabled and shut down any leftover listener cleanly.
	gatewayMode := ctx.Settings.GatewayEnabled && !ctx.Settings.ProxyCoreDisabled && snapshot.Elevated
	effectiveManagedDNSSettings := ctx.Settings
	effectiveManagedDNSSettings.ManagedDNS.Enabled = false
	pubChanged, err := prepareManagedDNSRuntime(dataRoot, effectiveManagedDNSSettings, snapshot, ctx.Rules, ctx.CompanyDNS)
	if err != nil {
		return result, fmt.Errorf("受管 DNS 准备失败：%w", err)
	}
	dnsCommitted := false
	defer func() {
		if !dnsCommitted {
			if !hadManagedDNS {
				previousDNS.ManagedDNS.Enabled = false
			}
			if restoreErr := restoreManagedDNSPolicy(dataRoot, previousDNS, previousDNSRules, previousDNSCompany); restoreErr != nil {
				logging.AppendRuntimeLog(dataRoot, "恢复受管 DNS 策略失败："+restoreErr.Error())
			}
		}
	}()
	var pubUnlock func()
	lockPublication := func() error {
		if pubUnlock != nil {
			return nil
		}
		u, lErr := LockManagedDNSPublication(20 * time.Second)
		if lErr != nil {
			return fmt.Errorf("%w，请稍后重试应用", lErr)
		}
		pubUnlock = u
		return nil
	}
	unlockPublication := func() {
		if pubUnlock != nil {
			u := pubUnlock
			pubUnlock = nil
			u()
		}
	}
	defer unlockPublication()
	if err = lockPublication(); err != nil {
		return result, err
	}
	if effectiveManagedDNSSettings.ManagedDNS.Enabled {
		if pubChanged {
			fresh, snapshotErr := network.DefaultNetwork().Snapshot()
			if snapshotErr != nil {
				return result, snapshotErr
			}
			snapshot = fresh
		}
		ctx.Resolved, ctx.Warnings = ResolveRouteRulesWithOptions(snapshot, ctx.Rules, managedDNSCachedLookup(ctx.Rules), RouteResolutionOptions{FakeIPRanges: ctx.Settings.FakeIPRanges})
	}
	_ = directOnly
	result.ResolvedRules = ctx.Resolved
	// Append so the rules-repair notice recorded above survives.
	result.Warnings = append(result.Warnings, ctx.Warnings...)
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
		unlockPublication()
		result.FlClashApplied = false
		return result, tx.Rollback(cause)
	}
	// In transparent-gateway mode, domain RouteRules are routed dynamically into
	// WinTUN /1 (and offline rejection is enforced inside gateway/decision.go).
	// Exclude domain rules from WFP TargetGuard so WFP never blocks outbound
	// packets headed into WinTUN for cached domain LastAddresses.
	guardRules := filterRulesForTargetGuard(ctx.Rules, gatewayMode)
	var initialGuardUndo func() error
	if snapshot.Elevated && (settings.TargetGuardEnabled || !targetGuardSnapshotCachedEmpty()) {
		if capturedUndo, captureErr := captureTargetGuardUndo(snapshot, guardRules, ctx.Resolved, dataRoot); captureErr == nil {
			initialGuardUndo = capturedUndo
		}
	}
	guardUndoRegistered := false
	registerGuardUndoOnce := func(undo func() error) {
		if guardUndoRegistered {
			return
		}
		if initialGuardUndo != nil {
			tx.OnRestored(initialGuardUndo)
			guardUndoRegistered = true
			return
		}
		if undo != nil {
			tx.OnRestored(func() error {
				unlock, lockErr := LockManagedDNSPublication(10 * time.Second)
				if lockErr != nil {
					return lockErr
				}
				defer unlock()
				return undo()
			})
			guardUndoRegistered = true
		}
	}
	err = applyConfigurationWithTargetGuard(tx, settings.TargetGuardEnabled, targetGuardActions{
		Reconcile: func() (func() error, error) {
			undo, guardErr := ReconcileTargetGuards(snapshot, guardRules, ctx.Resolved, dataRoot)
			if guardErr != nil {
				return nil, guardErr
			}
			registerGuardUndoOnce(undo)
			return nil, nil
		},
		Cleanup: func() error {
			// When both ManagedDNS and TargetGuard are explicitly disabled, clear
			// WFP guards without retaining managed DNS ledger entries (the ledger
			// file itself is removed only after tx.Complete() succeeds so a
			// rollback preserves it).
			var cleanupErr error
			if !settings.ManagedDNS.Enabled && !settings.TargetGuardEnabled {
				if !targetGuardSnapshotCachedEmpty() {
					cleanupErr = CleanupTargetGuardsWithSnapshot(snapshot)
				}
			} else {
				cleanupErr = CleanupTargetGuardsWithSnapshot(snapshot, dataRoot)
			}
			if cleanupErr != nil {
				return cleanupErr
			}
			registerGuardUndoOnce(nil)
			return nil
		},
	}, func() error {
		tx.OnRollback(func() error { rollbackContext.captureAppliedState(); return nil })
		tx.OnRestore(func() error { return rollbackContext.restore() })
		if err = tx.Step("出口保护", func() error {
			guardSettings, skip := forwardingGuardSettings(settings, scheme, snapshot, result.EffectiveMode)
			if skip {
				result.Warnings = append(result.Warnings, "当前模式所需物理网卡不可用，暂时保留原出口保护状态")
				return nil
			}
			return protectConfiguredEgressForMode(dataRoot, guardSettings, scheme, snapshot, result.EffectiveMode)
		}); err != nil {
			return err
		}
		if err = tx.Step("IPv6 出口保护", func() error {
			return protectIPv6EgressForSync(dataRoot, settings, result.EffectiveMode, persisted, scheme, snapshot, gatewayMode)
		}); err != nil {
			return err
		}
		unlockPublication()
		prevGWRunning, prevGWPolicy := activeGatewayState(dataRoot)
		if gatewayMode {
			if err = tx.Step("启动高优先级透明网关", func() error {
				gwStats, gwErr := syncGatewayRuntime(dataRoot, scheme, snapshot, settings, result.EffectiveMode, ctx.Rules, ctx.Policy)
				if gwErr != nil {
					return gwErr
				}
				tx.OnRestore(func() error {
					return restoreGatewayState(dataRoot, prevGWRunning, prevGWPolicy)
				})
				result.GatewayRunning = gwStats.Running
				result.GatewayUpstream = gwStats.UpstreamProxy
				if !settings.ProxyCoreDisabled && result.EffectiveMode != "wired" && strings.TrimSpace(gwStats.UpstreamProxy) == "" {
					result.Warnings = append(result.Warnings, "透明网关已启动，但暂未检测到上游代理地址或代理 TUN 网卡，默认流量将暂时直连主线路（可在 设置 → 透明网关 配置上游代理）")
				}
				return nil
			}); err != nil {
				return err
			}
		} else {
			stopGatewayRuntime(dataRoot)
			cleanupGatewayOrphanState()
			if prevGWRunning {
				tx.OnRestore(func() error {
					return restoreGatewayState(dataRoot, prevGWRunning, prevGWPolicy)
				})
			}
		}
		if result.EffectiveMode == "wired" {
			result.ProxyEndpoints = nil
		}
		proxyRouteAdapter := scheme.WifiName
		if result.EffectiveMode == "split" {
			_, proxyRouteAdapter, _ = splitProxyAdapter(scheme, snapshot)
		}
		publication := configurationPublishSteps{
			RebuildRoutes: func() error {
				routeWarnings, routeErr := ReconcileManagedRoutes(dataRoot, snapshot, result.EffectiveMode, proxyRouteAdapter, scheme.WiredName, result.ProxyEndpoints, result.ResolvedRules, false)
				result.Warnings = uniqueStrings(append(result.Warnings, routeWarnings...))
				if routeErr != nil {
					return fmt.Errorf("应用 Windows 专用路由失败：%w", routeErr)
				}
				return nil
			},
			FlushDNS: func() error {
				if hasEnabledDomainRule(ctx.Rules) || gatewayMode {
					if flushErr := flushWindowsDNSCache(); flushErr != nil {
						result.Warnings = append(result.Warnings, "Windows DNS 缓存刷新未确认："+flushErr.Error())
					}
				}
				return nil
			},
		}
		if settings.TargetGuardEnabled {
			publication.RefreshGuard = func() error {
				undo, guardErr := ReconcileTargetGuards(snapshot, guardRules, ctx.Resolved, dataRoot)
				if guardErr != nil {
					return guardErr
				}
				registerGuardUndoOnce(undo)
				return nil
			}
		}
		if err = lockPublication(); err != nil {
			return err
		}
		if pruneErr := pruneManagedDNSPublications(dataRoot, ctx.Rules); pruneErr != nil {
			result.Warnings = append(result.Warnings, "清理过期受管 DNS 记录失败："+pruneErr.Error())
		}
		if err = publishConfigurationState(tx, publication); err != nil {
			unlockPublication()
			return err
		}
		unlockPublication()
		if err = tx.Step("保存目标解析地址", func() error {
			commitDomainRouteGenerations(snapshot, ctx.Rules)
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
	dnsCommitted = true
	if !settings.ManagedDNS.Enabled && !settings.TargetGuardEnabled {
		_ = os.Remove(filepath.Join(dataRoot, managedDNSPublicationFileName))
	}
	if scheme.WiredID != "" || scheme.WifiID != "" {
		if err = saveSchemeSyncMetadata(SchemeStore{Root: dataRoot}, scheme, persisted, scheme.LastProfileSync); err != nil {
			result.Warnings = append(result.Warnings, "方案已应用，但同步时间保存失败："+err.Error())
		}
	}
	for _, warning := range uniqueStrings(result.Warnings) {
		logging.AppendRuntimeLog(dataRoot, "配置应用警告："+warning)
	}
	return result, nil
}

type targetGuardActions struct {
	Reconcile func() (func() error, error)
	Cleanup   func() error
}

type configurationPublishSteps struct {
	RefreshGuard    func() error
	RebuildRoutes   func() error
	FlushDNS        func() error
	VerifySystemDNS func() error
}

// publishConfigurationState installs guards and routes before deliberately
// clearing the OS cache and probing it. This narrows the publication window;
// the earlier core PUT can already answer uncached clients with new addresses.
func publishConfigurationState(tx *applyTransaction, steps configurationPublishSteps) error {
	if steps.RefreshGuard != nil {
		if err := tx.Step("更新已解析目标保护", steps.RefreshGuard); err != nil {
			return err
		}
	}
	if steps.RebuildRoutes != nil {
		if err := tx.Step("重建专用路由", steps.RebuildRoutes); err != nil {
			return err
		}
	}
	if steps.FlushDNS != nil {
		if err := tx.Step("刷新系统 DNS 缓存", steps.FlushDNS); err != nil {
			return err
		}
	}
	if steps.VerifySystemDNS != nil {
		if err := tx.Step("核验系统 DNS 路径", steps.VerifySystemDNS); err != nil {
			return err
		}
	}
	return nil
}

// applyConfigurationWithTargetGuard installs guard state first and only then
// runs the protected changes, which include runtime publication, route writes
// and saving resolved addresses. A guard failure must prevent all of them.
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
	// The scheme on disk is authoritative for user-owned fields (adapter IDs,
	// DefaultEgress, subscriptions, startup, DNS, exclusions). Sync only owns
	// the mode and the profile sync timestamp, so transient adapter resolution
	// never overwrites saved adapter bindings or drops DefaultEgress.
	current, err := store.Load()
	if err != nil {
		return err
	}
	persisted := effective
	if current != nil {
		persisted = *current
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

func profileConfigured(_ DesktopScheme) bool {
	return false
}

// proxyCoreActive reports whether transparent gateway forwarding is enabled.
func proxyCoreActive(settings AppSettings, _ DesktopScheme) bool {
	return !settings.ProxyCoreDisabled
}

func bindBuiltInRules(rules []RouteRule, snapshot network.Snapshot, scheme DesktopScheme) []RouteRule {
	targetID, targetName := scheme.WiredID, scheme.WiredName
	if targetID == "" {
		targetName = ""
		if active, ok := defaultPhysicalEgressAdapter(snapshot); ok {
			targetID, targetName = active.ID, active.Name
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

func hasEnabledDomainRule(rules []RouteRule) bool {
	for _, rule := range rules {
		if rule.Enabled && rule.Kind == "domain" && strings.TrimSpace(rule.Match) != "" {
			return true
		}
	}
	return false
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
