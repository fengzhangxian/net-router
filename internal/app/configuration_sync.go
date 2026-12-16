package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net-router/internal/logging"
	"net-router/internal/network"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// refreshRuleResolutionAfterReload re-resolves every enabled domain rule through
// the core that just loaded the generated profile. Newly added domains are
// queried even though they have no cache, and fake answers are discarded before
// routes or LastAddress are persisted.
// refreshRuleResolutionAfterReload resolves the rule domains through the live
// core. Only a fake-IP answer is fatal: that means protection is missing and the
// runtime must be reloaded. Everything else (target offline, NXDOMAIN, cache
// flush unconfirmed) is a warning so an unavailable domain can never turn a
// healthy apply into failure or trigger an endless retry loop.
func refreshRuleResolutionAfterReload(dataRoot string, snapshot network.Snapshot, rules []RouteRule, runtimeName string, fakeRanges []string) ([]ResolvedRouteRule, []string, error) {
	return refreshRuleResolutionAfterReloadOptions(dataRoot, snapshot, rules, runtimeName, fakeRanges, true)
}

func refreshRuleResolutionAfterReloadOptions(dataRoot string, snapshot network.Snapshot, rules []RouteRule, runtimeName string, fakeRanges []string, flushCache bool) ([]ResolvedRouteRule, []string, error) {
	values := flClashRuntimeFakeIPRangeValues(dataRoot, runtimeName, fakeRanges)
	ranges, rangeWarnings := effectiveFakeIPRanges(values)
	warnings := append([]string(nil), rangeWarnings...)
	client := newFlClashHTTPClient(4 * time.Second)
	controller, err := configuredFlClashController(dataRoot)
	if err != nil {
		warnings = append(warnings, "FlClash DNS 核验不可用："+err.Error())
		resolved, resolveWarnings := ResolveRouteRulesWithOptions(snapshot, rules, nil, RouteResolutionOptions{FakeIPRanges: values})
		return resolved, uniqueStrings(append(warnings, resolveWarnings...)), nil
	}
	// A stale fake-IP lease survives a rule reload in the core's pool; flush it
	// before asking the live DNS server so the answer reflects the new profile.
	// Skip when the caller already flushed immediately before this step.
	if flushCache {
		if flushErr := flushFlClashDNSCache(client, controller); flushErr != nil {
			warnings = append(warnings, "FlClash DNS 缓存刷新未确认："+flushErr.Error())
		}
	}
	// Older callers may not have a runtime file. Without that evidence the
	// existing strict verification still runs, with no managed exemption.
	var expected flClashExpectedRuntime
	if raw, readErr := os.ReadFile(filepath.Join(dataRoot, runtimeName)); readErr == nil {
		if parsed, parseErr := parseFlClashExpectedRuntime(raw); parseErr == nil {
			expected = parsed
			expected.managedDNSRoot = dataRoot
		}
	}
	ruleWarnings, fakeDomains, ruleErr := syncRulesFromFlClash(client, controller, snapshot, rules, ranges, expected)
	warnings = append(warnings, ruleWarnings...)
	if ruleErr != nil {
		return nil, uniqueStrings(warnings), ruleErr
	}
	if len(fakeDomains) > 0 {
		return nil, uniqueStrings(warnings), fmt.Errorf("FlClash DNS 仍返回 fake-IP：%s", strings.Join(fakeDomains, "、"))
	}
	// Build routes from the addresses just verified (or their retained fallback).
	// A second live query can rotate or return fake-IP after verification, leaving
	// the published routes inconsistent with the result that passed the gate.
	verified := make(map[string][]netip.Addr)
	for _, rule := range rules {
		if rule.Kind != "domain" {
			continue
		}
		kept, _ := sanitizeCachedPrefixes(rule.LastAddress, ranges)
		key := rule.Match + "\x00" + rule.DNS
		for _, value := range kept {
			prefix, err := netip.ParsePrefix(value)
			if err == nil {
				verified[key] = append(verified[key], prefix.Addr())
			}
		}
	}
	resolved, resolveWarnings := ResolveRouteRulesWithOptions(snapshot, rules, func(_ context.Context, domain, dns string) ([]netip.Addr, error) {
		return verified[domain+"\x00"+dns], nil
	}, RouteResolutionOptions{FakeIPRanges: values})
	warnings = uniqueStrings(append(warnings, resolveWarnings...))
	return resolved, warnings, nil
}

// syncRulesFromFlClash queries every enabled domain rule through the live core
// concurrently (preserving deterministic rule/warning order) and replaces
// LastAddress with the observed addresses. Fake answers clear the cache instead
// of being persisted, including for domains with no prior cache.
func syncRulesFromFlClash(client *http.Client, controller flClashController, snapshot network.Snapshot, rules []RouteRule, ranges []netip.Prefix, runtimes ...flClashExpectedRuntime) ([]string, []string, error) {
	type domainProbe struct {
		index         int
		rule          RouteRule
		addresses     []netip.Addr
		queryErr      error
		degraded      bool
		serverFailure bool
		fatalErr      error
	}
	probes := make([]domainProbe, 0, len(rules))
	for index := range rules {
		rule := rules[index]
		if !rule.Enabled || rule.Kind != "domain" || strings.TrimSpace(rule.Match) == "" {
			continue
		}
		target, targetErr := effectiveRuleAdapter(snapshot, rule)
		if targetErr != nil || !target.Up {
			continue
		}
		probes = append(probes, domainProbe{index: index, rule: rule})
	}
	if len(probes) > 0 {
		sem := make(chan struct{}, 8)
		var wg sync.WaitGroup
		for pIdx := range probes {
			pIdx := pIdx
			wg.Add(1)
			go func() {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				rule := probes[pIdx].rule
				addresses, queryErr := flClashQueryDomainWithRetry(client, controller, rule.Match)
				if queryErr != nil {
					if len(runtimes) == 1 && managedDNSDomainFailure(client, controller, runtimes[0], rule.Match, queryErr) {
						probes[pIdx].queryErr = queryErr
						probes[pIdx].degraded = true
						return
					}
					if flClashDomainQueryUnavailable(queryErr) {
						probes[pIdx].queryErr = queryErr
						probes[pIdx].serverFailure = true
						return
					}
					probes[pIdx].fatalErr = fmt.Errorf("%w：%s：%v", errFlClashDNSVerification, rule.Match, queryErr)
					return
				}
				probes[pIdx].addresses = addresses
			}()
		}
		wg.Wait()
	}

	warnings := []string{}
	fakeDomains := []string{}
	probed := len(probes)
	serverFailures := 0
	degraded := 0
	for _, p := range probes {
		index := p.index
		rule := p.rule
		if p.fatalErr != nil {
			return warnings, fakeDomains, p.fatalErr
		}
		if p.queryErr != nil {
			if p.degraded {
				degraded++
				warnings = append(warnings, fmt.Sprintf("域名 %s 暂时无法解析：%v", rule.Match, p.queryErr))
				continue
			}
			if p.serverFailure {
				serverFailures++
				warnings = append(warnings, fmt.Sprintf("域名 %s 暂时无法解析：%v", rule.Match, p.queryErr))
				continue
			}
		}
		addresses := p.addresses
		prefixes := []string{}
		fakeAnswers := []string{}
		invalidAnswers := []string{}
		if len(addresses) == 0 {
			// NXDOMAIN/blocked answers are not systemic failures, but they must not
			// replace a known-good cache with an empty route.
			warnings = append(warnings, fmt.Sprintf("%s：FlClash DNS 暂时无法解析，保留上次已知地址", rule.Match))
			kept, _ := sanitizeCachedPrefixes(rules[index].LastAddress, ranges)
			rules[index].LastAddress = kept
			continue
		}
		for _, address := range addresses {
			address = address.Unmap()
			if !address.Is4() || address.IsUnspecified() || address.IsLoopback() {
				invalidAnswers = append(invalidAnswers, address.String())
				continue
			}
			if isFakeIPAddress(address, ranges) {
				fakeAnswers = append(fakeAnswers, address.String())
				continue
			}
			prefixes = append(prefixes, netip.PrefixFrom(address, 32).String())
		}
		if len(invalidAnswers) > 0 {
			warnings = append(warnings, fmt.Sprintf("%s：FlClash DNS 返回无效地址 %s，已忽略", rule.Match, strings.Join(uniqueStrings(invalidAnswers), "、")))
		}
		if len(fakeAnswers) > 0 {
			fakeDomains = append(fakeDomains, rule.Match)
			warnings = append(warnings, fmt.Sprintf("%s：FlClash DNS 仍返回 fake-IP 地址 %s，已忽略", rule.Match, strings.Join(uniqueStrings(fakeAnswers), "、")))
			// Drop only polluted cache entries; a previously real address stays
			// available for offline fallback and must never be replaced by fake.
			kept, _ := sanitizeCachedPrefixes(rules[index].LastAddress, ranges)
			rules[index].LastAddress = kept
			continue
		}
		if len(prefixes) > 0 {
			rules[index].LastAddress = uniqueSortedPrefixes(prefixes)
			continue
		}
		// A blocked or empty answer is not a usable address. Keep the sanitized
		// known-good cache instead of replacing it with 0.0.0.0, loopback or an
		// empty list, so a later transient failure still has a real fallback.
		kept, _ := sanitizeCachedPrefixes(rules[index].LastAddress, ranges)
		rules[index].LastAddress = kept
	}
	if probed > 0 && serverFailures > 0 && serverFailures == probed-degraded {
		return warnings, fakeDomains, fmt.Errorf("%w：所有规则域名的 DNS 查询重试后仍失败", errFlClashDNSVerification)
	}
	return warnings, fakeDomains, nil
}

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
	Settings AppSettings
	Rules    []RouteRule
	Resolved []ResolvedRouteRule
	Policy   NetworkPolicy
	Options  ProfileOptions
	Warnings []string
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
	settings, err := (AppSettingsStore{Root: dataRoot}).Load()
	if err != nil {
		return ctx, fmt.Errorf("应用设置读取失败：%w", err)
	}
	ctx.Settings = settings
	var ruleFakeRanges []string
	if settings.GatewayEnabled {
		ruleFakeRanges = append([]string(nil), settings.FakeIPRanges...)
	} else {
		ruleFakeRanges = flClashRuntimeFakeIPRangeValues(dataRoot, flClashRuntimeName(effectiveMode), settings.FakeIPRanges)
	}
	previousRoutes := peekProxyRouteState(filepath.Join(dataRoot, proxyRoutesFileName)).Routes
	if repair {
		previousRoutes = loadProxyRouteState(filepath.Join(dataRoot, proxyRoutesFileName)).Routes
	}
	prepareDomainRouteRetention(snapshot, rules, previousRoutes, ruleFakeRanges)
	// Resolve through the live core when available in legacy proxy mode. In
	// Gateway mode, never query vendor-specific Clash 9090 HTTP endpoints.
	var domainLookup func(context.Context, string, string) ([]netip.Addr, error)
	proxyOnline := !settings.ProxyCoreDisabled && !settings.GatewayEnabled && ResolveProxyTunnel(dataRoot, snapshot, settings).Online()
	if proxyOnline {
		if controller, controllerErr := configuredFlClashController(dataRoot); controllerErr == nil {
			client := newFlClashHTTPClient(4 * time.Second)
			domainLookup = func(_ context.Context, domain, _ string) ([]netip.Addr, error) {
				return flClashQueryDomain(client, controller, domain)
			}
		}
		if settings.ManagedDNS.Enabled {
			// A preview must not trigger the live proxy's publication side effects.
			domainLookup = managedDNSCachedLookup(rules)
		}
	}
	ctx.Resolved, ctx.Warnings = ResolveRouteRulesWithOptions(snapshot, rules, domainLookup, RouteResolutionOptions{FakeIPRanges: ruleFakeRanges})
	policy, err := (RoutingPolicyStore{Root: dataRoot}).Load()
	if err != nil {
		return ctx, fmt.Errorf("网络直连策略读取失败：%w", err)
	}
	ctx.Policy = policy
	ctx.Options = ProfileOptions{
		Mode:       effectiveMode,
		Wifi:       proxyBindInterfaceName(scheme.WifiID, scheme.WifiName),
		Wired:      proxyBindInterfaceName(scheme.WiredID, scheme.WiredName),
		CompanyDNS: companyDNS,
		Exclusions: mergeTunnelExclusions(scheme.ProfileExclusions, snapshot, func(adapter network.Adapter) bool {
			return IsManagedProxyTunnelAdapter(dataRoot, snapshot, settings, adapter)
		}),
		RouteRules:            enabledRouteRules(rules),
		DirectDomains:         policy.DirectDomains,
		Programs:              policy.Programs,
		DomainRules:           policy.DomainRules,
		ProfileOverrides:      settings.ProfileOverrides,
		HostOverrides:         pinnedHostOverrides(settings),
		ProviderDataDirectory: strings.TrimSpace(settings.ProxyDataDirectory),
		TunMTU:                settings.TunMTU,
		TunStack:              settings.TunStack,
	}
	for _, resolved := range ctx.Resolved {
		ctx.Options.RulePrefixes = append(ctx.Options.RulePrefixes, resolved.Prefixes...)
	}
	ctx.Options.RulePrefixes = uniqueSortedPrefixes(ctx.Options.RulePrefixes)
	return ctx, nil
}

func applyTransactionFiles() []string {
	files := []string{
		proxyRoutesFileName,
		routeRulesFileName,
		forwardingGuardFileName,
		ipv6EgressGuardFileName,
		flClashAppliedRuntimeFileName,
	}
	files = append(files, flClashRuntimeNames()...)
	return append(files,
		subscriptionCacheFileName,
		subscriptionSourceFileName,
		subscriptionPreviousFileName,
		subscriptionPreviousIdentityFileName,
		subscriptionPinFileName,
	)
}

// mergedRuntimeFakeIPRanges merges extra fake-IP ranges with the active FlClash
// runtime's fake-ip-range when a persisted runtime exists in dataRoot.
func mergedRuntimeFakeIPRanges(dataRoot string, extra []string) []string {
	if dataRoot == "" {
		return append([]string(nil), extra...)
	}
	return flClashRuntimeFakeIPRangeValues(dataRoot, persistedFlClashRuntimeName(dataRoot), extra)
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
	proxyWanted := false
	gatewayMode := ctx.Settings.GatewayEnabled && !ctx.Settings.ProxyCoreDisabled && snapshot.Elevated
	proxyAutoSkipped := false
	effectiveManagedDNSSettings := ctx.Settings
	effectiveManagedDNSSettings.ManagedDNS.Enabled = false
	pubChanged, err := prepareManagedDNSRuntime(dataRoot, effectiveManagedDNSSettings, snapshot, ctx.Rules, ctx.Options.CompanyDNS)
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
		// Only re-snapshot when preflight actually modified published routes/guards.
		if pubChanged {
			fresh, snapshotErr := network.DefaultNetwork().Snapshot()
			if snapshotErr != nil {
				return result, snapshotErr
			}
			snapshot = fresh
		}
		mergedFakeRanges := flClashRuntimeFakeIPRangeValues(dataRoot, flClashRuntimeName(result.EffectiveMode), ctx.Settings.FakeIPRanges)
		ctx.Resolved, ctx.Warnings = ResolveRouteRulesWithOptions(snapshot, ctx.Rules, managedDNSCachedLookup(ctx.Rules), RouteResolutionOptions{FakeIPRanges: mergedFakeRanges})
		ctx.Options.RulePrefixes = nil
		for _, resolved := range ctx.Resolved {
			ctx.Options.RulePrefixes = append(ctx.Options.RulePrefixes, resolved.Prefixes...)
		}
		ctx.Options.RulePrefixes = uniqueSortedPrefixes(ctx.Options.RulePrefixes)
	}
	ctx.Options.DirectOnly = directOnly
	ctx.Options.ManagedDNS = effectiveManagedDNSSettings.ManagedDNS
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
	var initialGuardUndo func() error
	if snapshot.Elevated && (settings.TargetGuardEnabled || !targetGuardSnapshotCachedEmpty()) {
		if capturedUndo, captureErr := captureTargetGuardUndo(snapshot, ctx.Rules, ctx.Resolved, dataRoot); captureErr == nil {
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
			undo, guardErr := ReconcileTargetGuards(snapshot, ctx.Rules, ctx.Resolved, dataRoot)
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
			return protectIPv6EgressForSync(dataRoot, settings, result.EffectiveMode, persisted, scheme, snapshot, (proxyWanted && !proxyAutoSkipped) || gatewayMode)
		}); err != nil {
			return err
		}
		// Release the publication gate before subscription fetch, profile
		// generation, FlClash reload, and live DNS verification so managed DNS
		// queries issued during reload/verification never self-deadlock.
		unlockPublication()
		options := ctx.Options
		subscription := SubscriptionResult{}
		// Auto-detect whether a local proxy TUN is online right now. When no
		// proxy tunnel is active and the caller did not explicitly request a
		// subscription push, run cleanly in Windows routing mode without
		// stalling 5s on an idle controller or popping up proxy warnings.
		if proxyAutoSkipped {
			result.ProxyCoreAutoSkipped = true
		}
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
		if proxyWanted && !result.ProxyCoreAutoSkipped && !gatewayMode {
			if err = tx.Step("准备订阅", func() error {
				if forceSubscription {
					invalidateProxyEndpointCache()
					invalidateDirectExclusionCache()
				}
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
				if err = tx.Step("生成运行配置", func() error {
					// Generate only the target mode synchronously using the already-captured
					// snapshot so mode switching never blocks on standby profile generation or
					// unused mode option compilation.
					switch result.EffectiveMode {
					case "wifi":
						wifiOptions, wifiErr := profileOptionsForMode(settings, scheme, snapshot, options, "wifi")
						var wifiSummary ProfileSummary
						var wifiEndpoints []string
						if wifiErr == nil {
							wifiSummary, wifiEndpoints, wifiErr = generateFlClashProfileWithSnapshot(dataRoot, subscription.Path, wifiOptions, snapshot)
						}
						result.Summary = wifiSummary
						result.Generated = wifiErr == nil
						result.Warnings = append(result.Warnings, wifiSummary.Warnings...)
						if wifiErr != nil {
							result.Warnings = append(result.Warnings, "仅无线运行配置生成失败："+wifiErr.Error())
							return nil
						}
						if !directOnly {
							result.ProxyEndpoints = wifiEndpoints
						}
					case "wired":
						wiredOptions, wiredErr := profileOptionsForMode(settings, scheme, snapshot, options, "wired")
						var wiredSummary ProfileSummary
						if wiredErr == nil {
							wiredSummary, _, wiredErr = generateFlClashProfileWithSnapshot(dataRoot, subscription.Path, wiredOptions, snapshot)
						}
						result.Summary = wiredSummary
						result.Generated = wiredErr == nil
						result.Warnings = append(result.Warnings, wiredSummary.Warnings...)
						if wiredErr != nil {
							result.Warnings = append(result.Warnings, "有线应急配置生成失败："+wiredErr.Error())
						}
					default: // split
						splitOptions, splitErr := profileOptionsForMode(settings, scheme, snapshot, options, "split")
						var splitSummary ProfileSummary
						var endpoints []string
						if splitErr == nil {
							splitSummary, endpoints, splitErr = generateFlClashProfileWithSnapshot(dataRoot, subscription.Path, splitOptions, snapshot)
						}
						result.Summary, result.ProxyEndpoints = splitSummary, endpoints
						result.Generated = splitErr == nil
						result.Warnings = append(result.Warnings, splitSummary.Warnings...)
						if splitErr != nil {
							result.Warnings = append(result.Warnings, "智能分流配置生成失败："+splitErr.Error())
						}
						// Refresh standby wired profile if missing so emergency failover stays ready.
						if _, statErr := os.Stat(filepath.Join(dataRoot, flClashRuntimeName("wired"))); errors.Is(statErr, os.ErrNotExist) {
							if wiredOptions, wiredErr := profileOptionsForMode(settings, scheme, snapshot, options, "wired"); wiredErr == nil {
								_, _, _ = generateFlClashProfileWithSnapshot(dataRoot, subscription.Path, wiredOptions, snapshot)
							}
						}
					}
					return nil
				}); err != nil {
					return err
				}
				// Reload when the profile changed, or when the running core has
				// drifted back to fake-IP answers for a rule domain even though the
				// generated profile is unchanged.
				if result.Generated || flClashDomainDNSStale(dataRoot, flClashRuntimeName(result.EffectiveMode), ctx.Rules) {
					if err = tx.Step("加载 FlClash 运行配置", func() error {
						runtimeName := flClashRuntimeName(result.EffectiveMode)
						rollbackContext.flClashTouched = true
						if applyErr := applyFlClashRuntimeWithDNSMode(filepath.Join(dataRoot, runtimeName), forceFlClashReload, true); applyErr != nil {
							// A core that loaded but still answers fake-IP is a broken
							// state, not a transient. Warning-only handling would make
							// the stale-DNS watchdog reload it again every tick without
							// backoff. Roll back and let recovery back off instead.
							if errors.Is(applyErr, errFlClashDNSVerification) {
								result.FlClashApplied = false
								return applyErr
							}
							// Keep routes and guards consistent with the wireless line
							// and report the failure. A fatal error here would roll
							// everything back and make the inspection retry in a loop.
							result.Warnings = append(result.Warnings, "代理内核自动加载失败："+applyErr.Error()+"；已保留生成配置与专用路由")
							return nil
						}
						result.FlClashApplied = true
						if healed, staleName := healStaleFlClashInterfacePreference(settings.ProxyDataDirectory, snapshot); healed {
							result.Warnings = append(result.Warnings, "已自动清理代理客户端中本机不存在的旧出站网卡绑定："+staleName)
						}
						return nil
					}); err != nil {
						return err
					}
				}
				if result.FlClashApplied && hasEnabledDomainRule(ctx.Rules) {
					if err = tx.Step("核验域名解析", func() error {
						// applyFlClashRuntimeWithDNSMode already flushed FlClash DNS cache on reload.
						resolved, dnsWarnings, fatalErr := refreshRuleResolutionAfterReloadOptions(dataRoot, snapshot, ctx.Rules, flClashRuntimeName(result.EffectiveMode), settings.FakeIPRanges, false)
						ctx.Resolved = resolved
						result.ResolvedRules = resolved
						result.Warnings = uniqueStrings(append(result.Warnings, dnsWarnings...))
						if fatalErr != nil {
							result.FlClashApplied = false
							result.Warnings = append(result.Warnings, fatalErr.Error())
							return fatalErr
						}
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
		proxyRouteAdapter := scheme.WifiName
		if result.EffectiveMode == "split" {
			_, proxyRouteAdapter, _ = splitProxyAdapter(scheme, snapshot)
		}
		preserveProxyRoutes := result.EffectiveMode == "split" && proxyWanted && !result.ProxyCoreAutoSkipped && !gatewayMode
		publication := configurationPublishSteps{
			RebuildRoutes: func() error {
				routeWarnings, routeErr := ReconcileManagedRoutes(dataRoot, snapshot, result.EffectiveMode, proxyRouteAdapter, scheme.WiredName, result.ProxyEndpoints, result.ResolvedRules, preserveProxyRoutes)
				result.Warnings = uniqueStrings(append(result.Warnings, routeWarnings...))
				if routeErr != nil {
					return fmt.Errorf("应用 Windows 专用路由失败：%w", routeErr)
				}
				return nil
			},
			FlushDNS: func() error {
				if hasEnabledDomainRule(ctx.Rules) || gatewayMode {
					// Guards and routes are now in place before publishing fresh answers.
					if flushErr := flushWindowsDNSCache(); flushErr != nil {
						result.Warnings = append(result.Warnings, "Windows DNS 缓存刷新未确认："+flushErr.Error())
					}
				}
				return nil
			},
		}
		if settings.TargetGuardEnabled {
			publication.RefreshGuard = func() error {
				undo, guardErr := ReconcileTargetGuards(snapshot, ctx.Rules, ctx.Resolved, dataRoot)
				if guardErr != nil {
					return guardErr
				}
				// The pre-apply guard snapshot was already registered once via
				// registerGuardUndoOnce; only register here if none was captured.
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
		if result.FlClashApplied {
			if err = tx.Step("核验系统 DNS 路径", func() error {
				// FlClash controller DNS was already verified in the reload + rule-resolution
				// steps above; finish by verifying OS DNS resolution and recording the applied hash.
				warnings, verifyErr := completeDeferredFlClashDNSWithOptions(dataRoot, flClashRuntimeName(result.EffectiveMode), ctx.Rules, settings.FakeIPRanges, false)
				result.Warnings = uniqueStrings(append(result.Warnings, warnings...))
				if verifyErr != nil {
					result.FlClashApplied = false
				}
				return verifyErr
			}); err != nil {
				return err
			}
		}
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
	// When both ManagedDNS and TargetGuard are explicitly disabled, remove any
	// leftover managed DNS publication ledger only after tx.Complete() succeeds
	// so a failed transaction rollback keeps the ledger intact.
	if !settings.ManagedDNS.Enabled && !settings.TargetGuardEnabled {
		_ = os.Remove(filepath.Join(dataRoot, managedDNSPublicationFileName))
	}
	if scheme.WiredID != "" || scheme.WifiID != "" {
		profileSyncedAt := scheme.LastProfileSync
		if result.DidFetchProfile {
			profileSyncedAt = result.Subscription.UpdatedAt
		}
		if err = saveSchemeSyncMetadata(SchemeStore{Root: dataRoot}, scheme, persisted, profileSyncedAt); err != nil {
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

// verifySystemRuleDomains checks the application-facing resolver after the OS
// cache was flushed. It uses the same settings.FakeIPRanges source as the
// watchdog and resolution, so a custom range is rejected even when the
// generated config only carries its single fake-ip-range.
func verifySystemRuleDomains(rules []RouteRule, fakeRanges []string) ([]string, error) {
	domains := []string{}
	for _, rule := range rules {
		if rule.Enabled && rule.Kind == "domain" && strings.TrimSpace(rule.Match) != "" {
			domains = append(domains, strings.TrimSpace(rule.Match))
		}
	}
	domains = uniqueStrings(domains)
	if len(domains) == 0 {
		return nil, nil
	}
	ranges, rangeWarnings := effectiveFakeIPRanges(fakeRanges)
	warnings := append([]string(nil), rangeWarnings...)
	type probeResult struct {
		warning string
		err     error
	}
	results := make([]probeResult, len(domains))
	var probes sync.WaitGroup
	var flushOnce sync.Once
	sem := make(chan struct{}, 8)
	for index, domain := range domains {
		sem <- struct{}{}
		probes.Add(1)
		go func(index int, domain string) {
			defer probes.Done()
			defer func() { <-sem }()
			addresses, err := lookupSystemDomain(domain)
			if err != nil || len(addresses) == 0 {
				results[index].warning = fmt.Sprintf("%s 暂时无法解析，保留上次已知地址", domain)
				return
			}
			if invalid := invalidOnlyAddresses(addresses); len(invalid) > 0 {
				// An invalid-only answer can be a stale cache flush in progress.
				// Give it one more chance; if it persists, applications cannot
				// resolve this name and the deferred gate must not record success.
				time.Sleep(flClashDNSRetryDelay)
				addresses, err = lookupSystemDomain(domain)
				if err != nil || len(addresses) == 0 {
					results[index].warning = fmt.Sprintf("%s 暂时无法解析，保留上次已知地址", domain)
					return
				}
				if invalid = invalidOnlyAddresses(addresses); len(invalid) > 0 {
					detail := formatAddresses(invalid)
					results[index].warning = fmt.Sprintf("域名 %s 暂时无法解析：系统 DNS 仅返回无效地址 %s", domain, detail)
					results[index].err = fmt.Errorf("系统 DNS 返回无效地址：%s → %s", domain, detail)
					return
				}
			}
			if fakeAddr, isFake := firstFakeIPv4(addresses, ranges); isFake {
				// A transient fake-IP answer right after reload can come from a
				// stale OS resolver cache entry; flush once and retry before failing.
				flushOnce.Do(func() { _ = flushWindowsDNSCache() })
				time.Sleep(flClashDNSRetryDelay)
				addresses, err = lookupSystemDomain(domain)
				if err != nil || len(addresses) == 0 {
					results[index].warning = fmt.Sprintf("%s 暂时无法解析，保留上次已知地址", domain)
					return
				}
				if invalid := invalidOnlyAddresses(addresses); len(invalid) > 0 {
					detail := formatAddresses(invalid)
					results[index].warning = fmt.Sprintf("域名 %s 暂时无法解析：系统 DNS 仅返回无效地址 %s", domain, detail)
					results[index].err = fmt.Errorf("系统 DNS 返回无效地址：%s → %s", domain, detail)
					return
				}
				if fakeAddr, isFake = firstFakeIPv4(addresses, ranges); isFake {
					results[index].err = fmt.Errorf("系统 DNS 仍返回 fake-IP：%s → %s", domain, fakeAddr)
					return
				}
			}
		}(index, domain)
	}
	probes.Wait()
	var firstErr error
	for _, result := range results {
		if result.warning != "" {
			warnings = append(warnings, result.warning)
		}
		if result.err != nil && firstErr == nil {
			firstErr = result.err
		}
	}
	return warnings, firstErr
}

func firstFakeIPv4(addresses []netip.Addr, ranges []netip.Prefix) (netip.Addr, bool) {
	for _, address := range addresses {
		address = address.Unmap()
		if !address.Is4() || address.IsUnspecified() || address.IsLoopback() {
			continue
		}
		if isFakeIPAddress(address, ranges) {
			return address, true
		}
	}
	return netip.Addr{}, false
}

// completeDeferredFlClashDNS closes the transaction-only DNS gate after guards
// and routes exist. The applied hash is written only when this OS probe passes,
// so a failure cannot leave a success checkpoint behind. A core PUT may already
// publish new answers before this point; the ordering narrows that window.
func completeDeferredFlClashDNS(dataRoot, runtimeName string, rules []RouteRule, fakeRanges []string) ([]string, error) {
	return completeDeferredFlClashDNSWithOptions(dataRoot, runtimeName, rules, fakeRanges, true)
}

func completeDeferredFlClashDNSWithOptions(dataRoot, runtimeName string, rules []RouteRule, fakeRanges []string, recheckController bool) ([]string, error) {
	path := filepath.Join(dataRoot, runtimeName)
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取 FlClash 运行配置失败：%w", err)
	}
	expected, err := parseFlClashExpectedRuntime(raw)
	if err != nil {
		return nil, err
	}
	// Both probes must judge the same range set: the builtin range, the
	// operator setting and the fake-ip-range actually present in this runtime.
	// Reading the runtime first keeps the OS gate from accepting an address the
	// controller gate would reject.
	values := flClashFakeIPRangeValues(expected, fakeRanges)
	// Intersect with expected.DomainRules so domains intentionally stripped from
	// the active runtime (e.g. wired public domains during Wi-Fi fallback) do not
	// fail system DNS verification and trigger rollback loops.
	verifyRules := rules
	if len(expected.DomainRules) > 0 {
		allowed := make(map[string]bool, len(expected.DomainRules))
		for _, d := range expected.DomainRules {
			allowed[strings.ToLower(strings.TrimSpace(d))] = true
		}
		filtered := make([]RouteRule, 0, len(rules))
		for _, r := range rules {
			if r.Kind != "domain" || allowed[strings.ToLower(strings.TrimSpace(r.Match))] {
				filtered = append(filtered, r)
			}
		}
		verifyRules = filtered
	}
	warnings, verifyErr := verifySystemRuleDomains(verifyRules, values)
	if verifyErr != nil {
		return warnings, verifyErr
	}
	if recheckController {
		client := newFlClashHTTPClient(4 * time.Second)
		controller, err := configuredFlClashController(dataRoot)
		if err != nil {
			return warnings, fmt.Errorf("FlClash DNS 核验不可用：%w", err)
		}
		if flushErr := flushFlClashDNSCache(client, controller); flushErr != nil {
			warnings = append(warnings, "FlClash DNS 缓存刷新未确认："+flushErr.Error())
		}
		expected.DomainRules = nil
		for _, rule := range rules {
			if rule.Enabled && rule.Kind == "domain" && strings.TrimSpace(rule.Match) != "" {
				expected.DomainRules = append(expected.DomainRules, strings.TrimSpace(rule.Match))
			}
		}
		// The OS gate above uses the same merged values; the controller helper also
		// merges defensively so a caller that passes only settings stays protected.
		expected.managedDNSRoot = dataRoot
		controllerWarnings, controllerErr := verifyFlClashDomainDNS(client, controller, expected, values, false)
		warnings = uniqueStrings(append(warnings, controllerWarnings...))
		if controllerErr != nil {
			return warnings, controllerErr
		}
	}
	sum := sha256.Sum256(raw)
	return warnings, saveFlClashAppliedRuntime(
		filepath.Join(dataRoot, flClashAppliedRuntimeFileName), runtimeName, hex.EncodeToString(sum[:]))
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

func profileConfigured(scheme DesktopScheme) bool {
	for _, source := range schemeSubscriptionSources(scheme, true) {
		if source.URL != "" || strings.TrimSpace(source.ProfileSource) != "" {
			return true
		}
	}
	return false
}

// proxyCoreActive reports whether Net Router should synchronize with a local
// Mihomo/Clash-compatible proxy core. When ProxyCoreDisabled is true, Net
// Router operates purely on Windows routes, metrics, DNS and guards without
// requiring FlClash or any external proxy client.
func proxyCoreActive(settings AppSettings, scheme DesktopScheme) bool {
	return !settings.ProxyCoreDisabled && profileConfigured(scheme)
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
