package app

import (
	"fmt"
	"net-router/internal/network"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type PlannedRouteAction struct {
	Action        string
	Scope         string
	Prefix        string
	NextHop       string
	InterfaceName string
}

type PlannedGuardAction struct {
	Name    string
	Enabled bool
	Action  string
	Detail  string
}

type PlannedDNS struct {
	Enabled bool
	Direct  []string
	Node    []string
}

type PlannedProfile struct {
	Available bool
	Runtime   string
	SHA256    string
	Changed   bool
	Nodes     int
	Warning   string
}

type NetworkConflict struct {
	Severity string
	Adapter  string
	Detail   string
}

type ApplyPlan struct {
	Version       int
	GeneratedAt   string
	EffectiveMode string
	ModeLabel     string
	Wired         string
	Wifi          string
	DesiredMetric uint32
	MetricChanged bool
	Routes        []PlannedRouteAction
	Guards        []PlannedGuardAction
	DNS           PlannedDNS
	Profile       PlannedProfile
	Conflicts     []NetworkConflict
	Warnings      []string
	CanApply      bool
}

func BuildApplyPlan(dataRoot string, scheme DesktopScheme, snapshot network.Snapshot, effectiveMode string) (ApplyPlan, error) {
	scheme = resolveSchemeAdapters(scheme, snapshot)
	plan := ApplyPlan{
		Version:       1,
		GeneratedAt:   time.Now().Format(time.RFC3339),
		EffectiveMode: effectiveMode,
		Wired:         scheme.WiredName,
		Wifi:          scheme.WifiName,
	}
	if plan.EffectiveMode == "" {
		plan.EffectiveMode = "split"
	}
	plan.ModeLabel = applyPlanModeLabel(plan.EffectiveMode)
	if plan.EffectiveMode == "wifi" && effectiveModeDirect(scheme.Mode, plan.EffectiveMode) {
		plan.ModeLabel += "（直连）"
	}
	ctx, err := loadConfigurationContext(dataRoot, scheme, snapshot, plan.EffectiveMode, false)
	if err != nil {
		return plan, err
	}
	plan.Warnings = append(plan.Warnings, ctx.Warnings...)
	plan.DNS = PlannedDNS{Enabled: ctx.Settings.DNS != nil && ctx.Settings.DNS.Enabled}
	if dns := ctx.Settings.DNS; dns != nil {
		plan.DNS.Direct = splitDNSList(dns.DirectServers)
		plan.DNS.Node = splitDNSList(dns.NodeServers)
	}
	plan.Wired, plan.Wifi = scheme.WiredName, scheme.WifiName
	plan.CanApply = snapshot.Elevated && scheme.Enabled
	requireAdapter := func(id, missing string) {
		if _, adapterErr := snapshot.Adapter(id); adapterErr != nil {
			plan.Warnings = append(plan.Warnings, missing)
			plan.CanApply = false
		}
	}
	switch plan.EffectiveMode {
	case "split":
		// Single-NIC split requires only one usable physical adapter.
		if !hasUsableLine(snapshot, scheme) {
			requireAdapter(scheme.WiredID, "主线路网卡不可用")
		}
	case "wired":
		requireAdapter(scheme.WiredID, "主线路网卡不可用")
	case "wifi":
		// 无线单网卡模式只要求无线网卡存在。
		requireAdapter(scheme.WifiID, "无线网卡不可用")
	}
	plan.DesiredMetric, plan.MetricChanged, err = plannedMetric(scheme, snapshot, plan.EffectiveMode)
	if err != nil && plan.EffectiveMode == "split" {
		plan.Warnings = append(plan.Warnings, err.Error())
		plan.CanApply = false
	}
	plan.Routes, err = plannedRoutes(dataRoot, scheme, snapshot, ctx, plan.EffectiveMode)
	if err != nil {
		plan.Warnings = append(plan.Warnings, err.Error())
	}
	plan.Guards = plannedGuards(dataRoot, scheme, snapshot, ctx.Settings, plan.EffectiveMode)
	plan.Conflicts = DetectNetworkConflictsWithSettings(dataRoot, snapshot, scheme, ctx.Settings)
	plan.Warnings = uniqueStrings(plan.Warnings)
	return plan, nil
}

func applyPlanModeLabel(mode string) string {
	switch mode {
	case "wifi":
		return "仅无线"
	case "wired":
		return "主线路优先"
	default:
		return "智能分流"
	}
}

func splitDNSList(value string) []string {
	out := []string{}
	for _, item := range splitDNSServerFields(value) {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func plannedMetric(scheme DesktopScheme, snapshot network.Snapshot, mode string) (uint32, bool, error) {
	if mode == "wifi" {
		// 仅无线临时模式不调整有线跃点，有线恢复后由下一次同步重新计算。
		return 0, false, nil
	}
	if mode == "wired" {
		wired, err := snapshot.Adapter(scheme.WiredID)
		if err != nil {
			return 0, false, err
		}
		if !wired.Automatic && wired.Metric == 1 {
			return 1, false, nil
		}
		return 1, true, nil
	}
	if len(scheme.DefaultEgress) > 0 {
		// DefaultEgress ranks all eligible adapters together via ApplyDefaultEgress,
		// so legacy two-adapter MakePriorityPlan (which rejects swapping when #1
		// currently has Metric=1) must not block planning.
		if wired, err := snapshot.Adapter(scheme.WiredID); err == nil {
			return 1, wired.Automatic || wired.Metric != 1, nil
		}
		return 0, false, nil
	}
	if _, _, dualNIC := splitProxyAdapter(scheme, snapshot); !dualNIC {
		// Single-NIC split has no competing secondary physical line to rank against.
		return 0, false, nil
	}
	priority, err := network.MakePriorityPlan(snapshot, scheme.WiredID, scheme.WifiID)
	if err != nil {
		return 0, false, err
	}
	return priority.Desired, !priority.AlreadyApplied, nil
}

func plannedRoutes(dataRoot string, scheme DesktopScheme, snapshot network.Snapshot, ctx configurationContext, mode string) ([]PlannedRouteAction, error) {
	previous := peekProxyRouteState(filepath.Join(dataRoot, proxyRoutesFileName))
	if mode != "split" && mode != "wifi" {
		desired, _, err := desiredManagedRoutes(snapshot, mode, "", scheme.WiredName, nil, ctx.Resolved)
		if err != nil {
			return nil, err
		}
		return routeActions(previous.Routes, desired), nil
	}
	proxyEgressName := scheme.WifiName
	if mode == "split" {
		_, proxyEgressName, _ = splitProxyAdapter(scheme, snapshot)
	}
	desired, _, err := desiredManagedRoutes(snapshot, mode, proxyEgressName, scheme.WiredName, nil, ctx.Resolved)
	if err != nil {
		return nil, err
	}
	return routeActions(previous.Routes, desired), nil
}

func routeActions(previous, desired []ManagedNetworkRoute) []PlannedRouteAction {
	previousByKey := map[string]ManagedNetworkRoute{}
	for _, route := range previous {
		if route.Scope == "" {
			route.Scope = "proxy"
		}
		previousByKey[route.Scope+"|"+route.Prefix] = route
	}
	desiredByKey := map[string]ManagedNetworkRoute{}
	for _, route := range desired {
		desiredByKey[route.Scope+"|"+route.Prefix] = route
	}
	actions := []PlannedRouteAction{}
	for key, route := range previousByKey {
		if _, ok := desiredByKey[key]; !ok {
			actions = append(actions, routeAction("delete", route))
		}
	}
	for key, route := range desiredByKey {
		if old, ok := previousByKey[key]; !ok || !sameManagedRoute(old, route) {
			actions = append(actions, routeAction("add", route))
		}
	}
	sort.Slice(actions, func(i, j int) bool {
		if actions[i].Action != actions[j].Action {
			return actions[i].Action < actions[j].Action
		}
		return actions[i].Prefix < actions[j].Prefix
	})
	return actions
}

func routeAction(action string, route ManagedNetworkRoute) PlannedRouteAction {
	return PlannedRouteAction{
		Action: action, Scope: route.Scope, Prefix: route.Prefix,
		NextHop: route.NextHop, InterfaceName: route.InterfaceName,
	}
}

func plannedGuards(dataRoot string, scheme DesktopScheme, snapshot network.Snapshot, settings AppSettings, mode string) []PlannedGuardAction {
	actions := []PlannedGuardAction{}
	forwardingState, forwardingExists, forwardingErr := peekForwardingGuardState(filepath.Join(dataRoot, forwardingGuardFileName))
	if forwardingErr == nil {
		targets, _ := forwardingGuardTargetAdapters(settings, scheme, snapshot, mode)
		targetSet := make(map[string]bool, len(targets))
		var disableNames []string
		for _, adapter := range targets {
			targetSet[adapter.ID] = true
			if current, err := physicalForwarding(adapter.ID, nil); err == nil && current {
				label := adapter.Name
				if label == "" {
					label = adapter.ID
				}
				disableNames = append(disableNames, label)
			}
		}
		if len(disableNames) > 0 {
			actions = append(actions, PlannedGuardAction{Name: "出口保护", Enabled: true, Action: "关闭 IPv4 转发", Detail: strings.Join(disableNames, "、")})
		}
		if forwardingExists {
			var restoreIDs []string
			for _, entry := range forwardingState.activeEntries() {
				if settings.ProtectProxyEgress && targetSet[entry.AdapterID] {
					continue
				}
				if _, err := snapshot.Adapter(entry.AdapterID); err == nil {
					restoreIDs = append(restoreIDs, entry.AdapterID)
				}
			}
			if len(restoreIDs) > 0 {
				actions = append(actions, PlannedGuardAction{Name: "出口保护", Enabled: false, Action: "恢复 IPv4 转发", Detail: strings.Join(restoreIDs, "、")})
			}
		}
	}
	ipv6State, ipv6Exists, _ := peekIPv6EgressGuardState(filepath.Join(dataRoot, ipv6EgressGuardFileName))
	ipv6Enabled := ipv6GuardRequired(settings, mode, scheme.Mode, scheme)
	if ipv6Enabled {
		// 保护会阻止路由器通告重新安装默认路由；即使当前没有默认路由，
		// 也是一次可见的网卡设置变更，预览必须列出。
		defaults := ipv6DefaultRoutes(snapshot.IPv6Routes, []string{scheme.WiredID, scheme.WifiID})
		detail := "关闭网卡 IPv6 路由发现"
		if len(defaults) > 0 {
			detail += fmt.Sprintf("，移除 %d 条现有默认路由", len(defaults))
		}
		actions = append(actions, PlannedGuardAction{Name: "IPv6 出口保护", Enabled: true, Action: "关闭 IPv6 路由发现", Detail: detail})
	} else if ipv6Exists {
		detail := "网卡设置"
		if len(ipv6State.Routes) > 0 {
			detail = fmt.Sprintf("%d 条默认路由", len(ipv6State.Routes))
		}
		actions = append(actions, PlannedGuardAction{Name: "IPv6 出口保护", Enabled: false, Action: "恢复 IPv6 路由发现与默认路由", Detail: detail})
	}
	return actions
}

func (s AppSettings) DNSCompanyFallback(scheme DesktopScheme) string {
	if s.DNS != nil && s.DNS.Enabled {
		for _, item := range strings.Split(s.DNS.DirectServers, ",") {
			if address, err := netip.ParseAddr(strings.TrimSpace(item)); err == nil && address.Is4() {
				return address.String()
			}
		}
	}
	return strings.TrimSpace(scheme.CompanyDNS)
}

func DetectNetworkConflicts(snapshot network.Snapshot, scheme DesktopScheme) []NetworkConflict {
	return DetectNetworkConflictsWithSettings("", snapshot, scheme, AppSettings{})
}

// DetectNetworkConflictsWithSettings treats the default route of the proxy
// tunnel this program manages as expected, not as a conflict. The tunnel is
// identified by configuration or by adapter type plus fake-IP addressing;
// adapter names are deliberately ignored because they are operator-editable and
// vendor names are not a stable identity.
func DetectNetworkConflictsWithSettings(dataRoot string, snapshot network.Snapshot, scheme DesktopScheme, settings AppSettings) []NetworkConflict {
	conflicts := []NetworkConflict{}
	selected := map[string]bool{scheme.WiredID: true, scheme.WifiID: true}
	managedTunnel := ResolveProxyTunnel(dataRoot, snapshot, settings)
	isManagedTunnel := func(adapter network.Adapter) bool {
		if !managedTunnel.Online() {
			return false
		}
		if managedTunnel.Adapter.ID != "" && strings.EqualFold(managedTunnel.Adapter.ID, adapter.ID) {
			return true
		}
		return managedTunnel.Adapter.LUID != 0 && managedTunnel.Adapter.LUID == adapter.LUID
	}
	adapterByID := make(map[string]network.Adapter, len(snapshot.Adapters))
	defaultRouteByIface := make(map[string]network.Route, 8)
	for _, route := range snapshot.Routes {
		if route.Prefix == "0.0.0.0/0" {
			if _, exists := defaultRouteByIface[route.InterfaceID]; !exists {
				defaultRouteByIface[route.InterfaceID] = route
			}
		}
	}
	for _, adapter := range snapshot.Adapters {
		if _, exists := adapterByID[adapter.ID]; !exists {
			adapterByID[adapter.ID] = adapter
		}
		if adapter.Kind != "Virtual" || !adapter.Up || selected[adapter.ID] {
			continue
		}
		if isAnyNetRouterGatewayAdapter(adapter) || isManagedTunnel(adapter) ||
			(strings.TrimSpace(settings.ProxyTunnelInterface) == "" && isCandidateProxyTUN(dataRoot, snapshot, settings, adapter)) {
			continue
		}
		if route, ok := defaultRouteByIface[adapter.ID]; ok {
			conflicts = append(conflicts, NetworkConflict{
				Severity: "warning", Adapter: adapter.Name,
				Detail: fmt.Sprintf("虚拟网卡持有默认路由，可能抢占分流：next=%s metric=%d", route.NextHop, route.Metric),
			})
		}
	}
	for _, route := range snapshot.Routes {
		if route.Prefix == "0.0.0.0/0" || route.Prefix == "::/0" {
			continue
		}
		adapter, ok := adapterByID[route.InterfaceID]
		if !ok || adapter.Kind != "Virtual" || selected[adapter.ID] {
			continue
		}
		prefix, err := netip.ParsePrefix(route.Prefix)
		if err != nil || !prefix.Addr().IsPrivate() {
			continue
		}
		conflicts = append(conflicts, NetworkConflict{
			Severity: "info", Adapter: adapter.Name,
			Detail: "虚拟网卡持有网段 " + route.Prefix + "，已加入隧道排除",
		})
	}
	return uniqueConflicts(conflicts)
}

func uniqueConflicts(values []NetworkConflict) []NetworkConflict {
	seen := map[string]bool{}
	out := []NetworkConflict{}
	for _, value := range values {
		key := value.Severity + "|" + value.Adapter + "|" + value.Detail
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, value)
	}
	return out
}
