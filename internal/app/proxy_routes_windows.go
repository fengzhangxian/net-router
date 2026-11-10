package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"net-router/internal/logging"
	"net-router/internal/network"
	"net-router/internal/storage"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const proxyRoutesFileName = "proxy-routes.json"

type ManagedNetworkRoute struct {
	Scope          string
	Prefix         string
	NextHop        string
	InterfaceID    string
	InterfaceName  string
	InterfaceIndex uint32
}

type proxyRouteState struct {
	Version int
	Routes  []ManagedNetworkRoute
}

func desiredRoutes(snapshot network.Snapshot, interfaceName, scope string, endpoints []string, exactOnly bool) ([]ManagedNetworkRoute, error) {
	var adapter *network.Adapter
	for i := range snapshot.Adapters {
		if snapshot.Adapters[i].Name == interfaceName && snapshot.Adapters[i].Up {
			adapter = &snapshot.Adapters[i]
			break
		}
	}
	if adapter == nil {
		return nil, fmt.Errorf("%s 网卡未连接", interfaceName)
	}
	gateway := ""
	bestCost := ^uint32(0)
	for _, route := range snapshot.Routes {
		if route.InterfaceID != adapter.ID || route.Prefix != "0.0.0.0/0" {
			continue
		}
		address, err := netip.ParseAddr(route.NextHop)
		if err != nil || !address.Is4() || address.IsUnspecified() {
			continue
		}
		cost := route.Metric + adapter.Metric
		if cost < bestCost {
			gateway = address.String()
			bestCost = cost
		}
	}
	if gateway == "" {
		return nil, fmt.Errorf("%s 没有 IPv4 默认网关", interfaceName)
	}
	seen := make(map[string]bool)
	routes := make([]ManagedNetworkRoute, 0, len(endpoints))
	for _, endpoint := range endpoints {
		prefix, err := netip.ParsePrefix(endpoint)
		if err != nil || !prefix.Addr().Is4() || (exactOnly && prefix.Bits() != 32) {
			continue
		}
		prefix = prefix.Masked()
		key := prefix.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		routes = append(routes, ManagedNetworkRoute{
			Scope: scope, Prefix: key, NextHop: gateway, InterfaceID: adapter.ID, InterfaceName: adapter.Name, InterfaceIndex: adapter.Index,
		})
	}
	sort.Slice(routes, func(i, j int) bool { return routes[i].Prefix < routes[j].Prefix })
	return routes, nil
}

func sameManagedRoute(left, right ManagedNetworkRoute) bool {
	return left.Scope == right.Scope && left.Prefix == right.Prefix && left.NextHop == right.NextHop &&
		left.InterfaceID == right.InterfaceID && left.InterfaceIndex == right.InterfaceIndex
}

func desiredProxyRoutes(snapshot network.Snapshot, wifi string, endpoints []string) ([]ManagedNetworkRoute, error) {
	return desiredRoutes(snapshot, wifi, "proxy", endpoints, true)
}

func desiredDirectRoutes(snapshot network.Snapshot, wired string) ([]ManagedNetworkRoute, error) {
	endpoints := discoverOpenVPNPrefixes()
	return desiredRoutes(snapshot, wired, "direct", endpoints, false)
}

func desiredRuleRoutes(snapshot network.Snapshot, rules []ResolvedRouteRule) ([]ManagedNetworkRoute, []string) {
	routes := []ManagedNetworkRoute{}
	warnings := []string{}
	for _, resolved := range rules {
		scope := "rule:" + resolved.Rule.ID
		next, err := desiredRoutes(snapshot, resolved.Rule.TargetName, scope, resolved.Prefixes, false)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s：%s", resolved.Rule.Match, err))
			continue
		}
		routes = append(routes, next...)
	}
	return routes, warnings
}

func ReconcileNetworkRoutes(dataRoot string, snapshot network.Snapshot, wifi, wired string, proxyEndpoints []string) error {
	rules, err := (RouteRuleStore{Root: dataRoot}).Load()
	if err != nil {
		return err
	}
	resolved, _ := ResolveRouteRules(snapshot, rules, nil)
	_, err = ReconcileManagedRoutes(dataRoot, snapshot, "split", wifi, wired, proxyEndpoints, resolved, true)
	return err
}

func ReconcileManagedRoutes(dataRoot string, snapshot network.Snapshot, mode, wifi, wired string, proxyEndpoints []string, resolvedRules []ResolvedRouteRule, preserveProxyRoutes bool) ([]string, error) {
	return reconcileManagedRoutesWithOperator(dataRoot, snapshot, mode, wifi, wired, proxyEndpoints, resolvedRules, preserveProxyRoutes, windowsManagedRouteOperator{})
}

type managedRouteOperator interface {
	Add(network.Snapshot, ManagedNetworkRoute) error
	Delete(network.Snapshot, ManagedNetworkRoute) error
}

type managedRouteForceDeleter interface {
	ForceDelete(network.Snapshot, ManagedNetworkRoute) error
}

type windowsManagedRouteOperator struct{}

func (windowsManagedRouteOperator) Add(snapshot network.Snapshot, route ManagedNetworkRoute) error {
	return addManagedRoute(snapshot, route)
}

func (windowsManagedRouteOperator) Delete(snapshot network.Snapshot, route ManagedNetworkRoute) error {
	return deleteManagedRoute(snapshot, route)
}

func (windowsManagedRouteOperator) ForceDelete(snapshot network.Snapshot, route ManagedNetworkRoute) error {
	return forceDeleteManagedRoute(snapshot, route)
}

func desiredManagedRoutes(snapshot network.Snapshot, mode, wifi, wired string, proxyEndpoints []string, resolvedRules []ResolvedRouteRule) ([]ManagedNetworkRoute, []string, error) {
	if mode == "wifi" {
		return desiredWifiManagedRoutes(snapshot, wifi, wired, proxyEndpoints, resolvedRules)
	}
	direct, err := desiredDirectRoutes(snapshot, wired)
	if err != nil && len(resolvedRules) == 0 {
		return nil, nil, err
	}
	desired := append([]ManagedNetworkRoute{}, direct...)
	ruleRoutes, warnings := desiredRuleRoutes(snapshot, resolvedRules)
	desired = append(desired, ruleRoutes...)
	if len(proxyEndpoints) > 0 {
		proxy, err := desiredProxyRoutes(snapshot, wifi, proxyEndpoints)
		if err != nil {
			warnings = append(warnings, err.Error())
		} else {
			desired = append(desired, proxy...)
		}
	}
	return desired, warnings, nil
}

// desiredWifiManagedRoutes builds routes for the temporary wireless mode. The
// wireless line becomes the physical egress, so OpenVPN endpoints and proxy
// nodes are reached through Wi-Fi. Rules bound to the missing wired adapter
// are skipped instead of failing, while rules bound to other adapters (a VPN,
// for example) stay in place: leaving the office must not drop them.
func desiredWifiManagedRoutes(snapshot network.Snapshot, wifi, wired string, proxyEndpoints []string, resolvedRules []ResolvedRouteRule) ([]ManagedNetworkRoute, []string, error) {
	desired := []ManagedNetworkRoute{}
	warnings := []string{}
	direct, err := desiredDirectRoutes(snapshot, wifi)
	if err != nil {
		warnings = append(warnings, err.Error())
	} else {
		desired = append(desired, direct...)
	}
	ruleRoutes, ruleWarnings := desiredRuleRoutes(snapshot, wifiRouteRules(snapshot, wired, resolvedRules))
	desired = append(desired, ruleRoutes...)
	warnings = append(warnings, ruleWarnings...)
	if len(proxyEndpoints) > 0 {
		proxy, proxyErr := desiredProxyRoutes(snapshot, wifi, proxyEndpoints)
		if proxyErr != nil {
			warnings = append(warnings, proxyErr.Error())
		} else {
			desired = append(desired, proxy...)
		}
	}
	return desired, warnings, nil
}

// wifiRouteRules drops rules whose target is the wired adapter. Those targets
// are unreachable while the wireless line carries traffic; other targets such
// as VPN adapters remain valid.
func wifiRouteRules(snapshot network.Snapshot, wired string, rules []ResolvedRouteRule) []ResolvedRouteRule {
	wiredAdapter, wiredErr := adapterByIDOrName(snapshot, "", wired)
	kept := make([]ResolvedRouteRule, 0, len(rules))
	for _, resolved := range rules {
		targetID := resolved.Rule.TargetID
		if targetID == "" && resolved.Rule.TargetName != "" {
			if adapter, err := adapterByIDOrName(snapshot, "", resolved.Rule.TargetName); err == nil {
				targetID = adapter.ID
			}
		}
		if strings.EqualFold(strings.TrimSpace(resolved.Rule.TargetName), strings.TrimSpace(wired)) && wired != "" {
			continue
		}
		if wiredErr == nil && targetID == wiredAdapter.ID {
			continue
		}
		kept = append(kept, resolved)
	}
	return kept
}

func reconcileManagedRoutesWithOperator(
	dataRoot string,
	snapshot network.Snapshot,
	mode, wifi, wired string,
	proxyEndpoints []string,
	resolvedRules []ResolvedRouteRule,
	preserveProxyRoutes bool,
	operator managedRouteOperator,
) ([]string, error) {
	if !snapshot.Elevated {
		return nil, ErrElevationRequired
	}
	desired, warnings, err := desiredManagedRoutes(snapshot, mode, wifi, wired, proxyEndpoints, resolvedRules)
	if err != nil {
		return nil, err
	}
	statePath := filepath.Join(dataRoot, proxyRoutesFileName)
	previous := loadProxyRouteState(statePath)
	desiredByKey := make(map[string]ManagedNetworkRoute, len(desired))
	for _, route := range desired {
		desiredByKey[route.Scope+"|"+route.Prefix] = route
	}
	previousByKey := make(map[string]ManagedNetworkRoute, len(previous.Routes))
	for _, route := range previous.Routes {
		if route.Scope == "" {
			route.Scope = "proxy"
		}
		previousByKey[route.Scope+"|"+route.Prefix] = route
	}
	if preserveProxyRoutes && len(proxyEndpoints) == 0 {
		for _, route := range previous.Routes {
			if route.Scope == "proxy" || route.Scope == "" {
				if route.Scope == "" {
					route.Scope = "proxy"
				}
				desired = append(desired, route)
				desiredByKey[route.Scope+"|"+route.Prefix] = route
			}
		}
	}
	var undo []func() error
	rollback := func(cause error) error {
		var rollbackErrors []error
		for index := len(undo) - 1; index >= 0; index-- {
			if err := undo[index](); err != nil {
				rollbackErrors = append(rollbackErrors, err)
			}
		}
		if len(undo) == 0 {
			return cause
		}
		if len(rollbackErrors) == 0 {
			return fmt.Errorf("%w；已回滚本次路由变更", cause)
		}
		return errors.Join(cause, fmt.Errorf("路由回滚失败：%w", errors.Join(rollbackErrors...)))
	}

	for _, route := range previous.Routes {
		scope := route.Scope
		if scope == "" {
			scope = "proxy"
		}
		key := scope + "|" + route.Prefix
		if current, ok := desiredByKey[key]; ok && sameManagedRoute(current, route) {
			continue
		}
		existed := routeInSnapshot(snapshot, route)
		if err := operator.Delete(snapshot, route); err != nil {
			return warnings, rollback(fmt.Errorf("删除旧路由 %s 失败：%w", route.Prefix, err))
		}
		if existed {
			deleted := route
			undo = append(undo, func() error {
				return operator.Add(snapshot, deleted)
			})
		}
	}
	managed := make([]ManagedNetworkRoute, 0, len(desired))
	for _, route := range desired {
		if previous, ok := previousByKey[route.Scope+"|"+route.Prefix]; ok && sameManagedRoute(previous, route) && routeInSnapshot(snapshot, route) {
			managed = append(managed, route)
			continue
		}
		if routeInSnapshot(snapshot, route) {
			managed = append(managed, route)
			continue
		}
		if err := operator.Add(snapshot, route); err != nil {
			return warnings, rollback(fmt.Errorf("添加路由 %s 失败：%w", route.Prefix, err))
		}
		added := route
		undo = append(undo, func() error {
			if forceDeleter, ok := operator.(managedRouteForceDeleter); ok {
				return forceDeleter.ForceDelete(snapshot, added)
			}
			return operator.Delete(snapshot, added)
		})
		managed = append(managed, route)
	}
	if err := saveProxyRouteState(statePath, managed); err != nil {
		return warnings, rollback(fmt.Errorf("保存专用路由状态失败：%w", err))
	}
	return warnings, nil
}

func EnsureManagedRoutes(dataRoot string, snapshot network.Snapshot) (int, error) {
	if !snapshot.Elevated {
		return 0, ErrElevationRequired
	}
	statePath := filepath.Join(dataRoot, proxyRoutesFileName)
	state := loadProxyRouteState(statePath)
	repaired := 0
	var repairErrors []error
	for _, route := range state.Routes {
		if routeInSnapshot(snapshot, route) {
			continue
		}
		if err := addManagedRoute(snapshot, route); err != nil {
			repairErrors = append(repairErrors, err)
			continue
		}
		repaired++
	}
	return repaired, errors.Join(repairErrors...)
}

// peekProxyRouteState reads the managed route list without quarantining it.
// Diagnostics, previews, route queries and rollback snapshots must use this:
// renaming the list would forget routes that are still in the routing table.
func peekProxyRouteState(path string) proxyRouteState {
	raw, err := os.ReadFile(path)
	if err != nil {
		return proxyRouteState{Version: 1}
	}
	var state proxyRouteState
	if json.Unmarshal(raw, &state) != nil || state.Version != 1 {
		return proxyRouteState{Version: 1}
	}
	return state
}

func loadProxyRouteState(path string) proxyRouteState {
	raw, err := os.ReadFile(path)
	if err != nil {
		return proxyRouteState{Version: 1}
	}
	var state proxyRouteState
	if json.Unmarshal(raw, &state) != nil || state.Version != 1 {
		if _, quarantineErr := quarantineStateFile(path); quarantineErr == nil {
			logging.AppendRuntimeLog(filepath.Dir(path), "专用路由状态损坏，已隔离并重建")
		}
		return proxyRouteState{Version: 1}
	}
	return state
}

func saveProxyRouteState(path string, routes []ManagedNetworkRoute) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(proxyRouteState{Version: 1, Routes: routes}, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".proxy-routes-*")
	if err != nil {
		return err
	}
	tempPath := tmp.Name()
	defer os.Remove(tempPath)
	if _, err = tmp.Write(raw); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return storage.ReplaceFile(tempPath, path)
}

func addManagedRoute(snapshot network.Snapshot, route ManagedNetworkRoute) error {
	adapter, err := managedRouteAdapter(snapshot, route)
	if err != nil {
		return err
	}
	return (network.WindowsNetwork{}).AddRoute(network.Route{
		InterfaceID: adapter.ID,
		Prefix:      route.Prefix,
		NextHop:     route.NextHop,
		Metric:      1,
	})
}

func deleteManagedRoute(snapshot network.Snapshot, route ManagedNetworkRoute) error {
	if !routeInSnapshot(snapshot, route) {
		return nil
	}
	return forceDeleteManagedRoute(snapshot, route)
}

func forceDeleteManagedRoute(snapshot network.Snapshot, route ManagedNetworkRoute) error {
	adapter, err := managedRouteAdapter(snapshot, route)
	if err != nil {
		return err
	}
	return (network.WindowsNetwork{}).DeleteRoute(network.Route{
		InterfaceID: adapter.ID,
		Prefix:      route.Prefix,
		NextHop:     route.NextHop,
	})
}

func managedRouteAdapter(snapshot network.Snapshot, route ManagedNetworkRoute) (network.Adapter, error) {
	for _, adapter := range snapshot.Adapters {
		if route.InterfaceID != "" && adapter.ID == route.InterfaceID {
			return adapter, nil
		}
		if route.InterfaceID == "" && route.InterfaceIndex != 0 && adapter.Index == route.InterfaceIndex {
			return adapter, nil
		}
	}
	return network.Adapter{}, fmt.Errorf("找不到路由 %s 对应的网卡", route.Prefix)
}

func routeInSnapshot(snapshot network.Snapshot, route ManagedNetworkRoute) bool {
	for _, current := range snapshot.Routes {
		if current.Prefix == route.Prefix && current.NextHop == route.NextHop {
			if route.InterfaceID == "" || current.InterfaceID == route.InterfaceID {
				return true
			}
		}
	}
	return false
}

func routePrefixAndMask(prefix string) (string, string, error) {
	parsed, err := netip.ParsePrefix(prefix)
	if err != nil || !parsed.Addr().Is4() {
		return "", "", fmt.Errorf("无效 IPv4 路由：%s", prefix)
	}
	parsed = parsed.Masked()
	maskValue := uint32(0)
	if parsed.Bits() > 0 {
		maskValue = ^uint32(0) << (32 - parsed.Bits())
	}
	mask := netip.AddrFrom4([4]byte{
		byte(maskValue >> 24), byte(maskValue >> 16), byte(maskValue >> 8), byte(maskValue),
	}).String()
	return parsed.Addr().String(), mask, nil
}

func discoverOpenVPNPrefixes() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	root := filepath.Join(home, "OpenVPN", "config")
	seen := make(map[string]bool)
	_ = filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() || strings.ToLower(filepath.Ext(path)) != ".ovpn" {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 || fields[0] != "remote" {
				continue
			}
			address, err := netip.ParseAddr(fields[1])
			if err == nil && address.Is4() && !address.IsLoopback() && !address.IsPrivate() {
				seen[address.String()+"/32"] = true
			}
		}
		return nil
	})
	prefixes := make([]string, 0, len(seen))
	for prefix := range seen {
		prefixes = append(prefixes, prefix)
	}
	sort.Strings(prefixes)
	return prefixes
}
