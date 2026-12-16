package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net-router/internal/logging"
	"net-router/internal/network"
	"net-router/internal/storage"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// overlapLogMu guards overlapLogged, which remembers the existing overlaps
// already written per data directory. Reconcile runs on every inspection and
// every refresh; without this the same message would be appended for each run.
var (
	overlapLogMu  sync.Mutex
	overlapLogged = map[string]map[string]bool{}
)

// logNewRouteOverlaps writes an existing overlap once and stays silent while
// the same set keeps recurring, so the runtime log records the state change
// instead of the reload cadence.
func logNewRouteOverlaps(root string, conflicts []ManagedRouteConflict) {
	overlapLogMu.Lock()
	if len(conflicts) == 0 {
		delete(overlapLogged, root)
		overlapLogMu.Unlock()
		return
	}
	logged := overlapLogged[root]
	if logged == nil {
		logged = map[string]bool{}
		overlapLogged[root] = logged
	}
	fresh := make([]string, 0, len(conflicts))
	stillCurrent := make(map[string]bool, len(conflicts))
	for _, conflict := range conflicts {
		key := managedRouteConflictKey(conflict)
		stillCurrent[key] = true
		if !logged[key] {
			logged[key] = true
			fresh = append(fresh, conflict.String())
		}
	}
	// Drop entries that no longer overlap so a later recurrence is reported again.
	for key := range logged {
		if !stillCurrent[key] {
			delete(logged, key)
		}
	}
	overlapLogMu.Unlock()
	for _, text := range fresh {
		logging.AppendRuntimeLog(root, "既有路由重叠："+text)
	}
}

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
	Version                    int
	Routes                     []ManagedNetworkRoute
	Conflicts                  []string `json:"Conflicts,omitempty"`
	ConflictHistoryInitialized bool     `json:"ConflictHistoryInitialized,omitempty"`
}

// managedRouteConflictKey tracks changes to the bound egress and next hops.
// External adapter LUIDs/IDs/indexes can change during a reconnect; retain its
// display name so that reconnect alone does not replay an unchanged overlap.
func managedRouteConflictKey(conflict ManagedRouteConflict) string {
	target := conflict.Desired.InterfaceID
	if target == "" {
		target = conflict.Desired.InterfaceName
	}
	key, _ := json.Marshal([]string{
		conflict.Desired.Scope,
		conflict.Desired.Prefix,
		target,
		conflict.Desired.NextHop,
		conflict.External.Prefix,
		conflict.External.InterfaceName,
		conflict.External.NextHop,
		conflict.Reason,
	})
	return string(key)
}

func desiredRoutes(snapshot network.Snapshot, interfaceName, scope string, endpoints []string, exactOnly bool) ([]ManagedNetworkRoute, error) {
	return desiredRoutesForAdapter(snapshot, "", interfaceName, scope, endpoints, exactOnly)
}

func desiredRoutesForAdapter(snapshot network.Snapshot, interfaceID, interfaceName, scope string, endpoints []string, exactOnly bool) ([]ManagedNetworkRoute, error) {
	adapter, err := stableRouteAdapter(snapshot, interfaceID, interfaceName)
	if err != nil {
		return nil, err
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
		gateway, err := routeGatewayForPrefix(snapshot, adapter, prefix)
		if err != nil {
			return nil, err
		}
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

func desiredRuleRoutes(snapshot network.Snapshot, rules []ResolvedRouteRule) ([]ManagedNetworkRoute, []string) {
	routes := []ManagedNetworkRoute{}
	warnings := []string{}
	for _, resolved := range rules {
		scope := "rule:" + resolved.Rule.ID
		next, err := desiredRoutesForAdapter(snapshot, resolved.Rule.TargetID, resolved.Rule.TargetName, scope, resolved.Prefixes, false)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s：%s", resolved.Rule.Match, err))
			continue
		}
		routes = append(routes, next...)
	}
	return routes, warnings
}

func ReconcileNetworkRoutes(dataRoot string, snapshot network.Snapshot, wifi, wired string, proxyEndpoints []string) error {
	if err := requireNetworkResourceWriter(); err != nil {
		return err
	}
	rules, err := (RouteRuleStore{Root: dataRoot}).LoadOrRepair()
	if err != nil {
		return err
	}
	settings, err := (AppSettingsStore{Root: dataRoot}).Load()
	if err != nil {
		return err
	}
	runtimeName := existingFlClashRuntimeName(dataRoot, flClashRuntimeName("split"))
	resolved, _ := ResolveRouteRulesWithOptions(snapshot, rules, nil, RouteResolutionOptions{
		FakeIPRanges: flClashRuntimeFakeIPRangeValues(dataRoot, runtimeName, settings.FakeIPRanges),
	})
	_, err = ReconcileManagedRoutes(dataRoot, snapshot, "split", wifi, wired, proxyEndpoints, resolved, true)
	return err
}

func ReconcileManagedRoutes(dataRoot string, snapshot network.Snapshot, mode, wifi, wired string, proxyEndpoints []string, resolvedRules []ResolvedRouteRule, preserveProxyRoutes bool) ([]string, error) {
	if err := requireNetworkResourceWriter(); err != nil {
		return nil, err
	}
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
	// Snapshot-derived exclusions already have native routes. Do not rebind
	// gateways or VPN local networks to the selected physical egress.
	desired := []ManagedNetworkRoute{}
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
// wireless line becomes the physical egress for proxy nodes. Native gateway
// routes retain their original interfaces. Rules bound to the missing wired adapter
// are skipped instead of failing, while rules bound to other adapters (a VPN,
// for example) stay in place: leaving the office must not drop them.
func desiredWifiManagedRoutes(snapshot network.Snapshot, wifi, wired string, proxyEndpoints []string, resolvedRules []ResolvedRouteRule) ([]ManagedNetworkRoute, []string, error) {
	desired := []ManagedNetworkRoute{}
	warnings := []string{}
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
		if resolved.Rule.TargetID == "" && strings.EqualFold(strings.TrimSpace(resolved.Rule.TargetName), strings.TrimSpace(wired)) && wired != "" {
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
	statePath := filepath.Join(dataRoot, proxyRoutesFileName)
	previous := loadProxyRouteState(statePath)
	planning := snapshotWithoutManagedRoutes(snapshot, previous.Routes)
	desired, warnings, err := desiredManagedRoutes(planning, mode, wifi, wired, proxyEndpoints, resolvedRules)
	if err != nil {
		return nil, err
	}
	return reconcileDesiredRoutesWithOperator(statePath, snapshot, desired, previous, warnings, preserveProxyRoutes && len(proxyEndpoints) == 0, operator)
}

func reconcileDesiredRoutesWithOperator(statePath string, snapshot network.Snapshot, desired []ManagedNetworkRoute, previous proxyRouteState, warnings []string, preserveProxyRoutes bool, operator managedRouteOperator) ([]string, error) {
	var publicationErr error
	desired, publicationErr = mergeManagedDNSRoutes(filepath.Dir(statePath), desired)
	if publicationErr != nil {
		return warnings, publicationErr
	}
	knownConflicts := make(map[string]bool, len(previous.Conflicts))
	for _, key := range previous.Conflicts {
		knownConflicts[key] = true
	}
	// Older state files have no conflict history. Treat an overlap on a route we
	// already owned as existing so an upgrade does not replay the whole backlog
	// into the status bar once; genuinely new desired routes still warn.
	previouslyOwned := make(map[string]bool, len(previous.Routes))
	for _, route := range previous.Routes {
		previouslyOwned[route.Scope+"|"+route.Prefix] = true
	}
	conflictKeys := []string{}
	seenConflicts := make(map[string]bool)
	existingConflicts := make([]ManagedRouteConflict, 0, 4)
	for _, conflict := range DetectManagedRouteConflicts(snapshot, desired, previous.Routes) {
		key := managedRouteConflictKey(conflict)
		if seenConflicts[key] {
			continue
		}
		seenConflicts[key] = true
		conflictKeys = append(conflictKeys, key)
		// A more-specific route on an active VPN tunnel (for example a /32 or /16
		// OpenVPN route inside a broad /8 or /9 corporate range) is expected VPN
		// split-tunneling rather than an actionable user error. Keep it in the
		// runtime log instead of showing an orange warning banner on Overview.
		if conflict.Reason == "更具体的外部路由优先" {
			if extAdapter, extErr := snapshot.Adapter(conflict.External.InterfaceID); extErr == nil && network.IsTunnel(extAdapter) {
				existingConflicts = append(existingConflicts, conflict)
				continue
			}
		}
		existing := knownConflicts[key] ||
			(!previous.ConflictHistoryInitialized && len(previous.Conflicts) == 0 && previouslyOwned[conflict.Desired.Scope+"|"+conflict.Desired.Prefix])
		if existing {
			// The same overlap was already shown on an earlier apply. Keep it in
			// the runtime log instead of flooding the status bar on every reload.
			existingConflicts = append(existingConflicts, conflict)
			continue
		}
		warnings = append(warnings, conflict.String())
	}
	logNewRouteOverlaps(filepath.Dir(statePath), existingConflicts)
	desiredByKey := make(map[string]ManagedNetworkRoute, len(desired))
	for _, route := range desired {
		desiredByKey[managedPhysicalKey(route)] = route
	}
	previousByKey := make(map[string]ManagedNetworkRoute, len(previous.Routes))
	for _, route := range previous.Routes {
		if route.Scope == "" {
			route.Scope = "proxy"
		}
		previousByKey[managedPhysicalKey(route)] = route
	}
	snapshotRoutes := buildRouteSnapshotIndex(snapshot)
	if preserveProxyRoutes {
		desiredPrefixes := make(map[string]bool, len(desired))
		for _, route := range desired {
			desiredPrefixes[route.Prefix] = true
		}
		for _, route := range previous.Routes {
			if route.Scope == "proxy" || route.Scope == "" {
				if route.Scope == "" {
					route.Scope = "proxy"
				}
				// Only keep an earlier proxy route when its interface is still up,
				// the route still exists in Windows, and no current access rule
				// has claimed that prefix on another adapter.
				if desiredPrefixes[route.Prefix] || !snapshotRoutes.contains(route) || !adapterCarriesTraffic(snapshot, route.InterfaceID) {
					continue
				}
				desired = append(desired, route)
				desiredByKey[managedPhysicalKey(route)] = route
				desiredPrefixes[route.Prefix] = true
			}
		}
	}
	// Validate the complete plan, including preserved routes, before any mutation.
	byPrefix := make(map[string]ManagedNetworkRoute)
	for _, route := range desired {
		if other, ok := byPrefix[route.Prefix]; ok && managedPhysicalKey(other) != managedPhysicalKey(route) {
			return warnings, fmt.Errorf("路由前缀 %s 存在不同出口：%s / %s", route.Prefix, managedPhysicalKey(other), managedPhysicalKey(route))
		}
		byPrefix[route.Prefix] = route
	}
	liveOwned := make(map[string]ManagedNetworkRoute)
	for _, route := range previous.Routes {
		if snapshotRoutes.contains(route) {
			liveOwned[managedPhysicalKey(route)] = route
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
		// Keep ownership of any additions whose rollback failed, so the next
		// reconciliation can remove them instead of mistaking them for external routes.
		remaining := make([]ManagedNetworkRoute, 0, len(liveOwned))
		for _, route := range liveOwned {
			remaining = append(remaining, route)
		}
		sort.Slice(remaining, func(i, j int) bool { return managedPhysicalKey(remaining[i]) < managedPhysicalKey(remaining[j]) })
		if err := saveProxyRouteState(statePath, remaining, previous.Conflicts...); err != nil {
			rollbackErrors = append(rollbackErrors, fmt.Errorf("保存回滚后所有权失败：%w", err))
		}
		return errors.Join(cause, fmt.Errorf("路由回滚失败：%w", errors.Join(rollbackErrors...)))
	}

	deletedKeys := make(map[string]bool)
	for _, route := range previous.Routes {
		key := managedPhysicalKey(route)
		if _, ok := desiredByKey[key]; ok || deletedKeys[key] {
			continue
		}
		deletedKeys[key] = true
		existed := snapshotRoutes.contains(route)
		if !existed {
			continue
		}
		if err := operator.Delete(snapshot, route); err != nil {
			return warnings, rollback(fmt.Errorf("删除旧路由 %s 失败：%w", route.Prefix, err))
		}
		delete(liveOwned, key)
		if existed {
			deleted := route
			undo = append(undo, func() error {
				if err := operator.Add(snapshot, deleted); err != nil {
					return err
				}
				liveOwned[managedPhysicalKey(deleted)] = deleted
				return nil
			})
		}
	}
	managed := make([]ManagedNetworkRoute, 0, len(desired))
	addedKeys := make(map[string]bool)
	for _, route := range desired {
		key := managedPhysicalKey(route)
		_, owned := previousByKey[key]
		if addedKeys[key] || (owned && snapshotRoutes.contains(route)) {
			managed = append(managed, route)
			continue
		}
		if snapshotRoutes.contains(route) {
			// An external route satisfies the rule but never becomes ours to delete.
			continue
		}
		if err := operator.Add(snapshot, route); err != nil {
			return warnings, rollback(fmt.Errorf("添加路由 %s 失败：%w", route.Prefix, err))
		}
		addedKeys[key] = true
		liveOwned[key] = route
		added := route
		undo = append(undo, func() error {
			var err error
			if forceDeleter, ok := operator.(managedRouteForceDeleter); ok {
				err = forceDeleter.ForceDelete(snapshot, added)
			} else {
				current := snapshot
				current.Routes = append(append([]network.Route{}, snapshot.Routes...), network.Route{InterfaceID: added.InterfaceID, Prefix: added.Prefix, NextHop: added.NextHop})
				err = operator.Delete(current, added)
			}
			if err == nil {
				delete(liveOwned, managedPhysicalKey(added))
			}
			return err
		})
		managed = append(managed, route)
	}
	if !previous.ConflictHistoryInitialized || !managedRouteListsEqual(previous.Routes, managed) || !stringSlicesEqual(previous.Conflicts, conflictKeys) {
		if err := saveProxyRouteState(statePath, managed, conflictKeys...); err != nil {
			return warnings, rollback(fmt.Errorf("保存专用路由状态失败：%w", err))
		}
	}
	return warnings, nil
}

func managedRouteListsEqual(a, b []ManagedNetworkRoute) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func EnsureManagedRoutes(dataRoot string, snapshot network.Snapshot) (int, error) {
	if err := requireNetworkResourceWriter(); err != nil {
		return 0, err
	}
	return ensureManagedRoutesWithOperator(dataRoot, snapshot, windowsManagedRouteOperator{})
}

func ensureManagedRoutesWithOperator(dataRoot string, snapshot network.Snapshot, operator managedRouteOperator) (int, error) {
	if !snapshot.Elevated {
		return 0, ErrElevationRequired
	}
	statePath := filepath.Join(dataRoot, proxyRoutesFileName)
	state := loadProxyRouteState(statePath)
	planning := snapshotWithoutManagedRoutes(snapshot, state.Routes)
	snapshotRoutes := buildRouteSnapshotIndex(snapshot)
	desired := make([]ManagedNetworkRoute, 0, len(state.Routes))
	changes := make(map[string]bool)
	for _, route := range state.Routes {
		next, err := desiredRoutesForAdapter(planning, route.InterfaceID, route.InterfaceName, route.Scope, []string{route.Prefix}, false)
		if err != nil {
			return 0, fmt.Errorf("刷新托管路由 %s 失败：%w", route.Prefix, err)
		}
		if len(next) != 1 {
			return 0, fmt.Errorf("无效托管路由 %s", route.Prefix)
		}
		desired = append(desired, next[0])
		if !snapshotRoutes.contains(next[0]) {
			changes[managedPhysicalKey(next[0])] = true
		}
	}
	_, err := reconcileDesiredRoutesWithOperator(statePath, snapshot, desired, state, nil, false, operator)
	if err != nil {
		return 0, err
	}
	return len(changes), nil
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

func saveProxyRouteState(path string, routes []ManagedNetworkRoute, conflicts ...string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(proxyRouteState{Version: 1, Routes: routes, Conflicts: uniqueStrings(conflicts), ConflictHistoryInitialized: true}, "", "  ")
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
	return network.DefaultNetwork().AddRoute(network.Route{
		InterfaceID: adapter.ID,
		LUID:        adapter.LUID,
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
	return network.DefaultNetwork().DeleteRoute(network.Route{
		InterfaceID: adapter.ID,
		LUID:        adapter.LUID,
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

type routeLookupKey struct {
	interfaceID string
	prefix      string
	nextHop     string
}

type routeLookupAnyIfaceKey struct {
	prefix  string
	nextHop string
}

type routeSnapshotIndex struct {
	byIface  map[routeLookupKey]struct{}
	anyIface map[routeLookupAnyIfaceKey]struct{}
}

func buildRouteSnapshotIndex(snapshot network.Snapshot) routeSnapshotIndex {
	n := len(snapshot.Routes)
	idx := routeSnapshotIndex{
		byIface:  make(map[routeLookupKey]struct{}, n),
		anyIface: make(map[routeLookupAnyIfaceKey]struct{}, n),
	}
	for _, current := range snapshot.Routes {
		idx.byIface[routeLookupKey{
			interfaceID: current.InterfaceID,
			prefix:      current.Prefix,
			nextHop:     current.NextHop,
		}] = struct{}{}
		idx.anyIface[routeLookupAnyIfaceKey{
			prefix:  current.Prefix,
			nextHop: current.NextHop,
		}] = struct{}{}
	}
	return idx
}

func (idx routeSnapshotIndex) contains(route ManagedNetworkRoute) bool {
	if route.InterfaceID == "" {
		_, ok := idx.anyIface[routeLookupAnyIfaceKey{
			prefix:  route.Prefix,
			nextHop: route.NextHop,
		}]
		return ok
	}
	_, ok := idx.byIface[routeLookupKey{
		interfaceID: route.InterfaceID,
		prefix:      route.Prefix,
		nextHop:     route.NextHop,
	}]
	return ok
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

// discoverDirectExclusionPrefixes uses only snapshot identities and kinds.
// Virtual includes both VPN and proxy adapters: retain local subnets and
// gateway hosts, never their route destinations (which may be TUN captures).
func discoverDirectExclusionPrefixes(snapshot network.Snapshot) []string {
	seen := make(map[string]bool)
	physical := make(map[string]bool)
	add := func(value string) {
		if prefix, err := netip.ParsePrefix(value); err == nil && prefix.Bits() > 0 && usableDirectAddress(prefix.Addr()) {
			seen[prefix.Masked().String()] = true
		}
	}
	for _, adapter := range snapshot.Adapters {
		if !adapter.Up {
			continue
		}
		switch adapter.Kind {
		case "Ethernet", "Wi-Fi":
			if adapter.ID != "" {
				physical[adapter.ID] = true
			}
		case "Virtual":
			for _, address := range adapter.Addresses {
				if prefix, err := netip.ParsePrefix(address); err == nil && prefix.Bits() > 1 && usableDirectAddress(prefix.Addr()) {
					add(address)
					if adapter.ID != "" {
						physical[adapter.ID] = true
					}
				}
			}
		}
	}
	for _, routes := range [][]network.Route{snapshot.Routes, snapshot.IPv6Routes} {
		for _, route := range routes {
			if !physical[route.InterfaceID] {
				continue
			}
			hop, err := netip.ParseAddr(route.NextHop)
			if err != nil || !usableDirectAddress(hop) {
				continue
			}
			hop = hop.WithZone("").Unmap()
			add(netip.PrefixFrom(hop, hop.BitLen()).String())
		}
	}
	prefixes := make([]string, 0, len(seen))
	for prefix := range seen {
		prefixes = append(prefixes, prefix)
	}
	sort.Strings(prefixes)
	return prefixes
}

func usableDirectAddress(address netip.Addr) bool {
	return address.IsValid() && !address.IsUnspecified() && !address.IsMulticast() && !address.IsLoopback()
}

// resolveDirectExclusions merges automatic exclusions with the saved user list.
// A lookup failure is a warning; all other usable entries still take effect.
func resolveDirectExclusions(snapshot network.Snapshot, extra string, lookup func(context.Context, string) ([]netip.Addr, error)) ([]string, []string) {
	prefixes := discoverDirectExclusionPrefixes(snapshot)
	warnings := []string{}
	entries, err := normalizeAdditionalDirectExclusions(extra)
	if err != nil {
		return prefixes, []string{err.Error()}
	}
	useCache := lookup == nil
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	var domainHosts []string
	for _, entry := range strings.Split(entries, "\n") {
		if entry == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(entry); err == nil {
			prefixes = append(prefixes, prefix.String())
			continue
		}
		domainHosts = append(domainHosts, entry)
	}
	if len(domainHosts) > 0 {
		type hostResult struct {
			prefixes []string
			warning  string
		}
		results := make([]hostResult, len(domainHosts))
		var wg sync.WaitGroup
		for i, host := range domainHosts {
			i, host := i, host
			wg.Add(1)
			go func() {
				defer wg.Done()
				var addresses []netip.Addr
				var err error
				if useCache {
					addresses, err = lookupDirectExclusionCached(host, lookup)
				} else {
					ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
					addresses, err = lookup(ctx, host)
					cancel()
				}
				var resolved []string
				for _, address := range addresses {
					if usableDirectAddress(address) {
						address = address.WithZone("").Unmap()
						resolved = append(resolved, netip.PrefixFrom(address, address.BitLen()).String())
					}
				}
				if err != nil || len(resolved) == 0 {
					results[i].warning = fmt.Sprintf("额外直连排除：域名 %s 解析失败", host)
					return
				}
				results[i].prefixes = resolved
			}()
		}
		wg.Wait()
		for _, r := range results {
			prefixes = append(prefixes, r.prefixes...)
			if r.warning != "" {
				warnings = append(warnings, r.warning)
			}
		}
	}
	prefixes = uniqueStrings(prefixes)
	sort.Strings(prefixes)
	return prefixes, warnings
}

type directExclusionDNSEntry struct {
	addrs     []netip.Addr
	fetchedAt time.Time
}

var (
	directExclusionCacheMu sync.Mutex
	directExclusionCache   = make(map[string]directExclusionDNSEntry)
)

func invalidateDirectExclusionCache() {
	directExclusionCacheMu.Lock()
	directExclusionCache = make(map[string]directExclusionDNSEntry)
	directExclusionCacheMu.Unlock()
}

func lookupDirectExclusionCached(host string, lookup func(context.Context, string) ([]netip.Addr, error)) ([]netip.Addr, error) {
	directExclusionCacheMu.Lock()
	if entry, ok := directExclusionCache[host]; ok && time.Since(entry.fetchedAt) < 5*time.Minute {
		addrs := append([]netip.Addr(nil), entry.addrs...)
		directExclusionCacheMu.Unlock()
		return addrs, nil
	}
	directExclusionCacheMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	addrs, err := lookup(ctx, host)
	if err == nil && len(addrs) > 0 {
		now := time.Now()
		directExclusionCacheMu.Lock()
		if len(directExclusionCache) >= 256 {
			for k, entry := range directExclusionCache {
				if now.Sub(entry.fetchedAt) >= 5*time.Minute {
					delete(directExclusionCache, k)
				}
			}
			if len(directExclusionCache) >= 256 {
				directExclusionCache = make(map[string]directExclusionDNSEntry)
			}
		}
		directExclusionCache[host] = directExclusionDNSEntry{addrs: append([]netip.Addr(nil), addrs...), fetchedAt: now}
		directExclusionCacheMu.Unlock()
	}
	return addrs, err
}
