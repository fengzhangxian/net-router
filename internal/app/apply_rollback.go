package app

import (
	"errors"
	"fmt"
	"net-router/internal/network"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type applyRollbackContext struct {
	root                 string
	scheme               DesktopScheme
	settings             AppSettings
	previousMode         string
	effectiveMode        string
	previousProxy        proxyRouteState
	appliedProxy         proxyRouteState
	previousForward      forwardingGuardState
	forwardingExisted    bool
	forwardingValue      bool
	forwardingKnown      bool
	forwardingValues     map[string]bool
	appliedForward       forwardingGuardState
	appliedForwardExists bool
	previousRuntime      string
	previousIPv6         ipv6EgressGuardState
	ipv6Existed          bool
	appliedIPv6          ipv6EgressGuardState
	// flClashTouched is set once the sync starts loading a runtime. Earlier
	// failures leave FlClash untouched, so rollback must not reload it.
	flClashTouched bool
}

func newApplyRollbackContext(root string, scheme DesktopScheme, settings AppSettings, previousMode, effectiveMode string, snapshot network.Snapshot) applyRollbackContext {
	previousRuntime := ""
	if !settings.ProxyCoreDisabled && !settings.GatewayEnabled {
		previousRuntime = activeFlClashRuntime(root)
	}
	ctx := applyRollbackContext{
		root:            root,
		scheme:          scheme,
		settings:        settings,
		previousMode:    previousMode,
		effectiveMode:   effectiveMode,
		previousProxy:   peekProxyRouteState(filepath.Join(root, proxyRoutesFileName)),
		previousRuntime: previousRuntime,
	}
	if previousMode == "" {
		ctx.previousMode = scheme.Mode
	}
	ctx.previousForward, ctx.forwardingExisted, _ = peekForwardingGuardState(filepath.Join(root, forwardingGuardFileName))
	ctx.previousIPv6, ctx.ipv6Existed, _ = peekIPv6EgressGuardState(filepath.Join(root, ipv6EgressGuardFileName))
	ctx.forwardingValues = make(map[string]bool)
	for _, id := range []string{scheme.WiredID, scheme.WifiID} {
		if id == "" {
			continue
		}
		if adapter, err := snapshot.Adapter(id); err == nil {
			if value, readErr := physicalForwarding(adapter.ID, nil); readErr == nil {
				// Only restore values that were actually read; a failed read must
				// not make rollback write forwarding=false to an untouched NIC.
				ctx.forwardingValues[adapter.ID] = value
				if adapter.ID == scheme.WiredID {
					ctx.forwardingValue, ctx.forwardingKnown = value, true
				}
			}
		}
	}
	return ctx
}

func (c *applyRollbackContext) captureAppliedState() {
	c.appliedProxy = peekProxyRouteState(filepath.Join(c.root, proxyRoutesFileName))
	c.appliedForward, c.appliedForwardExists, _ = peekForwardingGuardState(filepath.Join(c.root, forwardingGuardFileName))
	c.appliedIPv6, _, _ = peekIPv6EgressGuardState(filepath.Join(c.root, ipv6EgressGuardFileName))
}

var persistedRuntimeNameCache = struct {
	mu      sync.Mutex
	path    string
	size    int64
	modNano int64
	name    string
	valid   bool
}{}

// persistedFlClashRuntimeName returns the runtime recorded as active without
// touching the controller. It is used when a caller already knows which
// runtime it is judging and only needs a fallback when that file is absent.
func persistedFlClashRuntimeName(root string) string {
	path := filepath.Join(root, flClashAppliedRuntimeFileName)
	info, statErr := os.Stat(path)
	if statErr != nil {
		return ""
	}
	size, modNano := info.Size(), info.ModTime().UnixNano()
	persistedRuntimeNameCache.mu.Lock()
	if persistedRuntimeNameCache.valid &&
		persistedRuntimeNameCache.path == path &&
		persistedRuntimeNameCache.size == size &&
		persistedRuntimeNameCache.modNano == modNano {
		name := persistedRuntimeNameCache.name
		persistedRuntimeNameCache.mu.Unlock()
		return name
	}
	persistedRuntimeNameCache.mu.Unlock()

	state, err := loadFlClashAppliedRuntimes(path)
	if err != nil {
		// Do not poison the cache on transient file read/sharing errors.
		return ""
	}
	name := ""
	if len(state.Runtimes) > 0 && isFlClashRuntimeName(state.CurrentRuntime) && state.Runtimes[state.CurrentRuntime].SHA256 != "" {
		name = state.CurrentRuntime
	}
	persistedRuntimeNameCache.mu.Lock()
	persistedRuntimeNameCache.path = path
	persistedRuntimeNameCache.size = size
	persistedRuntimeNameCache.modNano = modNano
	persistedRuntimeNameCache.name = name
	persistedRuntimeNameCache.valid = true
	persistedRuntimeNameCache.mu.Unlock()
	return name
}

func existingFlClashRuntimeName(root, preferred string) string {
	if preferred != "" {
		if _, err := os.Stat(filepath.Join(root, preferred)); err == nil {
			return preferred
		}
	}
	return persistedFlClashRuntimeName(root)
}

// Inspect the controller before changing it: the persisted scheme may already
// describe the requested mode, not the runtime that FlClash is running.
func activeFlClashRuntime(root string) string {
	state, err := loadFlClashAppliedRuntimes(filepath.Join(root, flClashAppliedRuntimeFileName))
	if err != nil || len(state.Runtimes) == 0 {
		return ""
	}
	if name := persistedFlClashRuntimeName(root); name != "" {
		return name
	}
	// Older state files do not identify the active runtime. Inspect the
	// controller rather than guessing from timestamps or the desired scheme.
	controller, err := configuredFlClashController(root)
	if err != nil {
		return ""
	}
	return matchingFlClashRuntime(root, controller, newFlClashHTTPClient(2*time.Second))
}

func matchingFlClashRuntime(root string, controller flClashController, client *http.Client) string {
	state, err := loadFlClashAppliedRuntimes(filepath.Join(root, flClashAppliedRuntimeFileName))
	if err != nil || len(state.Runtimes) == 0 {
		return ""
	}
	for _, name := range flClashRuntimeNames() {
		if state.Runtimes[name].SHA256 == "" {
			continue
		}
		raw, readErr := os.ReadFile(filepath.Join(root, name))
		if readErr != nil {
			continue
		}
		expected, parseErr := parseFlClashExpectedRuntime(raw)
		if parseErr != nil {
			continue
		}
		matched, matchErr := controllerRuntimeMatches(client, controller, expected)
		if matchErr == nil && matched {
			return name
		}
	}
	return ""
}

func (c applyRollbackContext) restore() error {
	// Files have already been restored. Retain both generations until network
	// recovery succeeds, including when obtaining a fresh snapshot fails.
	path := filepath.Join(c.root, proxyRoutesFileName)
	pending := append(append([]ManagedNetworkRoute{}, c.previousProxy.Routes...), c.appliedProxy.Routes...)
	if err := saveProxyRouteState(path, pending); err != nil {
		return fmt.Errorf("保存待回滚路由所有权失败：%w", err)
	}
	snapshot, err := network.DefaultNetwork().Snapshot()
	if err != nil {
		return err
	}
	var errs []error
	if err = restoreManagedRouteStateWithOperator(path, snapshot, c.appliedProxy, c.previousProxy, windowsManagedRouteOperator{}); err != nil {
		errs = append(errs, err)
	}
	if err = c.restoreForwarding(snapshot); err != nil {
		errs = append(errs, err)
	}
	if err = c.restoreIPv6(snapshot); err != nil {
		errs = append(errs, err)
	}
	if err = c.restoreFlClashRuntime(); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

func (c applyRollbackContext) restoreForwarding(snapshot network.Snapshot) error {
	return c.restoreForwardingWith(snapshot, physicalForwarding)
}

func (c applyRollbackContext) restoreForwardingWith(snapshot network.Snapshot, access func(string, *bool) (bool, error)) error {
	var errs []error
	prevEntries := c.previousForward.activeEntries()
	prevSet := make(map[string]bool, len(prevEntries))
	for _, entry := range prevEntries {
		prevSet[entry.AdapterID] = true
	}
	if c.appliedForwardExists {
		for _, entry := range c.appliedForward.activeEntries() {
			if prevSet[entry.AdapterID] {
				continue
			}
			val := entry.Original
			if _, err := access(entry.AdapterID, &val); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if c.forwardingExisted && len(prevEntries) > 0 {
		disabled := false
		for _, entry := range prevEntries {
			if _, err := access(entry.AdapterID, &disabled); err != nil {
				errs = append(errs, err)
			}
		}
	} else if len(c.forwardingValues) > 0 {
		for id, val := range c.forwardingValues {
			if _, err := snapshot.Adapter(id); err != nil {
				continue
			}
			v := val
			if _, err := access(id, &v); err != nil {
				errs = append(errs, err)
			}
		}
	} else if adapter, err := snapshot.Adapter(c.scheme.WiredID); err == nil && c.forwardingKnown {
		if _, err := access(adapter.ID, &c.forwardingValue); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (c applyRollbackContext) restoreIPv6(snapshot network.Snapshot) error {
	return c.restoreIPv6With(platformIPv6EgressOps())
}

func (c applyRollbackContext) restoreIPv6With(ops ipv6EgressGuardOps) error {
	// 事务回滚已把记录文件还原为同步前的内容，本次同步新记录的标志原值不在
	// 其中。先把它们并入待恢复项：仍受保护的网卡沿用原值，其余网卡由下面的
	// 收敛恢复原值；恢复失败时原值留在文件里，供下次巡检重试。
	path := filepath.Join(c.root, ipv6EgressGuardFileName)
	if err := saveIPv6PendingFlags(path, c.appliedIPv6.Flags); err != nil {
		return fmt.Errorf("保存 IPv6 默认路由设置原值失败：%w", err)
	}
	if c.ipv6Existed && len(c.previousIPv6.AdapterIDs) > 0 {
		if err := reconcileIPv6EgressGuard(c.root, true, c.previousIPv6.AdapterIDs, ops); err != nil {
			return err
		}
	} else if err := reconcileIPv6EgressGuard(c.root, false, nil, ops); err != nil {
		// 个别标志恢复失败已留在待恢复项中，继续补回路由，避免 IPv6 断网。
		return errors.Join(err, c.restoreAppliedIPv6Routes(ops))
	}
	return c.restoreAppliedIPv6Routes(ops)
}

// restoreAppliedIPv6Routes 补回本次同步删除、且同步前不受保护的默认路由。
func (c applyRollbackContext) restoreAppliedIPv6Routes(ops ipv6EgressGuardOps) error {
	current, err := ops.List()
	if err != nil {
		return err
	}
	present := map[string]bool{}
	for _, route := range current {
		present[route.Key()] = true
	}
	blockedBefore := map[string]bool{}
	if c.ipv6Existed {
		for _, id := range c.previousIPv6.AdapterIDs {
			blockedBefore[id] = true
		}
	}
	for _, saved := range c.appliedIPv6.Routes {
		route := saved.route()
		if blockedBefore[route.InterfaceID] {
			continue
		}
		if present[route.Key()] {
			continue
		}
		if err = ops.Add(route); err != nil {
			if ops.HasAdapter != nil && !ops.HasAdapter(route.InterfaceID) {
				continue
			}
			return fmt.Errorf("回滚 IPv6 默认路由失败：%w", err)
		}
	}
	return nil
}

func (c applyRollbackContext) restoreFlClashRuntime() error {
	// Reloading drops every live connection; skip it when this sync never
	// loaded a runtime.
	if c.previousRuntime == "" || !c.flClashTouched {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(c.root, c.previousRuntime))
	if err != nil {
		return err
	}
	controller, err := configuredFlClashController(c.root)
	if err != nil {
		return err
	}
	// Recovery must not be blocked by the breaker opened by the failed apply,
	// or skipped because the restored hash matches the on-disk state.
	if err = applyFlClashRuntimeRollback(newFlClashHTTPClient(20*time.Second), controller, raw,
		filepath.Join(c.root, flClashAppliedRuntimeFileName), c.previousRuntime); err != nil {
		return fmt.Errorf("回滚 FlClash 运行配置失败：%w", err)
	}
	return nil
}

// routeInterfaceUsable reports whether a route can be installed on its
// interface right now. An absent or down adapter re-learns its own routes when
// it comes back, so a rollback must not fail over it.
func routeInterfaceUsable(snapshot network.Snapshot, interfaceID string) bool {
	if strings.TrimSpace(interfaceID) == "" {
		return false
	}
	adapter, err := snapshot.Adapter(interfaceID)
	return err == nil && adapter.Up
}

func restoreManagedRouteStateWithOperator(path string, snapshot network.Snapshot, applied, previous proxyRouteState, operator managedRouteOperator) error {
	var publicationErr error
	previous.Routes, publicationErr = mergeManagedDNSRoutes(filepath.Dir(path), previous.Routes)
	if publicationErr != nil {
		return publicationErr
	}
	previousKeys := map[string]bool{}
	remaining := append([]ManagedNetworkRoute{}, previous.Routes...)
	for _, route := range previous.Routes {
		previousKeys[managedPhysicalKey(route)] = true
	}
	var errs []error
	seen := map[string]bool{}
	for _, route := range applied.Routes {
		key := managedPhysicalKey(route)
		if previousKeys[key] || seen[key] || !routeInSnapshot(snapshot, route) {
			continue
		}
		seen[key] = true
		var err error
		if force, ok := operator.(managedRouteForceDeleter); ok {
			err = force.ForceDelete(snapshot, route)
		} else {
			err = operator.Delete(snapshot, route)
		}
		if err != nil {
			remaining = append(remaining, route)
			errs = append(errs, fmt.Errorf("回滚删除路由 %s 失败：%w", route.Prefix, err))
		}
	}
	seen = map[string]bool{}
	for _, route := range previous.Routes {
		key := managedPhysicalKey(route)
		if seen[key] || routeInSnapshot(snapshot, route) {
			continue
		}
		seen[key] = true
		if !routeInterfaceUsable(snapshot, route.InterfaceID) {
			// The adapter is gone or down; its routes cannot be restored now and
			// the line re-learns them when it returns.
			continue
		}
		if err := operator.Add(snapshot, route); err != nil {
			errs = append(errs, fmt.Errorf("回滚恢复路由 %s 失败：%w", route.Prefix, err))
		}
	}
	if err := saveProxyRouteState(path, remaining); err != nil {
		errs = append(errs, fmt.Errorf("保存回滚后路由所有权失败：%w", err))
	}
	return errors.Join(errs...)
}

// Keep metric recovery inside the same serial command as configuration apply.
func applyWithMetricRollback(original network.Adapter, setMetric func(network.Adapter, uint32, bool) error, apply func() error, stores ...Store) error {
	if err := apply(); err != nil {
		if restoreErr := setMetric(original, original.Metric, original.Automatic); restoreErr != nil {
			return errors.Join(err, fmt.Errorf("恢复网卡跃点失败：%w", restoreErr))
		}
		if len(stores) > 0 && stores[0].Root != "" && original.ID != "" {
			if markErr := markLatestMetricBackupRestored(stores[0], original.ID); markErr != nil {
				return errors.Join(err, fmt.Errorf("更新跃点备份状态失败：%w", markErr))
			}
		}
		return err
	}
	return nil
}

func markLatestMetricBackupRestored(store Store, adapterID string) error {
	backups, _, err := store.Inventory()
	if err != nil {
		return err
	}
	var latest Backup
	found := false
	for _, backup := range backups {
		if backup.Kind != "metric" || backup.Adapter.ID != adapterID || backup.State != "applied" {
			continue
		}
		if !found || backup.ID > latest.ID {
			latest = backup
			found = true
		}
	}
	if !found {
		return nil
	}
	latest.State = "restored"
	return store.Save(latest)
}

func managedRouteKey(route ManagedNetworkRoute) string {
	scope := route.Scope
	if scope == "" {
		scope = "proxy"
	}
	return scope + "|" + route.Prefix
}
