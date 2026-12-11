package app

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"net-router/internal/logging"
	"net-router/internal/network"
)

const ipv6EgressGuardFileName = "ipv6-egress-guard-state.json"

type ipv6GuardRoute struct {
	InterfaceID string
	Prefix      string
	NextHop     string
	Metric      uint32
}

func (r ipv6GuardRoute) route() network.Route {
	return network.Route{InterfaceID: r.InterfaceID, Prefix: r.Prefix, NextHop: r.NextHop, Metric: r.Metric}
}

// ipv6EgressGuardStateVersion 为 2 起记录网卡原始 IgnoreDefaultRoutes 标志，
// 为 3 起同时记录原始 IPv6 路由发现设置。旧版本程序遇到更新版本会保留文件
// 不动，避免只恢复路由、丢掉网卡设置原值。
const ipv6EgressGuardStateVersion = 3

// ipv6GuardFlag 记录保护启用前网卡的 IPv6 接口设置原值。
type ipv6GuardFlag struct {
	InterfaceID string `json:"InterfaceID"`
	// Original 是 IgnoreDefaultRoutes 原值。
	Original bool `json:"Original"`
	// RouterDiscovery 是 IPv6 路由发现行为原值（0 关闭、1 启用、2 DHCP）。
	// 版本 1/2 的记录没有该字段，升级时补录当前值。
	RouterDiscovery *int `json:"RouterDiscovery,omitempty"`
}

type ipv6EgressGuardState struct {
	Version    int
	AdapterIDs []string
	Routes     []ipv6GuardRoute
	// Flags 是当前受保护网卡的标志原值，只在首次接管时写入，巡检不覆盖。
	Flags []ipv6GuardFlag `json:",omitempty"`
	// Pending 是已不再保护、但恢复时网卡不存在的标志原值；网卡重新出现后
	// 再恢复，重新被选中时直接沿用这里的原值。
	Pending []ipv6GuardFlag `json:",omitempty"`
}

// active 表示记录中仍有受保护的网卡；只剩 Pending 时保护已关闭。
func (s ipv6EgressGuardState) active() bool {
	return len(s.AdapterIDs) > 0
}

type ipv6EgressGuardOps struct {
	List   func() ([]network.Route, error)
	Add    func(network.Route) error
	Delete func(network.Route) error
	// HasAdapter reports whether an interface still exists. Optional; nil
	// means every saved interface is assumed present.
	HasAdapter func(string) bool
	// ReadIgnoreDefaultRoutes / SetIgnoreDefaultRoutes 读写网卡 IPv6 接口的
	// IgnoreDefaultRoutes。网卡不存在时返回 network.ErrIPv6InterfaceNotFound。
	ReadIgnoreDefaultRoutes func(string) (bool, error)
	SetIgnoreDefaultRoutes  func(string, bool) error
	// ReadRouterDiscovery / SetRouterDiscovery 读写网卡 IPv6 路由发现行为。
	// 关闭路由发现才能真正阻止路由器通告重新安装默认路由。可选；nil 表示
	// 该平台/测试夹具不支持，跳过这一层保护。
	ReadRouterDiscovery func(string) (int, error)
	SetRouterDiscovery  func(string, int) error
}

func ipv6InterfaceMissing(err error) bool {
	return errors.Is(err, network.ErrIPv6InterfaceNotFound)
}

// protectIPv6EgressFor receives the persisted mode so a direct scheme that
// temporarily runs over Wi-Fi keeps IPv6 untouched, just as it does on the
// wired line.
func protectIPv6EgressFor(root string, settings AppSettings, mode, persistedMode string, scheme DesktopScheme, snapshot network.Snapshot) error {
	return protectIPv6EgressForSync(root, settings, mode, persistedMode, scheme, snapshot, ResolveProxyTunnel(root, snapshot, settings).Online())
}

func protectIPv6EgressForSync(root string, settings AppSettings, mode, persistedMode string, scheme DesktopScheme, snapshot network.Snapshot, proxyActive bool) error {
	if !snapshot.Elevated {
		return nil
	}
	if err := requireNetworkResourceWriter(); err != nil {
		return err
	}
	enabled := ipv6GuardRequired(settings, mode, persistedMode, scheme) && proxyActive
	var adapterIDs []string
	if enabled {
		adapterIDs = []string{scheme.WiredID, scheme.WifiID}
	}
	return reconcileIPv6EgressGuard(root, enabled, adapterIDs, windowsIPv6EgressOps())
}

// ipv6GuardRequired decides whether IPv6 defaults must be removed. The direct
// policy never routes traffic through FlClash, so there is no bypass to close.
func ipv6GuardRequired(settings AppSettings, mode, persistedMode string, scheme DesktopScheme) bool {
	if !settings.BlockIPv6Egress || (mode != "split" && mode != "wifi") {
		return false
	}
	return !effectiveModeDirect(persistedMode, mode) && proxyCoreActive(settings, scheme)
}

func windowsIPv6EgressOps() ipv6EgressGuardOps {
	netWin := network.WindowsNetwork{}
	return ipv6EgressGuardOps{
		List:                    netWin.IPv6Routes,
		Add:                     netWin.AddRoute,
		Delete:                  netWin.DeleteRoute,
		ReadIgnoreDefaultRoutes: netWin.IPv6IgnoreDefaultRoutes,
		SetIgnoreDefaultRoutes:  netWin.SetIPv6IgnoreDefaultRoutes,
		ReadRouterDiscovery:     netWin.IPv6RouterDiscovery,
		SetRouterDiscovery:      netWin.SetIPv6RouterDiscovery,
		// Restoring a default route fails on an adapter that is gone or down
		// (after undocking, or while a wireless link reconnects). Both cases
		// re-learn their defaults when the interface returns, so the guard
		// clears the record instead of failing every sync during the outage.
		HasAdapter: func(id string) bool {
			up, err := netWin.AdapterUp(id)
			if err != nil {
				if errors.Is(err, windows.ERROR_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) ||
					errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
					return false
				}
				return true
			}
			return up
		},
	}
}

// reconcileIPv6EgressGuard 让所选网卡的 IPv6 默认路由与保护开关一致。
//
// 只删除默认路由不够：路由器通告（RA）会在几秒到几分钟内重新安装默认路由，
// 巡检间隙内 IPv6 流量绕过 FlClash 直连。因此启用时还要把网卡的
// IgnoreDefaultRoutes 设为 true。顺序固定为“先持久保存原值，再修改”，
// 任何一步失败都不会丢失原值；关闭、换网卡、清理时按记录恢复标志和路由。
func reconcileIPv6EgressGuard(root string, enabled bool, adapterIDs []string, ops ipv6EgressGuardOps) error {
	path := filepath.Join(root, ipv6EgressGuardFileName)
	state, exists, err := loadIPv6EgressGuardState(path)
	if err != nil {
		return err
	}
	ids := normalizeAdapterIDs(adapterIDs)
	if exists && state.active() && (!enabled || !sameAdapterIDs(state.AdapterIDs, ids)) {
		if err = restoreIPv6Guard(path, &state, ops); err != nil {
			return err
		}
	}
	if !enabled {
		return retryPendingIPv6Flags(path, &state, nil, ops)
	}
	if len(ids) == 0 {
		return errors.New("IPv6 出口保护需要已选择的有线和无线网卡")
	}
	return errors.Join(enableIPv6Guard(root, path, &state, ids, ops), retryPendingIPv6Flags(path, &state, ids, ops))
}

func enableIPv6Guard(root, path string, state *ipv6EgressGuardState, ids []string, ops ipv6EgressGuardOps) error {
	current, err := ops.List()
	if err != nil {
		return err
	}
	changed := !state.active() || state.Version < ipv6EgressGuardStateVersion
	// 版本 1 记录已在首次保护时备份了原始默认路由；此后出现的默认路由是 RA
	// 重新安装的，不能补录为原始状态。
	legacy := map[string]bool{}
	if state.active() && state.Version < ipv6EgressGuardStateVersion {
		for _, id := range state.AdapterIDs {
			legacy[id] = true
		}
	}
	state.AdapterIDs = ids
	var readErrs []error
	for _, id := range ids {
		if flag, ok := findIPv6GuardFlag(state.Flags, id); ok {
			if flag.RouterDiscovery == nil {
				filled, fillErr := fillIPv6RouterDiscovery(ops, flag)
				if fillErr != nil && !ipv6InterfaceMissing(fillErr) {
					readErrs = append(readErrs, fmt.Errorf("读取网卡 IPv6 路由发现设置失败：%w", fillErr))
				}
				if filled.RouterDiscovery != nil {
					state.Flags = replaceIPv6GuardFlag(state.Flags, filled)
					changed = true
				}
			}
			continue
		}
		// 曾经保护过、尚未恢复的网卡：沿用 Pending 中的原值，当前读到的
		// true 是本程序写入的，不能当作原值。
		if flag, ok := findIPv6GuardFlag(state.Pending, id); ok {
			filled, fillErr := fillIPv6RouterDiscovery(ops, flag)
			if fillErr != nil && !ipv6InterfaceMissing(fillErr) {
				readErrs = append(readErrs, fmt.Errorf("读取网卡 IPv6 路由发现设置失败：%w", fillErr))
			}
			state.Flags = append(state.Flags, filled)
			state.Pending = removeIPv6GuardFlag(state.Pending, id)
			changed = true
			continue
		}
		original, readErr := ops.ReadIgnoreDefaultRoutes(id)
		if ipv6InterfaceMissing(readErr) {
			// 网卡当前不存在：重新出现后的巡检再接管。
			continue
		}
		if readErr != nil {
			// 原值未知时不改这块网卡的标志，其余网卡照常保护，下次巡检重试。
			readErrs = append(readErrs, fmt.Errorf("读取网卡 IPv6 默认路由设置失败：%w", readErr))
			continue
		}
		flag, fillErr := fillIPv6RouterDiscovery(ops, ipv6GuardFlag{InterfaceID: id, Original: original})
		if fillErr != nil && !ipv6InterfaceMissing(fillErr) {
			// 路由发现原值读不到时仍禁用 IgnoreDefaultRoutes，下次巡检补录。
			readErrs = append(readErrs, fmt.Errorf("读取网卡 IPv6 路由发现设置失败：%w", fillErr))
		}
		state.Flags = append(state.Flags, flag)
		if !legacy[id] {
			// 新接管的网卡同时备份现有默认路由，关闭保护时补回。
			state.Routes = appendMissingIPv6GuardRoutes(state.Routes, ipv6DefaultRoutes(current, []string{id}))
		}
		changed = true
	}
	if changed {
		if err = saveIPv6EgressGuardState(path, *state); err != nil {
			// 原值未能落盘，不修改网卡。
			return err
		}
	}
	errs := readErrs
	for _, flag := range state.Flags {
		if setErr := ops.SetIgnoreDefaultRoutes(flag.InterfaceID, true); setErr != nil && !ipv6InterfaceMissing(setErr) {
			errs = append(errs, fmt.Errorf("禁止 IPv6 默认路由自动安装失败：%w", setErr))
		}
		// 仅靠 IgnoreDefaultRoutes 不足：实测系统仍会按路由器通告装回默认
		// 路由。关闭路由发现，网卡不再处理通告。
		if flag.RouterDiscovery != nil && ops.SetRouterDiscovery != nil {
			if setErr := ops.SetRouterDiscovery(flag.InterfaceID, network.IPv6RouterDiscoveryDisabled); setErr != nil && !ipv6InterfaceMissing(setErr) {
				errs = append(errs, fmt.Errorf("关闭 IPv6 路由发现失败：%w", setErr))
			}
		}
	}
	// 设置标志可能已让系统撤掉默认路由，重新读取再删除，避免删除不存在的路由
	// 报错。标志设置失败时仍删除现有默认路由，尽量缩小直连窗口；下次巡检重试。
	if current, err = ops.List(); err != nil {
		return errors.Join(append(errs, err)...)
	}
	if defaults := ipv6DefaultRoutes(current, ids); len(defaults) > 0 {
		errs = append(errs, removeIPv6Defaults(root, ids, defaults, ops))
	}
	return errors.Join(errs...)
}

// restoreIPv6Guard 恢复当前保护记录中的标志和路由。真正的写入失败会原样
// 保留记录文件；只有网卡不存在的标志转入 Pending 等待网卡重新出现。
func restoreIPv6Guard(path string, state *ipv6EgressGuardState, ops ipv6EgressGuardOps) error {
	var errs []error
	var missing []ipv6GuardFlag
	for _, flag := range state.Flags {
		err := ops.SetIgnoreDefaultRoutes(flag.InterfaceID, flag.Original)
		if ipv6InterfaceMissing(err) {
			missing = append(missing, flag)
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("恢复网卡 IPv6 默认路由设置失败：%w", err))
			continue
		}
		if err = restoreIPv6RouterDiscovery(ops, flag); err != nil {
			if ipv6InterfaceMissing(err) {
				missing = append(missing, flag)
			} else {
				errs = append(errs, err)
			}
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	// 先恢复标志再补回路由：标志恢复后 RA 也会重新安装默认路由。
	if err := restoreIPv6EgressRoutes(*state, ops); err != nil {
		return err
	}
	state.AdapterIDs, state.Routes, state.Flags = nil, nil, nil
	for _, flag := range missing {
		state.Pending = mergeIPv6PendingFlag(state.Pending, flag)
	}
	return persistIPv6GuardState(path, *state)
}

// retryPendingIPv6Flags 恢复已重新出现的网卡的标志；skip 中的网卡正受保护，
// 其原值已移入 Flags，不在这里处理。
func retryPendingIPv6Flags(path string, state *ipv6EgressGuardState, skip []string, ops ipv6EgressGuardOps) error {
	if len(state.Pending) == 0 {
		return nil
	}
	skipped := map[string]bool{}
	for _, id := range skip {
		skipped[id] = true
	}
	var errs []error
	kept := make([]ipv6GuardFlag, 0, len(state.Pending))
	for _, flag := range state.Pending {
		if skipped[flag.InterfaceID] {
			kept = append(kept, flag)
			continue
		}
		err := ops.SetIgnoreDefaultRoutes(flag.InterfaceID, flag.Original)
		if err == nil {
			if restoreErr := restoreIPv6RouterDiscovery(ops, flag); restoreErr != nil {
				kept = append(kept, flag)
				if !ipv6InterfaceMissing(restoreErr) {
					errs = append(errs, restoreErr)
				}
			}
			continue
		}
		kept = append(kept, flag)
		if !ipv6InterfaceMissing(err) {
			errs = append(errs, fmt.Errorf("恢复网卡 IPv6 默认路由设置失败：%w", err))
		}
	}
	if len(kept) == len(state.Pending) {
		return errors.Join(errs...)
	}
	state.Pending = kept
	return errors.Join(append(errs, persistIPv6GuardState(path, *state))...)
}

// persistIPv6GuardState 保存记录；既无保护也无待恢复项时删除文件。
func persistIPv6GuardState(path string, state ipv6EgressGuardState) error {
	if !state.active() && len(state.Pending) == 0 {
		err := os.Remove(path)
		invalidateIPv6GuardCache(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return saveIPv6EgressGuardState(path, state)
}

// saveIPv6PendingFlags 把未能恢复的标志原值并入磁盘记录，供后续巡检重试。
// 已在记录中的网卡保留记录中的原值。
func saveIPv6PendingFlags(path string, flags []ipv6GuardFlag) error {
	if len(flags) == 0 {
		return nil
	}
	state, _, err := loadIPv6EgressGuardState(path)
	if err != nil {
		return err
	}
	for _, flag := range flags {
		if _, ok := findIPv6GuardFlag(state.Flags, flag.InterfaceID); ok {
			continue
		}
		state.Pending = mergeIPv6PendingFlag(state.Pending, flag)
	}
	return persistIPv6GuardState(path, state)
}

func findIPv6GuardFlag(flags []ipv6GuardFlag, id string) (ipv6GuardFlag, bool) {
	for _, flag := range flags {
		if flag.InterfaceID == id {
			return flag, true
		}
	}
	return ipv6GuardFlag{}, false
}

func removeIPv6GuardFlag(flags []ipv6GuardFlag, id string) []ipv6GuardFlag {
	out := make([]ipv6GuardFlag, 0, len(flags))
	for _, flag := range flags {
		if flag.InterfaceID != id {
			out = append(out, flag)
		}
	}
	return out
}

// mergeIPv6PendingFlag 只在网卡尚无待恢复记录时追加，先记录的原值优先。
func mergeIPv6PendingFlag(pending []ipv6GuardFlag, flag ipv6GuardFlag) []ipv6GuardFlag {
	if _, ok := findIPv6GuardFlag(pending, flag.InterfaceID); ok {
		return pending
	}
	return append(pending, flag)
}

// fillIPv6RouterDiscovery 补录路由发现原值。已有值时不重新读取：当前值可能
// 已被本程序设为 Disabled。版本 1/2 的记录从未改过路由发现，读到的即原值。
func fillIPv6RouterDiscovery(ops ipv6EgressGuardOps, flag ipv6GuardFlag) (ipv6GuardFlag, error) {
	if flag.RouterDiscovery != nil || ops.ReadRouterDiscovery == nil {
		return flag, nil
	}
	value, err := ops.ReadRouterDiscovery(flag.InterfaceID)
	if err != nil {
		return flag, err
	}
	flag.RouterDiscovery = &value
	return flag, nil
}

func replaceIPv6GuardFlag(flags []ipv6GuardFlag, flag ipv6GuardFlag) []ipv6GuardFlag {
	for index := range flags {
		if flags[index].InterfaceID == flag.InterfaceID {
			flags[index] = flag
			return flags
		}
	}
	return append(flags, flag)
}

// restoreIPv6RouterDiscovery 恢复网卡原来的路由发现设置；没有记录时不动。
func restoreIPv6RouterDiscovery(ops ipv6EgressGuardOps, flag ipv6GuardFlag) error {
	if flag.RouterDiscovery == nil || ops.SetRouterDiscovery == nil {
		return nil
	}
	if err := ops.SetRouterDiscovery(flag.InterfaceID, *flag.RouterDiscovery); err != nil {
		return fmt.Errorf("恢复网卡 IPv6 路由发现设置失败：%w", err)
	}
	return nil
}

func appendMissingIPv6GuardRoutes(saved []ipv6GuardRoute, routes []network.Route) []ipv6GuardRoute {
	known := map[string]bool{}
	for _, route := range saved {
		known[route.route().Key()] = true
	}
	for _, route := range ipv6GuardRoutes(routes) {
		if !known[route.route().Key()] {
			known[route.route().Key()] = true
			saved = append(saved, route)
		}
	}
	return saved
}

func removeIPv6Defaults(root string, adapterIDs []string, defaults []network.Route, ops ipv6EgressGuardOps) error {
	for _, route := range defaults {
		if err := ops.Delete(route); err != nil {
			return fmt.Errorf("移除 IPv6 默认路由失败：%w", err)
		}
	}
	remaining, err := ops.List()
	if err != nil {
		return err
	}
	if len(ipv6DefaultRoutes(remaining, adapterIDs)) > 0 {
		return errors.New("IPv6 默认路由移除后仍然存在，请刷新核对")
	}
	logging.AppendRuntimeLog(root, "IPv6 出口保护：已移除物理网卡的 IPv6 默认路由，原状态已备份")
	return nil
}

func restoreIPv6EgressRoutes(state ipv6EgressGuardState, ops ipv6EgressGuardOps) error {
	current, err := ops.List()
	if err != nil {
		return err
	}
	present := map[string]bool{}
	for _, route := range current {
		present[route.Key()] = true
	}
	for _, saved := range state.Routes {
		route := saved.route()
		if present[route.Key()] {
			continue
		}
		if err = ops.Add(route); err != nil {
			if ops.HasAdapter != nil && !ops.HasAdapter(route.InterfaceID) {
				// The adapter is gone; its route cannot come back and the
				// system re-learns defaults on remaining adapters.
				continue
			}
			return fmt.Errorf("恢复 IPv6 默认路由失败：%w", err)
		}
	}
	return nil
}

func ipv6DefaultRoutes(routes []network.Route, adapterIDs []string) []network.Route {
	allowed := map[string]bool{}
	for _, id := range adapterIDs {
		allowed[id] = true
	}
	out := make([]network.Route, 0, len(routes))
	for _, route := range routes {
		if !allowed[route.InterfaceID] {
			continue
		}
		prefix, err := netip.ParsePrefix(route.Prefix)
		if err != nil || !prefix.Addr().Is6() || prefix.Bits() != 0 {
			continue
		}
		out = append(out, route)
	}
	return out
}

func ipv6GuardRoutes(routes []network.Route) []ipv6GuardRoute {
	out := make([]ipv6GuardRoute, 0, len(routes))
	for _, route := range routes {
		out = append(out, ipv6GuardRoute{
			InterfaceID: route.InterfaceID,
			Prefix:      route.Prefix,
			NextHop:     route.NextHop,
			Metric:      route.Metric,
		})
	}
	return out
}

func normalizeAdapterIDs(adapterIDs []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(adapterIDs))
	for _, id := range adapterIDs {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func sameAdapterIDs(left, right []string) bool {
	a, b := normalizeAdapterIDs(left), normalizeAdapterIDs(right)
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

type cachedIPv6GuardEntry struct {
	state     ipv6EgressGuardState
	exists    bool
	err       error
	size      int64
	modTime   int64
	checkedAt time.Time
}

var (
	ipv6GuardCacheMu sync.Mutex
	ipv6GuardCache   = make(map[string]cachedIPv6GuardEntry)
)

func invalidateIPv6GuardCache(path string) {
	ipv6GuardCacheMu.Lock()
	delete(ipv6GuardCache, path)
	ipv6GuardCacheMu.Unlock()
}

// peekIPv6EgressGuardState reads the guard record without quarantining it.
// Previews, diagnostics, status and rollback snapshots use this; results are
// cached briefly by path+mtime so immediate-mode UI frames do zero disk I/O.
func peekIPv6EgressGuardState(path string) (ipv6EgressGuardState, bool, error) {
	now := time.Now()
	ipv6GuardCacheMu.Lock()
	if cached, ok := ipv6GuardCache[path]; ok && now.Sub(cached.checkedAt) < 500*time.Millisecond {
		ipv6GuardCacheMu.Unlock()
		return cached.state, cached.exists, cached.err
	}
	ipv6GuardCacheMu.Unlock()

	info, statErr := os.Stat(path)
	if errors.Is(statErr, os.ErrNotExist) {
		ipv6GuardCacheMu.Lock()
		ipv6GuardCache[path] = cachedIPv6GuardEntry{checkedAt: now}
		ipv6GuardCacheMu.Unlock()
		return ipv6EgressGuardState{}, false, nil
	}
	if statErr == nil {
		ipv6GuardCacheMu.Lock()
		if cached, ok := ipv6GuardCache[path]; ok && cached.exists && cached.size == info.Size() && cached.modTime == info.ModTime().UnixNano() {
			cached.checkedAt = now
			ipv6GuardCache[path] = cached
			ipv6GuardCacheMu.Unlock()
			return cached.state, cached.exists, cached.err
		}
		ipv6GuardCacheMu.Unlock()
	}

	var state ipv6EgressGuardState
	exists, err := peekVersionedState(path, ipv6EgressGuardStateVersion, &state)
	if err != nil || !exists {
		ipv6GuardCacheMu.Lock()
		entry := cachedIPv6GuardEntry{exists: false, err: err, checkedAt: now}
		if statErr == nil {
			entry.size, entry.modTime = info.Size(), info.ModTime().UnixNano()
		}
		ipv6GuardCache[path] = entry
		ipv6GuardCacheMu.Unlock()
		return ipv6EgressGuardState{}, false, err
	}
	if !validIPv6GuardState(state) {
		invalidErr := fmt.Errorf("%w：%s", errStateUnreadable, ipv6EgressGuardFileName)
		ipv6GuardCacheMu.Lock()
		entry := cachedIPv6GuardEntry{exists: false, err: invalidErr, checkedAt: now}
		if statErr == nil {
			entry.size, entry.modTime = info.Size(), info.ModTime().UnixNano()
		}
		ipv6GuardCache[path] = entry
		ipv6GuardCacheMu.Unlock()
		return ipv6EgressGuardState{}, false, invalidErr
	}
	if statErr == nil {
		ipv6GuardCacheMu.Lock()
		ipv6GuardCache[path] = cachedIPv6GuardEntry{
			state: state, exists: true, size: info.Size(), modTime: info.ModTime().UnixNano(), checkedAt: now,
		}
		ipv6GuardCacheMu.Unlock()
	}
	return state, true, nil
}

// validIPv6GuardState 要求记录至少有受保护网卡或待恢复标志，且路由均为
// IPv6 默认路由、标志均指明网卡。
func validIPv6GuardState(state ipv6EgressGuardState) bool {
	if !state.active() && len(state.Pending) == 0 {
		return false
	}
	for _, route := range state.Routes {
		prefix, err := netip.ParsePrefix(route.Prefix)
		if err != nil || !prefix.Addr().Is6() || prefix.Bits() != 0 || route.InterfaceID == "" {
			return false
		}
	}
	for _, flag := range append(append([]ipv6GuardFlag(nil), state.Flags...), state.Pending...) {
		if flag.InterfaceID == "" {
			return false
		}
		if flag.RouterDiscovery != nil && (*flag.RouterDiscovery < network.IPv6RouterDiscoveryDisabled || *flag.RouterDiscovery > network.IPv6RouterDiscoveryDHCP) {
			return false
		}
	}
	return true
}

func loadIPv6EgressGuardState(path string) (ipv6EgressGuardState, bool, error) {
	var state ipv6EgressGuardState
	exists, err := loadVersionedState(path, ipv6EgressGuardStateVersion, &state)
	if err != nil {
		if errors.Is(err, errStateQuarantined) {
			invalidateIPv6GuardCache(path)
			reportQuarantinedState(filepath.Dir(path), err)
			return ipv6EgressGuardState{}, false, nil
		}
		return ipv6EgressGuardState{}, false, err
	}
	if !exists {
		return ipv6EgressGuardState{}, false, nil
	}
	if !validIPv6GuardState(state) {
		if _, quarantineErr := quarantineStateFile(path); quarantineErr != nil {
			return ipv6EgressGuardState{}, false, quarantineErr
		}
		invalidateIPv6GuardCache(path)
		return ipv6EgressGuardState{}, false, fmt.Errorf("IPv6 出口保护记录无效：%s", ipv6EgressGuardFileName)
	}
	return state, true, nil
}

func saveIPv6EgressGuardState(path string, state ipv6EgressGuardState) error {
	state.Version = ipv6EgressGuardStateVersion
	err := saveVersionedState(path, state)
	invalidateIPv6GuardCache(path)
	return err
}

func (a *App) ipv6GuardValue() string {
	if a.proxyCoreDisabled || !a.blockIPv6Egress {
		return "已关闭"
	}
	return "已启用"
}

type ipv6GuardAction uint8

const (
	ipv6GuardDisabled ipv6GuardAction = iota
	ipv6GuardRoutesRemoved
	ipv6GuardDiscoveryDisabled
	// ipv6GuardUnapplied：台账缺失或读取失败，保护可能未生效。不能据此断言
	// 系统没有 IPv6 默认路由。
	ipv6GuardUnapplied
	// ipv6GuardUnprotected：台账缺失或读取失败，且当前快照仍能看到 IPv6
	// 默认路由。
	ipv6GuardUnprotected
)

func (a *App) currentIPv6GuardAction() ipv6GuardAction {
	if a.proxyCoreDisabled || !a.blockIPv6Egress {
		return ipv6GuardDisabled
	}
	state, exists, err := peekIPv6EgressGuardState(filepath.Join(a.engine.Store.Root, ipv6EgressGuardFileName))
	if err == nil && exists && state.active() {
		if len(state.Routes) > 0 {
			return ipv6GuardRoutesRemoved
		}
		return ipv6GuardDiscoveryDisabled
	}
	// 台账不可用：按当前网络快照区分“确实未应用”和“仍有未受保护的默认路由”。
	if hasAnyIPv6DefaultRoute(a.snapshot.IPv6Routes) {
		return ipv6GuardUnprotected
	}
	return ipv6GuardUnapplied
}

// hasAnyIPv6DefaultRoute reports whether the snapshot still contains an IPv6
// default route on any adapter.
func hasAnyIPv6DefaultRoute(routes []network.Route) bool {
	for _, route := range routes {
		prefix, err := netip.ParsePrefix(route.Prefix)
		if err != nil || !prefix.Addr().Is6() || prefix.Bits() != 0 {
			continue
		}
		return true
	}
	return false
}

func (a *App) ipv6GuardDetail() string {
	switch a.currentIPv6GuardAction() {
	case ipv6GuardDisabled:
		return "未启用保护"
	case ipv6GuardRoutesRemoved:
		return "已拦截默认路由"
	case ipv6GuardDiscoveryDisabled:
		return "已关闭路由发现"
	case ipv6GuardUnprotected:
		return "仍有默认路由未保护"
	default:
		return "尚未应用"
	}
}

func (a *App) refreshIPv6GuardStatus() {
	switch a.currentIPv6GuardAction() {
	case ipv6GuardDisabled:
		a.ipv6GuardStatus = "已关闭"
	case ipv6GuardRoutesRemoved:
		a.ipv6GuardStatus = "已启用 · 已移除 IPv6 默认路由"
	case ipv6GuardDiscoveryDisabled:
		a.ipv6GuardStatus = "已启用 · 已关闭 IPv6 路由发现"
	case ipv6GuardUnprotected:
		a.ipv6GuardStatus = "已启用 · 仍有 IPv6 默认路由未受保护"
	default:
		a.ipv6GuardStatus = "已启用 · 保护未应用，状态未知"
	}
}
