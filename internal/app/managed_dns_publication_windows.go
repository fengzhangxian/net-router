package app

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"net-router/internal/logging"
	"net-router/internal/network"
)

const managedDNSPublicationFileName = "managed-dns-publications.json"

const managedDNSPublicationRetryInterval = 20 * time.Millisecond

// errManagedDNSTargetUnavailable 标记“该域名的目标网卡（含回退网卡）当前
// 不可用”。批量发布只降级这一类可恢复的逐域原因；地址安全、fake-IP、
// 策略代次、快照读取、保护替换与路由冲突等错误仍然阻断整批。
var errManagedDNSTargetUnavailable = errors.New("managed DNS target is unavailable")

// The apply transaction and DNS preparation share this gate. A listener answer
// waits for the gate only within its own query deadline and then falls back to
// the read-only prepared check, so a busy gate cannot be extended by a DNS
// response that the holder itself may be waiting for.
var managedDNSPublicationMu sync.Mutex

func TryLockManagedDNSPublication() (func(), bool) {
	if !managedDNSPublicationMu.TryLock() {
		return nil, false
	}
	return managedDNSPublicationMu.Unlock, true
}

// LockManagedDNSPublication waits for the gate with a bound. Holders are
// apply/reconcile work that finishes on its own; the listener instead uses
// awaitManagedDNSPublicationGate so its wait is capped by the query deadline.
func LockManagedDNSPublication(timeout time.Duration) (func(), error) {
	deadline := time.Now().Add(timeout)
	for {
		if managedDNSPublicationMu.TryLock() {
			return managedDNSPublicationMu.Unlock, nil
		}
		if time.Now().After(deadline) {
			return nil, errors.New("managed DNS is still preparing addresses")
		}
		time.Sleep(managedDNSPublicationRetryInterval)
	}
}

// awaitManagedDNSPublicationGate retries the non-blocking acquisition until the
// caller's context expires. It is only used on the listener's answer path, so
// the wait is bounded by the DNS query deadline and cancellation stays
// responsive. A context without a deadline is never awaited: there is no bound,
// and the caller keeps the immediate read-only busy check.
func awaitManagedDNSPublicationGate(ctx context.Context) (func(), bool) {
	if _, ok := ctx.Deadline(); !ok {
		return nil, false
	}
	timer := time.NewTimer(managedDNSPublicationRetryInterval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, false
		case <-timer.C:
		}
		if ctx.Err() != nil {
			return nil, false
		}
		if unlock, locked := TryLockManagedDNSPublication(); locked {
			return unlock, true
		}
		timer.Reset(managedDNSPublicationRetryInterval)
	}
}

type managedDNSPublication struct {
	Domain     string
	RuleID     string
	Match      string
	TargetID   string
	TargetLUID uint64
	Route      ManagedNetworkRoute
	Prepared   bool
}
type managedDNSPublicationState struct {
	Version int
	Entries []managedDNSPublication
}

func loadManagedDNSPublications(root string) (managedDNSPublicationState, error) {
	state := managedDNSPublicationState{Version: stateFileVersion}
	_, err := peekVersionedState(filepath.Join(root, managedDNSPublicationFileName), stateFileVersion, &state)
	if err != nil {
		return state, err
	}
	for _, e := range state.Entries {
		p, err := netip.ParsePrefix(e.Route.Prefix)
		if err != nil || !p.Addr().Is4() || p.Bits() != 32 || e.RuleID == "" || e.TargetID == "" || e.TargetLUID == 0 || e.Route.InterfaceID != e.TargetID {
			return state, errors.New("invalid managed DNS publication ledger")
		}
	}
	return state, nil
}

// 域名统一按小写、去掉末尾点的形式比较；跳过集合也用它作为键。
func normalizeManagedDNSDomain(domain string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
}

func matchingManagedDNSRule(rules []RouteRule, domain string) (RouteRule, error) {
	domain = normalizeManagedDNSDomain(domain)
	var chosen RouteRule
	for _, r := range rules {
		match := normalizeManagedDNSDomain(r.Match)
		if !r.Enabled || r.Kind != "domain" || match == "" || (domain != match && !strings.HasSuffix(domain, "."+match)) {
			continue
		}
		if len(match) > len(chosen.Match) {
			chosen = r
			chosen.Match = match
		} else if len(match) == len(chosen.Match) && chosen.ID != r.ID {
			return RouteRule{}, errors.New("ambiguous managed DNS rule")
		}
	}
	if chosen.ID == "" {
		return chosen, errors.New("no enabled managed DNS rule")
	}
	return chosen, nil
}

func planManagedDNSPublications(snapshot network.Snapshot, rules []RouteRule, domain string, addresses []netip.Addr, settings AppSettings) ([]managedDNSPublication, error) {
	domain = normalizeManagedDNSDomain(domain)
	rule, err := matchingManagedDNSRule(rules, domain)
	if err != nil {
		return nil, err
	}
	if _, err = normalizeFakeIPRanges(settings.FakeIPRanges); err != nil {
		return nil, err
	}
	ranges, _ := effectiveFakeIPRanges(settings.FakeIPRanges)
	target, err := adapterByIDOrName(snapshot, rule.TargetID, rule.TargetName)
	if err != nil {
		return nil, err
	}
	if !target.Up && rule.OfflinePolicy == OfflineBackup {
		target, err = adapterByIDOrName(snapshot, rule.FallbackID, rule.FallbackName)
		if err != nil {
			return nil, err
		}
	}
	if !target.Up || target.LUID == 0 {
		return nil, fmt.Errorf("%w: %s", errManagedDNSTargetUnavailable, domain)
	}
	if len(addresses) == 0 {
		return nil, errors.New("managed DNS answer has no IPv4 addresses")
	}
	prefixes := []string{}
	for _, address := range addresses {
		if !address.Is4() || address.IsUnspecified() || address.IsLoopback() || address.IsMulticast() || isFakeIPAddress(address, ranges) {
			return nil, fmt.Errorf("invalid managed DNS address %s", address)
		}
		prefixes = append(prefixes, netip.PrefixFrom(address, 32).String())
	}
	routes, err := desiredRoutesForAdapter(snapshot, target.ID, target.Name, "rule:"+rule.ID, prefixes, true)
	if err != nil {
		return nil, err
	}
	entries := make([]managedDNSPublication, 0, len(routes))
	for _, route := range routes {
		entries = append(entries, managedDNSPublication{Domain: domain, RuleID: rule.ID, Match: rule.Match, TargetID: target.ID, TargetLUID: target.LUID, Route: route})
	}
	return entries, nil
}

func sameManagedDNSPublication(a, b managedDNSPublication) bool {
	return a.Domain == b.Domain && a.RuleID == b.RuleID && a.Match == b.Match && a.TargetID == b.TargetID && a.TargetLUID == b.TargetLUID && managedPhysicalKey(a.Route) == managedPhysicalKey(b.Route)
}

// Intent entries are retained too: a process can die immediately after the
// kernel mutation, or after sending an answer but before recording completion.
func mergeManagedDNSRoutes(root string, desired []ManagedNetworkRoute) ([]ManagedNetworkRoute, error) {
	state, err := loadManagedDNSPublications(root)
	if err != nil {
		return nil, err
	}
	out := append([]ManagedNetworkRoute(nil), desired...)
	for _, entry := range state.Entries {
		found := false
		for _, r := range out {
			if r.Prefix == entry.Route.Prefix {
				if managedPhysicalKey(r) != managedPhysicalKey(entry.Route) {
					return nil, fmt.Errorf("published DNS address %s has a different egress", r.Prefix)
				}
				found = true
			}
		}
		if !found {
			out = append(out, entry.Route)
		}
	}
	return out, nil
}

func mergeManagedDNSGuards(root string, snapshot network.Snapshot, desired []targetGuardFilter) ([]targetGuardFilter, error) {
	state, err := loadManagedDNSPublications(root)
	if err != nil {
		return nil, err
	}
	return mergeManagedDNSGuardEntries(state, snapshot, desired)
}

func mergeManagedDNSGuardEntries(state managedDNSPublicationState, snapshot network.Snapshot, desired []targetGuardFilter) ([]targetGuardFilter, error) {
	allowedLUID := func(entry managedDNSPublication) uint64 {
		for _, a := range snapshot.Adapters {
			if a.ID == entry.TargetID && a.LUID == entry.TargetLUID && a.Up {
				return a.LUID
			}
		}
		return 0
	}
	out := make([]targetGuardFilter, 0, len(desired)+len(state.Entries))
	for _, f := range desired {
		owned := false
		for _, e := range state.Entries {
			// 仅移除可按当前接口状态重新推导的旧保护：规则身份与主机前缀一致，
			// 且该保护要么是零出口（目标当时不可用），要么就等于重新推导的结果。
			// 接口身份变化（旧 LUID 不再可用）不被静默替换，仍按冲突失败关闭。
			if f.RuleID == e.RuleID && f.Prefix.String() == e.Route.Prefix && (f.AllowedLUID == 0 || f.AllowedLUID == allowedLUID(e)) {
				owned = true
				break
			}
		}
		if !owned {
			out = append(out, f)
		}
	}
	for _, entry := range state.Entries {
		allowed := allowedLUID(entry)
		f := targetGuardFilter{RuleID: entry.RuleID, Prefix: netip.MustParsePrefix(entry.Route.Prefix), AllowedLUID: allowed}
		// 历史主机出口不可重分配；更宽的规则按最长前缀语义避让。
		for _, other := range out {
			if other.Prefix.Masked() == f.Prefix.Masked() && other.AllowedLUID != f.AllowedLUID {
				return nil, fmt.Errorf("published DNS guard conflict for %s", f.Prefix)
			}
		}
		out = append(out, f)
	}
	return normalizeTargetGuardFilters(carveTargetGuardOverlaps(out))
}

func managedDNSPrepared(snapshot network.Snapshot, state managedDNSPublicationState, candidates []managedDNSPublication, op targetGuardOperator) error {
	guards, err := op.Snapshot()
	if err != nil {
		return err
	}
	for _, c := range candidates {
		found := false
		for _, e := range state.Entries {
			if e.Prepared && sameManagedDNSPublication(e, c) {
				found = true
				break
			}
		}
		if !found || !routeInSnapshot(snapshot, c.Route) {
			return errors.New("managed DNS address is not prepared")
		}
		found = false
		for _, g := range guards {
			if g.Prefix.String() == c.Route.Prefix && g.AllowedLUID == c.TargetLUID {
				found = true
				break
			}
		}
		if !found {
			return errors.New("managed DNS guard is not prepared")
		}
	}
	return nil
}

func PublishManagedDNSAddresses(ctx context.Context, dataRoot string, snapshot network.Snapshot, rules []RouteRule, domain string, addresses []netip.Addr, settings AppSettings) error {
	return publishManagedDNSAddressesWithOperators(ctx, dataRoot, snapshot, rules, domain, addresses, settings, windowsManagedRouteOperator{}, windowsTargetGuardOperator{}, (network.WindowsNetwork{}).Snapshot)
}

// 单答案发布被跳过时没有可保护的内容：返回错误让监听器按 fail-closed 应答
// SERVFAIL，而不是把未安装保护地址返回给客户端。批量发布（启动预热）则把
// 全部跳过视为无可发布内容正常返回。
func publishManagedDNSAddressesWithOperators(ctx context.Context, root string, snapshot network.Snapshot, rules []RouteRule, domain string, addresses []netip.Addr, settings AppSettings, routeOp managedRouteOperator, guardOp targetGuardOperator, snapshotProviders ...func() (network.Snapshot, error)) error {
	result, err := publishManagedDNSBatchWithOperators(ctx, root, snapshot, rules, []managedDNSAnswer{{domain, addresses}}, settings, routeOp, guardOp, snapshotProviders...)
	if err != nil {
		return err
	}
	if result.skipped(domain) {
		return fmt.Errorf("%w: %s", errManagedDNSTargetUnavailable, normalizeManagedDNSDomain(domain))
	}
	return nil
}

// managedDNSAdapterIdentity 点查台账记录的出口是否仍是同一接口实例：
// 用 ResolveLUID 直接解析适配器 ID，再读 OperStatus，不枚举任何列表。
// 接口已消失或读取失败都按“不一致”处理，由慢路径重新规划或失败关闭。
var managedDNSAdapterIdentity = func(id string, wantLUID uint64) (bool, error) {
	luid, err := network.ResolveLUID(id)
	if err != nil {
		return false, err
	}
	if uint64(luid) != wantLUID {
		return false, nil
	}
	row, err := luid.Interface()
	if err != nil {
		return false, err
	}
	return row.OperStatus == winipcfg.IfOperStatusUp, nil
}

// managedDNSPublishedFastPath 在零快照前提下确认答案仍然受保护：命中的规则
// 仍启用、台账已准备、持久化路由键一致、WFP 保护指向台账记录的出口。
// 接口身份只对本次要返回的地址做一次点查（不枚举），重连后 LUID 或 Up 状态
// 变化即判定未准备，转入慢路径重新规划或失败关闭。
func managedDNSPublishedFastPath(root, domain string, addresses []netip.Addr, rules []RouteRule, guardOp targetGuardOperator) bool {
	if len(addresses) == 0 {
		return false
	}
	rule, err := matchingManagedDNSRule(rules, domain)
	if err != nil {
		return false
	}
	state, err := loadManagedDNSPublications(root)
	if err != nil || len(state.Entries) == 0 {
		return false
	}
	guards, err := guardOp.Snapshot()
	if err != nil {
		return false
	}
	routes := loadProxyRouteState(filepath.Join(root, proxyRoutesFileName)).Routes
	for _, address := range addresses {
		if !address.Is4() {
			return false
		}
		prefix := netip.PrefixFrom(address, 32).String()
		entry, ok := managedDNSPublication{}, false
		for _, e := range state.Entries {
			if e.Prepared && e.RuleID == rule.ID && e.Route.Prefix == prefix {
				entry, ok = e, true
				break
			}
		}
		if !ok || !managedDNSRouteRecorded(routes, entry.Route) || !managedDNSGuardRecorded(guards, prefix, entry.TargetLUID) {
			return false
		}
		// 已发布过的地址仍要确认出口还是同一接口实例：单次点查，
		// 失败或状态不一致都不再回答，避免应答照常返回却被旧保护拦住。
		if same, err := managedDNSAdapterIdentity(entry.TargetID, entry.TargetLUID); err != nil || !same {
			return false
		}
	}
	return true
}

func managedDNSRouteRecorded(routes []ManagedNetworkRoute, want ManagedNetworkRoute) bool {
	for _, r := range routes {
		if r.Prefix == want.Prefix && managedPhysicalKey(r) == managedPhysicalKey(want) {
			return true
		}
	}
	return false
}

func managedDNSGuardRecorded(guards []targetGuardFilter, prefix string, luid uint64) bool {
	if luid == 0 {
		return false
	}
	for _, g := range guards {
		if g.Prefix.String() == prefix && g.AllowedLUID == luid {
			return true
		}
	}
	return false
}

type managedDNSAnswer struct {
	domain    string
	addresses []netip.Addr
}

// managedDNSBatchResult 报告批量计划中因目标网卡暂时离线而跳过的域名。
// 被跳过的域名没有写入台账、路由或 WFP 保护，调用方不得为其更新最近地址。
type managedDNSBatchResult struct {
	skippedDomains map[string]bool
}

func (r managedDNSBatchResult) skipped(domain string) bool {
	return r.skippedDomains[normalizeManagedDNSDomain(domain)]
}

func (r *managedDNSBatchResult) skip(domain string) {
	if r.skippedDomains == nil {
		r.skippedDomains = make(map[string]bool)
	}
	r.skippedDomains[normalizeManagedDNSDomain(domain)] = true
}

// 一批根域名共用一次发布锁、保护替换和路由对账。目标（含回退）网卡当前
// 离线的域名逐域跳过并记录日志，其余答案照常发布；其他计划错误仍整批失败。
func publishManagedDNSBatchWithOperators(ctx context.Context, root string, snapshot network.Snapshot, rules []RouteRule, answers []managedDNSAnswer, settings AppSettings, routeOp managedRouteOperator, guardOp targetGuardOperator, snapshotProviders ...func() (network.Snapshot, error)) (managedDNSBatchResult, error) {
	var result managedDNSBatchResult
	plan := func(snapshot network.Snapshot) ([]managedDNSPublication, error) {
		var entries []managedDNSPublication
		for _, answer := range answers {
			part, err := planManagedDNSPublications(snapshot, rules, answer.domain, answer.addresses, settings)
			if err != nil {
				// 只降级“目标网卡不可用”这一逐域可恢复原因；地址安全、fake-IP、
				// 策略代次、快照读取、保护与路由冲突等错误继续阻断整批并回滚。
				if errors.Is(err, errManagedDNSTargetUnavailable) {
					result.skip(answer.domain)
					logManagedDNSFailure(root, answer.domain, "publish-skip", err)
					continue
				}
				return nil, err
			}
			entries = append(entries, part...)
		}
		return entries, nil
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	// 稳态答案不读全量快照、也不排队等发布锁：实测单次 Snapshot 0.84–2.22s，
	// 冷查询预算无法承担两次，因此已发布的地址只查台账、WFP 保护与本地路由状态。
	published := len(answers) > 0
	for _, answer := range answers {
		if !managedDNSPublishedFastPath(root, answer.domain, answer.addresses, rules, guardOp) {
			published = false
			break
		}
	}
	if published {
		return result, ctx.Err()
	}
	// Something has to be installed, so take the gate for the mutation. Waiting
	// is capped by the query deadline; a query that runs out of time fails
	// closed rather than answering an unprotected address.
	started := time.Now()
	timings := []string{}
	mark := func(stage string) {
		timings = append(timings, stage+"="+time.Since(started).Round(time.Millisecond).String())
		started = time.Now()
	}
	unlock, locked := TryLockManagedDNSPublication()
	if !locked {
		unlock, locked = awaitManagedDNSPublicationGate(ctx)
	}
	if !locked {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		return result, errors.New("managed DNS publication is busy")
	}
	defer unlock()
	mark("wait")
	defer func() { logging.AppendRuntimeLog(root, "managed DNS publication timing "+strings.Join(timings, " ")) }()
	// 持锁后校验策略代次，并在每个独立网络变更阶段前重复校验与取消检查：
	// 监听策略已切换或调用已取消时，不再启动下一阶段，保持 fail-closed。
	recheck := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if check, ok := ctx.Value(managedDNSPolicyContextKey{}).(func() error); ok {
			return check()
		}
		return nil
	}
	if err := recheck(); err != nil {
		return result, err
	}
	// 冷路径只取一次全量快照，计划与提交共用这一份视图：调用方传入的旧视图
	// 可能携带已经变化的接口身份，因此一律重新读取。
	if len(snapshotProviders) > 0 {
		fresh, err := snapshotProviders[0]()
		if err != nil {
			return result, err
		}
		snapshot = fresh
	}
	mark("snapshot")
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if !snapshot.Elevated {
		return result, ErrElevationRequired
	}
	candidates, err := plan(snapshot)
	if err != nil {
		return result, err
	}
	mark("plan")
	// 所有答案都因目标网卡不可用被跳过：视为无可发布内容正常返回，不写台账、
	// 不发布路由或保护；这些域名冷查询时由监听器返回 SERVFAIL（fail-closed）。
	if len(answers) > 0 && len(candidates) == 0 && len(result.skippedDomains) == len(answers) {
		return result, ctx.Err()
	}
	state, err := loadManagedDNSPublications(root)
	if err != nil {
		return result, err
	}
	if len(state.Entries) > 0 && managedDNSPrepared(snapshot, state, candidates, guardOp) == nil {
		return result, ctx.Err()
	}
	for _, c := range candidates {
		found := false
		for _, e := range state.Entries {
			if e.Route.Prefix == c.Route.Prefix && (e.TargetID != c.TargetID || e.TargetLUID != c.TargetLUID || managedPhysicalKey(e.Route) != managedPhysicalKey(c.Route)) {
				return result, errors.New("managed DNS address already belongs to another egress")
			}
			if sameManagedDNSPublication(e, c) {
				found = true
			}
		}
		if !found {
			state.Entries = append(state.Entries, c)
		}
	}
	// 未完成且未安装的意图保留供修复，但不占已发布地址额度。
	used := map[string]bool{}
	for _, e := range state.Entries {
		if e.Prepared || routeInSnapshot(snapshot, e.Route) {
			used[e.Route.Prefix] = true
		}
	}
	for _, c := range candidates {
		used[c.Route.Prefix] = true
	}
	if settings.ManagedDNS.MaxPublishedAddresses <= 0 || len(used) > settings.ManagedDNS.MaxPublishedAddresses {
		return result, errors.New("managed DNS publication limit reached")
	}
	previousGuards, err := guardOp.Snapshot()
	if err != nil {
		return result, err
	}
	guards, err := mergeManagedDNSGuardEntries(state, snapshot, previousGuards)
	if err != nil {
		return result, err
	}
	mark("guards")
	routePath := filepath.Join(root, proxyRoutesFileName)
	previous := loadProxyRouteState(routePath)
	for _, entry := range state.Entries {
		for _, r := range previous.Routes {
			if r.Prefix == entry.Route.Prefix && managedPhysicalKey(r) != managedPhysicalKey(entry.Route) {
				return result, errors.New("managed DNS route conflicts with existing egress")
			}
		}
	}
	// 持久化后若取消或策略过期，保留 Prepared=false 意图供修复流程回收，
	// 它们尚未安装网络对象，后续发布不把这类意图计入已发布地址额度。
	if err = recheck(); err != nil {
		return result, err
	}
	if err = saveVersionedState(filepath.Join(root, managedDNSPublicationFileName), state); err != nil {
		return result, err
	}
	if err = recheck(); err != nil {
		return result, err
	}
	if err = guardOp.Replace(guards); err != nil {
		return result, err
	}
	if err = recheck(); err != nil {
		return result, err
	}
	desired, err := mergeManagedDNSRoutes(root, previous.Routes)
	if err != nil {
		return result, err
	}
	if err = recheck(); err != nil {
		return result, err
	}
	// 失败后保留意图，修复完成前禁止应答。
	if _, err = reconcileDesiredRoutesWithOperator(routePath, snapshot, desired, previous, nil, false, routeOp); err != nil {
		return result, err
	}
	mark("routes")
	if err = ctx.Err(); err != nil {
		return result, err
	}
	// 未通过最终校验时不标记已准备：已安装的 guard/route 继续阻断该地址。
	if err = recheck(); err != nil {
		return result, err
	}
	for i := range state.Entries {
		for _, c := range candidates {
			if sameManagedDNSPublication(state.Entries[i], c) {
				state.Entries[i].Prepared = true
			}
		}
	}
	if err = recheck(); err != nil {
		return result, err
	}
	return result, saveVersionedState(filepath.Join(root, managedDNSPublicationFileName), state)
}

// Wrap both forward reconciliation and its undo, so neither can forget cached
// client answers. Atomic Replace retains the union on a failed replacement.
type managedDNSGuardOperator struct {
	base     targetGuardOperator
	root     string
	snapshot network.Snapshot
}

func (o managedDNSGuardOperator) Snapshot() ([]targetGuardFilter, error) { return o.base.Snapshot() }
func (o managedDNSGuardOperator) Replace(plan []targetGuardFilter) error {
	merged, err := mergeManagedDNSGuards(o.root, o.snapshot, plan)
	if err != nil {
		return err
	}
	return o.base.Replace(merged)
}
