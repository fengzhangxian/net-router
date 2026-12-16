package app

// Target guards are persistent OS packet filters (WFP on Windows), independent
// of route lifetime. On platforms without a kernel packet-guard backend,
// defaultTargetGuardOperator returns a clean no-op operator while keeping all
// planning, validation, and managed-DNS ledger logic portable.

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"sort"
	"strings"
	"time"

	"net-router/internal/network"
)

func ReconcileTargetGuards(snapshot network.Snapshot, rules []RouteRule, resolved []ResolvedRouteRule, roots ...string) (func() error, error) {
	if !snapshot.Elevated {
		return nil, ErrElevationRequired
	}
	if err := requireNetworkResourceWriter(); err != nil {
		return nil, err
	}
	var fakeRanges []string
	for _, root := range roots {
		settings, loadErr := (AppSettingsStore{Root: root}).Load()
		if loadErr == nil {
			fakeRanges = append(fakeRanges, mergedRuntimeFakeIPRanges(root, settings.FakeIPRanges)...)
		} else {
			fakeRanges = append(fakeRanges, mergedRuntimeFakeIPRanges(root, nil)...)
		}
	}
	planned, err := targetGuardRulesFromSnapshot(snapshot, rules, resolved, fakeRanges...)
	if err != nil {
		return nil, err
	}
	operator := defaultTargetGuardOperator()
	for _, root := range roots {
		operator = managedDNSGuardOperator{base: operator, root: root, snapshot: snapshot}
	}
	return reconcileTargetGuards(planned, operator, snapshot)
}

func captureTargetGuardUndo(snapshot network.Snapshot, rules []RouteRule, resolved []ResolvedRouteRule, roots ...string) (func() error, error) {
	if !snapshot.Elevated {
		return nil, ErrElevationRequired
	}
	if err := requireNetworkResourceWriter(); err != nil {
		return nil, err
	}
	var fakeRanges []string
	for _, root := range roots {
		settings, loadErr := (AppSettingsStore{Root: root}).Load()
		if loadErr == nil {
			fakeRanges = append(fakeRanges, mergedRuntimeFakeIPRanges(root, settings.FakeIPRanges)...)
		} else {
			fakeRanges = append(fakeRanges, mergedRuntimeFakeIPRanges(root, nil)...)
		}
	}
	planned, err := targetGuardRulesFromSnapshot(snapshot, rules, resolved, fakeRanges...)
	if err != nil {
		return nil, err
	}
	operator := defaultTargetGuardOperator()
	for _, root := range roots {
		operator = managedDNSGuardOperator{base: operator, root: root, snapshot: snapshot}
	}
	previous, err := snapshotTargetGuardOperator(operator)
	if err != nil {
		return nil, err
	}
	rollback := filterTargetGuardRollback(previous, planned, snapshot)
	return func() error {
		unlock, lockErr := LockManagedDNSPublication(10 * time.Second)
		if lockErr != nil {
			return lockErr
		}
		defer unlock()
		return operator.Replace(rollback)
	}, nil
}

func CleanupTargetGuards(roots ...string) error {
	if err := requireNetworkResourceWriter(); err != nil {
		return err
	}
	if len(roots) == 0 {
		return cleanupTargetGuards(defaultTargetGuardOperator())
	}
	snapshot, err := network.DefaultNetwork().Snapshot()
	if err != nil {
		return err
	}
	return CleanupTargetGuardsWithSnapshot(snapshot, roots...)
}

func CleanupTargetGuardsWithSnapshot(snapshot network.Snapshot, roots ...string) error {
	if err := requireNetworkResourceWriter(); err != nil {
		return err
	}
	if len(roots) == 0 {
		return cleanupTargetGuards(defaultTargetGuardOperator())
	}
	var retained []targetGuardFilter
	var err error
	for _, root := range roots {
		retained, err = mergeManagedDNSGuards(root, snapshot, retained)
		if err != nil {
			return err
		}
	}
	if len(retained) == 0 && targetGuardSnapshotCachedEmpty() {
		return nil
	}
	return defaultTargetGuardOperator().Replace(retained)
}

func targetGuardRulesFromSnapshot(snapshot network.Snapshot, rules []RouteRule, resolved []ResolvedRouteRule, fakeIPRanges ...string) ([]targetGuardRule, error) {
	ranges, _ := effectiveFakeIPRanges(fakeIPRanges)
	adapter := func(id, name string) targetGuardAdapter {
		if id == "" && name == "" {
			return targetGuardAdapter{}
		}
		a, err := adapterByIDOrName(snapshot, id, name)
		if err != nil {
			return targetGuardAdapter{}
		}
		return targetGuardAdapter{a.LUID, a.Up}
	}
	out := make([]targetGuardRule, 0, len(rules))
	for _, rule := range rules {
		policy := targetGuardPause
		switch rule.OfflinePolicy {
		case "", "block":
		case "default":
			policy = targetGuardDefault
		case "backup":
			policy = targetGuardBackup
		default:
			return nil, fmt.Errorf("rule %s: invalid offline policy", rule.ID)
		}
		r := targetGuardRule{ID: rule.ID, Enabled: rule.Enabled, Target: adapter(rule.TargetID, rule.TargetName), Fallback: policy, Backup: adapter(rule.FallbackID, rule.FallbackName)}
		_, targetErr := adapterByIDOrName(snapshot, rule.TargetID, rule.TargetName)
		r.TargetMissing = targetErr != nil
		if rule.Enabled && r.TargetMissing {
			log.Printf("WARNING target guard skipped: rule=%q target_id=%q target_name=%q: adapter absent from current snapshot", rule.ID, rule.TargetID, rule.TargetName)
		}
		if rule.Enabled {
			addresses := append([]string(nil), rule.LastAddress...)
			if domainGenerationMatches(snapshot, rule) {
				retained, _ := sanitizeCachedPrefixes(rule.RetainedAddresses, ranges)
				addresses = uniqueSortedPrefixes(append(addresses, retained...))
			}
			if rule.Kind == "ip" {
				addresses = append(addresses, rule.Match)
			}
			for _, entry := range resolved {
				if entry.Rule.ID == rule.ID {
					addresses = append([]string(nil), entry.Prefixes...)
					break
				}
			}
			for _, value := range addresses {
				prefix, err := netip.ParsePrefix(value)
				if err != nil || !prefix.Addr().Is4() {
					return nil, fmt.Errorf("rule %s: invalid IPv4 guard address %s", rule.ID, value)
				}
				r.Prefixes = append(r.Prefixes, prefix.Masked())
			}
		}
		out = append(out, r)
	}
	return out, nil
}

type targetGuardFallback string

const (
	targetGuardPause   targetGuardFallback = "pause"
	targetGuardDefault targetGuardFallback = "default"
	targetGuardBackup  targetGuardFallback = "backup"
)

type targetGuardAdapter struct {
	LUID   uint64
	Online bool
}
type targetGuardRule struct {
	ID            string
	Enabled       bool
	Prefixes      []netip.Prefix
	Target        targetGuardAdapter
	Fallback      targetGuardFallback
	Backup        targetGuardAdapter
	TargetMissing bool
}

type targetGuardFilter struct {
	RuleID      string
	Prefix      netip.Prefix
	AllowedLUID uint64
}

func planTargetGuards(rules []targetGuardRule) ([]targetGuardFilter, error) {
	var plan []targetGuardFilter
	ids := map[string]bool{}
	for _, r := range rules {
		if strings.TrimSpace(r.ID) == "" || len(r.ID) > 256 || strings.ContainsRune(r.ID, 0) || ids[r.ID] {
			return nil, fmt.Errorf("invalid or duplicate target guard rule ID %q", r.ID)
		}
		ids[r.ID] = true
		if r.Fallback != "" && r.Fallback != targetGuardPause && r.Fallback != targetGuardDefault && r.Fallback != targetGuardBackup {
			return nil, fmt.Errorf("rule %s: invalid fallback", r.ID)
		}
		for _, p := range r.Prefixes {
			if !p.IsValid() || !p.Addr().Is4() {
				return nil, fmt.Errorf("rule %s: invalid IPv4 prefix %s", r.ID, p)
			}
		}
		if !r.Enabled || r.TargetMissing {
			continue
		}
		if r.Fallback == targetGuardDefault && !(r.Target.Online && r.Target.LUID != 0) {
			continue
		}
		luid := uint64(0)
		if r.Target.Online && r.Target.LUID != 0 {
			luid = r.Target.LUID
		} else if r.Fallback == targetGuardBackup && r.Backup.Online && r.Backup.LUID != 0 {
			luid = r.Backup.LUID
		}
		for _, p := range r.Prefixes {
			plan = append(plan, targetGuardFilter{r.ID, p.Masked(), luid})
		}
	}
	claims := make(map[netip.Prefix]targetGuardFilter)
	for _, f := range plan {
		if previous, ok := claims[f.Prefix]; ok && previous.AllowedLUID != f.AllowedLUID {
			return nil, fmt.Errorf("target guard conflict: prefix=%s rules=%s,%s have different target adapters", f.Prefix, previous.RuleID, f.RuleID)
		}
		claims[f.Prefix] = f
	}
	return normalizeTargetGuardFilters(carveTargetGuardOverlaps(plan))
}

func carveTargetGuardOverlaps(plan []targetGuardFilter) []targetGuardFilter {
	out := make([]targetGuardFilter, 0, len(plan))
	for _, f := range plan {
		pieces := []netip.Prefix{f.Prefix}
		for _, g := range plan {
			if g.AllowedLUID == f.AllowedLUID || g.Prefix == f.Prefix {
				continue
			}
			if !g.Prefix.IsValid() || g.Prefix.Bits() <= f.Prefix.Bits() {
				continue
			}
			if !f.Prefix.Contains(g.Prefix.Addr()) {
				continue
			}
			pieces = subtractPrefixPieces(pieces, g.Prefix)
		}
		for _, p := range pieces {
			out = append(out, targetGuardFilter{f.RuleID, p, f.AllowedLUID})
		}
	}
	return out
}

func subtractPrefixPieces(pieces []netip.Prefix, inner netip.Prefix) []netip.Prefix {
	if !inner.IsValid() {
		return pieces
	}
	var next []netip.Prefix
	for _, p := range pieces {
		if inner.Bits() <= p.Bits() && inner.Contains(p.Addr()) {
			continue
		}
		if p.Bits() < inner.Bits() && p.Contains(inner.Addr()) {
			next = append(next, subtractPrefix(p, inner)...)
		} else {
			next = append(next, p)
		}
	}
	return next
}

func subtractPrefix(outer, inner netip.Prefix) []netip.Prefix {
	if outer.Bits() >= inner.Bits() {
		if outer == inner {
			return nil
		}
		return []netip.Prefix{outer}
	}
	left := netip.PrefixFrom(outer.Addr(), outer.Bits()+1).Masked()
	right := netip.PrefixFrom(nextPrefixAddr(outer.Addr(), outer.Bits()), outer.Bits()+1).Masked()
	if left.Contains(inner.Addr()) {
		return append(subtractPrefix(left, inner), right)
	}
	if right.Contains(inner.Addr()) {
		return append(subtractPrefix(right, inner), left)
	}
	return []netip.Prefix{outer}
}

func nextPrefixAddr(addr netip.Addr, bits int) netip.Addr {
	b := addr.As4()
	b[bits/8] |= 0x80 >> uint(bits%8)
	return netip.AddrFrom4(b)
}

func normalizeTargetGuardFilters(plan []targetGuardFilter) ([]targetGuardFilter, error) {
	type filterIdentity struct {
		prefix netip.Prefix
		luid   uint64
	}
	out := make([]targetGuardFilter, 0, len(plan))
	chosen := map[filterIdentity]int{}
	for _, f := range plan {
		if strings.TrimSpace(f.RuleID) == "" || len(f.RuleID) > 256 || strings.ContainsRune(f.RuleID, 0) || !f.Prefix.IsValid() || !f.Prefix.Addr().Is4() {
			return nil, errors.New("invalid target guard filter")
		}
		f.Prefix = f.Prefix.Masked()
		identity := filterIdentity{f.Prefix, f.AllowedLUID}
		if index, ok := chosen[identity]; ok {
			if f.RuleID < out[index].RuleID {
				out[index] = f
			}
			continue
		}
		chosen[identity] = len(out)
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.Prefix != b.Prefix {
			return a.Prefix.String() < b.Prefix.String()
		}
		return a.AllowedLUID < b.AllowedLUID
	})
	return out, nil
}

type targetGuardOperator interface {
	Snapshot() ([]targetGuardFilter, error)
	Replace([]targetGuardFilter) error
}

// cachedSnapshotTargetGuardOperator is implemented by live OS packet-guard
// operators whose snapshots can safely reuse targetGuardSnapshotCache.
type cachedSnapshotTargetGuardOperator interface {
	usesSnapshotCache() bool
}

func unwrapTargetGuardOperator(op targetGuardOperator) targetGuardOperator {
	for {
		wrapped, ok := op.(managedDNSGuardOperator)
		if !ok {
			return op
		}
		op = wrapped.base
	}
}

func snapshotTargetGuardOperator(op targetGuardOperator) ([]targetGuardFilter, error) {
	if cached, ok := unwrapTargetGuardOperator(op).(cachedSnapshotTargetGuardOperator); ok && cached.usesSnapshotCache() {
		return cachedTargetGuardSnapshot(nil, op, false)
	}
	return op.Snapshot()
}

func filterTargetGuardRollback(previous []targetGuardFilter, rules []targetGuardRule, snapshot network.Snapshot) []targetGuardFilter {
	luids := make(map[uint64]bool, len(snapshot.Adapters))
	for _, a := range snapshot.Adapters {
		luids[a.LUID] = true
	}
	missing := make(map[string]bool, len(rules))
	for _, r := range rules {
		missing[r.ID] = r.TargetMissing
	}
	rollback := make([]targetGuardFilter, 0, len(previous))
	for _, f := range previous {
		if missing[f.RuleID] || (f.AllowedLUID != 0 && !luids[f.AllowedLUID]) {
			continue
		}
		rollback = append(rollback, f)
	}
	return rollback
}

func reconcileTargetGuards(rules []targetGuardRule, op targetGuardOperator, snapshots ...network.Snapshot) (func() error, error) {
	if op == nil {
		return nil, errors.New("nil target guard operator")
	}
	previous, err := snapshotTargetGuardOperator(op)
	if err != nil {
		return nil, err
	}
	desired, err := planTargetGuards(rules)
	if err != nil {
		return nil, err
	}
	if err = op.Replace(desired); err != nil {
		return nil, err
	}
	rollback := append([]targetGuardFilter(nil), previous...)
	if len(snapshots) > 0 {
		rollback = filterTargetGuardRollback(previous, rules, snapshots[0])
	}
	return func() error { return op.Replace(rollback) }, nil
}

func cleanupTargetGuards(op targetGuardOperator) error {
	if op == nil {
		return errors.New("nil target guard operator")
	}
	return op.Replace(nil)
}
