package app

// Target guards are persistent WFP packet filters, independent of route lifetime.
// Integration contract:
//   - Serialize all calls with the scheme/apply lock (including cleanup).
//   - Install guards BEFORE publishing DNS answers or changing routes. A failed
//     guard update must stop the apply. Restore routes before invoking undo.
//   - Reconcile on startup and interface/DNS changes; never clear on process exit.
//   - A complete rule list is required: an omitted/disabled rule releases its guard.
//   - Keep the IPv6 guard enabled separately; this backend protects IPv4 only.
// Persistent filters survive process death. They are not boot-time filters: BFE
// must be running, and pre-BFE boot traffic is outside this backend's guarantee.

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net-router/internal/network"
	"net/netip"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ReconcileTargetGuards installs protection before routes or DNS answers change.
// Call under the same lock as route application; invoke undo after route rollback.
// Persistent protection is intentionally retained on normal process shutdown.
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
	var operator targetGuardOperator = windowsTargetGuardOperator{}
	for _, root := range roots {
		operator = managedDNSGuardOperator{base: operator, root: root, snapshot: snapshot}
	}
	return reconcileTargetGuards(planned, operator, snapshot)
}

// captureTargetGuardUndo snapshots the current WFP guard filters before a
// transaction mutates them (whether enabling, updating, or disabling guards)
// so a single rollback undo can restore the pre-apply filter set.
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
	var operator targetGuardOperator = windowsTargetGuardOperator{}
	for _, root := range roots {
		operator = managedDNSGuardOperator{base: operator, root: root, snapshot: snapshot}
	}
	previous, err := operator.Snapshot()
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

// CleanupTargetGuards releases this application's filters/provider/sublayer only.
// Use for explicit feature disable/uninstall, never ordinary process exit.
func CleanupTargetGuards(roots ...string) error {
	if err := requireNetworkResourceWriter(); err != nil {
		return err
	}
	if len(roots) == 0 {
		return cleanupTargetGuards(windowsTargetGuardOperator{})
	}
	snapshot, err := (network.WindowsNetwork{}).Snapshot()
	if err != nil {
		return err
	}
	return CleanupTargetGuardsWithSnapshot(snapshot, roots...)
}

// CleanupTargetGuardsWithSnapshot reuses an existing network snapshot and
// skips WFP syscalls completely when cached state confirms zero filters exist.
func CleanupTargetGuardsWithSnapshot(snapshot network.Snapshot, roots ...string) error {
	if err := requireNetworkResourceWriter(); err != nil {
		return err
	}
	if len(roots) == 0 {
		return cleanupTargetGuards(windowsTargetGuardOperator{})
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
	return (windowsTargetGuardOperator{}).Replace(retained)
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
	ID       string
	Enabled  bool
	Prefixes []netip.Prefix
	Target   targetGuardAdapter
	Fallback targetGuardFallback
	Backup   targetGuardAdapter
	// Missing identity is distinct from an adapter that is present but offline.
	TargetMissing bool
}

// AllowedLUID == 0 means block on every interface. Otherwise only traffic on
// that interface escapes this BLOCK filter; no PERMIT overrides other firewalls.
type targetGuardFilter struct {
	RuleID      string
	Prefix      netip.Prefix
	AllowedLUID uint64
}

// planTargetGuards is pure. Empty Fallback means pause, never implicit fail-open.
// Empty Prefixes is valid for an unresolved domain. Last-known addresses must
// come from the rule's DNS cache, not historical filters for a former binding.
// The caller must not publish new DNS answers before protection.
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
		// OfflineDefault falls back to the default egress only once the target is
		// offline. While it is online, guard the target so a route fault cannot
		// silently leak traffic through another adapter.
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

// carveTargetGuardOverlaps keeps every BLOCK filter from swallowing a narrower
// target that must leave through another adapter. Each WFP filter blocks any
// packet whose local interface is not AllowedLUID, so a broad guard bound to one
// link would otherwise kill a narrower target bound to another link. Narrower
// prefixes with a different LUID are removed from the broader prefix; the
// remaining ranges keep the broader owner. Equal-prefix conflicts are rejected
// by planTargetGuards before reaching this function.
func carveTargetGuardOverlaps(plan []targetGuardFilter) []targetGuardFilter {
	out := make([]targetGuardFilter, 0, len(plan))
	for _, f := range plan {
		pieces := []netip.Prefix{f.Prefix}
		for _, g := range plan {
			// Equal-prefix conflicts never reach here; equal LUIDs share one owner.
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

// subtractPrefixPieces removes inner from every overlapping piece.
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

// subtractPrefix removes inner from outer, returning the disjoint remainder.
// Invariants: both are IPv4 prefixes, inner is strictly narrower than outer.
func subtractPrefix(outer, inner netip.Prefix) []netip.Prefix {
	if outer.Bits() >= inner.Bits() {
		if outer == inner {
			return nil
		}
		return []netip.Prefix{outer}
	}
	left, right := outer, outer
	left = netip.PrefixFrom(outer.Addr(), outer.Bits()+1).Masked()
	right = netip.PrefixFrom(nextPrefixAddr(outer.Addr(), outer.Bits()), outer.Bits()+1).Masked()
	if left.Contains(inner.Addr()) {
		return append(subtractPrefix(left, inner), right)
	}
	if right.Contains(inner.Addr()) {
		return append(subtractPrefix(right, inner), left)
	}
	return []netip.Prefix{outer}
}

// nextPrefixAddr returns the first address of the sibling half of a masked
// /bits prefix: the same base with bit `bits` set (lower bits are already 0).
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
			// Two rules that resolve to the same prefix and target need one
			// filter. Keep the lowest rule ID so the choice is order-independent.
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

// Replace must be atomic: on failure the prior filter set remains active.
// Snapshot and Replace operate ONLY on this backend's provider and sublayer.
type targetGuardOperator interface {
	Snapshot() ([]targetGuardFilter, error)
	Replace([]targetGuardFilter) error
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
			continue // Undo must not resurrect a deleted adapter's persistent block.
		}
		rollback = append(rollback, f)
	}
	return rollback
}

// reconcileTargetGuards installs the planner's current and one-cycle retained
// addresses. Failed resolution supplies the rule's last-known addresses;
// persisted filters alone cannot establish which target owned a cached address.
// Return undo is for the apply transaction; run it AFTER restoring routes.
func reconcileTargetGuards(rules []targetGuardRule, op targetGuardOperator, snapshots ...network.Snapshot) (func() error, error) {
	if op == nil {
		return nil, errors.New("nil target guard operator")
	}
	previous, err := op.Snapshot()
	if err != nil {
		return nil, err
	}
	desired, err := planTargetGuards(rules)
	if err != nil {
		return nil, err
	}
	// Do not skip op.Replace here: managedDNSGuardOperator merges managed-DNS
	// publications inside Replace, and windowsTargetGuardOperator.Replace already
	// diffs keys and skips WFP mutations when the merged filter set is unchanged.
	if err = op.Replace(desired); err != nil {
		return nil, err
	}
	rollback := append([]targetGuardFilter(nil), previous...)
	if len(snapshots) > 0 {
		rollback = filterTargetGuardRollback(previous, rules, snapshots[0])
	}
	return func() error { return op.Replace(rollback) }, nil
}

// cleanupTargetGuards is for explicit disable/uninstall, not ordinary shutdown.
func cleanupTargetGuards(op targetGuardOperator) error {
	if op == nil {
		return errors.New("nil target guard operator")
	}
	return op.Replace(nil)
}

// Native WFP ABI definitions are deliberately local: wireguard/windows exposes
// a global dynamic tunnel kill switch, not per-rule persistent filters.
// The ABI below is for Windows amd64/arm64; reject 32-bit before any native call.
type tgDisplay struct{ Name, Description *uint16 }
type tgBlob struct {
	Size uint32
	Data *byte
}
type tgValue struct {
	Type  uint32
	Value unsafe.Pointer
}
type tgCondition struct {
	Field windows.GUID
	Match uint32
	Value tgValue
}
type tgAction struct {
	Type       uint32
	FilterType windows.GUID
}
type tgFilter struct {
	Key             windows.GUID
	Display         tgDisplay
	Flags           uint32
	Provider        *windows.GUID
	Data            tgBlob
	Layer, Sublayer windows.GUID
	Weight          tgValue
	Count           uint32
	Conditions      *tgCondition
	Action          tgAction
	_               [4]byte
	Context         windows.GUID
	Reserved        *windows.GUID
	ID              uint64
	EffectiveWeight tgValue
}
type tgProvider struct {
	Key     windows.GUID
	Display tgDisplay
	Flags   uint32
	Data    tgBlob
	Service *uint16
}
type tgSublayer struct {
	Key      windows.GUID
	Display  tgDisplay
	Flags    uint32
	Provider *windows.GUID
	Data     tgBlob
	Weight   uint16
}
type tgV4Mask struct{ Address, Mask uint32 }

// tgFilterEnumTemplate matches FWPM_FILTER_ENUM_TEMPLATE0 on 64-bit Windows
// (72 bytes). Filtering by ProviderKey + LayerKey lets BFE scan only our
// filters instead of enumerating thousands of system Windows Firewall filters.
type tgFilterEnumTemplate struct {
	ProviderKey             *windows.GUID
	LayerKey                windows.GUID
	EnumType                uint32
	Flags                   uint32
	ProviderContextTemplate uintptr
	NumFilterConditions     uint32
	FilterCondition         *tgCondition
	ActionMask              uint32
	CalloutKey              *windows.GUID
}

// FWP_MATCH_NOT_EQUAL is 10 (EQUAL is 0). This distinction is what turns an
// interface condition into an exemption instead of a target-only block.
const (
	tgMatchNotEqual        = 10
	tgValueTypeUint64      = 4
	tgValueTypeV4Mask      = 0x100
	tgActionBlock          = 0x1001 // FWP_ACTION_BLOCK | FWP_ACTION_FLAG_TERMINATING
	tgFilterPersistent     = 1      // FWPM_FILTER_FLAG_PERSISTENT
	tgErrIncompatibleLayer = 0x80320014
)

var (
	tgProviderKey    = tgGUID("{ad9f4794-c1c0-4d14-b37f-942cc2a79d42}")
	tgSublayerKey    = tgGUID("{e91a7c3a-73e1-498e-929d-54314ccfd376}")
	tgOutboundV4     = tgGUID("{1e5c9fae-8a84-4135-a331-950b54229ecd}")
	tgRemoteAddress  = tgGUID("{b235ae9a-1d64-49b8-a44c-5ff3d9095045}")
	tgLocalInterface = tgGUID("{4cd62a49-59c3-4969-b7f3-bda5d32890a4}")
	tgDLL            = windows.NewLazySystemDLL("fwpuclnt.dll")
)

func tgGUID(s string) windows.GUID {
	g, err := windows.GUIDFromString(s)
	if err != nil {
		panic(err)
	}
	return g
}

var (
	tgProcsMu sync.RWMutex
	tgProcs   = map[string]*windows.LazyProc{}
)

func tgProc(name string) *windows.LazyProc {
	tgProcsMu.RLock()
	p := tgProcs[name]
	tgProcsMu.RUnlock()
	if p != nil {
		return p
	}
	tgProcsMu.Lock()
	defer tgProcsMu.Unlock()
	if p = tgProcs[name]; p == nil {
		p = tgDLL.NewProc(name)
		tgProcs[name] = p
	}
	return p
}

//go:uintptrescapes
func tgCall(name string, args ...uintptr) error {
	proc := tgProc(name)
	if err := proc.Find(); err != nil {
		return err
	}
	code, _, _ := proc.Call(args...)
	if code != 0 {
		return fmt.Errorf("%s: %w", name, windows.Errno(code))
	}
	return nil
}

//go:uintptrescapes
func tgCallVoid(name string, args ...uintptr) {
	proc := tgProc(name)
	if proc.Find() != nil {
		return
	}
	_, _, _ = proc.Call(args...)
}
func tgIsContractViolation(err error) bool {
	// FWP_E_INCOMPATIBLE_* / type mismatch / missing right: never a benign race.
	return errors.Is(err, windows.Errno(0x8032001c)) || errors.Is(err, windows.Errno(0x8032001d)) || errors.Is(err, windows.Errno(0x8032000b))
}
func tgIsExists(err error) bool { return errors.Is(err, windows.Errno(0x80320009)) }
func tgIsMissing(err error) bool {
	// FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, FWP_E_NOT_FOUND.
	return errors.Is(err, windows.Errno(0x80320005)) || errors.Is(err, windows.Errno(0x80320007)) || errors.Is(err, windows.Errno(0x80320008))
}
func tgOpen() (uintptr, error) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		return 0, errors.New("target guard requires 64-bit Windows")
	}
	var h uintptr
	// Non-dynamic session: persistent objects survive handle close and crashes.
	err := tgCall("FwpmEngineOpen0", 0, 10, 0, 0, uintptr(unsafe.Pointer(&h)))
	return h, err
}

// targetGuardNative isolates the DLL boundary so transaction ordering and
// rollback can be tested without touching the live filtering engine.
type targetGuardNative interface {
	Open() (uintptr, error)
	Close(uintptr) error
	List(uintptr) ([]tgEntry, error)
	Begin(uintptr) error
	Commit(uintptr) error
	Abort(uintptr) error
	DeleteFilter(uintptr, windows.GUID) error
	AddProvider(uintptr, string) error
	AddSublayer(uintptr, string) error
	AddFilter(uintptr, targetGuardFilter) error
	DeleteSublayer(uintptr) error
	DeleteProvider(uintptr) error
}

type windowsTargetGuardOperator struct{ Native targetGuardNative }

func (o windowsTargetGuardOperator) api() targetGuardNative {
	if o.Native != nil {
		return o.Native
	}
	return dllTargetGuardAPI{}
}
func (o windowsTargetGuardOperator) Snapshot() ([]targetGuardFilter, error) {
	api := o.api()
	h, err := api.Open()
	if err != nil {
		return nil, err
	}
	defer api.Close(h)
	entries, err := api.List(h)
	if err != nil {
		return nil, err
	}
	out := make([]targetGuardFilter, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Spec)
	}
	return normalizeTargetGuardFilters(out)
}

type tgEntry struct {
	Key  windows.GUID
	Spec targetGuardFilter
}

// dedupeTargetGuardEntries collapses repeated enumeration rows. Duplicate keys
// would otherwise be deleted twice and report a spurious NOT_FOUND.
func dedupeTargetGuardEntries(entries []tgEntry) []tgEntry {
	seen := make(map[windows.GUID]bool, len(entries))
	out := make([]tgEntry, 0, len(entries))
	for _, e := range entries {
		if !seen[e.Key] {
			seen[e.Key] = true
			out = append(out, e)
		}
	}
	return out
}

func tgList(h uintptr) ([]tgEntry, error) {
	var enum uintptr
	tmpl := tgFilterEnumTemplate{
		ProviderKey: &tgProviderKey,
		LayerKey:    tgOutboundV4,
		EnumType:    0, // FWP_FILTER_ENUM_FULLY_CONTAINED
		ActionMask:  0xffffffff,
	}
	err := tgCall("FwpmFilterCreateEnumHandle0", h, uintptr(unsafe.Pointer(&tmpl)), uintptr(unsafe.Pointer(&enum)))
	runtime.KeepAlive(tmpl)
	if err != nil {
		// Fall back to unfiltered enumeration if the OS rejects the template.
		if err = tgCall("FwpmFilterCreateEnumHandle0", h, 0, uintptr(unsafe.Pointer(&enum))); err != nil {
			return nil, err
		}
	}
	defer tgCall("FwpmFilterDestroyEnumHandle0", h, enum)
	var result []tgEntry
	for {
		var entries **tgFilter
		var count uint32
		if err := tgCall("FwpmFilterEnum0", h, enum, 128, uintptr(unsafe.Pointer(&entries)), uintptr(unsafe.Pointer(&count))); err != nil {
			return nil, err
		}
		var decodeErr error
		if count != 0 && entries == nil {
			return nil, errors.New("WFP returned nil filter entries")
		}
		for _, f := range unsafe.Slice(entries, int(count)) {
			if f == nil || f.Provider == nil || *f.Provider != tgProviderKey || f.Sublayer != tgSublayerKey {
				continue
			}
			if f.Data.Size == 0 || f.Data.Size > 4096 || f.Data.Data == nil {
				decodeErr = errors.New("owned target guard metadata is invalid")
				break
			}
			var spec targetGuardFilter
			if err := json.Unmarshal(unsafe.Slice(f.Data.Data, int(f.Data.Size)), &spec); err != nil {
				decodeErr = err
				break
			}
			if _, err := normalizeTargetGuardFilters([]targetGuardFilter{spec}); err != nil {
				decodeErr = err
				break
			}
			if f.Key != tgFilterKey(spec) {
				decodeErr = errors.New("owned target guard identity mismatch")
				break
			}
			result = append(result, tgEntry{f.Key, spec})
		}
		if entries != nil {
			tgCallVoid("FwpmFreeMemory0", uintptr(unsafe.Pointer(&entries)))
		}
		if decodeErr != nil {
			return nil, decodeErr
		}
		if count < 128 {
			break
		}
	}
	return dedupeTargetGuardEntries(result), nil
}

type dllTargetGuardAPI struct{}

func (dllTargetGuardAPI) Open() (uintptr, error)            { return tgOpen() }
func (dllTargetGuardAPI) Close(h uintptr) error             { return tgCall("FwpmEngineClose0", h) }
func (dllTargetGuardAPI) List(h uintptr) ([]tgEntry, error) { return tgList(h) }
func (dllTargetGuardAPI) Begin(h uintptr) error             { return tgCall("FwpmTransactionBegin0", h, 0) }
func (dllTargetGuardAPI) Commit(h uintptr) error            { return tgCall("FwpmTransactionCommit0", h) }
func (dllTargetGuardAPI) Abort(h uintptr) error             { return tgCall("FwpmTransactionAbort0", h) }
func (dllTargetGuardAPI) DeleteFilter(h uintptr, key windows.GUID) error {
	return tgCall("FwpmFilterDeleteByKey0", h, uintptr(unsafe.Pointer(&key)))
}
func (dllTargetGuardAPI) DeleteSublayer(h uintptr) error {
	return tgCall("FwpmSubLayerDeleteByKey0", h, uintptr(unsafe.Pointer(&tgSublayerKey)))
}
func (dllTargetGuardAPI) DeleteProvider(h uintptr) error {
	return tgCall("FwpmProviderDeleteByKey0", h, uintptr(unsafe.Pointer(&tgProviderKey)))
}
func (dllTargetGuardAPI) AddProvider(h uintptr, name string) error {
	namePtr, _ := windows.UTF16PtrFromString(name)
	provider := tgProvider{Key: tgProviderKey, Display: tgDisplay{Name: namePtr}, Flags: 1}
	err := tgCall("FwpmProviderAdd0", h, uintptr(unsafe.Pointer(&provider)), 0)
	runtime.KeepAlive(provider)
	runtime.KeepAlive(namePtr)
	if tgIsExists(err) {
		return nil
	}
	return err
}
func (dllTargetGuardAPI) AddSublayer(h uintptr, name string) error {
	namePtr, _ := windows.UTF16PtrFromString(name)
	sublayer := tgSublayer{Key: tgSublayerKey, Display: tgDisplay{Name: namePtr}, Flags: 1, Provider: &tgProviderKey, Weight: 0xffff}
	err := tgCall("FwpmSubLayerAdd0", h, uintptr(unsafe.Pointer(&sublayer)), 0)
	runtime.KeepAlive(sublayer)
	runtime.KeepAlive(namePtr)
	if tgIsExists(err) {
		return nil
	}
	return err
}
func (dllTargetGuardAPI) AddFilter(h uintptr, f targetGuardFilter) error { return tgAdd(h, f) }

func (o windowsTargetGuardOperator) Replace(plan []targetGuardFilter) (err error) {
	// 保护集变化时先失效缓存；成功提交后立即写入新快照，避免下一次快速路径查询
	// 再次触发枚举。
	cacheUpdated := false
	defer func() {
		if !cacheUpdated {
			invalidateTargetGuardSnapshot()
		}
	}()
	// The production operator rewrites the shared provider/sublayer, which every
	// data directory sees. Fakes used by tests bypass this check so they can
	// exercise the replace flow without owning the real machine resources.
	if o.Native == nil {
		if err := requireNetworkResourceWriter(); err != nil {
			return err
		}
	}
	plan, err = normalizeTargetGuardFilters(plan)
	if err != nil {
		return err
	}
	api := o.api()
	h, err := api.Open()
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := api.Close(h); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close target guard engine: %w", closeErr))
		}
	}()
	if err = api.Begin(h); err != nil {
		return err
	}
	committed, aborted := false, false
	defer func() {
		if committed || aborted {
			return
		}
		aborted = true
		if abortErr := api.Abort(h); abortErr != nil {
			err = errors.Join(err, fmt.Errorf("abort target guard transaction: %w", abortErr))
		}
	}()
	existing, err := api.List(h)
	if err != nil {
		return err
	}
	if len(plan) == 0 {
		for _, e := range existing {
			if err = api.DeleteFilter(h, e.Key); err != nil {
				return err
			}
		}
		if err = api.DeleteSublayer(h); err != nil && !tgIsMissing(err) {
			return err
		}
		if err = api.DeleteProvider(h); err != nil && !tgIsMissing(err) {
			return err
		}
	} else {
		desiredKeys := make(map[windows.GUID]bool, len(plan))
		for _, f := range plan {
			desiredKeys[tgFilterKey(f)] = true
		}
		existingKeys := make(map[windows.GUID]bool, len(existing))
		changed := false
		for _, e := range existing {
			existingKeys[e.Key] = true
			if !desiredKeys[e.Key] {
				changed = true
				if err = api.DeleteFilter(h, e.Key); err != nil {
					return err
				}
			}
		}
		toAdd := make([]targetGuardFilter, 0, len(plan))
		for _, f := range plan {
			if !existingKeys[tgFilterKey(f)] {
				toAdd = append(toAdd, f)
			}
		}
		if len(toAdd) > 0 {
			changed = true
			const name = "Net Router target guard v1"
			if err = api.AddProvider(h, name); err != nil {
				return err
			}
			if err = api.AddSublayer(h, name); err != nil {
				return err
			}
			for _, f := range toAdd {
				if err = api.AddFilter(h, f); err != nil {
					return err
				}
			}
		}
		if !changed {
			if err = api.Commit(h); err != nil {
				return err
			}
			committed = true
			if o.Native == nil {
				setTargetGuardSnapshotCache(plan)
				cacheUpdated = true
			}
			return nil
		}
	}
	// Commit 开始前先失效一次：阻止并发快速路径在提交瞬间读到旧缓存；
	// 提交完成后直接写入已提交的新集合，消除紧随其后的冷枚举。
	invalidateTargetGuardSnapshot()
	if err = api.Commit(h); err != nil {
		return err
	}
	committed = true
	if o.Native == nil {
		setTargetGuardSnapshotCache(plan)
		cacheUpdated = true
	}
	return nil
}
func tgFilterKey(f targetGuardFilter) windows.GUID {
	raw, _ := json.Marshal(f)
	hash := sha256.Sum256(append([]byte("net-router/target-guard/v1/"), raw...))
	return windows.GUID{Data1: binary.BigEndian.Uint32(hash[:4]), Data2: binary.BigEndian.Uint16(hash[4:6]), Data3: binary.BigEndian.Uint16(hash[6:8]), Data4: [8]byte(hash[8:16])}
}

// tgNativeFilter owns every pointer reachable from Filter until FwpmFilterAdd0
// returns. Keeping pointers typed (including the union) prevents GC loss.
type tgNativeFilter struct {
	Filter     tgFilter
	Conditions []tgCondition
	Mask       tgV4Mask
	LUID       uint64
	Metadata   []byte
	Name       *uint16
}

func tgBuild(f targetGuardFilter) *tgNativeFilter {
	n := &tgNativeFilter{LUID: f.AllowedLUID}
	n.Metadata, _ = json.Marshal(f)
	n.Name, _ = windows.UTF16PtrFromString("Net Router target guard: " + f.RuleID)
	ip := f.Prefix.Masked().Addr().As4()
	// Addresses are big-endian on the wire; WFP expects host-order UINT32 masks.
	n.Mask = tgV4Mask{binary.BigEndian.Uint32(ip[:]), uint32(0xffffffff) << (32 - f.Prefix.Bits())}
	n.Conditions = []tgCondition{{Field: tgRemoteAddress, Match: 0, Value: tgValue{Type: tgValueTypeV4Mask, Value: unsafe.Pointer(&n.Mask)}}}
	if f.AllowedLUID != 0 {
		// FWP_MATCH_NOT_EQUAL: block this prefix on every interface EXCEPT the
		// allowed one. A plain EQUAL condition would block the target instead.
		n.Conditions = append(n.Conditions, tgCondition{Field: tgLocalInterface, Match: tgMatchNotEqual, Value: tgValue{Type: tgValueTypeUint64, Value: unsafe.Pointer(&n.LUID)}})
	}
	n.Filter = tgFilter{Key: tgFilterKey(f), Display: tgDisplay{Name: n.Name}, Flags: tgFilterPersistent, Provider: &tgProviderKey, Data: tgBlob{uint32(len(n.Metadata)), &n.Metadata[0]}, Layer: tgOutboundV4, Sublayer: tgSublayerKey, Count: uint32(len(n.Conditions)), Conditions: &n.Conditions[0], Action: tgAction{Type: tgActionBlock}}
	return n
}
func tgAdd(h uintptr, f targetGuardFilter) error {
	n := tgBuild(f)
	err := tgCall("FwpmFilterAdd0", h, uintptr(unsafe.Pointer(&n.Filter)), 0, 0)
	runtime.KeepAlive(n)
	if err != nil && errors.Is(err, windows.Errno(tgErrIncompatibleLayer)) {
		return fmt.Errorf("target guard filter rejected by WFP layer (FWP_E_INCOMPATIBLE_LAYER): switch guard layer from OUTBOUND_IPPACKET_V4 to ALE_AUTH_CONNECT_V4: %w", err)
	}
	return err
}
