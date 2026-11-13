package app

import (
	"errors"
	"fmt"
	"net-router/internal/network"
	"net/netip"
	"sort"
	"strings"
)

// EgressPreference is one persisted default-egress slot. ID is authoritative:
// a replacement adapter with the same display name never inherits the slot.
// Name is only a fallback label while the adapter is offline or removed.
type EgressPreference struct {
	ID   string `json:"ID"`
	Name string `json:"Name"`
}

const (
	egressRolePhysical = "physical"
	egressRoleVPN      = "vpn"
	egressRoleOther    = "other"
)

// egressRoleOf classifies adapters that may take part in default-egress
// ordering. Virtual adapters that are not VPNs (Hyper-V, loopback helpers)
// stay out of the list entirely.
func egressRoleOf(a network.Adapter) string {
	label := strings.TrimSpace(a.Name + " " + a.Description)
	if network.IsVPN(label) {
		return egressRoleVPN
	}
	if a.Kind == "Ethernet" || a.Kind == "Wi-Fi" {
		return egressRolePhysical
	}
	return egressRoleOther
}

// egressHasDefaultRoute requires a real IPv4 default route. A connected
// adapter without a gateway (dead switch port, VPN handshake not finished)
// must not silently become the preferred egress.
func egressHasDefaultRoute(s network.Snapshot, id string) bool {
	for _, route := range s.Routes {
		if route.InterfaceID != id || route.Prefix != "0.0.0.0/0" {
			continue
		}
		hop, err := netip.ParseAddr(route.NextHop)
		if err == nil && hop.Is4() && !hop.IsUnspecified() {
			return true
		}
	}
	return false
}

func normalizeEgressPreferences(in []EgressPreference) []EgressPreference {
	out := make([]EgressPreference, 0, len(in))
	seen := map[string]bool{}
	for _, pref := range in {
		id := strings.TrimSpace(pref.ID)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, EgressPreference{ID: id, Name: strings.TrimSpace(pref.Name)})
	}
	return out
}

func egressPreferencesEqual(left, right []EgressPreference) bool {
	l, r := normalizeEgressPreferences(left), normalizeEgressPreferences(right)
	if len(l) != len(r) {
		return false
	}
	for i := range l {
		if l[i] != r[i] {
			return false
		}
	}
	return true
}

func egressIDsEqual(left, right []EgressPreference) bool {
	l, r := normalizeEgressPreferences(left), normalizeEgressPreferences(right)
	if len(l) != len(r) {
		return false
	}
	for i := range l {
		if l[i].ID != r[i].ID {
			return false
		}
	}
	return true
}

func egressIndex(prefs []EgressPreference, id string) int {
	for i, pref := range prefs {
		if pref.ID == id {
			return i
		}
	}
	return -1
}

// EffectiveEgressOrder keeps persisted physical adapters in their user order,
// then appends physical adapters that were not listed yet (a newly plugged
// cable) before any VPN slot. VPNs never join implicitly: they must have been
// explicitly added to the persisted order.
func EffectiveEgressOrder(s network.Snapshot, order []EgressPreference) []EgressPreference {
	prefs := normalizeEgressPreferences(order)
	// An empty order means the feature is off and the legacy priority plan
	// owns the metrics; never populate it implicitly.
	if len(prefs) == 0 {
		return nil
	}
	listed := map[string]bool{}
	for _, pref := range prefs {
		listed[pref.ID] = true
	}
	lastPhysical := 0
	for i, pref := range prefs {
		if adapter, err := s.Adapter(pref.ID); err == nil && egressRoleOf(adapter) == egressRolePhysical {
			lastPhysical = i + 1
		}
	}
	var extra []network.Adapter
	for _, adapter := range s.Adapters {
		if listed[adapter.ID] || egressRoleOf(adapter) != egressRolePhysical {
			continue
		}
		extra = append(extra, adapter)
	}
	sort.SliceStable(extra, func(i, j int) bool {
		ri, rj := egressPhysicalRank(extra[i]), egressPhysicalRank(extra[j])
		if ri != rj {
			return ri < rj
		}
		if extra[i].Name != extra[j].Name {
			return extra[i].Name < extra[j].Name
		}
		return extra[i].ID < extra[j].ID
	})
	out := append([]EgressPreference(nil), prefs[:lastPhysical]...)
	for _, adapter := range extra {
		out = append(out, EgressPreference{ID: adapter.ID, Name: adapter.Name})
	}
	out = append(out, prefs[lastPhysical:]...)
	return out
}

// EgressOrderWithFirst moves id to the front of a non-empty order. It is used
// by the manual wired mode so the explicitly chosen cable keeps metric 1 even
// when a VPN was ranked first for split mode. An id that is not ranked stays
// nil, leaving the legacy single-adapter behaviour in charge.
func EgressOrderWithFirst(order []EgressPreference, id string) []EgressPreference {
	prefs := normalizeEgressPreferences(order)
	index := egressIndex(prefs, id)
	if index < 0 {
		return nil
	}
	if index == 0 {
		return prefs
	}
	out := make([]EgressPreference, 0, len(prefs))
	out = append(out, prefs[index])
	out = append(out, prefs[:index]...)
	out = append(out, prefs[index+1:]...)
	return out
}

// Wired adapters keep the product default ahead of Wi-Fi.
func egressPhysicalRank(a network.Adapter) int {
	switch a.Kind {
	case "Ethernet":
		return 0
	case "Wi-Fi":
		return 1
	default:
		return 2
	}
}

// EgressRow is the read-only render model for one adapter. Selected rows are
// part of the draft order; Order is 1-based and zero for candidates.
type EgressRow struct {
	Preference EgressPreference
	Adapter    network.Adapter
	Found      bool
	Role       string
	Online     bool
	HasDefault bool
	Order      int
	Selected   bool
	Removable  bool
	Note       string
}

func egressRowNote(role string, online, hasDefault bool) string {
	if !online {
		return "离线；保留顺序，恢复连接后自动生效"
	}
	if !hasDefault {
		return "无 IPv4 默认路由；应用时跳过"
	}
	return ""
}

func DefaultEgressRows(s network.Snapshot, order []EgressPreference) []EgressRow {
	prefs := normalizeEgressPreferences(order)
	rows := make([]EgressRow, 0, len(prefs)+len(s.Adapters))
	listed := map[string]bool{}
	for i, pref := range prefs {
		row := EgressRow{Preference: pref, Order: i + 1, Selected: true}
		listed[pref.ID] = true
		if adapter, err := s.Adapter(pref.ID); err == nil {
			row.Adapter, row.Found = adapter, true
			row.Role = egressRoleOf(adapter)
			row.Online = adapter.Up
			row.HasDefault = egressHasDefaultRoute(s, adapter.ID)
			row.Removable = row.Role == egressRoleVPN
			row.Note = egressRowNote(row.Role, row.Online, row.HasDefault)
		} else {
			// An offline identity is retained by ID even when the adapter is
			// temporarily absent, so reconnecting it restores its position.
			row.Removable = true
			row.Note = "网卡已移除；保留顺序，重新接入后自动恢复"
		}
		rows = append(rows, row)
	}
	var candidates []EgressRow
	for _, adapter := range s.Adapters {
		if listed[adapter.ID] {
			continue
		}
		role := egressRoleOf(adapter)
		if role == egressRoleOther {
			continue
		}
		row := EgressRow{
			Preference: EgressPreference{ID: adapter.ID, Name: adapter.Name},
			Adapter:    adapter,
			Found:      true,
			Role:       role,
			Online:     adapter.Up,
			HasDefault: egressHasDefaultRoute(s, adapter.ID),
		}
		row.Note = egressRowNote(role, row.Online, row.HasDefault)
		candidates = append(candidates, row)
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		ri, rj := egressCandidateRank(candidates[i]), egressCandidateRank(candidates[j])
		if ri != rj {
			return ri < rj
		}
		return candidates[i].Preference.Name < candidates[j].Preference.Name
	})
	return append(rows, candidates...)
}

func egressCandidateRank(row EgressRow) int {
	if row.Role == egressRolePhysical {
		return egressPhysicalRank(row.Adapter)
	}
	return 3
}

// CheckDefaultEgressAdd enforces the explicit-selection rule for VPNs. A
// physical adapter is always a legitimate candidate; a VPN must be connected
// and carry a real default route before it can be ranked.
func CheckDefaultEgressAdd(s network.Snapshot, id string) error {
	adapter, err := s.Adapter(id)
	if err != nil {
		return err
	}
	switch egressRoleOf(adapter) {
	case egressRolePhysical:
		return nil
	case egressRoleVPN:
		if !adapter.Up {
			return errors.New("VPN 未连接，暂不能加入默认出口排序")
		}
		if !egressHasDefaultRoute(s, adapter.ID) {
			return errors.New("VPN 没有 IPv4 默认路由，暂不能加入默认出口排序")
		}
		return nil
	default:
		return errors.New("只能把物理网卡或 VPN 加入默认出口排序")
	}
}

type EgressApplyChange struct {
	Adapter       network.Adapter
	FromMetric    uint32
	FromAutomatic bool
	ToMetric      uint32
}

type EgressApplySkip struct {
	Preference EgressPreference
	Reason     string
}

// DefaultEgressResult reports what the apply touched. RolledBack is set when
// the follow-up configuration sync failed and every metric was restored.
type DefaultEgressResult struct {
	Order      []EgressPreference
	Changes    []EgressApplyChange
	Skipped    []EgressApplySkip
	RolledBack bool
}

// ApplyDefaultEgress assigns distinct metrics by position. The first eligible
// slot gets 1, the next 2, and so on; ineligible slots (offline, no default
// route, removed adapter) are skipped and keep their current metric. A gap in
// the numbering is harmless and keeps the order stable when a line returns.
//
// The first failure rolls back every metric already changed in this call, in
// reverse order, restoring both metric and automatic flag.
func ApplyDefaultEgress(s network.Snapshot, order []EgressPreference, setMetric func(network.Adapter, uint32, bool) error) (DefaultEgressResult, error) {
	result := DefaultEgressResult{}
	if len(normalizeEgressPreferences(order)) == 0 {
		return result, nil
	}
	if setMetric == nil {
		return result, errors.New("缺少网卡跃点写入接口")
	}
	result.Order = EffectiveEgressOrder(s, order)
	for i, pref := range result.Order {
		adapter, err := s.Adapter(pref.ID)
		if err != nil {
			result.Skipped = append(result.Skipped, EgressApplySkip{Preference: pref, Reason: "网卡已不存在"})
			continue
		}
		role := egressRoleOf(adapter)
		if role == egressRoleOther {
			result.Skipped = append(result.Skipped, EgressApplySkip{Preference: pref, Reason: "不是物理网卡或 VPN"})
			continue
		}
		if !adapter.Up {
			result.Skipped = append(result.Skipped, EgressApplySkip{Preference: pref, Reason: "网卡未连接"})
			continue
		}
		if !egressHasDefaultRoute(s, adapter.ID) {
			result.Skipped = append(result.Skipped, EgressApplySkip{Preference: pref, Reason: "缺少 IPv4 默认路由"})
			continue
		}
		desired := uint32(i + 1)
		if !adapter.Automatic && adapter.Metric == desired {
			continue
		}
		if err = setMetric(adapter, desired, false); err != nil {
			rollbackErr := rollbackEgressMetrics(result.Changes, setMetric)
			if rollbackErr != nil {
				return result, errors.Join(fmt.Errorf("设置 %s 跃点数失败：%w", egressLabel(pref), err), rollbackErr)
			}
			return result, fmt.Errorf("设置 %s 跃点数失败：%w", egressLabel(pref), err)
		}
		result.Changes = append(result.Changes, EgressApplyChange{
			Adapter: adapter, FromMetric: adapter.Metric,
			FromAutomatic: adapter.Automatic, ToMetric: desired,
		})
	}
	return result, nil
}

// ApplyDefaultEgressWithSync applies metrics and runs the configuration sync
// as one serial command. A sync failure restores every metric this call
// changed, matching applyWithMetricRollback for the legacy priority plan.
func ApplyDefaultEgressWithSync(s network.Snapshot, order []EgressPreference, setMetric func(network.Adapter, uint32, bool) error, sync func() error) (DefaultEgressResult, error) {
	result, err := ApplyDefaultEgress(s, order, setMetric)
	if err != nil {
		return result, err
	}
	if sync == nil {
		return result, nil
	}
	if err = sync(); err != nil {
		if rollbackErr := rollbackEgressMetrics(result.Changes, setMetric); rollbackErr != nil {
			result.RolledBack = true
			return result, errors.Join(err, rollbackErr)
		}
		if len(result.Changes) > 0 {
			result.RolledBack = true
		}
		return result, err
	}
	return result, nil
}

func rollbackEgressMetrics(changes []EgressApplyChange, setMetric func(network.Adapter, uint32, bool) error) error {
	var errs []error
	for i := len(changes) - 1; i >= 0; i-- {
		change := changes[i]
		if err := setMetric(change.Adapter, change.FromMetric, change.FromAutomatic); err != nil {
			errs = append(errs, fmt.Errorf("恢复 %s 跃点失败：%w", egressLabel(EgressPreference{ID: change.Adapter.ID, Name: change.Adapter.Name}), err))
		}
	}
	return errors.Join(errs...)
}

func egressLabel(pref EgressPreference) string {
	if name := strings.TrimSpace(pref.Name); name != "" {
		return name
	}
	return pref.ID
}
