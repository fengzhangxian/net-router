package app

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"net-router/internal/network"
)

// adapterBoardState belongs to one App; no process-global UI state is retained.
type adapterBoardState struct {
	List          bool
	Filter        string
	Source        string
	Expanded      map[string]bool
	Hidden        map[string]bool
	Sort          int
	HiddenTab     bool
	NewTarget     string
	ShowTools     bool
	ShowAll       bool
	RowPages      map[string]int
	RoutePages    map[string]int
	RoutesOpen    map[string]bool
	AddOpen       map[string]bool
	AddTarget     map[string]*string
	AddError      map[string]string
	OfflineChoice string
	BackupChoice  string
}

// ensureCardMaps initializes the per-card form state. The maps stay lazily
// allocated so a never-used board costs nothing.
func (b *adapterBoardState) ensureCardMaps() {
	if b.Expanded == nil {
		b.Expanded = map[string]bool{}
	}
	if b.AddOpen == nil {
		b.AddOpen = map[string]bool{}
	}
	if b.AddTarget == nil {
		b.AddTarget = map[string]*string{}
	}
	if b.AddError == nil {
		b.AddError = map[string]string{}
	}
	if b.RoutesOpen == nil {
		b.RoutesOpen = map[string]bool{}
	}
	if b.RoutePages == nil {
		b.RoutePages = map[string]int{}
	}
}

type adapterBoardGroup struct {
	Key     string
	Adapter network.Adapter
	Rules   []RouteRule
	Routes  []network.Route
}

type adapterBoardDrag struct{ RuleID, Target string }

func adapterBoardKey(id, name string) string {
	if id != "" {
		return "id:" + id
	}
	return "name:" + name
}

// IDs are authoritative. A replacement adapter with the same name must not
// silently inherit the old adapter's bindings.
func buildAdapterBoard(snapshot network.Snapshot, rules []RouteRule) []adapterBoardGroup {
	groups := make([]adapterBoardGroup, 0, len(snapshot.Adapters))
	byKey := map[string]int{}
	byName := map[string]int{}
	for _, adapter := range snapshot.Adapters {
		key := adapterBoardKey(adapter.ID, adapter.Name)
		byKey[key] = len(groups)
		byName[adapter.Name] = len(groups)
		groups = append(groups, adapterBoardGroup{Key: key, Adapter: adapter})
	}
	locate := func(id, name string) int {
		key := adapterBoardKey(id, name)
		if i, ok := byKey[key]; ok {
			return i
		}
		if id == "" {
			if i, ok := byName[name]; ok {
				return i
			}
		}
		i := len(groups)
		byKey[key] = i
		groups = append(groups, adapterBoardGroup{Key: key, Adapter: network.Adapter{ID: id, Name: name}})
		return i
	}
	for _, rule := range rules {
		i := locate(rule.TargetID, rule.TargetName)
		groups[i].Rules = append(groups[i].Rules, rule)
		if rule.OfflinePolicy == "backup" && rule.FallbackID != "" && rule.FallbackName != "" {
			locate(rule.FallbackID, rule.FallbackName)
		}
	}
	for _, route := range snapshot.Routes {
		i := locate(route.InterfaceID, route.InterfaceName)
		groups[i].Routes = append(groups[i].Routes, route)
	}
	return groups
}

// isAdapterBoardTarget reports whether a rule may be bound to the adapter.
// Physical, Wi-Fi and VPN egress adapters qualify; loopback, proxy TUN
// (FlClash/mihomo/wintun) and unknown virtual adapters must not receive
// bindings, since the traffic would be captured by the proxy itself.
func isAdapterBoardTarget(adapter network.Adapter) bool {
	if adapter.ID == "" && adapter.Name == "" {
		return false
	}
	text := strings.ToLower(adapter.Name + " " + adapter.Description)
	if strings.Contains(text, "loopback") {
		return false
	}
	if adapter.Kind == "Ethernet" || adapter.Kind == "Wi-Fi" {
		return true
	}
	// A named VPN egress (including its Wintun driver) is a real exit. The
	// proxy's own TUN is not, even though both are virtual adapters.
	for _, brand := range []string{"openvpn", "wireguard", "tailscale", "nodebaby", "vpn"} {
		if strings.Contains(text, brand) {
			return true
		}
	}
	for _, key := range []string{"flclash", "mihomo", "clash", "wintun", "meta tunnel"} {
		if strings.Contains(text, key) {
			return false
		}
	}
	return false
}

// adapterBoardRelevant hides unrelated offline adapters by default; a binding
// is always shown even when its adapter is gone or offline.
func adapterBoardRelevant(group adapterBoardGroup) bool {
	if len(group.Rules)+len(group.Routes) > 0 {
		return true
	}
	adapter := group.Adapter
	if !adapter.Up || !isAdapterBoardTarget(adapter) {
		return false
	}
	// Windows exposes driver layers (WFP filter, QoS scheduler, Wi-Fi Direct
	// stubs) as adapters that can never carry traffic; keep them out of the
	// default view along with address-less virtual links.
	text := strings.ToLower(adapter.Name + " " + adapter.Description)
	for _, key := range boardPseudoAdapterKeys {
		if strings.Contains(text, key) {
			return false
		}
	}
	return len(adapter.Addresses) > 0
}

var boardPseudoAdapterKeys = []string{
	"wfp", "qos packet scheduler", "filter driver", "virtual wifi",
	"loopback", "wan miniport", "isatap", "teredo", "kernel debug",
}

func filterAdapterBoard(groups []adapterBoardGroup, query, source string) []adapterBoardGroup {
	query = strings.ToLower(strings.TrimSpace(query))
	result := make([]adapterBoardGroup, 0, len(groups))
	for _, group := range groups {
		next := group
		next.Rules, next.Routes = nil, nil
		adapterMatch := strings.Contains(strings.ToLower(group.Adapter.Name+" "+group.Adapter.Description), query)
		if source != "系统路由" {
			for _, rule := range group.Rules {
				if adapterMatch || strings.Contains(strings.ToLower(rule.Match+" "+rule.DNS), query) {
					next.Rules = append(next.Rules, rule)
				}
			}
		}
		if source != "用户规则" {
			for _, route := range group.Routes {
				if adapterMatch || strings.Contains(strings.ToLower(route.Prefix+" "+route.NextHop), query) {
					next.Routes = append(next.Routes, route)
				}
			}
		}
		if query == "" || adapterMatch || len(next.Rules)+len(next.Routes) > 0 {
			result = append(result, next)
		}
	}
	return result
}

// Board assignments are atomic undoable draft mutations, including offline
// bindings. No network calls or automatic subnet expansion occur here.
func (a *App) assignAdapterBoard(ids []string, target string, adapter network.Adapter) (int, error) {
	if a.busy {
		return 0, errors.New("正在处理，请稍候")
	}
	if adapter.Name == "" {
		return 0, errors.New("请选择目标网卡")
	}
	if !isAdapterBoardTarget(adapter) {
		if adapter.Kind == "" {
			return 0, errors.New("该网卡已不在系统中，无法作为出口目标")
		}
		return 0, errors.New("该网卡不能作为出口目标（虚拟 / 隧道网卡）")
	}
	if len(ids) == 0 {
		if strings.TrimSpace(target) == "" {
			return 0, errors.New("请输入域名、单个 IPv4 或 CIDR")
		}
		_, err := a.AddAccessRuleDraft(RouteRule{Match: target, TargetID: adapter.ID, TargetName: adapter.Name, Enabled: true})
		if err != nil {
			return 0, err
		}
		return 1, nil
	}
	wanted := ruleIDSet(ids)
	return a.mutateRuleEditor(func(working *RuleEditSnapshot) (int, error) {
		count := 0
		for i := range working.RouteRules {
			r := &working.RouteRules[i]
			if !wanted[r.ID] {
				continue
			}
			delete(wanted, r.ID)
			if r.OfflinePolicy == "backup" && r.FallbackID == adapter.ID && adapter.ID != "" {
				return 0, errors.New("目标网卡与备用网卡相同，请先修改断线策略")
			}
			if r.TargetID == adapter.ID && r.TargetName == adapter.Name {
				continue
			}
			r.TargetID, r.TargetName = adapter.ID, adapter.Name
			r.UpdatedAt = time.Now().Format(time.RFC3339)
			count++
		}
		if len(wanted) > 0 {
			return 0, fmt.Errorf("部分所选规则已不存在，请重新选择")
		}
		return count, nil
	})
}

// adapterBoardCardAdapter resolves a card's adapter against the live snapshot.
// The snapshot copy is preferred because it carries the current ID, state and
// addresses; a stale rule binding must not be written back to a replacement
// adapter that merely reuses the display name.
func (a *App) adapterBoardCardAdapter(group adapterBoardGroup) (network.Adapter, bool) {
	if group.Adapter.ID != "" {
		for _, adapter := range a.snapshot.Adapters {
			if adapter.ID == group.Adapter.ID {
				return adapter, true
			}
		}
		return network.Adapter{}, false
	}
	for _, adapter := range a.snapshot.Adapters {
		if adapter.Name == group.Adapter.Name {
			return adapter, true
		}
	}
	return network.Adapter{}, false
}

// validateAdapterBoardCardTarget gives the inline form an early, specific
// error before the shared rule validator runs. IPv6 is rejected explicitly:
// proxy route application and rule normalization currently support IPv4 only.
func validateAdapterBoardCardTarget(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return errors.New("请输入域名、单个 IPv4 或 CIDR")
	}
	target := normalizeRouteTarget(value)
	unsupported := "暂不支持 IPv6 目标，请使用域名、IPv4 或 IPv4 CIDR"
	if strings.Contains(target, ":") {
		if _, err := netip.ParseAddr(target); err == nil {
			return errors.New(unsupported)
		}
		if _, err := netip.ParsePrefix(target); err == nil {
			return errors.New(unsupported)
		}
	}
	return nil
}

func (a *App) openAdapterBoardCardForm(key string) {
	b := &a.adapterBoard
	b.ensureCardMaps()
	delete(b.AddError, key)
	b.Expanded[key] = true
	b.AddOpen[key] = true
	target := b.AddTarget[key]
	if target == nil {
		target = new(string)
		b.AddTarget[key] = target
	}
	if strings.TrimSpace(*target) == "" && strings.TrimSpace(b.NewTarget) != "" {
		*target = b.NewTarget
	}
}

func (a *App) cancelAdapterBoardCardForm(key string) {
	b := &a.adapterBoard
	b.ensureCardMaps()
	delete(b.AddOpen, key)
	delete(b.AddError, key)
	delete(b.AddTarget, key)
}

func (a *App) submitAdapterBoardCardTarget(group adapterBoardGroup) {
	b := &a.adapterBoard
	b.ensureCardMaps()
	key := group.Key
	target := b.AddTarget[key]
	value := ""
	if target != nil {
		value = strings.TrimSpace(*target)
	}
	if err := validateAdapterBoardCardTarget(value); err != nil {
		b.AddError[key] = err.Error()
		return
	}
	adapter, ok := a.adapterBoardCardAdapter(group)
	if !ok {
		b.AddError[key] = "该网卡已不在系统中，请刷新网卡后重试"
		return
	}
	count, err := a.assignAdapterBoard(nil, value, adapter)
	if err != nil {
		b.AddError[key] = err.Error()
		return
	}
	delete(b.AddError, key)
	delete(b.AddOpen, key)
	delete(b.AddTarget, key)
	if b.NewTarget == value {
		b.NewTarget = ""
	}
	a.ruleActionResult(count, nil)
}

// Board sort modes; the toolbar cycles through them.
const (
	boardSortOnline = iota
	boardSortName
	boardSortRules
)

var boardSortLabels = []string{"在线优先", "按名称", "按规则数"}

// sortAdapterBoardGroups orders groups for display. Online adapters always
// come before offline ones; within that the selected mode decides, so a hidden
// or stale offline adapter can never push a working NIC down the board.
func sortAdapterBoardGroups(groups []adapterBoardGroup, mode int, name func(string) string) {
	sort.SliceStable(groups, func(i, j int) bool {
		a, b := groups[i], groups[j]
		if a.Adapter.Up != b.Adapter.Up {
			return a.Adapter.Up
		}
		switch mode {
		case boardSortName:
			return name(a.Adapter.Name) < name(b.Adapter.Name)
		case boardSortRules:
			if countA, countB := len(a.Rules)+len(a.Routes), len(b.Rules)+len(b.Routes); countA != countB {
				return countA > countB
			}
			return name(a.Adapter.Name) < name(b.Adapter.Name)
		default:
			return false
		}
	})
}

func boardPageBounds(count, page, size int) (int, int, int) {
	pages := max(1, (count+size-1)/size)
	page = max(0, min(page, pages-1))
	start := page * size
	return start, min(count, start+size), pages
}

// boardColumnCount picks a column count from the width the board can use.
func boardColumnCount(available float32) int {
	switch {
	// Three cards retain over 350px each after the two 12px gaps.
	// This also fits the board's 1126px content area at a 1440px window.
	case available >= 1100:
		return 3
	case available >= 760:
		return 2
	default:
		return 1
	}
}

// boardCardHeight estimates a card's rendered height so cards can be packed
// into the shortest column. Exact measurement is unavailable before layout in
// immediate-mode UI; the capped row count keeps the estimate bounded.
func boardCardHeight(group adapterBoardGroup, expanded bool) float32 {
	return boardCardHeightWithState(group, expanded, false, false)
}

func boardCardHeightWithState(group adapterBoardGroup, expanded, addOpen, routesOpen bool) float32 {
	const chrome = 78 // header, count line and padding
	if !expanded {
		return chrome
	}
	const actions, pager, gap = 34, 26, 6
	height := float32(chrome + actions + gap)
	if addOpen {
		height += 96 // label, input, buttons and inline error space
	}
	rules, routes := len(group.Rules), len(group.Routes)
	if rules+routes == 0 {
		return height + 18
	}
	if rules > 0 {
		height += 22 + float32(min(rules, 12))*32
		if rules > 12 {
			height += pager
		}
	} else {
		height += 18 // empty user-target hint above the route section
	}
	if routes > 0 {
		height += 26 // collapsible read-only heading
		if routesOpen {
			height += float32(min(routes, 12)) * 44
			if routes > 12 {
				height += pager
			}
		}
	}
	return height
}

// planAdapterBoardColumns distributes groups over columns, always appending to
// the currently shortest column. Unlike a wrapped row grid this leaves no
// blank block under short cards and keeps every group reachable.
func planAdapterBoardColumns(groups []adapterBoardGroup, expanded map[string]bool, columns int) [][]adapterBoardGroup {
	return planAdapterBoardColumnsWithState(groups, expanded, nil, nil, columns)
}

func planAdapterBoardColumnsWithState(groups []adapterBoardGroup, expanded, addOpen, routesOpen map[string]bool, columns int) [][]adapterBoardGroup {
	columns = max(1, columns)
	plan := make([][]adapterBoardGroup, columns)
	heights := make([]float32, columns)
	for _, group := range groups {
		target := 0
		for i := 1; i < columns; i++ {
			if heights[i] < heights[target] {
				target = i
			}
		}
		plan[target] = append(plan[target], group)
		heights[target] += boardCardHeightWithState(group, expanded[group.Key], addOpen[group.Key], routesOpen[group.Key]) + 8
	}
	return plan
}
