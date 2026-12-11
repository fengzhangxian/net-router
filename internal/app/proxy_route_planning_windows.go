package app

import (
	"errors"
	"fmt"
	"net-router/internal/network"
	"net/netip"
)

// domainGenerationMatches checks the permanent target, even while it is offline.
func domainGenerationMatches(snapshot network.Snapshot, rule RouteRule) bool {
	g := rule.DomainGeneration
	if !rule.Enabled || rule.Kind != "domain" || g == nil || g.Match != rule.Match || g.TargetID != rule.TargetID {
		return false
	}
	a, err := adapterByIDOrName(snapshot, rule.TargetID, rule.TargetName)
	return err == nil && g.TargetLUID != 0 && a.ID == g.TargetID && a.LUID == g.TargetLUID
}

// Prepare once before resolving. Only the prior generation that was actually
// owned gets a grace cycle; the previous grace set is deliberately ignored.
func prepareDomainRouteRetention(snapshot network.Snapshot, rules []RouteRule, owned []ManagedNetworkRoute, fakeValues []string) {
	ranges, _ := effectiveFakeIPRanges(fakeValues)
	for i := range rules {
		r := &rules[i]
		r.RetainedAddresses = nil
		if !domainGenerationMatches(snapshot, *r) {
			continue
		}
		prior, _ := sanitizeCachedPrefixes(r.DomainGeneration.Prefixes, ranges)
		for _, prefix := range prior {
			for _, route := range owned {
				if route.Scope == "rule:"+r.ID && route.Prefix == prefix && (route.InterfaceID == r.TargetID || (r.OfflinePolicy == OfflineBackup && route.InterfaceID == r.FallbackID)) {
					r.RetainedAddresses = append(r.RetainedAddresses, prefix)
					break
				}
			}
		}
		r.RetainedAddresses = uniqueSortedPrefixes(r.RetainedAddresses)
	}
}

// Advance only when the apply is about to save successfully. LastAddress is
// the current answer set; it never includes the retained generation.
func commitDomainRouteGenerations(snapshot network.Snapshot, rules []RouteRule) {
	for i := range rules {
		r := &rules[i]
		a, err := adapterByIDOrName(snapshot, r.TargetID, r.TargetName)
		if !r.Enabled || r.Kind != "domain" || err != nil {
			r.DomainGeneration, r.RetainedAddresses = nil, nil
			continue
		}
		r.DomainGeneration = &domainRouteGeneration{Match: r.Match, TargetID: a.ID, TargetLUID: a.LUID, Prefixes: append([]string{}, r.LastAddress...)}
	}
}

// stableRouteAdapter never rebinds a saved ID to a different adapter with the same name.
func stableRouteAdapter(snapshot network.Snapshot, id, name string) (network.Adapter, error) {
	for _, adapter := range snapshot.Adapters {
		if (id != "" && adapter.ID == id) || (id == "" && adapter.Name == name) {
			if !adapter.Up {
				return network.Adapter{}, fmt.Errorf("%s 网卡未连接", name)
			}
			return adapter, nil
		}
	}
	return network.Adapter{}, fmt.Errorf("目标网卡 %s (%s) 不存在", name, id)
}

// routeGatewayForPrefix requires a route covering the entire destination. A
// narrower route covering only its first address cannot justify the whole CIDR.
func routeGatewayForPrefix(snapshot network.Snapshot, adapter network.Adapter, destination netip.Prefix) (string, error) {
	bestBits := -1
	bestMetric := ^uint32(0)
	hop := ""
	ambiguous := false
	consider := func(prefix netip.Prefix, next string, metric uint32) {
		if !prefix.Addr().Is4() || prefix.Bits() > destination.Bits() || !prefix.Contains(destination.Addr()) {
			return
		}
		if prefix.Bits() > bestBits || (prefix.Bits() == bestBits && metric < bestMetric) {
			bestBits, bestMetric, hop, ambiguous = prefix.Bits(), metric, next, false
		} else if prefix.Bits() == bestBits && metric == bestMetric && hop != next {
			ambiguous = true
		}
	}
	for _, route := range snapshot.Routes {
		if route.InterfaceID != adapter.ID {
			continue
		}
		prefix, err := netip.ParsePrefix(route.Prefix)
		if err != nil {
			continue
		}
		next, err := netip.ParseAddr(route.NextHop)
		if err != nil || !next.Is4() || next.IsMulticast() || next.IsLoopback() {
			continue
		}
		consider(prefix.Masked(), next.String(), route.Metric)
	}
	// Addresses provide evidence of an on-link subnet even when its implicit
	// connected route was omitted from a snapshot. Never invent a VPN gateway.
	for _, address := range adapter.Addresses {
		prefix, err := netip.ParsePrefix(address)
		if err == nil {
			consider(prefix.Masked(), "0.0.0.0", 0)
		}
	}
	if hop == "" {
		// A VPN adapter commonly pushes only private prefixes, yet an explicitly
		// bound public domain must still leave through the tunnel. The peer is
		// known from any on-link route on that virtual adapter; reuse that peer
		// instead of guessing a gateway. Physical adapters are excluded so a LAN
		// gateway can never capture unrelated public destinations.
		if peer, peerErr := virtualAdapterPeerGateway(snapshot, adapter); peerErr == nil {
			return peer, nil
		}
		return "", fmt.Errorf("%s 无法确定目标 %s 的 IPv4 下一跳：没有覆盖目标的路由或直连地址", adapter.Name, destination)
	}
	if ambiguous {
		return "", fmt.Errorf("%s 目标 %s 存在等成本不同下一跳，无法确定网关", adapter.Name, destination)
	}
	return hop, nil
}

// virtualAdapterPeerGateway returns the single on-link peer of a virtual
// adapter. Multiple peers are ambiguous and are reported as an error so the
// caller can surface a warning instead of installing a route through a guess.
func virtualAdapterPeerGateway(snapshot network.Snapshot, adapter network.Adapter) (string, error) {
	if adapter.Kind != "Virtual" {
		return "", errors.New("不是虚拟网卡")
	}
	onLink := []netip.Prefix{}
	for _, address := range adapter.Addresses {
		prefix, err := netip.ParsePrefix(address)
		if err == nil && prefix.Addr().Is4() {
			onLink = append(onLink, prefix.Masked())
		}
	}
	if len(onLink) == 0 {
		return "", errors.New("虚拟网卡没有 IPv4 直连地址")
	}
	peers := map[string]bool{}
	for _, route := range snapshot.Routes {
		if route.InterfaceID != adapter.ID {
			continue
		}
		next, err := netip.ParseAddr(route.NextHop)
		if err != nil || !next.Is4() || next.IsUnspecified() || next.IsMulticast() || next.IsLoopback() {
			continue
		}
		for _, prefix := range onLink {
			if prefix.Contains(next) {
				peers[next.String()] = true
				break
			}
		}
	}
	if len(peers) == 0 {
		return "", errors.New("虚拟网卡没有可用的对端下一跳")
	}
	if len(peers) > 1 {
		return "", errors.New("虚拟网卡存在多个对端下一跳")
	}
	for peer := range peers {
		return peer, nil
	}
	return "", errors.New("虚拟网卡没有可用的对端下一跳")
}

func managedPhysicalKey(route ManagedNetworkRoute) string {
	id := route.InterfaceID
	if id == "" {
		id = fmt.Sprintf("index:%d", route.InterfaceIndex)
	}
	return id + "|" + route.Prefix + "|" + route.NextHop
}

func snapshotWithoutManagedRoutes(snapshot network.Snapshot, owned []ManagedNetworkRoute) network.Snapshot {
	result := snapshot
	result.Routes = nil
	keys := make(map[string]bool, len(owned))
	for _, route := range owned {
		keys[managedPhysicalKey(route)] = true
	}
	for _, route := range snapshot.Routes {
		if !keys[managedPhysicalKey(ManagedNetworkRoute{InterfaceID: route.InterfaceID, Prefix: route.Prefix, NextHop: route.NextHop})] {
			result.Routes = append(result.Routes, route)
		}
	}
	return result
}

// ManagedRouteConflict describes an external route that wins for all or part
// of a desired route. Costs include the interface metric, as Windows does.
type ManagedRouteConflict struct {
	Desired      ManagedNetworkRoute
	External     network.Route
	Reason       string
	DesiredCost  uint64
	ExternalCost uint64
}

func (c ManagedRouteConflict) String() string {
	return fmt.Sprintf("%s 的目标 %s 与外部路由 %s (%s，经 %s) 冲突：%s，成本 %d/%d", c.Desired.Scope, c.Desired.Prefix, c.External.Prefix, c.External.InterfaceName, c.External.NextHop, c.Reason, c.DesiredCost, c.ExternalCost)
}

// DetectManagedRouteConflicts is pure and can also be used by route previews.
func DetectManagedRouteConflicts(snapshot network.Snapshot, desired, owned []ManagedNetworkRoute) []ManagedRouteConflict {
	external := snapshotWithoutManagedRoutes(snapshot, owned)
	metrics := make(map[string]uint64)
	for _, adapter := range snapshot.Adapters {
		metrics[adapter.ID] = uint64(adapter.Metric)
	}
	type parsedExternalRoute struct {
		route  network.Route
		prefix netip.Prefix
	}
	extRoutes := make([]parsedExternalRoute, 0, len(external.Routes))
	for _, route := range external.Routes {
		if other, err := netip.ParsePrefix(route.Prefix); err == nil {
			extRoutes = append(extRoutes, parsedExternalRoute{route: route, prefix: other})
		}
	}
	conflicts := []ManagedRouteConflict{}
	for _, want := range desired {
		prefix, err := netip.ParsePrefix(want.Prefix)
		if err != nil {
			continue
		}
		for _, ext := range extRoutes {
			route, other := ext.route, ext.prefix
			if !prefix.Overlaps(other) {
				continue
			}
			if route.InterfaceID == want.InterfaceID && route.NextHop == want.NextHop {
				continue
			}
			cost, otherCost := metrics[want.InterfaceID]+1, metrics[route.InterfaceID]+uint64(route.Metric)
			reason := ""
			if other.Bits() > prefix.Bits() {
				reason = "更具体的外部路由优先"
			} else if other.Bits() == prefix.Bits() && otherCost <= cost {
				reason = "同前缀外部路由成本更低"
				if otherCost == cost {
					reason = "同前缀外部路由成本相同，出口不确定"
				}
			}
			if reason != "" {
				conflicts = append(conflicts, ManagedRouteConflict{want, route, reason, cost, otherCost})
			}
		}
	}
	return conflicts
}
