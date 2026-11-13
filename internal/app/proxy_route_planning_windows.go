package app

import (
	"fmt"
	"net-router/internal/network"
	"net/netip"
)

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
		return "", fmt.Errorf("%s 无法确定目标 %s 的 IPv4 下一跳：没有覆盖目标的路由或直连地址", adapter.Name, destination)
	}
	if ambiguous {
		return "", fmt.Errorf("%s 目标 %s 存在等成本不同下一跳，无法确定网关", adapter.Name, destination)
	}
	return hop, nil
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
	conflicts := []ManagedRouteConflict{}
	for _, want := range desired {
		prefix, err := netip.ParsePrefix(want.Prefix)
		if err != nil {
			continue
		}
		for _, route := range external.Routes {
			other, err := netip.ParsePrefix(route.Prefix)
			if err != nil || !prefix.Overlaps(other) {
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
