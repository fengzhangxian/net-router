package app

import (
	"fmt"
	"net-router/internal/network"
	"net/netip"
	"sort"
	"strings"
)

type RouteDecision struct {
	Target      string
	Addresses   []string
	MatchedRule string
	Adapter     string
	Gateway     string
	Line        string
	Reason      string
	Prefix      string
	Metric      uint64
}

type RouteQueryPolicy struct {
	DomainRules []DomainRule
	DirectDNS   string
	// ProxyUplink names the adapter the generated configuration binds proxy
	// nodes to. Empty falls back to the adapter that carries the default route.
	ProxyUplink string
	// ManagedTunnel reports whether an adapter is the proxy tunnel this program
	// manages. It replaces name matching, so a renamed or rebuild adapter is
	// still recognised, and an unrelated adapter with a similar name is not.
	ManagedTunnel func(network.Adapter) bool
}

func DecideRoute(snapshot network.Snapshot, target string, rules []RouteRule, proxyEndpoints []string, lookup DomainLookup) ([]RouteDecision, error) {
	return DecideRouteWithPolicy(snapshot, target, rules, RouteQueryPolicy{}, proxyEndpoints, lookup)
}

func DecideRouteWithPolicy(snapshot network.Snapshot, target string, rules []RouteRule, policy RouteQueryPolicy, proxyEndpoints []string, lookup DomainLookup) ([]RouteDecision, error) {
	target = normalizeRouteTarget(target)
	if target == "" {
		return nil, fmt.Errorf("请输入 IP 或域名")
	}
	addresses := []netip.Addr{}
	if address, err := netip.ParseAddr(target); err == nil {
		if !address.Is4() {
			return nil, fmt.Errorf("当前只支持 IPv4")
		}
		addresses = append(addresses, address)
	} else {
		domain, err := normalizeDomainMatch(target)
		if err != nil {
			return nil, fmt.Errorf("请输入有效 IP 或域名")
		}
		target = domain
		dns := ""
		for _, rule := range rules {
			if rule.Enabled && rule.Kind == "domain" && domainMatches(domain, rule.Match) && rule.DNS != "" {
				dns = rule.DNS
				break
			}
		}
		if dns == "" {
			if matched := matchingDomainRule(domain, netip.Addr{}, policy.DomainRules); matched != nil &&
				matched.Kind == "domain" && matched.Mode == "direct" {
				dns = strings.TrimSpace(policy.DirectDNS)
			}
		}
		addresses, err = lookupDomain(lookup, domain, dns)
		if err != nil {
			return nil, fmt.Errorf("%s 无法解析：%w", domain, err)
		}
	}
	addresses = uniqueIPv4(addresses)
	if len(addresses) == 0 {
		return nil, fmt.Errorf("%s 没有可用的 IPv4 地址", target)
	}
	decisions := make([]RouteDecision, 0, len(addresses))
	for _, address := range addresses {
		decisions = append(decisions, decideAddress(snapshot, target, address, rules, policy, proxyEndpoints))
	}
	return decisions, nil
}

func decideAddress(snapshot network.Snapshot, target string, address netip.Addr, rules []RouteRule, policy RouteQueryPolicy, proxyEndpoints []string) RouteDecision {
	domainRules := policy.DomainRules
	decision := RouteDecision{Target: target, Addresses: []string{address.String()}}
	domainMatched := matchingDomainRule(target, address, domainRules)
	var matched *RouteRule
	if domainMatched != nil {
		decision.MatchedRule = domainMatched.Target
		if domainMatched.Mode == "proxy" {
			decision.Line = "FlClash 代理"
			if domainMatched.ProxyGroup != "" {
				decision.Line += " → " + domainMatched.ProxyGroup
			}
			// Proxy nodes are bound to a physical adapter by the generated
			// configuration, so name that one instead of assuming Wi-Fi.
			if physical, ok := proxyUplinkAdapter(snapshot, policy); ok {
				decision.Adapter = physical.Name
				decision.Line += " · " + physical.Name
			}
		} else {
			decision.Line = "直连"
		}
		decision.Reason = "匹配域名分流规则 " + domainMatched.Target
	} else {
		matched = matchingRule(address, target, rules)
	}
	if matched != nil {
		decision.MatchedRule = matched.Match
		if adapter, err := adapterByIDOrName(snapshot, matched.TargetID, matched.TargetName); err == nil {
			decision.Adapter = adapter.Name
			decision.Line = lineName(adapter)
		}
	}
	if endpointContains(proxyEndpoints, address) {
		if physical, ok := proxyUplinkAdapter(snapshot, policy); ok {
			decision.Adapter, decision.Line = physical.Name, "代理节点出口"
		}
		decision.Reason = "匹配代理节点地址，绕过 TUN"
	}
	ruleTargetMismatch := false
	route, adapter, found := bestRouteForAddress(snapshot, address)
	if found {
		ruleAdapter := decision.Adapter
		decision.Prefix = route.Prefix
		decision.Gateway = route.NextHop
		decision.Metric = uint64(route.Metric) + uint64(adapter.Metric)
		if domainMatched == nil {
			decision.Adapter = adapter.Name
			decision.Line = lineName(adapter)
			if policy.ManagedTunnel != nil && policy.ManagedTunnel(adapter) {
				// Name the physical interface the generated configuration binds
				// proxy nodes to, not a vendor-specific or default-route guess.
				if physical, ok := proxyUplinkAdapter(snapshot, policy); ok {
					decision.Line = "代理物理出口 → " + physical.Name
				}
			}
		} else if decision.Adapter == "" {
			decision.Adapter = adapter.Name
			decision.Line = lineName(adapter)
		}
		if matched != nil && ruleAdapter != "" && ruleAdapter != adapter.Name {
			ruleTargetMismatch = true
			decision.Reason = fmt.Sprintf("规则目标为 %s，但当前最长前缀路由实际经过 %s", ruleAdapter, adapter.Name)
		} else if decision.Reason == "" {
			decision.Reason = fmt.Sprintf("Windows 最长前缀匹配 %s", route.Prefix)
		} else if domainMatched != nil {
			decision.Reason += fmt.Sprintf("；实际路由 %s 经 %s", route.Prefix, adapter.Name)
		}
	}
	if matched != nil && !ruleTargetMismatch {
		decision.Reason = "访问规则 " + matched.Match
	}
	if decision.Adapter == "" {
		decision.Adapter = "未匹配"
		decision.Line = "未知"
		decision.Reason = "没有可用的 Windows 出口路由"
	}
	return decision
}

func matchingDomainRule(target string, address netip.Addr, rules []DomainRule) *DomainRule {
	var domainMatch *DomainRule
	bestDomainLength := -1
	var ipMatch *DomainRule
	bestBits := -1
	for i := range rules {
		rule := &rules[i]
		if !rule.Enabled {
			continue
		}
		switch rule.Kind {
		case "domain":
			if target != "" && domainMatches(target, rule.Target) && len(rule.Target) > bestDomainLength {
				bestDomainLength = len(rule.Target)
				domainMatch = rule
			}
		case "ip":
			if !address.IsValid() {
				continue
			}
			prefix, err := netip.ParsePrefix(rule.Target)
			if err == nil && prefix.Contains(address) && prefix.Bits() > bestBits {
				bestBits, ipMatch = prefix.Bits(), rule
			}
		}
	}
	if domainMatch != nil {
		return domainMatch
	}
	return ipMatch
}

func matchingRule(address netip.Addr, target string, rules []RouteRule) *RouteRule {
	bestBits := -1
	var best *RouteRule
	for i := range rules {
		rule := &rules[i]
		if !rule.Enabled {
			continue
		}
		matched := false
		bits := 0
		if rule.Kind == "ip" {
			prefix, err := netip.ParsePrefix(rule.Match)
			if err == nil && prefix.Contains(address) {
				matched, bits = true, prefix.Bits()
			}
		} else if target != "" && domainMatches(target, rule.Match) {
			matched = true
		}
		if matched && bits > bestBits {
			bestBits, best = bits, rule
		}
	}
	return best
}

func domainMatches(domain, suffix string) bool {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	suffix = strings.ToLower(strings.TrimSuffix(suffix, "."))
	return domain == suffix || strings.HasSuffix(domain, "."+suffix)
}

func endpointContains(endpoints []string, address netip.Addr) bool {
	modeAddress := address.Unmap()
	for _, endpoint := range endpoints {
		prefix, err := netip.ParsePrefix(endpoint)
		if err == nil && prefix.Contains(modeAddress) && prefix.Bits() == 32 {
			return true
		}
	}
	return false
}

func bestRouteForAddress(snapshot network.Snapshot, address netip.Addr) (network.Route, network.Adapter, bool) {
	candidates := []struct {
		route   network.Route
		adapter network.Adapter
		bits    int
		cost    uint64
	}{}
	for _, route := range snapshot.Routes {
		prefix, err := netip.ParsePrefix(route.Prefix)
		if err != nil || !prefix.Addr().Is4() || !prefix.Contains(address) {
			continue
		}
		adapter, err := snapshot.Adapter(route.InterfaceID)
		if err != nil || !adapter.Up {
			continue
		}
		candidates = append(candidates, struct {
			route   network.Route
			adapter network.Adapter
			bits    int
			cost    uint64
		}{route, adapter, prefix.Bits(), uint64(route.Metric) + uint64(adapter.Metric)})
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].bits != candidates[j].bits {
			return candidates[i].bits > candidates[j].bits
		}
		if candidates[i].cost != candidates[j].cost {
			return candidates[i].cost < candidates[j].cost
		}
		return candidates[i].adapter.Index < candidates[j].adapter.Index
	})
	if len(candidates) == 0 {
		return network.Route{}, network.Adapter{}, false
	}
	return candidates[0].route, candidates[0].adapter, true
}

func lineName(adapter network.Adapter) string {
	switch adapter.Kind {
	case "Wi-Fi":
		return "无线线路"
	case "Ethernet":
		return "有线线路"
	default:
		if network.IsTunnel(adapter) {
			return "VPN / 隧道线路"
		}
		return adapter.Kind
	}
}

// defaultEgressAdapter returns the physical interface that carries the IPv4
// default route with the lowest metric. The proxy tunnel and the loopback
// adapter are skipped so the description names a real uplink. Adapters the
// classifier groups as "Virtual" are candidates like any other: Windows picks
// the lowest total metric, and PPPoE or mobile broadband land in that class too.
func defaultEgressAdapter(snapshot network.Snapshot) (network.Adapter, bool) {
	interfaces := map[string]network.Adapter{}
	for _, adapter := range snapshot.Adapters {
		if adapter.ID != "" {
			interfaces[adapter.ID] = adapter
		}
	}
	var best network.Adapter
	bestMetric, found := uint64(0), false
	for _, route := range snapshot.Routes {
		prefix, err := netip.ParsePrefix(route.Prefix)
		if err != nil || prefix.Bits() != 0 {
			continue
		}
		adapter, ok := interfaces[route.InterfaceID]
		if !ok || !adapter.Up || network.IsTunnel(adapter) || adapter.Loopback {
			continue
		}
		// Windows chooses the default route by adding the route metric to the
		// interface metric, so compare the same total the forwarding path uses.
		metric := uint64(route.Metric) + uint64(adapter.Metric)
		if !found || metric < bestMetric {
			best, bestMetric, found = adapter, metric, true
		}
	}
	return best, found
}

// proxyUplinkName reports which physical adapter carries proxy traffic for the
// given scheme and effective mode. It mirrors the interface-name binding in the
// generated runtime: split and wireless modes bind proxy nodes to the wireless
// adapter, wired mode binds them to the wired one.
func proxyUplinkName(scheme DesktopScheme, mode string) string {
	if mode == "wired" {
		return scheme.WiredName
	}
	if strings.TrimSpace(scheme.WifiName) != "" {
		return scheme.WifiName
	}
	return scheme.WiredName
}

// proxyUplinkAdapter resolves the configured proxy uplink. A name that cannot
// be resolved reports "unknown" instead of guessing: naming a different adapter
// would contradict the interface binding written into the generated runtime.
// Only a caller without a configured uplink falls back to the default route.
func proxyUplinkAdapter(snapshot network.Snapshot, policy RouteQueryPolicy) (network.Adapter, bool) {
	if name := strings.TrimSpace(policy.ProxyUplink); name != "" {
		adapter, err := adapterByIDOrName(snapshot, "", name)
		return adapter, err == nil
	}
	return defaultEgressAdapter(snapshot)
}

func uniqueIPv4(values []netip.Addr) []netip.Addr {
	seen := make(map[netip.Addr]bool)
	out := make([]netip.Addr, 0, len(values))
	for _, value := range values {
		value = value.Unmap()
		if value.Is4() && !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Compare(out[j]) < 0 })
	return out
}
