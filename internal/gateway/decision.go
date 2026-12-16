package gateway

import (
	"net/netip"
	"path/filepath"
	"strings"
)

var (
	cgnatSharedPrefix = netip.MustParsePrefix("100.64.0.0/10")
	ipv4BroadcastAddr = netip.AddrFrom4([4]byte{255, 255, 255, 255})
)

func hasProxyUpstream(snap *PolicySnapshot) bool {
	return snap != nil && (snap.UpstreamProxyAddr != "" || snap.ProxyTUNAdapter.Valid())
}

// DecideEarlyProcess evaluates ONLY process-level rules (anti-loop & ProgramRules)
// before TCP payload sniffing so exempt processes (proxy core, VPN daemons,
// Net Router self) and explicit program rules connect with zero sniff delay.
func DecideEarlyProcess(snap *PolicySnapshot, req FlowRequest) (Decision, bool) {
	if snap == nil {
		return Decision{}, false
	}
	directAdapter := snap.DirectNIC
	proxyUplink := snap.ProxyUplinkNIC
	if !proxyUplink.Valid() {
		proxyUplink = directAdapter
	}
	procName := fastLowerTrim(req.ProcessName)
	procPath := strings.TrimSpace(req.ProcessPath)

	if req.PID != 0 && snap.SelfPID != 0 && req.PID == snap.SelfPID {
		return Decision{Action: ActionDirect, Adapter: directAdapter, MatchedRule: "anti-loop:self", Reason: "Net Router 自身出站直连"}, true
	}
	if req.IsDynamicProxy || (req.PID != 0 && snap.UpstreamProxyPIDs[req.PID]) || (procName != "" && snap.ExemptProxyProcesses[procName]) {
		return Decision{Action: ActionDirect, Adapter: proxyUplink, MatchedRule: "anti-loop:proxy-core", Reason: "代理内核出站直连代理出口网卡"}, true
	}
	if procName != "" && snap.VPNProcesses[procName] {
		return Decision{Action: ActionDirect, Adapter: directAdapter, MatchedRule: "anti-loop:vpn-daemon", Reason: "VPN 隧道进程直连主出口"}, true
	}
	if procName != "" || procPath != "" {
		if rule, ok := matchProgramRuleIndexed(snap, procName, procPath); ok {
			lbl := rule.matchedLabel
			if lbl == "" {
				lbl = "PROGRAM:" + rule.Process
			}
			if rule.OfflineReject {
				return Decision{Action: ActionReject, MatchedRule: lbl, Reason: "程序指定出口已离线，已阻断放行"}, true
			}
			if rule.TargetAdapter.Valid() {
				reason := rule.reasonLabel
				if reason == "" {
					reason = "命中程序指定出口（" + rule.TargetAdapter.Name + "）"
				}
				return Decision{Action: ActionDirect, Adapter: rule.TargetAdapter, MatchedRule: lbl, Reason: reason}, true
			}
			if rule.Mode == "proxy" && !snap.DirectByDefault && hasProxyUpstream(snap) {
				if req.DstIP.IsValid() && isNonProxyLocalControlAddr(req.DstIP) {
					return Decision{Action: ActionDirect, Adapter: directAdapter, MatchedRule: "PRIVATE-LAN", Reason: "本地控制/组播地址直连"}, true
				}
				return Decision{Action: ActionProxy, Adapter: proxyUplink, UpstreamProxy: snap.UpstreamProxyAddr, ProxyTUNAdapter: snap.ProxyTUNAdapter, MatchedRule: lbl, Reason: "命中程序代理规则"}, true
			}
			return Decision{Action: ActionDirect, Adapter: directAdapter, MatchedRule: lbl, Reason: "命中程序直连规则"}, true
		}
	}
	return Decision{}, false
}

// Decide evaluates a single flow against an immutable PolicySnapshot using
// Net Router's strict priority order:
//  1. Anti-loop / self / proxy-core / VPN-transport process bypass
//  2. Program rules (path first, then executable name)
//  3. Specific adapter/VPN RouteRules vs explicit proxy DomainRules
//  4. General DomainRules (longest suffix / longest CIDR prefix)
//  5. Private / LAN / CGNAT / loopback / link-local direct guard
//  6. Default mode (upstream proxy in split mode, direct NIC in wired/direct mode)
func Decide(snap *PolicySnapshot, req FlowRequest) Decision {
	if snap == nil {
		return Decision{Action: ActionDirect, MatchedRule: "default", Reason: "no-policy"}
	}
	if dec, matched := DecideEarlyProcess(snap, req); matched {
		return dec
	}
	return DecideAfterEarlyProcess(snap, req)
}

// DecideAfterEarlyProcess evaluates domain, IP/CIDR, LAN, and default rules
// assuming DecideEarlyProcess has already run and returned false.
func DecideAfterEarlyProcess(snap *PolicySnapshot, req FlowRequest) Decision {
	if snap == nil {
		return Decision{Action: ActionDirect, MatchedRule: "default", Reason: "no-policy"}
	}

	directAdapter := snap.DirectNIC
	proxyUplink := snap.ProxyUplinkNIC
	if !proxyUplink.Valid() {
		proxyUplink = directAdapter
	}
	domain := normalizeDomain(req.Domain)
	dstIP := req.DstIP.Unmap()

	// 3. Domain rules + RouteRules (domain match).
	if domain != "" {
		rr, rrLen := matchBestDomainRouteRuleSnap(snap, domain)
		dr, drLen := matchBestDomainPolicyRuleSnap(snap, domain)

		// Explicit proxy DomainRule takes precedence only if strictly more specific
		// or equal when no RouteRule exists; otherwise specific VPN/NIC RouteRule wins
		// over generic direct DomainRules.
		if dr != nil && dr.Mode == "proxy" && (rr == nil || drLen > rrLen) {
			lbl := dr.matchedLabel
			if lbl == "" {
				lbl = "DOMAIN-SUFFIX," + dr.Target
			}
			if !snap.DirectByDefault && hasProxyUpstream(snap) {
				return Decision{Action: ActionProxy, Adapter: proxyUplink, UpstreamProxy: snap.UpstreamProxyAddr, ProxyTUNAdapter: snap.ProxyTUNAdapter, MatchedRule: lbl, Reason: "命中域名代理规则"}
			}
			return Decision{Action: ActionDirect, Adapter: directAdapter, MatchedRule: lbl, Reason: "主线路直连模式"}
		}
		if rr != nil {
			lbl := rr.matchedLabel
			if lbl == "" {
				lbl = "ROUTE-DOMAIN:" + rr.Match
			}
			if rr.OfflineReject {
				return Decision{Action: ActionReject, MatchedRule: lbl, Reason: "目标出口已离线，已按规则阻断"}
			}
			target := rr.TargetAdapter
			if !target.Valid() {
				target = directAdapter
			}
			reason := rr.reasonLabel
			if reason == "" {
				reason = "命中访问规则（" + target.Name + "）"
			}
			return Decision{Action: ActionDirect, Adapter: target, MatchedRule: lbl, Reason: reason}
		}
		if dr != nil {
			lbl := dr.matchedLabel
			if lbl == "" {
				lbl = "DOMAIN-SUFFIX," + dr.Target
			}
			return Decision{Action: ActionDirect, Adapter: directAdapter, MatchedRule: lbl, Reason: "命中域名直连规则"}
		}
	}

	// 4. IP / CIDR rules (longest prefix wins across RouteRules and DomainRules).
	if dstIP.IsValid() && dstIP.Is4() {
		rr, rrBits := matchBestIPRouteRuleSnap(snap, dstIP)
		dr, drBits := matchBestIPPolicyRuleSnap(snap, dstIP)

		if rr != nil && (dr == nil || rrBits > drBits || (rrBits == drBits && dr.Mode != "proxy")) {
			lbl := rr.matchedLabel
			if lbl == "" {
				lbl = "ROUTE-IP:" + rr.Match
			}
			if rr.OfflineReject {
				return Decision{Action: ActionReject, MatchedRule: lbl, Reason: "目标出口已离线，已按规则阻断"}
			}
			target := rr.TargetAdapter
			if !target.Valid() {
				target = directAdapter
			}
			reason := rr.reasonLabel
			if reason == "" {
				reason = "命中网段访问规则（" + target.Name + "）"
			}
			return Decision{Action: ActionDirect, Adapter: target, MatchedRule: lbl, Reason: reason}
		}
		if dr != nil {
			lbl := dr.matchedLabel
			if lbl == "" {
				lbl = "IP-CIDR," + dr.Target
			}
			if dr.Mode == "proxy" && !snap.DirectByDefault && hasProxyUpstream(snap) {
				return Decision{Action: ActionProxy, Adapter: proxyUplink, UpstreamProxy: snap.UpstreamProxyAddr, ProxyTUNAdapter: snap.ProxyTUNAdapter, MatchedRule: lbl, Reason: "命中网段代理规则"}
			}
			return Decision{Action: ActionDirect, Adapter: directAdapter, MatchedRule: lbl, Reason: "命中网段直连规则"}
		}

		// 5. Private / LAN / CGNAT (100.64.0.0/10) / Loopback / Link-Local / Broadcast / Unspecified never go to upstream proxy.
		if isLocalOrSpecialAddr(dstIP) {
			return Decision{Action: ActionDirect, Adapter: directAdapter, MatchedRule: "PRIVATE-LAN", Reason: "私有/局域网地址直连"}
		}
	} else if dstIP.IsValid() && isLocalOrSpecialAddr(dstIP) {
		return Decision{Action: ActionDirect, Adapter: directAdapter, MatchedRule: "PRIVATE-LAN", Reason: "私有/局域网地址直连"}
	}

	// 6. Default mode.
	if snap.DirectByDefault || !hasProxyUpstream(snap) {
		return Decision{Action: ActionDirect, Adapter: directAdapter, MatchedRule: "DEFAULT-DIRECT", Reason: "默认系统直连"}
	}
	return Decision{Action: ActionProxy, Adapter: proxyUplink, UpstreamProxy: snap.UpstreamProxyAddr, ProxyTUNAdapter: snap.ProxyTUNAdapter, MatchedRule: "DEFAULT-PROXY", Reason: "默认转发至上游代理"}
}

func isLocalOrSpecialAddr(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip.Is4() {
		return cgnatSharedPrefix.Contains(ip) || ip == ipv4BroadcastAddr
	}
	return false
}

func isNonProxyLocalControlAddr(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	return ip.Is4() && ip == ipv4BroadcastAddr
}

func fastLowerTrim(raw string) string {
	if raw == "" {
		return ""
	}
	// Zero-allocation fast path when already trimmed ASCII lowercase.
	clean := true
	if raw[0] <= ' ' || raw[len(raw)-1] <= ' ' {
		clean = false
	} else {
		for i := 0; i < len(raw); i++ {
			c := raw[i]
			if c >= 'A' && c <= 'Z' || c >= 0x80 {
				clean = false
				break
			}
		}
	}
	if clean {
		return raw
	}
	return strings.ToLower(strings.TrimSpace(raw))
}

func normalizeDomain(raw string) string {
	if raw == "" {
		return ""
	}
	// Zero-allocation fast path when already clean lowercase hostname without leading/trailing dots.
	clean := raw[0] != '.' && raw[len(raw)-1] != '.' && raw[0] != '*' && raw[0] > ' ' && raw[len(raw)-1] > ' '
	if clean {
		for i := 0; i < len(raw); i++ {
			c := raw[i]
			if (c >= 'A' && c <= 'Z') || c >= 0x80 {
				clean = false
				break
			}
		}
	}
	if clean {
		return raw
	}
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "*.")
	d = strings.Trim(d, ".")
	return d
}

func domainMatchesSuffix(domain, suffix string) bool {
	s := normalizeDomain(suffix)
	return s != "" && (domain == s || strings.HasSuffix(domain, "."+s))
}

func matchProgramRuleIndexed(snap *PolicySnapshot, procName, procPath string) (ProgramRule, bool) {
	if snap.prepared {
		if procPath != "" && len(snap.programByPath) > 0 {
			if idx, ok := snap.programByPath[strings.ToLower(filepath.Clean(procPath))]; ok {
				return snap.ProgramRules[idx], true
			}
		}
		if procName != "" && len(snap.programByName) > 0 {
			if idx, ok := snap.programByName[procName]; ok {
				return snap.ProgramRules[idx], true
			}
		}
		return ProgramRule{}, false
	}
	return matchProgramRule(snap.ProgramRules, procName, procPath)
}

func lookupDomainSuffixMap(index map[string]int, domain string) (int, int, bool) {
	if len(index) == 0 || domain == "" {
		return -1, -1, false
	}
	if idx, ok := index[domain]; ok {
		return idx, len(domain), true
	}
	for i := 0; i < len(domain); i++ {
		if domain[i] == '.' && i+1 < len(domain) {
			sub := domain[i+1:]
			if idx, ok := index[sub]; ok {
				return idx, len(sub), true
			}
		}
	}
	return -1, -1, false
}

func matchBestDomainRouteRuleSnap(snap *PolicySnapshot, domain string) (*RouteRule, int) {
	if snap.prepared {
		if idx, n, ok := lookupDomainSuffixMap(snap.routeDomainIndex, domain); ok {
			return &snap.RouteRules[idx], n
		}
		return nil, -1
	}
	return matchBestDomainRouteRule(snap.RouteRules, domain)
}

func matchBestDomainPolicyRuleSnap(snap *PolicySnapshot, domain string) (*DomainRule, int) {
	if snap.prepared {
		if idx, n, ok := lookupDomainSuffixMap(snap.policyDomainIndex, domain); ok {
			return &snap.DomainRules[idx], n
		}
		return nil, -1
	}
	return matchBestDomainPolicyRule(snap.DomainRules, domain)
}

func matchBestIPRouteRuleSnap(snap *PolicySnapshot, ip netip.Addr) (*RouteRule, int) {
	if snap.prepared {
		if len(snap.routeIPv4Index.lengths) == 0 {
			return nil, -1
		}
		if idx, bits, ok := snap.routeIPv4Index.lookup(ipv4AddrToHostUint32(ip)); ok {
			return &snap.RouteRules[idx], bits
		}
		return nil, -1
	}
	return matchBestIPRouteRule(snap.RouteRules, ip)
}

func matchBestIPPolicyRuleSnap(snap *PolicySnapshot, ip netip.Addr) (*DomainRule, int) {
	if snap.prepared {
		if len(snap.policyIPv4Index.lengths) == 0 {
			return nil, -1
		}
		if idx, bits, ok := snap.policyIPv4Index.lookup(ipv4AddrToHostUint32(ip)); ok {
			return &snap.DomainRules[idx], bits
		}
		return nil, -1
	}
	return matchBestIPPolicyRule(snap.DomainRules, ip)
}

func matchProgramRule(rules []ProgramRule, procName, procPath string) (ProgramRule, bool) {
	cleanPath := ""
	if procPath != "" {
		cleanPath = filepath.Clean(procPath)
	}
	var nameFallback *ProgramRule
	for i := range rules {
		r := rules[i]
		if r.Path != "" {
			if cleanPath != "" && strings.EqualFold(filepath.Clean(r.Path), cleanPath) {
				return r, true
			}
			continue
		}
		if nameFallback == nil && procName != "" && strings.EqualFold(strings.TrimSpace(r.Process), procName) {
			cp := r
			nameFallback = &cp
		}
	}
	if nameFallback != nil {
		return *nameFallback, true
	}
	return ProgramRule{}, false
}

func matchBestDomainRouteRule(rules []RouteRule, domain string) (*RouteRule, int) {
	var best *RouteRule
	bestLen := -1
	for i := range rules {
		r := rules[i]
		if r.Kind != "domain" || !domainMatchesSuffix(domain, r.Match) {
			continue
		}
		n := len(normalizeDomain(r.Match))
		if n > bestLen {
			cp := r
			best = &cp
			bestLen = n
		}
	}
	return best, bestLen
}

func matchBestDomainPolicyRule(rules []DomainRule, domain string) (*DomainRule, int) {
	var best *DomainRule
	bestLen := -1
	for i := range rules {
		r := rules[i]
		if r.Kind != "domain" || !domainMatchesSuffix(domain, r.Target) {
			continue
		}
		n := len(normalizeDomain(r.Target))
		if n > bestLen {
			cp := r
			best = &cp
			bestLen = n
		}
	}
	return best, bestLen
}

func matchBestIPRouteRule(rules []RouteRule, ip netip.Addr) (*RouteRule, int) {
	var best *RouteRule
	bestBits := -1
	for i := range rules {
		r := rules[i]
		if r.Kind != "ip" {
			continue
		}
		var p netip.Prefix
		if r.hasParsedPrefix {
			p = r.parsedPrefix
		} else {
			var ok bool
			p, ok = parseRulePrefix(r.Match)
			if !ok {
				continue
			}
		}
		if p.Contains(ip) && p.Bits() > bestBits {
			cp := r
			best = &cp
			bestBits = p.Bits()
		}
	}
	return best, bestBits
}

func matchBestIPPolicyRule(rules []DomainRule, ip netip.Addr) (*DomainRule, int) {
	var best *DomainRule
	bestBits := -1
	for i := range rules {
		r := rules[i]
		if r.Kind != "ip" {
			continue
		}
		var p netip.Prefix
		if r.hasParsedPrefix {
			p = r.parsedPrefix
		} else {
			var ok bool
			p, ok = parseRulePrefix(r.Target)
			if !ok {
				continue
			}
		}
		if p.Contains(ip) && p.Bits() > bestBits {
			cp := r
			best = &cp
			bestBits = p.Bits()
		}
	}
	return best, bestBits
}
