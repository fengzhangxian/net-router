package app

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"net-router/internal/gateway"
	"net-router/internal/network"
)

type osRouteMatch struct {
	Prefix      string
	PrefixBits  int
	NextHop     string
	InterfaceID string
	AdapterName string
	AdapterKind string
	IsTunnel    bool
	TotalMetric uint64
}

type liveProxyInspection struct {
	Reachable         bool
	RuntimeChecked    bool
	RuntimeSynced     bool
	RuntimePath       string
	MismatchReason    string
	LiveInterfaceName string
	LiveTunEnabled    bool
	LiveRules         []flClashControllerRule
	ExpectedRuleCount int
}

type liveProxyRuleMatch struct {
	Matched           bool
	RuleType          string
	Payload           string
	Proxy             string
	Display           string
	HasOpaqueRuleSets bool
}

type liveTraceProbes struct {
	lookupOSIPs     func(ctx context.Context, host string) ([]netip.Addr, error)
	lookupManagedIP func(ctx context.Context, listenAddr, host string) ([]netip.Addr, error)
	inspectProxy    func(dataRoot string, settings AppSettings, mode string) liveProxyInspection
}

func defaultLiveTraceProbes() liveTraceProbes {
	return liveTraceProbes{
		lookupOSIPs:     lookupOSIPv4OrIP,
		lookupManagedIP: queryUDPManagedDNSA,
		inspectProxy:    inspectLiveProxyRuntime,
	}
}

// TraceLiveRouting probes real OS DNS resolution, the live OS IPv4 routing table,
// and the live proxy core controller (/configs + /rules) to determine the ACTUAL
// path traffic takes right now, and compares it against the configured expectation.
func TraceLiveRouting(dataRoot string, scheme DesktopScheme, snapshot network.Snapshot, rawInput, requestedKind string) SimulationResult {
	return traceLiveRoutingWithProbes(dataRoot, scheme, snapshot, rawInput, requestedKind, defaultLiveTraceProbes())
}

func traceLiveRoutingWithProbes(dataRoot string, scheme DesktopScheme, snapshot network.Snapshot, rawInput, requestedKind string, probes liveTraceProbes) SimulationResult {
	expected := SimulateRouting(dataRoot, scheme, snapshot, rawInput, requestedKind)
	res := expected
	res.LiveChecked = true
	res.ExpectedLine = expected.Line
	res.ExpectedAdapter = expected.Adapter
	res.ExpectedMatched = expected.Matched
	if expected.DuplicateRule != "" {
		res.Steps = append(res.Steps, "规则重复："+expected.DuplicateRule)
	}

	settings := schemeSettingsOrDefault(dataRoot)
	fakeRanges, _ := effectiveFakeIPRanges(settings.FakeIPRanges)
	tunnel := ResolveProxyTunnel(dataRoot, snapshot, settings)
	effectiveMode, _ := resolveEffectiveMode(dataRoot, scheme, snapshot, settings)

	if gwEng := activeGatewayEngine(dataRoot); gwEng != nil && gwEng.Running() {
		res.ProxyChecked = true
		res.ProxySynced = true
		res.ProxySyncIssue = ""
		gwStats := gwEng.Stats()
		res.ProxyLiveAdapter = fallbackText(gwStats.UpstreamProxy, gwStats.AdapterName)
		res.Steps = append(res.Steps, fmt.Sprintf("透明网关运行中：虚拟网卡 %s（%s），NRPT=%t，上游=%s",
			gwStats.AdapterName, gwStats.TunnelIP, gwStats.NRPTActive, fallbackText(gwStats.UpstreamProxy, "仅直连")))
		traceLiveWithGateway(&res, gwEng, snapshot, fakeRanges, tunnel, probes)
		if res.Diverged && res.DivergeReason != "" {
			if res.Note == "" {
				res.Note = res.DivergeReason
			} else if !strings.Contains(res.Note, res.DivergeReason) {
				res.Note = res.DivergeReason + "；" + res.Note
			}
		}
		return res
	}

	var liveProxy liveProxyInspection
	if !settings.ProxyCoreDisabled && probes.inspectProxy != nil {
		liveProxy = probes.inspectProxy(dataRoot, settings, effectiveMode)
		res.ProxyChecked = liveProxy.Reachable
		res.ProxySynced = liveProxy.RuntimeSynced
		res.ProxyLiveAdapter = liveProxy.LiveInterfaceName
		if liveProxy.RuntimeChecked && !liveProxy.RuntimeSynced {
			res.ProxySyncIssue = liveProxy.MismatchReason
			res.Steps = append(res.Steps, "代理内核状态："+liveProxy.MismatchReason)
		} else if liveProxy.Reachable && liveProxy.RuntimeChecked && liveProxy.RuntimeSynced {
			res.Steps = append(res.Steps, fmt.Sprintf("代理内核状态：已同步（%d 条规则，出站 %s）", len(liveProxy.LiveRules), fallbackText(liveProxy.LiveInterfaceName, "默认")))
		}
	}

	switch res.Kind {
	case "domain":
		traceLiveDomain(&res, dataRoot, scheme, effectiveMode, snapshot, settings, fakeRanges, tunnel, liveProxy, probes)
	case "ip":
		traceLiveIP(&res, dataRoot, scheme, effectiveMode, snapshot, tunnel, liveProxy)
	case "process":
		traceLiveProcess(&res, scheme, effectiveMode, tunnel, liveProxy)
	}

	if res.Diverged && res.DivergeReason != "" {
		if res.Note == "" {
			res.Note = res.DivergeReason
		} else if !strings.Contains(res.Note, res.DivergeReason) {
			res.Note = res.DivergeReason + "；" + res.Note
		}
	}
	return res
}

func traceLiveDomain(
	res *SimulationResult,
	dataRoot string,
	scheme DesktopScheme,
	effectiveMode string,
	snapshot network.Snapshot,
	settings AppSettings,
	fakeRanges []netip.Prefix,
	tunnel ProxyTunnelResolution,
	liveProxy liveProxyInspection,
	probes liveTraceProbes,
) {
	domain := strings.ToLower(strings.Trim(strings.TrimPrefix(strings.TrimPrefix(res.Input, "*."), "."), "."))

	// Check if Managed DNS has a real IP for comparison when domain has a route rule.
	if settings.ManagedDNS.Enabled && probes.lookupManagedIP != nil && strings.TrimSpace(settings.ManagedDNS.ListenAddress) != "" {
		if hasEnabledRouteRuleForDomain(dataRoot, domain) {
			mCtx, mCancel := context.WithTimeout(context.Background(), 1000*time.Millisecond)
			mIPs, mErr := probes.lookupManagedIP(mCtx, settings.ManagedDNS.ListenAddress, domain)
			mCancel()
			if mErr == nil && len(mIPs) > 0 {
				for _, ip := range mIPs {
					res.ManagedDNSIPs = append(res.ManagedDNSIPs, ip.String())
				}
				res.Steps = append(res.Steps, "受管 DNS 解析："+strings.Join(res.ManagedDNSIPs, ", "))
			}
		}
	}

	// 1. Real OS DNS resolution.
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	osIPs, dnsErr := probes.lookupOSIPs(ctx, domain)
	cancel()
	if dnsErr != nil || len(osIPs) == 0 {
		errText := "无解析结果"
		if dnsErr != nil {
			errText = compactTraceError(dnsErr.Error())
		}
		res.DNSError = errText
		res.Diverged = true
		res.Line = "DNS 解析失败"
		res.Adapter = ""
		res.Matched = "实测 DNS 失败"
		res.DivergeReason = "系统 DNS 无法解析该域名（" + errText + "）"
		res.Steps = append(res.Steps, "系统 DNS 实测失败："+errText)
		return
	}

	var firstIPv4 netip.Addr
	for _, ip := range osIPs {
		unmapped := ip.Unmap()
		res.ResolvedIPs = append(res.ResolvedIPs, unmapped.String())
		if unmapped.Is4() && !firstIPv4.IsValid() {
			firstIPv4 = unmapped
		}
		if isFakeIPAddress(unmapped, fakeRanges) {
			res.ResolvedFakeIP = true
		}
	}
	if res.ResolvedFakeIP {
		res.Steps = append(res.Steps, "系统 DNS 实测："+strings.Join(res.ResolvedIPs, ", ")+"（Fake-IP，被代理虚拟网卡接管）")
	} else {
		res.Steps = append(res.Steps, "系统 DNS 实测："+strings.Join(res.ResolvedIPs, ", ")+"（真实 IP）")
	}

	// 2. Real OS IPv4 route table lookup for the actually resolved IP.
	var osRoute osRouteMatch
	hasOSRoute := false
	if firstIPv4.IsValid() {
		osRoute, hasOSRoute = lookupBestOSRoute(snapshot, firstIPv4)
		if hasOSRoute {
			res.OSRoutePrefix = osRoute.Prefix
			res.OSRouteNextHop = osRoute.NextHop
			res.OSRouteAdapter = osRoute.AdapterName
			res.Steps = append(res.Steps, fmt.Sprintf("系统路由表实测：%s → %s（%s，下一跳 %s）", firstIPv4, osRoute.AdapterName, osRoute.Prefix, fallbackText(osRoute.NextHop, "直连")))
		}
	}

	osRouteIsProxy := hasOSRoute && tunnel.Online() && sameNetworkAdapter(osRoute.InterfaceID, osRoute.AdapterName, tunnel.Adapter)
	entersProxy := res.ResolvedFakeIP || osRouteIsProxy

	// 3. Evaluate actual path based on whether traffic enters Proxy TUN or exits OS directly.
	if entersProxy {
		proxyMatch := evaluateLiveProxyRules(liveProxy.LiveRules, "domain", domain, firstIPv4, res.ResolvedFakeIP)
		if liveProxy.Reachable && proxyMatch.Matched {
			res.ProxyLiveMatched = proxyMatch.Display
			res.ProxyLiveLine = proxyMatch.Proxy
			res.Steps = append(res.Steps, "代理内核实际命中："+proxyMatch.Display)
		}

		expectedDirect := isDirectExpectation(res.ExpectedLine)
		proxyOut := fallbackText(liveProxy.LiveInterfaceName, fallbackText(proxyUplinkName(scheme, effectiveMode), tunnel.Adapter.Name))
		if liveProxy.Reachable && proxyMatch.Matched {
			if strings.EqualFold(proxyMatch.Proxy, "DIRECT") {
				res.Line = "直连（经代理内核）"
				res.ProxyGroup = ""
				res.Matched = "内核实测：" + proxyMatch.Display
				if liveProxy.LiveInterfaceName != "" {
					res.Adapter = liveProxy.LiveInterfaceName
				} else if hasOSRoute && !osRouteIsProxy {
					res.Adapter = osRoute.AdapterName
				} else {
					res.Adapter = fallbackText(scheme.WiredName, proxyOut)
				}
			} else {
				res.Line = proxyMatch.Proxy
				res.ProxyGroup = proxyMatch.Proxy
				res.Matched = "内核实测：" + proxyMatch.Display
				res.Adapter = proxyOut
			}
		} else {
			res.Line = "代理隧道（Fake-IP）"
			res.ProxyGroup = ""
			res.Matched = "实测命中代理虚拟网卡"
			res.Adapter = proxyOut
		}

		// Detect divergence from configured expectation.
		if expectedDirect {
			res.Diverged = true
			res.DivergeReason = buildFakeIPOrProxyDivergence(res, firstIPv4, liveProxy)
			return
		}
		if res.ProxyChecked && !res.ProxySynced {
			// Expected proxy, actually entered proxy, check if proxy outbound or live rule still drifted.
			if strings.EqualFold(res.ProxyLiveLine, "DIRECT") {
				res.Diverged = true
				res.DivergeReason = fmt.Sprintf("配置预期走代理，但代理内核实际命中 %s（%s）", res.ProxyLiveMatched, res.ProxySyncIssue)
			}
		}
		return
	}

	// Traffic did NOT enter Proxy TUN: OS routing table sent real IP straight out a NIC or VPN.
	if hasOSRoute {
		res.Line = "直连"
		res.ProxyGroup = ""
		res.Adapter = osRoute.AdapterName
		res.Matched = fmt.Sprintf("系统路由 %s", osRoute.Prefix)

		expectedDirect := isDirectExpectation(res.ExpectedLine)
		if !expectedDirect && res.ExpectedLine != "目标离线" {
			res.Diverged = true
			res.DivergeReason = fmt.Sprintf("配置预期走代理，但系统路由实际直连 %s（%s）", osRoute.AdapterName, osRoute.Prefix)
		} else if res.ExpectedAdapter != "" && !strings.EqualFold(res.ExpectedAdapter, osRoute.AdapterName) {
			res.Diverged = true
			res.DivergeReason = fmt.Sprintf("系统路由实际走 %s（%s），与预期 %s 不一致", osRoute.AdapterName, osRoute.Prefix, res.ExpectedAdapter)
		}
	}
}

func traceLiveIP(
	res *SimulationResult,
	dataRoot string,
	scheme DesktopScheme,
	effectiveMode string,
	snapshot network.Snapshot,
	tunnel ProxyTunnelResolution,
	liveProxy liveProxyInspection,
) {
	addr, err := netip.ParseAddr(res.Input)
	if err != nil {
		if p, pErr := netip.ParsePrefix(res.Input); pErr == nil {
			addr = p.Addr()
		} else {
			return
		}
	}
	addr = addr.Unmap()
	osRoute, hasOSRoute := lookupBestOSRoute(snapshot, addr)
	if !hasOSRoute {
		return
	}
	res.OSRoutePrefix = osRoute.Prefix
	res.OSRouteNextHop = osRoute.NextHop
	res.OSRouteAdapter = osRoute.AdapterName
	res.Steps = append(res.Steps, fmt.Sprintf("系统路由表实测：%s → %s（%s，下一跳 %s）", addr, osRoute.AdapterName, osRoute.Prefix, fallbackText(osRoute.NextHop, "直连")))

	osRouteIsProxy := tunnel.Online() && sameNetworkAdapter(osRoute.InterfaceID, osRoute.AdapterName, tunnel.Adapter)
	if osRouteIsProxy {
		proxyOut := fallbackText(liveProxy.LiveInterfaceName, fallbackText(proxyUplinkName(scheme, effectiveMode), tunnel.Adapter.Name))
		proxyMatch := evaluateLiveProxyRules(liveProxy.LiveRules, "ip", addr.String(), addr, false)
		if liveProxy.Reachable && proxyMatch.Matched {
			res.ProxyLiveMatched = proxyMatch.Display
			res.ProxyLiveLine = proxyMatch.Proxy
			res.Steps = append(res.Steps, "代理内核实际命中："+proxyMatch.Display)
			if strings.EqualFold(proxyMatch.Proxy, "DIRECT") {
				res.Line = "直连（经代理内核）"
				res.ProxyGroup = ""
				res.Adapter = fallbackText(liveProxy.LiveInterfaceName, scheme.WiredName)
			} else {
				res.Line = proxyMatch.Proxy
				res.ProxyGroup = proxyMatch.Proxy
				res.Adapter = proxyOut
			}
			res.Matched = "内核实测：" + proxyMatch.Display
		}
		if isDirectExpectation(res.ExpectedLine) && !strings.EqualFold(res.ProxyLiveLine, "DIRECT") {
			res.Diverged = true
			res.DivergeReason = fmt.Sprintf("流量进入代理隧道并命中 %s，与预期 %s 不一致", fallbackText(res.ProxyLiveMatched, "代理规则"), fallbackText(res.ExpectedAdapter, "直连"))
		}
		return
	}

	// Real OS route bypasses proxy TUN (e.g. /32 or VPN CIDR route).
	res.Line = "直连"
	res.ProxyGroup = ""
	res.Adapter = osRoute.AdapterName
	res.Matched = fmt.Sprintf("系统路由 %s", osRoute.Prefix)
	if !isDirectExpectation(res.ExpectedLine) && res.ExpectedLine != "目标离线" {
		res.Diverged = true
		res.DivergeReason = fmt.Sprintf("配置预期走代理，但系统路由实际直连 %s（%s）", osRoute.AdapterName, osRoute.Prefix)
	} else if res.ExpectedAdapter != "" && !strings.EqualFold(res.ExpectedAdapter, osRoute.AdapterName) {
		res.Diverged = true
		res.DivergeReason = fmt.Sprintf("系统路由实际走 %s（%s），与预期 %s 不一致", osRoute.AdapterName, osRoute.Prefix, res.ExpectedAdapter)
	}
}

func traceLiveProcess(
	res *SimulationResult,
	scheme DesktopScheme,
	effectiveMode string,
	tunnel ProxyTunnelResolution,
	liveProxy liveProxyInspection,
) {
	if !tunnel.Online() || !liveProxy.Reachable {
		return
	}
	proxyMatch := evaluateLiveProxyRules(liveProxy.LiveRules, "process", res.Input, netip.Addr{}, false)
	if !proxyMatch.Matched {
		return
	}
	res.ProxyLiveMatched = proxyMatch.Display
	res.ProxyLiveLine = proxyMatch.Proxy
	res.Steps = append(res.Steps, "代理内核实际命中："+proxyMatch.Display)

	liveDirect := strings.EqualFold(proxyMatch.Proxy, "DIRECT")
	expectedDirect := isDirectExpectation(res.ExpectedLine)
	if liveDirect != expectedDirect {
		res.Diverged = true
		if liveDirect {
			res.Line = "直连"
			res.ProxyGroup = ""
			res.Adapter = fallbackText(liveProxy.LiveInterfaceName, scheme.WiredName)
		} else {
			res.Line = proxyMatch.Proxy
			res.ProxyGroup = proxyMatch.Proxy
			res.Adapter = fallbackText(liveProxy.LiveInterfaceName, proxyUplinkName(scheme, effectiveMode))
		}
		res.Matched = "内核实测：" + proxyMatch.Display
		if liveProxy.RuntimeChecked && !liveProxy.RuntimeSynced {
			res.DivergeReason = fmt.Sprintf("代理内核未同步 Net Router 规则（%s），程序实际命中 %s", liveProxy.MismatchReason, proxyMatch.Display)
		} else {
			res.DivergeReason = fmt.Sprintf("代理内核实际命中 %s，与预期 %s 不一致", proxyMatch.Display, res.ExpectedLine)
		}
	}
}

func buildFakeIPOrProxyDivergence(res *SimulationResult, firstIPv4 netip.Addr, liveProxy liveProxyInspection) string {
	ipStr := ""
	if firstIPv4.IsValid() {
		ipStr = firstIPv4.String()
	}
	target := fallbackText(res.ExpectedAdapter, "直连")
	managedHint := ""
	if len(res.ManagedDNSIPs) > 0 {
		managedHint = fmt.Sprintf("（受管 DNS 实测真实 IP 为 %s）", res.ManagedDNSIPs[0])
	}
	if res.ResolvedFakeIP && liveProxy.RuntimeChecked && !liveProxy.RuntimeSynced {
		return fmt.Sprintf("代理内核未加载 Net Router 规则，DNS 返回 Fake-IP %s，流量进入代理而非 %s%s", ipStr, target, managedHint)
	}
	if res.ResolvedFakeIP {
		return fmt.Sprintf("DNS 返回 Fake-IP %s，流量进入代理虚拟网卡而非 %s%s", ipStr, target, managedHint)
	}
	if res.ProxyLiveMatched != "" {
		return fmt.Sprintf("流量进入代理内核并命中 %s，未按预期走 %s", res.ProxyLiveMatched, target)
	}
	return fmt.Sprintf("流量实际进入代理虚拟网卡，未按预期走 %s", target)
}

func isDirectExpectation(line string) bool {
	return line == "" || line == "直连"
}

func isGatewayOSRoute(snapshot network.Snapshot, route osRouteMatch, gwLUID uint64) bool {
	for _, ad := range snapshot.Adapters {
		if strings.EqualFold(ad.ID, route.InterfaceID) {
			return isNetRouterGatewayAdapter(ad, gwLUID)
		}
	}
	return strings.EqualFold(strings.TrimSpace(route.AdapterName), gateway.DefaultAdapterName)
}

func traceLiveWithGateway(
	res *SimulationResult,
	gwEng *gateway.Engine,
	snapshot network.Snapshot,
	fakeRanges []netip.Prefix,
	tunnel ProxyTunnelResolution,
	probes liveTraceProbes,
) {
	gwLUID := gwEng.TunnelLUID()
	applyGatewayDecision := func(dec gateway.Decision) {
		if dec.Action == gateway.ActionProxy {
			res.Line = "代理"
			res.ProxyGroup = fallbackText(dec.UpstreamProxy, "上游代理")
			res.Adapter = fallbackText(dec.Adapter.Name, dec.UpstreamProxy)
			res.Matched = "透明网关：" + dec.MatchedRule
			res.Steps = append(res.Steps, fmt.Sprintf("透明网关分流：%s → 上游代理 %s（经 %s）", dec.MatchedRule, fallbackText(dec.UpstreamProxy, "自动"), fallbackText(dec.Adapter.Name, "默认网卡")))
			if isDirectExpectation(res.ExpectedLine) {
				res.Diverged = true
				res.DivergeReason = fmt.Sprintf("透明网关实际转发至上游代理（%s），与预期 %s 不一致", dec.MatchedRule, fallbackText(res.ExpectedAdapter, "直连"))
			}
			return
		}
		res.Line = "直连"
		res.ProxyGroup = ""
		res.Adapter = dec.Adapter.Name
		res.Matched = "透明网关：" + dec.MatchedRule
		res.Steps = append(res.Steps, fmt.Sprintf("透明网关分流：%s → 直连 %s", dec.MatchedRule, fallbackText(dec.Adapter.Name, "默认网卡")))
		if !isDirectExpectation(res.ExpectedLine) && res.ExpectedLine != "目标离线" {
			res.Diverged = true
			res.DivergeReason = fmt.Sprintf("配置预期走代理，但透明网关实际直连 %s（%s）", fallbackText(dec.Adapter.Name, "默认网卡"), dec.MatchedRule)
		} else if res.ExpectedAdapter != "" && dec.Adapter.Name != "" && !strings.EqualFold(res.ExpectedAdapter, dec.Adapter.Name) {
			res.Diverged = true
			res.DivergeReason = fmt.Sprintf("透明网关实际走 %s（%s），与预期 %s 不一致", dec.Adapter.Name, dec.MatchedRule, res.ExpectedAdapter)
		}
	}

	switch res.Kind {
	case "domain":
		domain := strings.ToLower(strings.Trim(strings.TrimPrefix(strings.TrimPrefix(res.Input, "*."), "."), "."))
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		osIPs, dnsErr := probes.lookupOSIPs(ctx, domain)
		cancel()
		if dnsErr != nil || len(osIPs) == 0 {
			errText := "无解析结果"
			if dnsErr != nil {
				errText = compactTraceError(dnsErr.Error())
			}
			res.DNSError = errText
			res.Diverged = true
			res.Line = "DNS 解析失败"
			res.Adapter = ""
			res.Matched = "实测 DNS 失败"
			res.DivergeReason = "系统 DNS 无法解析该域名（" + errText + "）"
			res.Steps = append(res.Steps, "系统 DNS 实测失败："+errText)
			return
		}
		var firstIPv4 netip.Addr
		for _, ip := range osIPs {
			u := ip.Unmap()
			res.ResolvedIPs = append(res.ResolvedIPs, u.String())
			if u.Is4() && !firstIPv4.IsValid() {
				firstIPv4 = u
			}
			if isFakeIPAddress(u, fakeRanges) {
				res.ResolvedFakeIP = true
			}
		}
		if res.ResolvedFakeIP {
			res.Steps = append(res.Steps, "系统 DNS 实测："+strings.Join(res.ResolvedIPs, ", ")+"（仍为 Fake-IP，NRPT 未拦截或缓存未刷新）")
			res.Diverged = true
			res.Line = "代理隧道（Fake-IP）"
			res.Matched = "DNS 仍返回 Fake-IP"
			res.DivergeReason = "透明网关已开启，但系统 DNS 仍返回 Fake-IP（可刷新 DNS 缓存后重测）"
			return
		}
		res.Steps = append(res.Steps, "系统 DNS 实测："+strings.Join(res.ResolvedIPs, ", ")+"（真实 IP）")

		if firstIPv4.IsValid() {
			if osRoute, ok := lookupBestOSRoute(snapshot, firstIPv4); ok {
				res.OSRoutePrefix = osRoute.Prefix
				res.OSRouteNextHop = osRoute.NextHop
				res.OSRouteAdapter = osRoute.AdapterName
				res.Steps = append(res.Steps, fmt.Sprintf("系统路由表实测：%s → %s（%s，下一跳 %s）", firstIPv4, osRoute.AdapterName, osRoute.Prefix, fallbackText(osRoute.NextHop, "直连")))
				if osRoute.PrefixBits >= 1 && !isGatewayOSRoute(snapshot, osRoute, gwLUID) {
					if tunnel.Online() && sameNetworkAdapter(osRoute.InterfaceID, osRoute.AdapterName, tunnel.Adapter) {
						res.Diverged = true
						res.Line = "代理隧道"
						res.Adapter = osRoute.AdapterName
						res.DivergeReason = fmt.Sprintf("系统路由将 %s 指向代理隧道 %s（%s），未经过透明网关", firstIPv4, osRoute.AdapterName, osRoute.Prefix)
						return
					}
					// More-specific OS route (e.g. OpenVPN 10.80.0.0/16 or /32 direct route) delivers directly at wire speed.
					res.Line = "直连"
					res.ProxyGroup = ""
					res.Adapter = osRoute.AdapterName
					res.Matched = fmt.Sprintf("系统路由 %s", osRoute.Prefix)
					if !isDirectExpectation(res.ExpectedLine) && res.ExpectedLine != "目标离线" {
						res.Diverged = true
						res.DivergeReason = fmt.Sprintf("配置预期走代理，但系统路由实际直连 %s（%s）", osRoute.AdapterName, osRoute.Prefix)
					} else if res.ExpectedAdapter != "" && !strings.EqualFold(res.ExpectedAdapter, osRoute.AdapterName) {
						res.Diverged = true
						res.DivergeReason = fmt.Sprintf("系统路由实际走 %s（%s），与预期 %s 不一致", osRoute.AdapterName, osRoute.Prefix, res.ExpectedAdapter)
					}
					return
				}
			}
		}
		dec := gwEng.TraceDecision(gateway.FlowRequest{Proto: "tcp", DstIP: firstIPv4, Domain: domain})
		applyGatewayDecision(dec)

	case "ip":
		addr, err := netip.ParseAddr(res.Input)
		if err != nil {
			if p, pErr := netip.ParsePrefix(res.Input); pErr == nil {
				addr = p.Addr()
			} else {
				return
			}
		}
		addr = addr.Unmap()
		if osRoute, ok := lookupBestOSRoute(snapshot, addr); ok {
			res.OSRoutePrefix = osRoute.Prefix
			res.OSRouteNextHop = osRoute.NextHop
			res.OSRouteAdapter = osRoute.AdapterName
			res.Steps = append(res.Steps, fmt.Sprintf("系统路由表实测：%s → %s（%s，下一跳 %s）", addr, osRoute.AdapterName, osRoute.Prefix, fallbackText(osRoute.NextHop, "直连")))
			if osRoute.PrefixBits >= 1 && !isGatewayOSRoute(snapshot, osRoute, gwLUID) {
				if tunnel.Online() && sameNetworkAdapter(osRoute.InterfaceID, osRoute.AdapterName, tunnel.Adapter) {
					res.Diverged = true
					res.Line = "代理隧道"
					res.Adapter = osRoute.AdapterName
					res.DivergeReason = fmt.Sprintf("系统路由将 %s 指向代理隧道 %s（%s）", addr, osRoute.AdapterName, osRoute.Prefix)
					return
				}
				res.Line = "直连"
				res.ProxyGroup = ""
				res.Adapter = osRoute.AdapterName
				res.Matched = fmt.Sprintf("系统路由 %s", osRoute.Prefix)
				if !isDirectExpectation(res.ExpectedLine) && res.ExpectedLine != "目标离线" {
					res.Diverged = true
					res.DivergeReason = fmt.Sprintf("配置预期走代理，但系统路由实际直连 %s（%s）", osRoute.AdapterName, osRoute.Prefix)
				} else if res.ExpectedAdapter != "" && !strings.EqualFold(res.ExpectedAdapter, osRoute.AdapterName) {
					res.Diverged = true
					res.DivergeReason = fmt.Sprintf("系统路由实际走 %s（%s），与预期 %s 不一致", osRoute.AdapterName, osRoute.Prefix, res.ExpectedAdapter)
				}
				return
			}
		}
		dec := gwEng.TraceDecision(gateway.FlowRequest{Proto: "tcp", DstIP: addr})
		applyGatewayDecision(dec)

	case "process":
		dec := gwEng.TraceDecision(gateway.FlowRequest{
			Proto:       "tcp",
			ProcessName: filepath.Base(strings.TrimSpace(res.Input)),
			ProcessPath: strings.TrimSpace(res.Input),
		})
		applyGatewayDecision(dec)
	}
}

func sameNetworkAdapter(id, name string, target network.Adapter) bool {
	if id != "" && target.ID != "" && strings.EqualFold(id, target.ID) {
		return true
	}
	if name != "" && target.Name != "" && strings.EqualFold(name, target.Name) {
		return true
	}
	return false
}

func isProxyTunnelAdapter(snapshot network.Snapshot, adapterID, dataRoot string) bool {
	if adapterID == "" {
		return false
	}
	settings := schemeSettingsOrDefault(dataRoot)
	if settings.ProxyCoreDisabled {
		return false
	}
	tunnel := ResolveProxyTunnel(dataRoot, snapshot, settings)
	return tunnel.Online() && strings.EqualFold(tunnel.Adapter.ID, adapterID)
}

// lookupBestOSRoute performs IPv4 longest-prefix + lowest total-metric lookup
// matching OS routing table selection semantics.
func lookupBestOSRoute(snapshot network.Snapshot, addr netip.Addr) (osRouteMatch, bool) {
	addr = addr.Unmap()
	if !addr.Is4() {
		return osRouteMatch{}, false
	}
	adapterByID := make(map[string]network.Adapter, len(snapshot.Adapters))
	for _, ad := range snapshot.Adapters {
		adapterByID[ad.ID] = ad
	}
	var best osRouteMatch
	found := false
	for _, route := range snapshot.Routes {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(route.Prefix))
		if err != nil || !prefix.Addr().Is4() || !prefix.Contains(addr) {
			continue
		}
		ad, ok := adapterByID[route.InterfaceID]
		if !ok || !ad.Up {
			continue
		}
		bits := prefix.Bits()
		cost := uint64(route.Metric) + uint64(ad.Metric)
		cand := osRouteMatch{
			Prefix:      prefix.String(),
			PrefixBits:  bits,
			NextHop:     strings.TrimSpace(route.NextHop),
			InterfaceID: ad.ID,
			AdapterName: fallbackText(ad.Name, route.InterfaceName),
			AdapterKind: ad.Kind,
			IsTunnel:    adapterIsTunnel(ad),
			TotalMetric: cost,
		}
		if !found ||
			cand.PrefixBits > best.PrefixBits ||
			(cand.PrefixBits == best.PrefixBits && cand.TotalMetric < best.TotalMetric) ||
			(cand.PrefixBits == best.PrefixBits && cand.TotalMetric == best.TotalMetric && !ad.Loopback && best.AdapterName != "" && route.Metric < uint32(best.TotalMetric)) {
			best = cand
			found = true
		}
	}
	return best, found
}

// evaluateLiveProxyRules evaluates a target against the live rules returned by
// a Clash/Mihomo controller's GET /rules endpoint.
func evaluateLiveProxyRules(rules []flClashControllerRule, kind, target string, resolvedIP netip.Addr, isFakeIP bool) liveProxyRuleMatch {
	domain := strings.ToLower(strings.Trim(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(target), "*."), "."), "."))
	procBase := strings.ToLower(filepath.Base(strings.TrimSpace(target)))
	procClean := strings.ToLower(filepath.Clean(strings.TrimSpace(target)))
	hasRuleSets := false

	for _, r := range rules {
		normType := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(r.Type)), "-", "")
		payload := strings.TrimSpace(r.Payload)
		proxy := strings.TrimSpace(r.Proxy)

		switch normType {
		case "domain":
			if kind == "domain" && strings.EqualFold(domain, payload) {
				return liveProxyRuleMatch{Matched: true, RuleType: r.Type, Payload: payload, Proxy: proxy, Display: fmt.Sprintf("DOMAIN,%s → %s", payload, proxy), HasOpaqueRuleSets: hasRuleSets}
			}
		case "domainsuffix":
			if kind == "domain" && matchesDomain(domain, payload) {
				return liveProxyRuleMatch{Matched: true, RuleType: r.Type, Payload: payload, Proxy: proxy, Display: fmt.Sprintf("DOMAIN-SUFFIX,%s → %s", payload, proxy), HasOpaqueRuleSets: hasRuleSets}
			}
		case "domainkeyword":
			if kind == "domain" && payload != "" && strings.Contains(domain, strings.ToLower(payload)) {
				return liveProxyRuleMatch{Matched: true, RuleType: r.Type, Payload: payload, Proxy: proxy, Display: fmt.Sprintf("DOMAIN-KEYWORD,%s → %s", payload, proxy), HasOpaqueRuleSets: hasRuleSets}
			}
		case "ipcidr", "ipcidr6":
			if resolvedIP.IsValid() && !isFakeIP {
				if p, err := netip.ParsePrefix(payload); err == nil && p.Contains(resolvedIP.Unmap()) {
					return liveProxyRuleMatch{Matched: true, RuleType: r.Type, Payload: payload, Proxy: proxy, Display: fmt.Sprintf("IP-CIDR,%s → %s", payload, proxy), HasOpaqueRuleSets: hasRuleSets}
				}
			}
		case "geoip":
			if resolvedIP.IsValid() && !isFakeIP && strings.EqualFold(payload, "LAN") {
				ip := resolvedIP.Unmap()
				if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
					return liveProxyRuleMatch{Matched: true, RuleType: r.Type, Payload: payload, Proxy: proxy, Display: fmt.Sprintf("GEOIP,LAN → %s", proxy), HasOpaqueRuleSets: hasRuleSets}
				}
			}
		case "process", "processname":
			if kind == "process" && procBase != "" && strings.EqualFold(procBase, payload) {
				return liveProxyRuleMatch{Matched: true, RuleType: r.Type, Payload: payload, Proxy: proxy, Display: fmt.Sprintf("PROCESS-NAME,%s → %s", payload, proxy), HasOpaqueRuleSets: hasRuleSets}
			}
		case "processpath":
			if kind == "process" && payload != "" && strings.EqualFold(procClean, filepath.Clean(payload)) {
				return liveProxyRuleMatch{Matched: true, RuleType: r.Type, Payload: payload, Proxy: proxy, Display: fmt.Sprintf("PROCESS-PATH,%s → %s", payload, proxy), HasOpaqueRuleSets: hasRuleSets}
			}
		case "ruleset":
			hasRuleSets = true
		case "match":
			display := fmt.Sprintf("MATCH → %s", proxy)
			if hasRuleSets {
				display = fmt.Sprintf("MATCH → %s（未命中直连规则）", proxy)
			}
			return liveProxyRuleMatch{Matched: true, RuleType: r.Type, Payload: payload, Proxy: proxy, Display: display, HasOpaqueRuleSets: hasRuleSets}
		}
	}
	return liveProxyRuleMatch{HasOpaqueRuleSets: hasRuleSets}
}

// inspectLiveProxyRuntime fetches live /configs and /rules from the local proxy
// controller and compares them against Net Router's generated runtime profile.
func inspectLiveProxyRuntime(dataRoot string, settings AppSettings, expectedMode string) liveProxyInspection {
	controller, err := configuredFlClashController(dataRoot)
	if err != nil {
		return liveProxyInspection{}
	}
	client := newFlClashHTTPClient(1200 * time.Millisecond)

	var (
		actualConfig flClashControllerConfig
		actualRules  flClashControllerRules
		cfgErr       error
		rulesErr     error
		wg           sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		cfgErr = getFlClashControllerJSON(client, controller, "/configs", &actualConfig)
	}()
	go func() {
		defer wg.Done()
		rulesErr = getFlClashControllerJSON(client, controller, "/rules", &actualRules)
	}()
	wg.Wait()

	if cfgErr != nil && rulesErr != nil {
		return liveProxyInspection{}
	}

	out := liveProxyInspection{
		Reachable:         true,
		LiveInterfaceName: strings.TrimSpace(actualConfig.InterfaceName),
		LiveTunEnabled:    actualConfig.Tun.Enable,
		LiveRules:         actualRules.Rules,
	}

	runtimePath := expectedRuntimeProfilePath(dataRoot, expectedMode)
	out.RuntimePath = runtimePath
	if runtimePath == "" {
		return out
	}
	raw, readErr := os.ReadFile(runtimePath)
	if readErr != nil {
		return out
	}
	expected, parseErr := parseFlClashExpectedRuntime(raw)
	if parseErr != nil {
		return out
	}

	out.RuntimeChecked = true
	out.ExpectedRuleCount = len(expected.Rules)

	if rulesErr != nil {
		out.RuntimeSynced = false
		out.MismatchReason = "无法读取代理内核实时规则：" + compactTraceError(rulesErr.Error())
		return out
	}

	rulesOK := rulesMatch(expected.Rules, actualRules.Rules)
	ifaceOK := expected.InterfaceName == "" || cfgErr != nil || strings.EqualFold(strings.TrimSpace(expected.InterfaceName), strings.TrimSpace(actualConfig.InterfaceName))
	tunOK := true
	if cfgErr == nil && expected.Tun.Enable != nil && *expected.Tun.Enable != actualConfig.Tun.Enable {
		if !(flClashDirectOnlyExpected(expected) && !actualConfig.Tun.Enable) {
			tunOK = false
		}
	}

	if rulesOK && ifaceOK && tunOK {
		out.RuntimeSynced = true
		return out
	}

	out.RuntimeSynced = false
	lastErr := flClashCircuitBreaker.lastErrorText()
	isHostOwned405 := strings.Contains(lastErr, "405") || strings.Contains(strings.ToLower(lastErr), "host owns the profile")

	switch {
	case !rulesOK && isHostOwned405:
		out.MismatchReason = fmt.Sprintf("代理内核拒绝热加载（HTTP 405），当前运行其他配置（%d 条规则，预期 %d 条）", len(actualRules.Rules), len(expected.Rules))
	case !rulesOK:
		out.MismatchReason = fmt.Sprintf("代理内核运行的是其他配置（当前 %d 条规则，预期 %d 条，未加载 Net Router 规则）", len(actualRules.Rules), len(expected.Rules))
	case !tunOK:
		out.MismatchReason = "代理内核规则已加载，但 TUN 虚拟网卡未生效"
	default:
		out.MismatchReason = fmt.Sprintf("代理内核当前出站网卡为 %s，与预期 %s 不一致", fallbackText(actualConfig.InterfaceName, "自动"), expected.InterfaceName)
	}
	return out
}

func expectedRuntimeProfilePath(dataRoot, expectedMode string) string {
	if strings.TrimSpace(dataRoot) == "" {
		return ""
	}
	candidates := []string{}
	if strings.TrimSpace(expectedMode) != "" {
		candidates = append(candidates, flClashRuntimeName(expectedMode))
	}
	if active := activeFlClashRuntime(dataRoot); active != "" {
		candidates = append(candidates, active)
	}
	candidates = append(candidates, flClashRuntimeName("split"))
	for _, name := range uniqueStrings(candidates) {
		p := filepath.Join(dataRoot, name)
		if info, err := os.Stat(p); err == nil && !info.IsDir() && info.Size() > 0 {
			return p
		}
	}
	return ""
}

func hasEnabledRouteRuleForDomain(dataRoot, domain string) bool {
	rules, err := (RouteRuleStore{Root: dataRoot}).Load()
	if err != nil {
		return false
	}
	for _, r := range rules {
		if r.Enabled && r.Kind == "domain" && matchesDomain(domain, r.Match) {
			return true
		}
	}
	return false
}

func lookupOSIPv4OrIP(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if addr, ok := netip.AddrFromSlice(ip.IP); ok {
			out = append(out, addr.Unmap())
		}
	}
	return out, nil
}

func queryUDPManagedDNSA(ctx context.Context, listenAddr, host string) ([]netip.Addr, error) {
	name, err := dnsmessage.NewName(strings.TrimSuffix(strings.TrimSpace(host), ".") + ".")
	if err != nil {
		return nil, err
	}
	req := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 0x4e52, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	wire, err := req.Pack()
	if err != nil {
		return nil, err
	}
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "udp", strings.TrimSpace(listenAddr))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err = conn.Write(wire); err != nil {
		return nil, err
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	var resp dnsmessage.Message
	if err = resp.Unpack(buf[:n]); err != nil {
		return nil, err
	}
	if resp.RCode != dnsmessage.RCodeSuccess {
		return nil, fmt.Errorf("DNS RCODE %d", resp.RCode)
	}
	var addrs []netip.Addr
	for _, ans := range resp.Answers {
		if aRec, ok := ans.Body.(*dnsmessage.AResource); ok {
			addrs = append(addrs, netip.AddrFrom4(aRec.A))
		}
	}
	return addrs, nil
}

func compactTraceError(raw string) string {
	s := strings.TrimSpace(raw)
	if len([]rune(s)) > 96 {
		return string([]rune(s)[:95]) + "…"
	}
	return s
}

func revealFileInFileManager(filePath string) error {
	target := strings.TrimSpace(filePath)
	if target == "" {
		return fmt.Errorf("未找到运行配置文件路径")
	}
	absPath, err := filepath.Abs(target)
	if err == nil {
		target = absPath
	}
	switch runtime.GOOS {
	case "windows":
		return exec.Command("explorer.exe", "/select,"+target).Start()
	case "darwin":
		return exec.Command("open", "-R", target).Start()
	default:
		return exec.Command("xdg-open", filepath.Dir(target)).Start()
	}
}
