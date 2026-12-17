package app

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"

	"net-router/internal/network"
)

type SimulationResult struct {
	Input      string
	Kind       string
	Matched    string
	Line       string
	ProxyGroup string
	Adapter    string
	Note       string
	Steps      []string

	// Live probe fields populated by TraceLiveRouting to reflect real OS/DNS/proxy state.
	LiveChecked      bool
	ExpectedLine     string
	ExpectedAdapter  string
	ExpectedMatched  string
	ResolvedIPs      []string
	ResolvedFakeIP   bool
	ManagedDNSIPs    []string
	DNSError         string
	OSRoutePrefix    string
	OSRouteNextHop   string
	OSRouteAdapter   string
	ProxyChecked     bool
	ProxySynced      bool
	ProxyLiveMatched string
	ProxyLiveLine    string
	ProxyLiveAdapter string
	ProxySyncIssue   string
	Diverged         bool
	DivergeReason    string
	DuplicateRule    string
}

func SimulateRouting(dataRoot string, scheme DesktopScheme, snapshot network.Snapshot, rawInput, requestedKind string) SimulationResult {
	scheme = resolveSchemeAdapters(scheme, snapshot)
	settings := schemeSettingsOrDefault(dataRoot)
	result := SimulationResult{Input: strings.TrimSpace(rawInput)}
	input := result.Input
	kind := strings.ToLower(strings.TrimSpace(requestedKind))
	if kind == "" || kind == "auto" || kind == "自动" {
		kind = simulationKind(input)
	}
	result.Kind = kind
	switch kind {
	case "process", "程序":
		if settings.ProxyCoreDisabled {
			result.Matched = "未启用透明网关"
			result.Line = "直连"
			result.Note = "当前处于纯路由模式，进程分流不会生效；流量按系统路由表直连。"
		} else {
			simulateProcess(&result, dataRoot, snapshot, input)
		}
	case "ip":
		simulateIP(&result, dataRoot, scheme, snapshot, settings, input)
	default:
		simulateDomain(&result, dataRoot, scheme, snapshot, settings, input)
	}
	// The simulation must describe the line that actually carries traffic,
	// including the temporary wireless mode and pure-routing mode.
	effectiveMode, _ := resolveEffectiveMode(dataRoot, scheme, snapshot, settings)
	direct := effectiveModeDirect(scheme.Mode, effectiveMode) || settings.ProxyCoreDisabled
	if result.Line == "" {
		if settings.ProxyCoreDisabled || direct {
			result.Line, result.ProxyGroup = "直连", ""
			result.Matched = "系统路由"
			if settings.ProxyCoreDisabled {
				result.Note = "当前未启用透明网关代理转发（纯路由模式），未命中访问规则的流量按系统路由表直连。"
			} else {
				result.Note = "当前为纯主线路模式，未命中访问规则的流量直连主线路。"
			}
		} else {
			result.Line, result.ProxyGroup = "代理", ""
			result.Matched = "DEFAULT-PROXY"
			result.Note = "未命中直连/VPN 规则，由透明网关转发至已配置上游代理或代理 TUN。"
		}
	}
	// Proxy nodes are bound to a physical adapter by the generated runtime, so
	// name the line that really carries the traffic instead of assuming that
	// every proxy rule leaves through the wireless card.
	proxyLine := result.Line != "" && result.Line != "直连"
	if result.Adapter == "" || result.Adapter == "主线路" || result.Adapter == "无线线路" {
		if proxyLine {
			if effectiveMode == "split" {
				_, result.Adapter, _ = splitProxyAdapter(scheme, snapshot)
			} else {
				result.Adapter = proxyUplinkName(scheme, effectiveMode)
			}
		} else if effectiveMode == "wifi" {
			result.Adapter = scheme.WifiName
		} else if scheme.WiredName != "" {
			result.Adapter = scheme.WiredName
		} else {
			result.Adapter = scheme.WifiName
		}
	}
	return result
}

// schemeSettingsOrDefault reads the saved app settings; a read failure must
// not stop the simulation.
func schemeSettingsOrDefault(dataRoot string) AppSettings {
	settings, err := (AppSettingsStore{Root: dataRoot}).Load()
	if err != nil {
		return AppSettings{}
	}
	return settings
}

func simulationKind(input string) string {
	if _, err := netip.ParsePrefix(input); err == nil {
		return "ip"
	}
	if _, err := netip.ParseAddr(input); err == nil {
		return "ip"
	}
	if strings.HasSuffix(strings.ToLower(input), ".exe") || filepath.IsAbs(input) {
		return "process"
	}
	return "domain"
}

func simulateProcess(result *SimulationResult, dataRoot string, snapshot network.Snapshot, input string) {
	policy, err := (RoutingPolicyStore{Root: dataRoot}).Load()
	if err != nil {
		result.Steps = append(result.Steps, "读取程序规则失败："+err.Error())
		return
	}
	base := strings.ToLower(filepath.Base(input))
	for _, program := range policy.Programs {
		if !program.Enabled {
			continue
		}
		result.Steps = append(result.Steps, "检查程序规则："+program.Process)
		if program.Path != "" && !strings.EqualFold(filepath.Clean(program.Path), filepath.Clean(input)) {
			continue
		}
		if program.Path == "" && !strings.EqualFold(program.Process, base) {
			continue
		}
		matchValue := program.Process
		if program.Path != "" {
			matchValue = program.Path
		}
		result.Matched = "PROCESS-" + map[bool]string{true: "PATH", false: "NAME"}[program.Path != ""] + "," + matchValue
		result.Line = "直连"
		result.Adapter = "主线路"
		if program.Mode == "proxy" {
			result.Line = "代理"
			result.ProxyGroup = program.ProxyGroup
			result.Adapter = "无线线路"
		} else if strings.TrimSpace(program.TargetID) != "" || strings.TrimSpace(program.TargetName) != "" {
			adapter, online := resolveRouteRuleAdapter(snapshot, RouteRule{
				TargetID:   program.TargetID,
				TargetName: program.TargetName,
			})
			if online {
				result.Line = "直连"
				result.Adapter = adapter.Name
			} else {
				result.Line = "目标离线"
				result.Adapter = fallbackText(program.TargetName, program.TargetID)
				result.Note = fmt.Sprintf("程序规则绑定的网卡/隧道 %s 当前未在线", result.Adapter)
			}
		}
		return
	}
	for _, process := range policy.DirectProcesses {
		if strings.EqualFold(process, base) {
			result.Matched = "PROCESS-NAME," + process + ",DIRECT"
			result.Line = "直连"
			return
		}
	}
}

func simulateDomain(result *SimulationResult, dataRoot string, scheme DesktopScheme, snapshot network.Snapshot, settings AppSettings, input string) {
	domain := strings.ToLower(strings.Trim(strings.TrimPrefix(strings.TrimPrefix(input, "*."), "."), "."))
	var matchedDomainRule *DomainRule
	matchedDomainLen := -1
	var matchedDirectDomain string
	if !settings.ProxyCoreDisabled {
		policy, _ := (RoutingPolicyStore{Root: dataRoot}).Load()
		for i := range policy.DomainRules {
			rule := policy.DomainRules[i]
			if !rule.Enabled || rule.Kind != "domain" {
				continue
			}
			target := strings.ToLower(strings.Trim(strings.TrimPrefix(rule.Target, "."), "."))
			result.Steps = append(result.Steps, "检查域名规则："+rule.Target)
			if domain != target && !strings.HasSuffix(domain, "."+target) {
				continue
			}
			if len(target) > matchedDomainLen {
				r := rule
				matchedDomainRule = &r
				matchedDomainLen = len(target)
			}
		}
		if matchedDomainRule == nil {
			for _, rule := range policy.DirectDomains {
				if matchesDomain(domain, rule) && len(rule) > len(matchedDirectDomain) {
					matchedDirectDomain = rule
				}
			}
		}
	}

	rules, rulesErr := (RouteRuleStore{Root: dataRoot}).Load()
	if rulesErr != nil {
		result.Steps = append(result.Steps, "读取访问规则失败："+rulesErr.Error())
	}
	var matchedRouteRule *RouteRule
	matchedRouteLen := -1
	for i := range rules {
		rule := rules[i]
		if !rule.Enabled || rule.Kind != "domain" || !matchesDomain(domain, rule.Match) {
			continue
		}
		if len(rule.Match) > matchedRouteLen {
			r := rule
			matchedRouteRule = &r
			matchedRouteLen = len(rule.Match)
		}
	}

	// Only let a proxy DomainRule override a RouteRule when it is strictly more
	// specific (aligned with gateway/decision.go).
	if matchedDomainRule != nil && matchedDomainRule.Mode == "proxy" && (matchedRouteRule == nil || matchedDomainLen > matchedRouteLen) {
		result.Matched = "DOMAIN-SUFFIX," + matchedDomainRule.Target
		result.Line = "代理"
		result.ProxyGroup = matchedDomainRule.ProxyGroup
		if matchedRouteRule != nil {
			result.DuplicateRule = fmt.Sprintf("同时存在「%s」访问规则，当前被更具体的代理规则覆盖", fallbackText(matchedRouteRule.TargetName, matchedRouteRule.TargetID))
		}
		return
	}

	// Specific adapter/VPN RouteRules install /32 host routes via Managed DNS,
	// so they take precedence over generic direct domain rules.
	if matchedRouteRule != nil {
		if matchedDomainRule != nil {
			result.DuplicateRule = fmt.Sprintf("「系统直连」存在重复规则（%s），实际由 %s 访问规则生效", matchedDomainRule.Target, fallbackText(matchedRouteRule.TargetName, matchedRouteRule.TargetID))
		} else if matchedDirectDomain != "" {
			result.DuplicateRule = fmt.Sprintf("「系统直连」存在重复规则（%s），实际由 %s 访问规则生效", matchedDirectDomain, fallbackText(matchedRouteRule.TargetName, matchedRouteRule.TargetID))
		}
		adapter, online := resolveRouteRuleAdapter(snapshot, *matchedRouteRule)
		result.Matched = "访问规则：" + matchedRouteRule.Match
		if online {
			result.Line = "直连"
			result.Adapter = adapter.Name
		} else {
			result.Line = "目标离线"
			result.Adapter = fallbackText(matchedRouteRule.TargetName, matchedRouteRule.TargetID)
			result.Note = fmt.Sprintf("访问规则绑定的网卡/隧道 %s 当前未在线", result.Adapter)
		}
		return
	}

	if matchedDomainRule != nil {
		result.Matched = "DOMAIN-SUFFIX," + matchedDomainRule.Target
		result.Line = "直连"
		return
	}
	if matchedDirectDomain != "" {
		result.Matched = "DOMAIN-SUFFIX," + matchedDirectDomain + ",DIRECT"
		result.Line = "直连"
		return
	}
}

func resolveRouteRuleAdapter(snapshot network.Snapshot, rule RouteRule) (network.Adapter, bool) {
	if rule.TargetID != "" {
		if ad, err := snapshot.Adapter(rule.TargetID); err == nil {
			return ad, ad.Up
		}
	}
	if strings.TrimSpace(rule.TargetName) != "" {
		for _, ad := range snapshot.Adapters {
			if strings.EqualFold(ad.Name, rule.TargetName) {
				return ad, ad.Up
			}
		}
	}
	return network.Adapter{}, false
}

func simulateIP(result *SimulationResult, dataRoot string, scheme DesktopScheme, snapshot network.Snapshot, settings AppSettings, input string) {
	address, err := netip.ParseAddr(input)
	if err != nil {
		if prefix, prefixErr := netip.ParsePrefix(input); prefixErr == nil {
			address = prefix.Addr()
		} else {
			result.Steps = append(result.Steps, "无效的 IP 地址："+input)
			return
		}
	}
	var matchedDomainRule *DomainRule
	matchedDomainBits := -1
	if !settings.ProxyCoreDisabled {
		policy, _ := (RoutingPolicyStore{Root: dataRoot}).Load()
		for i := range policy.DomainRules {
			rule := policy.DomainRules[i]
			if !rule.Enabled || rule.Kind != "ip" {
				continue
			}
			prefix, parseErr := netip.ParsePrefix(rule.Target)
			if parseErr != nil || !prefix.Contains(address) {
				continue
			}
			if prefix.Bits() > matchedDomainBits {
				r := rule
				matchedDomainRule = &r
				matchedDomainBits = prefix.Bits()
			}
		}
	}

	rules, rulesErr := (RouteRuleStore{Root: dataRoot}).Load()
	if rulesErr != nil {
		result.Steps = append(result.Steps, "读取访问规则失败："+rulesErr.Error())
	}
	var matchedRouteRule *RouteRule
	matchedRouteBits := -1
	for i := range rules {
		rule := rules[i]
		if !rule.Enabled || rule.Kind != "ip" {
			continue
		}
		prefix, parseErr := netip.ParsePrefix(rule.Match)
		if parseErr != nil || !prefix.Contains(address) {
			continue
		}
		if prefix.Bits() > matchedRouteBits {
			r := rule
			matchedRouteRule = &r
			matchedRouteBits = prefix.Bits()
		}
	}

	if matchedRouteRule != nil && (matchedDomainRule == nil || matchedRouteBits > matchedDomainBits || (matchedRouteBits == matchedDomainBits && matchedDomainRule.Mode != "proxy")) {
		if matchedDomainRule != nil && matchedRouteBits == matchedDomainBits {
			result.DuplicateRule = fmt.Sprintf("「系统直连」存在相同网段规则（%s），实际由 %s 生效", matchedDomainRule.Target, fallbackText(matchedRouteRule.TargetName, matchedRouteRule.TargetID))
		}
		adapter, online := resolveRouteRuleAdapter(snapshot, *matchedRouteRule)
		result.Matched = "访问规则：" + matchedRouteRule.Match
		if online {
			result.Line = "直连"
			result.Adapter = adapter.Name
		} else {
			result.Line = "目标离线"
			result.Adapter = fallbackText(matchedRouteRule.TargetName, matchedRouteRule.TargetID)
			result.Note = fmt.Sprintf("访问规则绑定的网卡/隧道 %s 当前未在线", result.Adapter)
		}
		return
	}

	if matchedDomainRule != nil {
		result.Matched = "IP-CIDR," + matchedDomainRule.Target
		result.Line = "直连"
		if matchedDomainRule.Mode == "proxy" {
			result.Line = "代理"
			result.ProxyGroup = matchedDomainRule.ProxyGroup
		}
		return
	}

	if best, ok := lookupBestOSRoute(snapshot, address); ok && best.PrefixBits > 0 && !isProxyTunnelAdapter(snapshot, best.InterfaceID, dataRoot) && !isNetRouterGatewayAdapterID(snapshot, best.InterfaceID) {
		result.Matched = "系统路由：" + best.Prefix
		result.Line = "直连"
		result.Adapter = best.AdapterName
		return
	}
	if address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() {
		if settings.ProxyCoreDisabled {
			result.Matched = "本地/内网直连"
		} else {
			result.Matched = "GEOIP,LAN,DIRECT"
		}
		result.Line = "直连"
		return
	}
}

func isNetRouterGatewayAdapterID(snapshot network.Snapshot, id string) bool {
	if ad, err := snapshot.Adapter(id); err == nil {
		return isAnyNetRouterGatewayAdapter(ad)
	}
	return false
}

func matchesDomain(domain, target string) bool {
	target = strings.ToLower(strings.Trim(strings.TrimPrefix(target, "."), "."))
	return target != "" && (domain == target || strings.HasSuffix(domain, "."+target))
}

func simulationSummary(result SimulationResult) string {
	if result.LiveChecked && result.Diverged {
		return fmt.Sprintf("实测异常：%s → %s（预期：%s）", result.Input, fallbackText(result.Line, "未知"), fallbackText(result.ExpectedAdapter, fallbackText(result.ExpectedLine, "直连")))
	}
	if result.Matched == "" {
		return "未命中任何规则"
	}
	line := result.Line
	if result.ProxyGroup != "" {
		line += " / " + result.ProxyGroup
	}
	return fmt.Sprintf("%s → %s（%s）", result.Matched, line, result.Kind)
}

// runSimulation 在后台执行真实流向探测（DNS + 系统路由表 + 代理内核实时状态）。
func (a *App) runSimulation() {
	input := strings.TrimSpace(a.simulationInput)
	if input == "" {
		a.status = "请输入域名、IP 或程序路径"
		return
	}
	if a.simulationRunning {
		return
	}
	scheme, err := a.schemeStore.Load()
	var saved DesktopScheme
	if err == nil && scheme != nil {
		saved = *scheme
	} else {
		saved = a.baselineSchemeFromSnapshot(a.snapshot)
		if saved.WiredID == "" && saved.WifiID == "" {
			a.status = "未检测到可用物理网卡，请先连接网络后重试"
			return
		}
	}
	kind := a.simulationKind
	a.simulationRunning = true
	a.status = "正在实测真实流向…"
	go func() {
		snapshot, snapshotErr := a.engine.Net.Snapshot()
		if snapshotErr != nil {
			a.postUI(func() {
				a.simulationRunning = false
				a.status = snapshotErr.Error()
			})
			return
		}
		result := TraceLiveRouting(a.engine.Store.Root, saved, snapshot, input, kind)
		a.postUI(func() {
			a.simulationRunning = false
			a.simulationResult = result
			a.status = simulationSummary(result)
		})
	}()
}
