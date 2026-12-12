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
			result.Matched = "未启用代理内核"
			result.Line = "直连"
			result.Note = "当前未启用本地代理内核联动（纯路由模式），进程分流不会生效；流量按 Windows 路由表直连。"
		} else {
			simulateProcess(&result, dataRoot, input)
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
		if settings.ProxyCoreDisabled {
			result.Line, result.ProxyGroup = "直连", ""
			result.Matched = "系统路由"
			result.Note = "当前未启用本地代理内核联动（纯路由模式），未命中访问规则的流量按 Windows 路由表直连。"
		} else {
			// No Net Router rule matched, so the subscription's MATCH rule decides.
			// Name the configured default group when the runtime still has it;
			// otherwise say so instead of naming a group the subscription dropped.
			// The subscription's MATCH rule decides unmatched traffic; the saved
			// default group only seeds new rules and cannot stand in for it.
			target := runtimeMatchTarget(dataRoot)
			switch {
			case strings.EqualFold(target, "DIRECT"):
				result.Line = "直连"
			case target != "" && isBuiltinRuleTarget(target):
				result.Line = "拒绝（订阅默认）"
			case target != "":
				result.Line, result.ProxyGroup = target, target
			default:
				if group := strings.TrimSpace(settings.DefaultProxyGroup); group != "" && runtimeHasProxyGroup(dataRoot, group) {
					result.Line, result.ProxyGroup = group, group
				} else {
					result.Line, result.ProxyGroup = "代理（订阅默认）", ""
				}
			}
			result.Matched = "MATCH"
			result.Note = "未命中 Net Router 自定义规则；订阅规则、当前节点选择和操作系统路由仍可能改变实际出口。"
			if direct {
				result.Line, result.ProxyGroup = "直连", ""
				result.Note = "主线路优先的 MATCH,DIRECT 优先于订阅规则。"
			}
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

func simulateProcess(result *SimulationResult, dataRoot, input string) {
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
		if program.SHA256 != "" || program.Publisher != "" {
			result.Note = "此处模拟路径匹配；哈希与签名身份在生成运行配置时校验。"
		}
		result.Line = "直连"
		result.Adapter = "主线路"
		if program.Mode == "proxy" {
			result.Line = "FlClash 代理"
			result.ProxyGroup = program.ProxyGroup
			result.Adapter = "无线线路"
			if !runtimeHasProxyGroup(dataRoot, program.ProxyGroup) {
				result.Note = "代理组 " + program.ProxyGroup + " 不在当前运行配置中，生成时会回落到订阅默认"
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
	if !settings.ProxyCoreDisabled {
		policy, _ := (RoutingPolicyStore{Root: dataRoot}).Load()
		for _, rule := range policy.DomainRules {
			if !rule.Enabled || rule.Kind != "domain" {
				continue
			}
			target := strings.ToLower(strings.Trim(strings.TrimPrefix(rule.Target, "."), "."))
			result.Steps = append(result.Steps, "检查域名规则："+rule.Target)
			if domain != target && !strings.HasSuffix(domain, "."+target) {
				continue
			}
			result.Matched = "DOMAIN-SUFFIX," + rule.Target
			result.Line = "直连"
			if rule.Mode == "proxy" {
				result.Line = "FlClash 代理"
				result.ProxyGroup = rule.ProxyGroup
				if !runtimeHasProxyGroup(dataRoot, rule.ProxyGroup) {
					result.Note = "代理组 " + rule.ProxyGroup + " 不在当前运行配置中，生成时会回落到订阅默认"
				}
			}
			return
		}
		for _, rule := range policy.DirectDomains {
			if matchesDomain(domain, rule) {
				result.Matched = "DOMAIN-SUFFIX," + rule + ",DIRECT"
				result.Line = "直连"
				return
			}
		}
	}
	rules, rulesErr := (RouteRuleStore{Root: dataRoot}).Load()
	if rulesErr != nil {
		result.Steps = append(result.Steps, "读取访问规则失败："+rulesErr.Error())
	}
	for _, rule := range rules {
		if !rule.Enabled || rule.Kind != "domain" || !matchesDomain(domain, rule.Match) {
			continue
		}
		if _, err := snapshot.Adapter(rule.TargetID); err != nil {
			continue
		}
		result.Matched = "访问规则：" + rule.Match
		result.Line = "直连"
		result.Adapter = rule.TargetName
		return
	}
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
	if !settings.ProxyCoreDisabled {
		policy, _ := (RoutingPolicyStore{Root: dataRoot}).Load()
		for _, rule := range policy.DomainRules {
			if !rule.Enabled || rule.Kind != "ip" {
				continue
			}
			prefix, parseErr := netip.ParsePrefix(rule.Target)
			if parseErr != nil || !prefix.Contains(address) {
				continue
			}
			result.Matched = "IP-CIDR," + rule.Target
			result.Line = "直连"
			if rule.Mode == "proxy" {
				result.Line = "FlClash 代理"
				result.ProxyGroup = rule.ProxyGroup
				if !runtimeHasProxyGroup(dataRoot, rule.ProxyGroup) {
					result.Note = "代理组 " + rule.ProxyGroup + " 不在当前运行配置中，生成时会回落到订阅默认"
				}
			}
			return
		}
	}
	rules, rulesErr := (RouteRuleStore{Root: dataRoot}).Load()
	if rulesErr != nil {
		result.Steps = append(result.Steps, "读取访问规则失败："+rulesErr.Error())
	}
	for _, rule := range rules {
		if !rule.Enabled || rule.Kind != "ip" {
			continue
		}
		prefix, parseErr := netip.ParsePrefix(rule.Match)
		if parseErr != nil || !prefix.Contains(address) {
			continue
		}
		result.Matched = "访问规则：" + rule.Match
		result.Line = "直连"
		result.Adapter = rule.TargetName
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

func matchesDomain(domain, target string) bool {
	target = strings.ToLower(strings.Trim(strings.TrimPrefix(target, "."), "."))
	return target != "" && (domain == target || strings.HasSuffix(domain, "."+target))
}

func simulationSummary(result SimulationResult) string {
	if result.Matched == "" {
		return "未命中任何规则"
	}
	line := result.Line
	if result.ProxyGroup != "" {
		line += " / " + result.ProxyGroup
	}
	return fmt.Sprintf("%s → %s（%s）", result.Matched, line, result.Kind)
}

// runSimulation 在后台读取快照并计算。判定当前线路可能探测 FlClash 控制
// 服务（最长 4 秒），不能在界面线程同步执行。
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
	a.status = "正在模拟规则…"
	go func() {
		snapshot, snapshotErr := a.engine.Net.Snapshot()
		if snapshotErr != nil {
			a.postUI(func() {
				a.simulationRunning = false
				a.status = snapshotErr.Error()
			})
			return
		}
		result := SimulateRouting(a.engine.Store.Root, saved, snapshot, input, kind)
		a.postUI(func() {
			a.simulationRunning = false
			a.simulationResult = result
			a.status = simulationSummary(result)
		})
	}()
}
