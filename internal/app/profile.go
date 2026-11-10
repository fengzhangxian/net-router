package app

import (
	"bytes"
	"errors"
	"fmt"
	"gopkg.in/yaml.v3"
	"net-router/internal/network"
	"net/netip"
	"os"
	"sort"
	"strings"
)

const defaultExclusions = ""

func mergeTunnelExclusions(configured string, snapshot network.Snapshot) string {
	seen := map[string]bool{}
	prefixes := []string{}
	for _, value := range strings.Fields(configured) {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || !prefix.Addr().Is4() || prefix.Bits() == 0 || prefix != prefix.Masked() || seen[prefix.String()] {
			continue
		}
		seen[prefix.String()] = true
		prefixes = append(prefixes, prefix.String())
	}
	for _, route := range snapshot.Routes {
		adapter, err := snapshot.Adapter(route.InterfaceID)
		if err != nil || !adapter.Up {
			continue
		}
		name := strings.ToLower(adapter.Name + " " + adapter.Description)
		if !network.IsVPN(name) || strings.Contains(name, "flclash") {
			continue
		}
		prefix, err := netip.ParsePrefix(route.Prefix)
		if err != nil || !prefix.Addr().Is4() || prefix.Bits() == 0 || prefix.Bits() > 24 || prefix != prefix.Masked() || route.NextHop != "0.0.0.0" {
			continue
		}
		if !seen[prefix.String()] {
			seen[prefix.String()] = true
			prefixes = append(prefixes, prefix.String())
		}
	}
	sort.Strings(prefixes)
	return strings.Join(prefixes, "\n")
}

type ProfileSummary struct {
	Nodes      int
	Bound      int
	Groups     int
	Rules      int
	Exclusions int
	Warnings   []string
}

type ProfileOptions struct {
	Mode             string
	Wifi             string
	Wired            string
	CompanyDNS       string
	Exclusions       string
	RouteRules       []RouteRule
	RulePrefixes     []string
	DirectDomains    []string
	DirectProcesses  []string
	Programs         []ProgramRule
	DomainRules      []DomainRule
	ProfileOverrides string
	TunMTU           int
	TunStack         string
	// DirectOnly keeps the persisted "wired" policy when the wireless line
	// temporarily carries traffic: all ordinary traffic stays direct.
	DirectOnly bool
}

func field(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}
func put(n *yaml.Node, key string, value any) {
	var next yaml.Node
	_ = next.Encode(value)
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			n.Content[i+1] = &next
			return
		}
	}
	n.Content = append(n.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, &next)
}
func mapping(n *yaml.Node, key string) (*yaml.Node, error) {
	found := field(n, key)
	if found == nil {
		found = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		n.Content = append(n.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, found)
	}
	if found.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("配置项 %s 不是映射结构", key)
	}
	return found, nil
}

func TransformProfile(raw []byte, options ProfileOptions) ([]byte, ProfileSummary, error) {
	wifi, exclusions := options.Wifi, options.Exclusions
	summary := ProfileSummary{}
	mode := strings.TrimSpace(options.Mode)
	if mode == "" {
		mode = "split"
	}
	if mode != "split" && mode != "wired" && mode != "wifi" {
		return nil, summary, errors.New("不支持的代理运行模式")
	}
	if (mode == "split" || mode == "wifi") && strings.TrimSpace(wifi) == "" {
		return nil, summary, errors.New("请先选择 Wi-Fi 网卡")
	}
	if mode != "wifi" && (strings.TrimSpace(options.Wired) == "" || (mode == "split" && options.Wired == wifi)) {
		return nil, summary, errors.New("请选择不同的有线与 Wi-Fi 网卡")
	}
	// Direct-only profiles bypass FlClash DNS entirely, so a missing fallback
	// DNS is not fatal there (for example on a wireless-only network that
	// provides no DNS).
	directMode := mode == "wired" || (mode == "wifi" && options.DirectOnly)
	companyDNS, err := netip.ParseAddr(options.CompanyDNS)
	if err != nil || !companyDNS.Is4() || companyDNS.IsUnspecified() || companyDNS.IsMulticast() {
		if !(directMode && strings.TrimSpace(options.CompanyDNS) == "") {
			return nil, summary, errors.New("请输入有效的回退 DNS IPv4 地址")
		}
		companyDNS = netip.Addr{}
	}
	if len(raw) > 16*1024*1024 {
		return nil, summary, errors.New("配置文件超过 16 MB")
	}
	var doc yaml.Node
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&doc); err != nil {
		return nil, summary, errors.New("YAML 解析失败，请检查源文件格式")
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, summary, errors.New("配置根节点须为映射结构")
	}
	root := doc.Content[0]
	// Decode once more to reject duplicate keys, while edits retain the original node tree.
	var check map[string]any
	if err := root.Decode(&check); err != nil {
		return nil, summary, errors.New("YAML 含重复键或不支持的结构")
	}
	if strings.TrimSpace(options.ProfileOverrides) != "" {
		if err = applyYAMLOverrides(root, []byte(options.ProfileOverrides)); err != nil {
			return nil, summary, err
		}
	}
	proxies := field(root, "proxies")
	providers := field(root, "proxy-providers")
	hasProxies := proxies != nil && proxies.Kind == yaml.SequenceNode && len(proxies.Content) > 0
	hasProviders := providers != nil && providers.Kind == yaml.MappingNode && len(providers.Content) > 0
	if !hasProxies && !hasProviders {
		return nil, summary, errors.New("源配置需要包含 proxies 或 proxy-providers")
	}
	if hasProxies {
		for _, p := range proxies.Content {
			kind := field(p, "type")
			if kind == nil {
				return nil, summary, errors.New("代理节点缺少 type")
			}
			summary.Nodes++
			switch kind.Value {
			case "tailscale", "direct", "reject":
				continue
			default:
				if mode == "split" || mode == "wifi" {
					put(p, "interface-name", wifi)
					summary.Bound++
				} else {
					put(p, "interface-name", options.Wired)
				}
			}
		}
	}
	if hasProviders && (mode == "split" || mode == "wifi") {
		for index := 0; index+1 < len(providers.Content); index += 2 {
			name := providers.Content[index].Value
			provider := providers.Content[index+1]
			if provider.Kind != yaml.MappingNode {
				continue
			}
			override, overrideErr := mapping(provider, "override")
			if overrideErr != nil {
				return nil, summary, fmt.Errorf("proxy-provider %s 的 override 格式错误：%w", name, overrideErr)
			}
			put(override, "interface-name", wifi)
		}
	}
	prefixes := []string{}
	seen := map[string]bool{}
	for _, line := range strings.Fields(exclusions) {
		p, err := netip.ParsePrefix(line)
		if err != nil || !p.Addr().Is4() || p.Bits() == 0 || p != p.Masked() {
			return nil, summary, fmt.Errorf("无效排除网段：%s", line)
		}
		if !seen[line] {
			seen[line] = true
			prefixes = append(prefixes, line)
		}
	}
	for _, value := range options.RulePrefixes {
		prefix, err := parseIPv4Target(value)
		if err != nil {
			return nil, summary, fmt.Errorf("无效访问规则地址：%s", value)
		}
		if !seen[prefix] {
			seen[prefix] = true
			prefixes = append(prefixes, prefix)
		}
	}
	for _, rule := range options.RouteRules {
		if !rule.Enabled || rule.Kind != "ip" {
			continue
		}
		prefix, err := parseIPv4Target(rule.Match)
		if err != nil {
			return nil, summary, fmt.Errorf("无效访问规则网段：%s", rule.Match)
		}
		if !seen[prefix] {
			seen[prefix] = true
			prefixes = append(prefixes, prefix)
		}
	}
	for _, rule := range options.DomainRules {
		if !rule.Enabled || rule.Kind != "ip" || rule.Mode != "direct" {
			continue
		}
		prefix, err := parseIPv4Target(rule.Target)
		if err != nil {
			return nil, summary, fmt.Errorf("无效的域名分流 IP 网段：%s", rule.Target)
		}
		if !seen[prefix] {
			seen[prefix] = true
			prefixes = append(prefixes, prefix)
		}
	}
	directOnly := directMode
	if directOnly && !seen["0.0.0.0/0"] {
		seen["0.0.0.0/0"] = true
		prefixes = append(prefixes, "0.0.0.0/0")
	}
	tun, err := mapping(root, "tun")
	if err != nil {
		return nil, summary, err
	}
	rootInterface := options.Wired
	if mode == "wifi" {
		rootInterface = wifi
	}
	put(root, "interface-name", rootInterface)
	put(root, "ipv6", false)
	put(tun, "enable", true)
	put(tun, "auto-route", true)
	put(tun, "auto-detect-interface", true)
	put(tun, "strict-route", false)
	if options.TunMTU > 0 {
		put(tun, "mtu", options.TunMTU)
	}
	if options.TunStack != "" {
		put(tun, "stack", options.TunStack)
	}
	// Merge existing route exclusions rather than discarding unrelated user entries.
	if old := field(tun, "route-exclude-address"); old != nil {
		var values []string
		if err = old.Decode(&values); err != nil {
			return nil, summary, errors.New("原 TUN 排除地址格式错误")
		}
		for _, v := range values {
			if !seen[v] {
				seen[v] = true
				prefixes = append(prefixes, v)
			}
		}
	}
	put(tun, "route-exclude-address", prefixes)
	rules := field(root, "rules")
	if rules != nil && rules.Kind != yaml.SequenceNode {
		return nil, summary, errors.New("rules 格式错误")
	}
	existing := []string{}
	if rules != nil {
		if err = rules.Decode(&existing); err != nil {
			return nil, summary, err
		}
	}
	guards := []string{}
	addedGuards := map[string]bool{}
	for _, process := range options.DirectProcesses {
		guard := "PROCESS-NAME," + process + ",DIRECT"
		if !containsString(existing, guard) {
			guards = append(guards, guard)
			addedGuards[guard] = true
		}
	}
	groupNames := proxyGroupNameSet(root)
	for _, program := range options.Programs {
		if !program.Enabled {
			continue
		}
		target := "DIRECT"
		if program.Mode == "proxy" {
			target = strings.TrimSpace(program.ProxyGroup)
			if target == "" || !groupNames[target] {
				return nil, summary, fmt.Errorf("程序 %s 指定的代理组 %q 不存在", program.Process, target)
			}
		}
		guardsFor, guardErr := programRuleGuards(program, target)
		if guardErr != nil {
			summary.Warnings = append(summary.Warnings, guardErr.Error()+"；已跳过该程序规则")
			continue
		}
		for _, guard := range guardsFor {
			if !containsString(existing, guard) {
				guards = append(guards, guard)
				addedGuards[guard] = true
			}
		}
	}
	directDomainSuffixes := append([]string(nil), options.DirectDomains...)
	for _, rule := range options.DomainRules {
		if !rule.Enabled {
			continue
		}
		target := "DIRECT"
		if rule.Mode == "proxy" {
			target = strings.TrimSpace(rule.ProxyGroup)
			if target == "" || !groupNames[target] {
				return nil, summary, fmt.Errorf("域名或 IP 目标 %s 指定的代理组 %q 不存在", rule.Target, target)
			}
		}
		var guard string
		switch rule.Kind {
		case "domain":
			guard = "DOMAIN-SUFFIX," + rule.Target + "," + target
			if rule.Mode == "direct" {
				directDomainSuffixes = append(directDomainSuffixes, rule.Target)
			}
		case "ip":
			guard = "IP-CIDR," + rule.Target + "," + target + ",no-resolve"
		default:
			return nil, summary, fmt.Errorf("域名分流目标类型无效：%s", rule.Kind)
		}
		if !containsString(existing, guard) && !addedGuards[guard] {
			guards = append(guards, guard)
			addedGuards[guard] = true
		}
	}
	for _, rule := range options.RouteRules {
		if rule.Kind == "domain" {
			directDomainSuffixes = append(directDomainSuffixes, rule.Match)
		}
	}
	directDomainSuffixes = uniqueSortedDomains(directDomainSuffixes)
	for _, domain := range directDomainSuffixes {
		guard := "DOMAIN-SUFFIX," + domain + ",DIRECT"
		if !containsString(existing, guard) {
			guards = append(guards, guard)
			addedGuards[guard] = true
		}
	}
	for _, prefix := range strings.Fields(exclusions) {
		guard := "IP-CIDR," + prefix + ",DIRECT,no-resolve"
		found := false
		for _, r := range existing {
			if r == guard {
				found = true
				break
			}
		}
		if !found && !addedGuards[guard] {
			guards = append(guards, guard)
			addedGuards[guard] = true
		}
	}
	domainPolicies := map[string]string{}
	for _, rule := range options.RouteRules {
		if !rule.Enabled {
			continue
		}
		guard := "IP-CIDR," + rule.Match + ",DIRECT,no-resolve"
		if rule.Kind == "domain" {
			guard = "DOMAIN-SUFFIX," + rule.Match + ",DIRECT"
			if rule.DNS != "" {
				domainPolicies[rule.Match] = rule.DNS
			}
		}
		if !containsString(existing, guard) && !addedGuards[guard] {
			guards = append(guards, guard)
			addedGuards[guard] = true
		}
	}
	protectedRules := existing
	if directOnly {
		protectedRules = append([]string{"MATCH,DIRECT"}, existing...)
	}
	put(root, "rules", append(guards, protectedRules...))
	put(root, "find-process-mode", "always")
	dns, err := mapping(root, "dns")
	if err != nil {
		return nil, summary, err
	}
	policy, err := mapping(dns, "nameserver-policy")
	if err != nil {
		return nil, summary, err
	}
	put(dns, "ipv6", false)
	if mode := field(dns, "fake-ip-filter-mode"); mode != nil && mode.Value != "blacklist" {
		return nil, summary, errors.New("此版本仅支持 blacklist 模式的 fake-ip-filter，请先核对源配置")
	}
	if companyDNS.IsValid() {
		put(policy, "+.lan", []string{options.CompanyDNS + "#DIRECT"})
		for _, domain := range directDomainSuffixes {
			put(policy, "+."+domain, []string{options.CompanyDNS + "#DIRECT"})
		}
	}
	for domain, dns := range domainPolicies {
		put(policy, "+."+domain, []string{dns + "#DIRECT"})
	}
	filter := []string{}
	if node := field(dns, "fake-ip-filter"); node != nil {
		if err = node.Decode(&filter); err != nil {
			return nil, summary, errors.New("fake-ip-filter 格式错误")
		}
	}
	existingFilter := make(map[string]bool, len(filter))
	for _, value := range filter {
		existingFilter[value] = true
	}
	for _, domain := range directDomainSuffixes {
		value := "+." + domain
		if !existingFilter[value] {
			filter = append(filter, value)
			existingFilter[value] = true
		}
	}
	put(dns, "fake-ip-filter", filter)
	put(root, "allow-lan", false)
	put(root, "bind-address", "127.0.0.1")
	groups := field(root, "proxy-groups")
	if groups != nil {
		summary.Groups = len(groups.Content)
	}
	summary.Rules = len(guards) + len(existing)
	summary.Exclusions = len(prefixes)
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err = enc.Encode(&doc); err != nil {
		return nil, summary, err
	}
	if err = enc.Close(); err != nil {
		return nil, summary, err
	}
	return out.Bytes(), summary, nil
}

func ExportProfile(source, destination string, options ProfileOptions) (ProfileSummary, error) {
	raw, err := os.ReadFile(source)
	if err != nil {
		return ProfileSummary{}, err
	}
	out, summary, err := TransformProfile(raw, options)
	if err != nil {
		return summary, err
	}
	// Export is intentionally exclusive: an active profile can never be overwritten here.
	f, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return summary, err
	}
	ok := false
	defer func() {
		f.Close()
		if !ok {
			os.Remove(destination)
		}
	}()
	if _, err = f.Write(out); err != nil {
		return summary, err
	}
	if err = f.Sync(); err != nil {
		return summary, err
	}
	if err = f.Close(); err != nil {
		return summary, err
	}
	ok = true
	return summary, nil
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func proxyGroupNameSet(root *yaml.Node) map[string]bool {
	names := make(map[string]bool)
	groups := field(root, "proxy-groups")
	if groups == nil || groups.Kind != yaml.SequenceNode {
		return names
	}
	for _, group := range groups.Content {
		if name := field(group, "name"); name != nil && strings.TrimSpace(name.Value) != "" {
			names[strings.TrimSpace(name.Value)] = true
		}
	}
	return names
}

func applyYAMLOverrides(root *yaml.Node, raw []byte) error {
	var document yaml.Node
	if err := yaml.NewDecoder(bytes.NewReader(raw)).Decode(&document); err != nil {
		return errors.New("配置覆盖 YAML 解析失败")
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return errors.New("配置覆盖根节点必须为映射结构")
	}
	var check map[string]any
	if err := document.Content[0].Decode(&check); err != nil {
		return errors.New("配置覆盖包含重复键或无效结构")
	}
	mergeYAMLNode(root, document.Content[0])
	return nil
}

func mergeYAMLNode(target, patch *yaml.Node) {
	if target == nil || patch == nil || target.Kind != yaml.MappingNode || patch.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(patch.Content); index += 2 {
		key := patch.Content[index].Value
		value := patch.Content[index+1]
		existing := -1
		for i := 0; i+1 < len(target.Content); i += 2 {
			if target.Content[i].Value == key {
				existing = i
				break
			}
		}
		if value.Tag == "!!null" {
			if existing >= 0 {
				target.Content = append(target.Content[:existing], target.Content[existing+2:]...)
			}
			continue
		}
		if existing >= 0 {
			current := target.Content[existing+1]
			if current.Kind == yaml.MappingNode && value.Kind == yaml.MappingNode {
				mergeYAMLNode(current, value)
			} else {
				target.Content[existing+1] = value
			}
			continue
		}
		target.Content = append(target.Content, patch.Content[index], value)
	}
}

func uniqueSortedDomains(values []string) []string {
	seen := make(map[string]bool, len(values))
	domains := make([]string, 0, len(values))
	for _, value := range values {
		domain := strings.ToLower(strings.TrimSpace(value))
		if domain == "" || seen[domain] {
			continue
		}
		seen[domain] = true
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	return domains
}
