package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"net-router/internal/storage"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

const routingPolicyFileName = "routing-policy.json"

type NetworkPolicy struct {
	DirectDomains   []string
	DirectProcesses []string
	Programs        []ProgramRule
	DomainRules     []DomainRule
}

type ProgramRule struct {
	ID         string
	Process    string
	Path       string
	SHA256     string
	Publisher  string
	Mode       string
	ProxyGroup string
	TargetID   string `json:",omitempty"`
	TargetName string `json:",omitempty"`
	Enabled    bool
	CreatedAt  string
	UpdatedAt  string
}

type DomainRule struct {
	ID         string
	Target     string
	Kind       string
	Mode       string
	ProxyGroup string
	Enabled    bool
	CreatedAt  string
	UpdatedAt  string
}

type routingPolicyState struct {
	Version         int
	DirectDomains   []string
	DirectProcesses []string
	Programs        []ProgramRule
	DomainRules     []DomainRule
}

type RoutingPolicyStore struct {
	Root string
}

func (s RoutingPolicyStore) Path() string {
	return filepath.Join(s.Root, routingPolicyFileName)
}

func (s RoutingPolicyStore) Load() (NetworkPolicy, error) {
	raw, err := os.ReadFile(s.Path())
	if errors.Is(err, os.ErrNotExist) {
		return NetworkPolicy{}, nil
	}
	if err != nil {
		return NetworkPolicy{}, err
	}
	var state routingPolicyState
	if err = json.Unmarshal(raw, &state); err != nil {
		return NetworkPolicy{}, errors.New("网络直连策略配置损坏")
	}
	if state.Version != 1 && state.Version != 2 && state.Version != 3 && state.Version != 4 {
		return NetworkPolicy{}, errors.New("网络直连策略配置版本不受支持")
	}
	domains, err := normalizeDirectDomains(state.DirectDomains)
	if err != nil {
		return NetworkPolicy{}, err
	}
	domainRules := state.DomainRules
	if len(domainRules) == 0 {
		for index, domain := range domains {
			domainRules = append(domainRules, DomainRule{
				ID:      fmt.Sprintf("legacy-domain-%d", index+1),
				Target:  domain,
				Kind:    "domain",
				Mode:    "direct",
				Enabled: true,
			})
		}
	}
	domainRules, err = normalizeDomainRules(domainRules)
	if err != nil {
		return NetworkPolicy{}, err
	}
	processes, err := normalizeDirectProcesses(state.DirectProcesses)
	if err != nil {
		return NetworkPolicy{}, err
	}
	programs := state.Programs
	if state.Version == 1 || len(programs) == 0 {
		for index, process := range processes {
			programs = append(programs, ProgramRule{
				ID:      fmt.Sprintf("legacy-program-%d", index+1),
				Process: process,
				Mode:    "direct",
				Enabled: true,
			})
		}
	}
	programs, err = normalizeProgramRules(programs)
	if err != nil {
		return NetworkPolicy{}, err
	}
	return NetworkPolicy{
		DirectDomains: directDomainTargets(domainRules),
		Programs:      programs,
		DomainRules:   domainRules,
	}, nil
}

func (s RoutingPolicyStore) Save(policy NetworkPolicy) error {
	domains, err := normalizeDirectDomains(policy.DirectDomains)
	if err != nil {
		return err
	}
	domainRules := policy.DomainRules
	if len(domainRules) == 0 {
		for index, domain := range domains {
			domainRules = append(domainRules, DomainRule{
				ID:      fmt.Sprintf("legacy-domain-%d", index+1),
				Target:  domain,
				Kind:    "domain",
				Mode:    "direct",
				Enabled: true,
			})
		}
	}
	domainRules, err = normalizeDomainRules(domainRules)
	if err != nil {
		return err
	}
	processes, err := normalizeDirectProcesses(policy.DirectProcesses)
	if err != nil {
		return err
	}
	programs := policy.Programs
	if len(programs) == 0 {
		for index, process := range processes {
			programs = append(programs, ProgramRule{
				ID:      fmt.Sprintf("legacy-program-%d", index+1),
				Process: process,
				Mode:    "direct",
				Enabled: true,
			})
		}
	}
	programs, err = normalizeProgramRules(programs)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(routingPolicyState{
		Version:         4,
		DirectDomains:   nil,
		DirectProcesses: nil,
		Programs:        programs,
		DomainRules:     domainRules,
	}, "", "  ")
	if err != nil {
		return err
	}
	return storage.WritePrivateFileAtomic(s.Path(), raw)
}

func normalizeDomainRules(values []DomainRule) ([]DomainRule, error) {
	now := time.Now().Format(time.RFC3339)
	seen := make(map[string]bool, len(values))
	rules := make([]DomainRule, 0, len(values))
	for _, value := range values {
		rawTarget := strings.TrimSpace(value.Target)
		if rawTarget == "" {
			continue
		}
		target, kind, err := normalizeDomainRuleTarget(rawTarget)
		if err != nil {
			return nil, fmt.Errorf("域名或 IP 目标格式无效：%s", rawTarget)
		}
		value.Target, value.Kind = target, kind
		value.Mode = strings.ToLower(strings.TrimSpace(value.Mode))
		if value.Mode == "" {
			value.Mode = "direct"
		}
		if value.Mode != "direct" && value.Mode != "proxy" {
			return nil, fmt.Errorf("域名分流线路无效：%s", value.Mode)
		}
		value.ProxyGroup = strings.TrimSpace(value.ProxyGroup)
		if value.Mode == "proxy" && value.ProxyGroup == "" {
			return nil, fmt.Errorf("目标 %s 使用代理时必须选择代理组", value.Target)
		}
		if value.Mode == "direct" {
			value.ProxyGroup = ""
		}
		key := value.Kind + ":" + strings.ToLower(value.Target)
		if seen[key] {
			return nil, fmt.Errorf("目标 %s 存在重复分流规则", value.Target)
		}
		seen[key] = true
		if value.ID == "" {
			value.ID = newRouteRuleID()
		}
		if value.CreatedAt == "" {
			value.CreatedAt = now
		}
		value.UpdatedAt = now
		rules = append(rules, value)
	}
	sort.SliceStable(rules, func(i, j int) bool {
		if rules[i].Kind != rules[j].Kind {
			return rules[i].Kind < rules[j].Kind
		}
		if rules[i].Kind == "domain" && len(rules[i].Target) != len(rules[j].Target) {
			return len(rules[i].Target) > len(rules[j].Target)
		}
		if rules[i].Kind == "ip" {
			left, leftErr := netip.ParsePrefix(rules[i].Target)
			right, rightErr := netip.ParsePrefix(rules[j].Target)
			if leftErr == nil && rightErr == nil && left.Bits() != right.Bits() {
				return left.Bits() > right.Bits()
			}
		}
		return strings.ToLower(rules[i].Target) < strings.ToLower(rules[j].Target)
	})
	return rules, nil
}

func normalizeDomainRuleTarget(value string) (string, string, error) {
	value = normalizeRouteTarget(value)
	if strings.Contains(value, "/") {
		prefix, err := parseIPv4Target(value)
		if err != nil {
			return "", "", err
		}
		return prefix, "ip", nil
	}
	if address, err := netip.ParseAddr(value); err == nil {
		if !address.Is4() || address.IsUnspecified() || address.IsMulticast() {
			return "", "", errors.New("invalid address")
		}
		return netip.PrefixFrom(address, 32).String(), "ip", nil
	}
	domain, err := normalizeDirectDomains([]string{value})
	if err != nil || len(domain) != 1 {
		return "", "", errors.New("invalid domain")
	}
	return domain[0], "domain", nil
}

func directDomainTargets(rules []DomainRule) []string {
	domains := make([]string, 0, len(rules))
	for _, rule := range rules {
		if rule.Kind == "domain" && rule.Mode == "direct" && rule.Enabled {
			domains = append(domains, rule.Target)
		}
	}
	domains, _ = normalizeDirectDomains(domains)
	return domains
}

func normalizeProgramRules(values []ProgramRule) ([]ProgramRule, error) {
	now := time.Now().Format(time.RFC3339)
	seen := make(map[string]bool, len(values))
	programs := make([]ProgramRule, 0, len(values))
	for _, value := range values {
		value.Path = strings.TrimSpace(value.Path)
		value.SHA256 = strings.ToLower(strings.TrimSpace(value.SHA256))
		value.Publisher = strings.TrimSpace(value.Publisher)
		if value.Path != "" {
			if !filepath.IsAbs(value.Path) {
				return nil, fmt.Errorf("程序路径必须是绝对路径：%s", value.Path)
			}
			value.Path = filepath.Clean(value.Path)
		}
		if value.SHA256 != "" {
			if len(value.SHA256) != 64 || !isHex(value.SHA256) {
				return nil, fmt.Errorf("程序 %s 的 SHA-256 必须是 64 位十六进制", value.Process)
			}
			if value.Path == "" {
				return nil, fmt.Errorf("程序 %s 使用 SHA-256 时必须填写完整路径", value.Process)
			}
		}
		if value.Publisher != "" && value.Path == "" {
			return nil, fmt.Errorf("程序 %s 使用发布者时必须填写完整路径", value.Process)
		}
		processName := strings.TrimSpace(value.Process)
		if processName == "" && value.Path != "" {
			processName = filepath.Base(value.Path)
		}
		processes, err := normalizeDirectProcesses([]string{processName})
		if err != nil {
			return nil, err
		}
		if len(processes) != 1 {
			continue
		}
		value.Process = processes[0]
		value.Mode = strings.ToLower(strings.TrimSpace(value.Mode))
		if value.Mode == "" {
			value.Mode = "direct"
		}
		if value.Mode != "direct" && value.Mode != "proxy" {
			return nil, fmt.Errorf("程序分流模式无效：%s", value.Mode)
		}
		value.ProxyGroup = strings.TrimSpace(value.ProxyGroup)
		value.TargetID = strings.TrimSpace(value.TargetID)
		value.TargetName = strings.TrimSpace(value.TargetName)
		if value.Mode == "proxy" && value.ProxyGroup == "" {
			return nil, fmt.Errorf("程序 %s 使用代理时必须选择代理组", value.Process)
		}
		if value.Mode == "proxy" {
			value.TargetID = ""
			value.TargetName = ""
		}
		if value.Mode == "direct" {
			value.ProxyGroup = ""
		}
		key := strings.ToLower(value.Path)
		if key == "" {
			key = strings.ToLower(value.Process)
		}
		if seen[key] {
			return nil, fmt.Errorf("程序 %s 已有分流规则", value.Process)
		}
		seen[key] = true
		if value.ID == "" {
			value.ID = newRouteRuleID()
		}
		if value.CreatedAt == "" {
			value.CreatedAt = now
		}
		value.UpdatedAt = now
		programs = append(programs, value)
	}
	sort.SliceStable(programs, func(i, j int) bool {
		return strings.ToLower(programs[i].Process) < strings.ToLower(programs[j].Process)
	})
	return programs, nil
}

func isHex(value string) bool {
	for _, char := range value {
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
			return false
		}
	}
	return true
}

func normalizeDirectDomains(values []string) ([]string, error) {
	seen := make(map[string]bool)
	domains := make([]string, 0, len(values))
	for _, value := range values {
		domain := strings.ToLower(strings.TrimSpace(value))
		domain = strings.TrimPrefix(domain, "+.")
		domain = strings.TrimPrefix(domain, "*.")
		domain = strings.TrimSuffix(domain, ".")
		if domain == "" {
			continue
		}
		if strings.ContainsAny(domain, `/\:@,`) || strings.ContainsAny(domain, " \t\r\n") {
			return nil, fmt.Errorf("域名后缀格式无效：%s", value)
		}
		for _, label := range strings.Split(domain, ".") {
			if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
				return nil, fmt.Errorf("域名后缀格式无效：%s", value)
			}
			for _, char := range label {
				if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
					return nil, fmt.Errorf("域名后缀格式无效：%s", value)
				}
			}
		}
		if seen[domain] {
			continue
		}
		seen[domain] = true
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	return domains, nil
}

func normalizeDirectProcesses(values []string) ([]string, error) {
	seen := make(map[string]bool)
	processes := make([]string, 0, len(values))
	for _, value := range values {
		name := strings.TrimSpace(value)
		if name == "" {
			continue
		}
		if strings.ContainsAny(name, `/\:`+"\r\n,") {
			return nil, fmt.Errorf("直连程序名不能包含路径或分隔符：%s", value)
		}
		if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(name), ".exe") {
			return nil, fmt.Errorf("直连程序必须是 .exe 文件名：%s", value)
		}
		key := strings.ToLower(name)
		if seen[key] {
			continue
		}
		seen[key] = true
		processes = append(processes, name)
	}
	sort.Slice(processes, func(i, j int) bool {
		return strings.ToLower(processes[i]) < strings.ToLower(processes[j])
	})
	return processes, nil
}
