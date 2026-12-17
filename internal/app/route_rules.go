package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net-router/internal/logging"
	"net-router/internal/network"
	"net-router/internal/storage"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// routeRulesFileVersion is the highest schema version this build reads and writes.
const routeRulesFileVersion = 1

var errRouteRulesUnsupportedVersion = errors.New("访问规则文件版本不受支持")

const routeRulesFileName = "route-rules.json"

type RouteRule struct {
	ID                string
	Match             string
	Kind              string
	TargetID          string
	TargetName        string
	DNS               string
	Enabled           bool
	BuiltIn           bool
	CreatedAt         string
	UpdatedAt         string
	LastAddress       []string
	OfflinePolicy     string
	FallbackID        string
	FallbackName      string
	DomainGeneration  *domainRouteGeneration `json:",omitempty"`
	RetainedAddresses []string               `json:",omitempty"`
}

// Prefixes contains only the latest successful generation, never its grace set.
type domainRouteGeneration struct {
	Match      string
	TargetID   string
	TargetLUID uint64
	Prefixes   []string
}

const (
	OfflineBlock   = "block"
	OfflineDefault = "default"
	OfflineBackup  = "backup"
)

type RouteRulesState struct {
	Version int
	Rules   []RouteRule
}

type RouteRuleStore struct {
	Root string
}

func (s RouteRuleStore) Path() string {
	return filepath.Join(s.Root, routeRulesFileName)
}

// errRouteRulesCorrupt marks an undecodable rules file. Load never rewrites a
// damaged file (when none exists it creates the built-in rules); only
// LoadOrRepair quarantines one.
var errRouteRulesCorrupt = errors.New("访问规则文件损坏")

// routeRulesWriteMu serializes all rule store mutations (auto-create, repair,
// save, upsert, delete, and toggle) so concurrent load-modify-save callers
// cannot overwrite each other's updates or quarantine the same file at once.
var routeRulesWriteMu sync.Mutex

func (s RouteRuleStore) readRules() ([]RouteRule, error) {
	raw, err := os.ReadFile(s.Path())
	if err != nil {
		return nil, err
	}
	var state RouteRulesState
	if err = json.Unmarshal(raw, &state); err != nil {
		return nil, errRouteRulesCorrupt
	}
	if state.Version != routeRulesFileVersion {
		return nil, errRouteRulesUnsupportedVersion
	}
	for i := range state.Rules {
		state.Rules[i], err = normalizeRouteRule(state.Rules[i])
		if err != nil {
			return nil, fmt.Errorf("访问规则 %q 无效：%w", state.Rules[i].Match, err)
		}
	}
	sort.SliceStable(state.Rules, func(i, j int) bool {
		if state.Rules[i].BuiltIn != state.Rules[j].BuiltIn {
			return state.Rules[i].BuiltIn
		}
		return state.Rules[i].CreatedAt < state.Rules[j].CreatedAt
	})
	return state.Rules, nil
}

func (s RouteRuleStore) loadUnlocked() ([]RouteRule, error) {
	rules, err := s.readRules()
	if errors.Is(err, os.ErrNotExist) {
		rules = defaultRouteRules()
		return rules, s.saveRulesUnlocked(rules)
	}
	return rules, err
}

func (s RouteRuleStore) Load() ([]RouteRule, error) {
	rules, err := s.readRules()
	if errors.Is(err, os.ErrNotExist) {
		routeRulesWriteMu.Lock()
		defer routeRulesWriteMu.Unlock()
		return s.loadUnlocked()
	}
	return rules, err
}

// LoadOrRepair is the write-capable form used by apply, the editor and the
// status paths. A damaged file must not block them forever, so it is kept as
// .corrupt-* evidence and the built-in rules are restored. Backup validation
// keeps using Load: a preview must never rewrite what it was asked to inspect.
func (s RouteRuleStore) LoadOrRepair() ([]RouteRule, error) {
	rules, _, err := s.LoadOrRepairResult()
	return rules, err
}

func (s RouteRuleStore) loadOrRepairResultUnlocked() ([]RouteRule, bool, error) {
	rules, err := s.loadUnlocked()
	if err == nil || !errors.Is(err, errRouteRulesCorrupt) {
		return rules, false, err
	}
	if _, quarantineErr := quarantineStateFile(s.Path()); quarantineErr != nil && !errors.Is(quarantineErr, os.ErrNotExist) {
		return nil, false, fmt.Errorf("访问规则文件损坏，且无法隔离：%w", quarantineErr)
	}
	logging.AppendRuntimeLog(s.Root, "访问规则文件损坏，已重建规则文件")
	rebuilt, loadErr := s.loadUnlocked()
	return rebuilt, loadErr == nil, loadErr
}

// LoadOrRepairResult also reports whether a damaged file was replaced, so the
// caller can tell the user their custom rules are gone.
func (s RouteRuleStore) LoadOrRepairResult() ([]RouteRule, bool, error) {
	rules, err := s.Load()
	if err == nil || !errors.Is(err, errRouteRulesCorrupt) {
		return rules, false, err
	}
	routeRulesWriteMu.Lock()
	defer routeRulesWriteMu.Unlock()
	// Another writer may have replaced the file between the failed read and this
	// lock. Only content that is still damaged may be quarantined, or a freshly
	// rebuilt rules file would be renamed away.
	return s.loadOrRepairResultUnlocked()
}

func (s RouteRuleStore) Save(rules []RouteRule) error {
	routeRulesWriteMu.Lock()
	defer routeRulesWriteMu.Unlock()
	return s.saveRulesUnlocked(rules)
}

func (s RouteRuleStore) saveRulesUnlocked(rules []RouteRule) error {
	normalized := make([]RouteRule, 0, len(rules))
	for _, rule := range rules {
		next, err := normalizeRouteRule(rule)
		if err != nil {
			return err
		}
		normalized = append(normalized, next)
	}
	if err := validateUniqueRouteRules(normalized); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(RouteRulesState{Version: routeRulesFileVersion, Rules: normalized}, "", "  ")
	if err != nil {
		return err
	}
	return storage.WritePrivateFileAtomic(s.Path(), raw)
}

func (s RouteRuleStore) Upsert(rule RouteRule) ([]RouteRule, error) {
	routeRulesWriteMu.Lock()
	defer routeRulesWriteMu.Unlock()
	rules, _, err := s.loadOrRepairResultUnlocked()
	if err != nil {
		return nil, err
	}
	now := time.Now().Format(time.RFC3339)
	if rule.ID == "" {
		rule.ID = newRouteRuleID()
		rule.CreatedAt = now
	}
	rule.UpdatedAt = now
	rule, err = normalizeRouteRule(rule)
	if err != nil {
		return nil, err
	}
	replaced := false
	for i := range rules {
		if rules[i].ID == rule.ID {
			rule.CreatedAt = rules[i].CreatedAt
			rule.BuiltIn = rules[i].BuiltIn
			rule.DomainGeneration, rule.RetainedAddresses = nil, nil
			if rule.Enabled && rules[i].Enabled && rule.Kind == rules[i].Kind && rule.Match == rules[i].Match && rule.TargetID == rules[i].TargetID {
				rule.DomainGeneration = rules[i].DomainGeneration
				rule.RetainedAddresses = append([]string{}, rules[i].RetainedAddresses...)
			}
			rules[i] = rule
			replaced = true
			break
		}
	}
	if !replaced {
		rules = append(rules, rule)
	}
	if err = s.saveRulesUnlocked(rules); err != nil {
		return nil, err
	}
	return s.loadUnlocked()
}

func (s RouteRuleStore) Delete(id string) ([]RouteRule, error) {
	routeRulesWriteMu.Lock()
	defer routeRulesWriteMu.Unlock()
	rules, err := s.loadUnlocked()
	if err != nil {
		return nil, err
	}
	next := make([]RouteRule, 0, len(rules))
	found := false
	for _, rule := range rules {
		if rule.ID == id {
			if rule.BuiltIn {
				return nil, errors.New("预置网段不能删除，可以停用")
			}
			found = true
			continue
		}
		next = append(next, rule)
	}
	if !found {
		return nil, errors.New("未找到所选访问规则")
	}
	if err = s.saveRulesUnlocked(next); err != nil {
		return nil, err
	}
	return next, nil
}

func (s RouteRuleStore) SetEnabled(id string, enabled bool) ([]RouteRule, error) {
	routeRulesWriteMu.Lock()
	defer routeRulesWriteMu.Unlock()
	rules, err := s.loadUnlocked()
	if err != nil {
		return nil, err
	}
	for i := range rules {
		if rules[i].ID == id {
			rules[i].Enabled = enabled
			rules[i].UpdatedAt = time.Now().Format(time.RFC3339)
			if err = s.saveRulesUnlocked(rules); err != nil {
				return nil, err
			}
			return s.loadUnlocked()
		}
	}
	return nil, errors.New("未找到所选访问规则")
}

func defaultRouteRules() []RouteRule {
	return nil
}

func normalizeRouteRule(rule RouteRule) (RouteRule, error) {
	rule.Match = normalizeRouteTarget(rule.Match)
	if rule.Match == "" {
		return RouteRule{}, errors.New("请输入域名或 IPv4")
	}
	if prefix, err := parseIPv4Target(rule.Match); err == nil {
		rule.Match, rule.Kind = prefix, "ip"
	} else {
		domain, domainErr := normalizeDomainMatch(rule.Match)
		if domainErr != nil {
			return RouteRule{}, errors.New("请输入有效域名或 IPv4 网段")
		}
		rule.Match, rule.Kind = domain, "domain"
	}
	if strings.TrimSpace(rule.TargetName) == "" {
		return RouteRule{}, errors.New("请选择目标网卡")
	}
	if rule.OfflinePolicy == "" {
		rule.OfflinePolicy = OfflineBlock
	}
	switch rule.OfflinePolicy {
	case OfflineBlock, OfflineDefault:
	case OfflineBackup:
		if rule.FallbackID == "" || rule.FallbackName == "" || rule.FallbackID == rule.TargetID {
			return RouteRule{}, errors.New("请选择与目标不同的备用网卡")
		}
	default:
		return RouteRule{}, errors.New("未知的目标断线策略")
	}
	if rule.Kind == "domain" && rule.DNS != "" {
		address, err := netip.ParseAddr(strings.TrimSpace(rule.DNS))
		if err != nil || !address.Is4() || address.IsUnspecified() {
			return RouteRule{}, errors.New("解析 DNS 必须是有效 IPv4 地址")
		}
		rule.DNS = address.String()
	}
	if rule.CreatedAt == "" {
		rule.CreatedAt = time.Now().Format(time.RFC3339)
	}
	rule.UpdatedAt = time.Now().Format(time.RFC3339)
	return rule, nil
}

func validateUniqueRouteRules(rules []RouteRule) error {
	seen := make(map[string]bool)
	for _, rule := range rules {
		key := rule.Kind + "|" + rule.Match
		if seen[key] {
			return fmt.Errorf("%s 已存在，请直接编辑原规则", rule.Match)
		}
		seen[key] = true
	}
	return nil
}

func normalizeRouteTarget(value string) string {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "://") {
		if parsed, err := url.Parse(value); err == nil {
			return parsed.Hostname()
		}
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	return strings.Trim(strings.TrimSpace(value), "[]")
}

func normalizeDomainMatch(value string) (string, error) {
	value = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	value = strings.TrimPrefix(value, "*.")
	if value == "" || strings.ContainsAny(value, " /\\@") {
		return "", errors.New("invalid domain")
	}
	for i, label := range strings.Split(value, ".") {
		if label == "" || len(label) > 63 {
			return "", errors.New("invalid domain")
		}
		if i == len(strings.Split(value, "."))-1 {
			for _, char := range label {
				if (char < 'a' || char > 'z') && (char < '0' || char > '9') {
					return "", errors.New("invalid domain")
				}
			}
			continue
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return "", errors.New("invalid domain")
			}
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", errors.New("invalid domain")
		}
	}
	return value, nil
}

func parseIPv4Target(value string) (string, error) {
	if prefix, err := netip.ParsePrefix(value); err == nil {
		if !prefix.Addr().Is4() || prefix.Bits() == 0 || prefix != prefix.Masked() {
			return "", errors.New("invalid prefix")
		}
		return prefix.String(), nil
	}
	address, err := netip.ParseAddr(value)
	if err != nil || !address.Is4() || address.IsUnspecified() || address.IsMulticast() {
		return "", errors.New("invalid address")
	}
	return netip.PrefixFrom(address, 32).String(), nil
}

func autoCompleteRuleNetwork(value, configuredExclusions string, existing []RouteRule) (string, error) {
	value = normalizeRouteTarget(value)
	if strings.Contains(value, "/") {
		return value, nil
	}
	address, err := netip.ParseAddr(value)
	if err != nil || !address.Is4() || address.IsUnspecified() || address.IsMulticast() {
		return value, nil
	}
	bestBits := -1
	bestPrefix := ""
	consider := func(raw string) {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || !prefix.Addr().Is4() || prefix.Bits() == 0 || prefix != prefix.Masked() || !prefix.Contains(address) {
			return
		}
		if prefix.Bits() > bestBits {
			bestBits = prefix.Bits()
			bestPrefix = prefix.String()
		}
	}
	for _, line := range strings.Fields(configuredExclusions) {
		consider(line)
	}
	for _, rule := range existing {
		if rule.Kind == "ip" {
			consider(rule.Match)
		}
	}
	if bestPrefix != "" {
		return bestPrefix, nil
	}
	octets := address.As4()
	switch {
	case octets[1] == 0 && octets[2] == 0 && octets[3] == 0:
		return netip.PrefixFrom(address, 8).String(), nil
	case octets[2] == 0 && octets[3] == 0:
		return netip.PrefixFrom(address, 16).String(), nil
	case octets[3] == 0:
		return netip.PrefixFrom(address, 24).String(), nil
	default:
		return netip.PrefixFrom(address, 32).String(), nil
	}
}

func newRouteRuleID() string {
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		return fmt.Sprintf("rule-%d", time.Now().UnixNano())
	}
	return "rule-" + hex.EncodeToString(random[:])
}

type ResolvedRouteRule struct {
	Rule     RouteRule
	Prefixes []string
}

type DomainLookup func(context.Context, string, string) ([]netip.Addr, error)

// RouteResolutionOptions carries deployment-specific fake-IP ranges and mode
// flags. The built-in 198.18.0.0/15 range is always applied by effectiveFakeIPRanges.
type RouteResolutionOptions struct {
	FakeIPRanges    []string
	SkipDomainRules bool
}

func ResolveRouteRules(snapshot network.Snapshot, rules []RouteRule, lookup DomainLookup) ([]ResolvedRouteRule, []string) {
	return ResolveRouteRulesWithOptions(snapshot, rules, lookup, RouteResolutionOptions{})
}

func ResolveRouteRulesWithOptions(snapshot network.Snapshot, rules []RouteRule, lookup DomainLookup, options RouteResolutionOptions) ([]ResolvedRouteRule, []string) {
	fakeRanges, fakeWarnings := effectiveFakeIPRanges(options.FakeIPRanges)
	warnings := append([]string{}, fakeWarnings...)
	// Sanitize cached fallback addresses before any DNS answer can be consumed.
	// This clears pollution that was persisted by earlier versions while keeping
	// every valid cached prefix, so an offline tunnel still resolves.
	removedCache := map[string][]string{}
	for index := range rules {
		if rules[index].Kind != "domain" {
			continue
		}
		kept, removed := sanitizeCachedPrefixes(rules[index].LastAddress, fakeRanges)
		rules[index].LastAddress = kept
		if len(removed) > 0 {
			removedCache[rules[index].ID] = removed
		}
	}
	// Bound concurrent DNS work and share answers for identical domain/server pairs.
	// Results are consumed in rule order so previews and warnings stay deterministic.
	type answer struct {
		addresses []netip.Addr
		err       error
	}
	answers := make(map[string]*answer)
	var pending sync.WaitGroup
	slots := make(chan struct{}, 8)
	for _, rule := range rules {
		if !rule.Enabled || rule.Kind == "ip" || (options.SkipDomainRules && rule.Kind == "domain") {
			continue
		}
		target, err := effectiveRuleAdapter(snapshot, rule)
		if err != nil || !target.Up {
			continue
		}
		key := rule.Match + "\x00" + rule.DNS
		if _, exists := answers[key]; exists {
			continue
		}
		result := &answer{}
		answers[key] = result
		slots <- struct{}{}
		pending.Add(1)
		go func(rule RouteRule) {
			defer pending.Done()
			defer func() { <-slots }()
			result.addresses, result.err = lookupDomain(lookup, rule.Match, rule.DNS)
		}(rule)
	}
	pending.Wait()
	resolved := make([]ResolvedRouteRule, 0, len(rules))
	for index := range rules {
		rule := rules[index]
		if removed := removedCache[rule.ID]; len(removed) > 0 {
			warnings = append(warnings, fmt.Sprintf("%s：已从缓存清除 fake-IP 地址 %s", rule.Match, strings.Join(removed, "、")))
		}
		if !rule.Enabled {
			continue
		}
		// Heal the primary identity independently of the effective (possibly
		// backup) egress, so failover never overwrites the permanent binding.
		if primary, err := adapterByIDOrName(snapshot, rule.TargetID, rule.TargetName); err == nil {
			rule.TargetID, rule.TargetName = primary.ID, primary.Name
			rules[index].TargetID, rules[index].TargetName = primary.ID, primary.Name
		}
		if options.SkipDomainRules && rule.Kind == "domain" {
			continue
		}
		target, err := effectiveRuleAdapter(snapshot, rule)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s：%v", rule.Match, err))
			continue
		}
		if !target.Up {
			warnings = append(warnings, fmt.Sprintf("%s：目标网卡 %s 未连接", rule.Match, rule.TargetName))
			continue
		}
		if target.ID != rule.TargetID && rule.OfflinePolicy == OfflineBackup {
			warnings = append(warnings, fmt.Sprintf("%s：主连接离线，正在使用备用网卡 %s", rule.Match, target.Name))
		}
		rule.TargetID, rule.TargetName = target.ID, target.Name
		prefixes := []string{}
		fakeAnswers := []string{}
		if rule.Kind == "ip" {
			prefixes = append(prefixes, rule.Match)
		} else {
			answer := answers[rule.Match+"\x00"+rule.DNS]
			addresses, err := answer.addresses, answer.err
			// An HTTP 200 with an empty Answer is a failed lookup, not proof that
			// the domain has no address. Preserve the sanitized LastAddress so the
			// rule keeps its dedicated routes and offline fallback.
			emptyAnswer := err == nil && len(addresses) == 0
			if err != nil || emptyAnswer {
				if emptyAnswer {
					warnings = append(warnings, fmt.Sprintf("%s：解析无结果，保留上次已知地址", rule.Match))
				} else {
					warnings = append(warnings, fmt.Sprintf("%s：解析失败，保留上次已知地址", rule.Match))
				}
				prefixes = append(prefixes, rule.LastAddress...)
			}
			for _, address := range addresses {
				address = address.Unmap()
				if !address.Is4() || address.IsUnspecified() || address.IsLoopback() {
					continue
				}
				if isFakeIPAddress(address, fakeRanges) {
					fakeAnswers = append(fakeAnswers, address.String())
					continue
				}
				prefixes = append(prefixes, netip.PrefixFrom(address, 32).String())
			}
			// Keep a previously known real address when this lookup produced no
			// usable answer. Writing an empty cache here would destroy the only
			// offline fallback and also hide the failure from status consumers.
			if len(prefixes) > 0 {
				rules[index].LastAddress = prefixes
			}
		}
		if len(fakeAnswers) > 0 {
			warnings = append(warnings, fmt.Sprintf("%s：DNS 返回 fake-IP 地址 %s，已忽略", rule.Match, strings.Join(uniqueStrings(fakeAnswers), "、")))
		}
		prefixes = uniqueSortedPrefixes(prefixes)
		if len(prefixes) == 0 {
			message := fmt.Sprintf("%s：没有可用的 IPv4 地址", rule.Match)
			if len(fakeAnswers) > 0 || len(removedCache[rule.ID]) > 0 {
				message += "（已排除 fake-IP）"
			}
			warnings = append(warnings, message)
			continue
		}
		rules[index].LastAddress = prefixes
		if rule.Kind == "domain" && domainGenerationMatches(snapshot, rules[index]) {
			retained, _ := sanitizeCachedPrefixes(rule.RetainedAddresses, fakeRanges)
			prefixes = uniqueSortedPrefixes(append(append([]string{}, prefixes...), retained...))
		}
		resolved = append(resolved, ResolvedRouteRule{Rule: rule, Prefixes: prefixes})
	}
	return resolved, uniqueStrings(warnings)
}

func lookupDomain(lookup DomainLookup, domain, dns string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if lookup != nil {
		return lookup(ctx, domain, dns)
	}
	resolver := net.DefaultResolver
	if address, err := netip.ParseAddr(dns); err == nil && address.Is4() {
		resolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				dialer := net.Dialer{Timeout: 2 * time.Second}
				return dialer.DialContext(ctx, network, net.JoinHostPort(address.String(), "53"))
			},
		}
	}
	return resolver.LookupNetIP(ctx, "ip4", domain)
}

func effectiveOfflinePolicy(rule RouteRule) string {
	if rule.OfflinePolicy == "" {
		return OfflineBlock
	}
	return rule.OfflinePolicy
}

func effectiveRuleAdapter(snapshot network.Snapshot, rule RouteRule) (network.Adapter, error) {
	adapter, err := adapterByIDOrName(snapshot, rule.TargetID, rule.TargetName)
	if err == nil && adapter.Up {
		return adapter, nil
	}
	if rule.OfflinePolicy == OfflineBackup {
		return adapterByIDOrName(snapshot, rule.FallbackID, rule.FallbackName)
	}
	return adapter, err
}

// routeRuleAdapter never transfers an explicit binding to a reused display name.
func routeRuleAdapter(snapshot network.Snapshot, id, name string) (network.Adapter, error) {
	return adapterByIDOrName(snapshot, id, name)
}

// adapterByIDOrName prefers an exact saved ID match. When a saved GUID is
// absent (for example after reinstalling an OpenVPN/NIC driver or migrating a
// config across PCs), it automatically heals the binding if and only if the
// saved adapter display name uniquely matches one adapter in the live snapshot.
func adapterByIDOrName(snapshot network.Snapshot, id, name string) (network.Adapter, error) {
	if id != "" {
		for _, adapter := range snapshot.Adapters {
			if adapter.ID == id {
				return adapter, nil
			}
		}
		matches := adaptersByName(snapshot, name)
		if len(matches) == 1 {
			return matches[0], nil
		}
		if len(matches) > 1 {
			return network.Adapter{}, errors.New("目标网卡名称不唯一，请重新关联目标连接")
		}
		return network.Adapter{}, errors.New("目标网卡身份已变化，请重新关联目标连接")
	}
	matches := adaptersByName(snapshot, name)
	if len(matches) > 1 {
		return network.Adapter{}, errors.New("目标网卡名称不唯一，请重新关联目标连接")
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	return network.Adapter{}, errors.New("target adapter not found")
}

func adaptersByName(snapshot network.Snapshot, name string) []network.Adapter {
	if name == "" {
		return nil
	}
	matches := make([]network.Adapter, 0, 1)
	for _, adapter := range snapshot.Adapters {
		// Windows connection names are case-insensitive; a rule saved with a
		// different casing must still bind to the same adapter.
		if strings.EqualFold(adapter.Name, name) {
			matches = append(matches, adapter)
		}
	}
	return matches
}

func uniqueSortedPrefixes(values []string) []string {
	seen := make(map[string]bool)
	out := make([]string, 0, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || !prefix.Addr().Is4() {
			continue
		}
		key := prefix.Masked().String()
		if !seen[key] {
			seen[key] = true
			out = append(out, key)
		}
	}
	sort.Strings(out)
	return out
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]bool)
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value != "" && !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}
