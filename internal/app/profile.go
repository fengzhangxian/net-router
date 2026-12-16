package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"gopkg.in/yaml.v3"
	"net-router/internal/network"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
)

const maxProfileTransformCacheEntries = 16

type profileTransformCacheEntry struct {
	data    []byte
	summary ProfileSummary
}

var profileTransformCache struct {
	mu      sync.Mutex
	order   [][32]byte
	entries map[[32]byte]profileTransformCacheEntry
}

func profileTransformCacheKey(raw []byte, options ProfileOptions) ([32]byte, bool) {
	optsJSON, err := json.Marshal(options)
	if err != nil {
		return [32]byte{}, false
	}
	h := sha256.New()
	h.Write(raw)
	h.Write([]byte{0})
	h.Write(optsJSON)
	var sum [32]byte
	h.Sum(sum[:0])
	return sum, true
}

func lookupProfileTransformCache(key [32]byte) ([]byte, ProfileSummary, bool) {
	profileTransformCache.mu.Lock()
	defer profileTransformCache.mu.Unlock()
	if profileTransformCache.entries == nil {
		return nil, ProfileSummary{}, false
	}
	entry, ok := profileTransformCache.entries[key]
	if !ok {
		return nil, ProfileSummary{}, false
	}
	out := append([]byte(nil), entry.data...)
	sum := entry.summary
	if len(entry.summary.Warnings) > 0 {
		sum.Warnings = append([]string(nil), entry.summary.Warnings...)
	}
	return out, sum, true
}

func storeProfileTransformCache(key [32]byte, data []byte, summary ProfileSummary) {
	profileTransformCache.mu.Lock()
	defer profileTransformCache.mu.Unlock()
	if profileTransformCache.entries == nil {
		profileTransformCache.entries = make(map[[32]byte]profileTransformCacheEntry, maxProfileTransformCacheEntries)
	}
	if _, exists := profileTransformCache.entries[key]; !exists {
		if len(profileTransformCache.order) >= maxProfileTransformCacheEntries {
			evict := profileTransformCache.order[0]
			copy(profileTransformCache.order, profileTransformCache.order[1:])
			profileTransformCache.order = profileTransformCache.order[:len(profileTransformCache.order)-1]
			delete(profileTransformCache.entries, evict)
		}
		profileTransformCache.order = append(profileTransformCache.order, key)
	}
	sum := summary
	if len(summary.Warnings) > 0 {
		sum.Warnings = append([]string(nil), summary.Warnings...)
	}
	profileTransformCache.entries[key] = profileTransformCacheEntry{
		data:    append([]byte(nil), data...),
		summary: sum,
	}
}

// yamlNodeHasDuplicateKeys validates mapping key uniqueness directly on the
// parsed yaml.Node tree without allocating a full map[string]any mirror.
func yamlNodeHasDuplicateKeys(node *yaml.Node) bool {
	if node == nil {
		return false
	}
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, child := range node.Content {
			if yamlNodeHasDuplicateKeys(child) {
				return true
			}
		}
	case yaml.MappingNode:
		n := len(node.Content)
		if n > 2 {
			if n <= 16 {
				for i := 0; i < n; i += 2 {
					ki := node.Content[i]
					if ki.Kind != yaml.ScalarNode {
						continue
					}
					for j := i + 2; j < n; j += 2 {
						kj := node.Content[j]
						if kj.Kind == yaml.ScalarNode && ki.Value == kj.Value {
							return true
						}
					}
				}
			} else {
				seen := make(map[string]struct{}, n/2)
				for i := 0; i < n; i += 2 {
					ki := node.Content[i]
					if ki.Kind != yaml.ScalarNode {
						continue
					}
					if _, dup := seen[ki.Value]; dup {
						return true
					}
					seen[ki.Value] = struct{}{}
				}
			}
		}
		for i := 0; i < n; i++ {
			if yamlNodeHasDuplicateKeys(node.Content[i]) {
				return true
			}
		}
	}
	return false
}

const defaultExclusions = ""

var managedTunnelFakeIPBlock = netip.MustParsePrefix("198.18.0.0/15")

func mergeTunnelExclusions(configured string, snapshot network.Snapshot, managed ...func(network.Adapter) bool) string {
	seen := map[string]bool{}
	prefixes := []string{}
	for _, value := range strings.Fields(configured) {
		prefix, err := netip.ParsePrefix(value)
		// Configured entries may be IPv4 or IPv6; the tunnel itself stays IPv4.
		if err != nil || prefix.Bits() == 0 || prefix != prefix.Masked() || seen[prefix.String()] {
			continue
		}
		seen[prefix.String()] = true
		prefixes = append(prefixes, prefix.String())
	}
	var managedFn func(network.Adapter) bool
	if len(managed) > 0 {
		managedFn = managed[0]
	}
	// Classify tunnel adapters once before scanning routes so callers passing
	// IsManagedProxyTunnelAdapter / ResolveProxyTunnel pay O(tunnels) instead of O(routes).
	seenAdapterID := make(map[string]bool, len(snapshot.Adapters))
	nonManagedTunnelIDs := make(map[string]struct{}, len(snapshot.Adapters))
	nonManagedTunnels := make([]network.Adapter, 0, len(snapshot.Adapters))
	for _, adapter := range snapshot.Adapters {
		firstForID := !seenAdapterID[adapter.ID]
		if firstForID {
			seenAdapterID[adapter.ID] = true
		}
		if !adapter.Up || !network.IsTunnel(adapter) || isAnyNetRouterGatewayAdapter(adapter) {
			continue
		}
		if managedFn != nil && managedFn(adapter) {
			continue
		}
		if firstForID {
			nonManagedTunnelIDs[adapter.ID] = struct{}{}
		}
		nonManagedTunnels = append(nonManagedTunnels, adapter)
	}
	for _, route := range snapshot.Routes {
		if _, ok := nonManagedTunnelIDs[route.InterfaceID]; !ok {
			continue
		}
		prefix, err := netip.ParsePrefix(route.Prefix)
		if err != nil || !prefix.Addr().Is4() || prefix.Bits() == 0 || prefix != prefix.Masked() {
			continue
		}
		addr := prefix.Addr()
		if addr.IsUnspecified() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			continue
		}
		nextHop := strings.TrimSpace(route.NextHop)
		if nextHop == "" || nextHop == "0.0.0.0" {
			// On-link tunnel routes: keep subnet prefixes (<= /24), skip /32 self/broadcast.
			if prefix.Bits() > 24 {
				continue
			}
		} else {
			// Gateway-routed VPN subnets (e.g. OpenVPN/WireGuard pushed routes such as
			// 10.80.0.0/16 -> 10.8.0.1 or /32 corporate endpoints). Skip broad catch-all
			// splits (< /8) and fake-IP tunnel gateways (198.18.0.0/15).
			gw, gwErr := netip.ParseAddr(nextHop)
			if gwErr != nil || !gw.Is4() || gw.IsUnspecified() || managedTunnelFakeIPBlock.Contains(gw) {
				continue
			}
			if prefix.Bits() < 8 || prefix.Bits() > 32 || prefix.Overlaps(managedTunnelFakeIPBlock) {
				continue
			}
		}
		if !seen[prefix.String()] {
			seen[prefix.String()] = true
			prefixes = append(prefixes, prefix.String())
		}
	}
	// Also exclude IPv4 DNS servers advertised on active non-managed VPN tunnels
	// so corporate/VPN internal DNS queries never loop into the proxy TUN.
	for _, adapter := range nonManagedTunnels {
		for _, rawDNS := range adapter.DNS {
			addr, err := netip.ParseAddr(strings.TrimSpace(rawDNS))
			if err != nil || !addr.Is4() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || managedTunnelFakeIPBlock.Contains(addr) {
				continue
			}
			hostPrefix := netip.PrefixFrom(addr, 32).String()
			if !seen[hostPrefix] {
				seen[hostPrefix] = true
				prefixes = append(prefixes, hostPrefix)
			}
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
	ManagedDNS       ManagedDNSSettings
	RulePrefixes     []string
	DirectDomains    []string
	DirectProcesses  []string
	Programs         []ProgramRule
	DomainRules      []DomainRule
	ProfileOverrides string
	// HostOverrides carries the pinned addresses from the DNS page. It is
	// re-applied after the managed DNS filter so an explicit entry cannot be
	// dropped silently when it lands inside a published domain.
	HostOverrides string
	// ProviderDataDirectory locates the proxy program's own data directory so
	// relative proxy-provider paths resolve there before our own data root.
	ProviderDataDirectory string
	TunMTU                int
	TunStack              string
	// DirectOnly keeps the persisted "wired" policy when the wireless line
	// temporarily carries traffic: all ordinary traffic stays direct.
	DirectOnly bool
	// DefaultRuleDoH overrides the fallback DoH resolver used when neither the
	// rule nor CompanyDNS specifies a resolver. Empty uses defaultRuleDoH.
	DefaultRuleDoH string
	// LocalDomainSuffixes overrides the local suffixes bound to CompanyDNS.
	// Nil defaults to []string{"+.lan"}; an empty non-nil slice disables them.
	LocalDomainSuffixes []string
}

// ruleDNSHosts lists /32 (or /128) prefixes for every plain DNS server the
// rules rely on, so they can be kept outside the TUN capture.
// plainDNSHosts collects configured resolver endpoints that must stay outside
// TUN DNS hijacking. Resolve them from the emitted DNS block, including source
// profile and per-domain policy values, without assuming particular providers.
func plainDNSHosts(dns *yaml.Node) []string {
	seen := map[string]bool{}
	var hosts []string
	add := func(value string) {
		value, _, _ = strings.Cut(strings.TrimSpace(value), "#")
		if strings.Contains(value, "://") {
			endpoint, err := url.Parse(value)
			if err != nil {
				return
			}
			value = endpoint.Hostname()
		}
		if addrPort, err := netip.ParseAddrPort(value); err == nil {
			value = addrPort.Addr().String()
		}
		addr, err := netip.ParseAddr(value)
		if err != nil || !addr.Is4() || !addr.IsGlobalUnicast() {
			return
		}
		prefix := netip.PrefixFrom(addr, 32).String()
		if !seen[prefix] {
			seen[prefix] = true
			hosts = append(hosts, prefix)
		}
	}
	collect := func(node *yaml.Node) {
		if node == nil {
			return
		}
		var values []string
		if err := node.Decode(&values); err == nil {
			for _, value := range values {
				add(value)
			}
		} else if node.Kind == yaml.ScalarNode {
			add(node.Value)
		}
	}
	for _, key := range []string{"default-nameserver", "nameserver", "fallback", "direct-nameserver", "proxy-server-nameserver"} {
		collect(field(dns, key))
	}
	if policy := field(dns, "nameserver-policy"); policy != nil && policy.Kind == yaml.MappingNode {
		for i := 1; i < len(policy.Content); i += 2 {
			collect(policy.Content[i])
		}
	}
	return hosts
}

func ruleDNSHosts(rules []RouteRule, companyDNS string) []string {
	seen := map[string]bool{}
	var hosts []string
	add := func(value string) {
		addr, err := netip.ParseAddr(strings.TrimSpace(value))
		if err != nil || !addr.Is4() || addr.IsUnspecified() || addr.IsLoopback() {
			return
		}
		prefix := netip.PrefixFrom(addr, addr.BitLen()).String()
		if !seen[prefix] {
			seen[prefix] = true
			hosts = append(hosts, prefix)
		}
	}
	if companyDNS != "" {
		add(companyDNS)
	}
	for _, rule := range rules {
		if !rule.Enabled || rule.Kind != "domain" {
			continue
		}
		add(rule.DNS)
	}
	return hosts
}

// ruleDNSResolvers builds the nameserver-policy value for a rule's DNS. Plain
// UDP/TCP resolvers are captured by the TUN adapter's dns-hijack, so their
// queries loop back into the core and answer fake-IP addresses. Public
// resolvers therefore lead with their DoH endpoint and keep the plain address
// as a fallback when TLS to the resolver is blocked; the plain address is
// excluded from the tunnel, so the fallback is not hijacked either. Intranet
// resolvers stay as configured because only they know the internal zones.
const defaultRuleDoH = "https://dns.alidns.com/dns-query"

func ruleDNSResolvers(server, companyDNS string) []string {
	return ruleDNSResolversWithDefault(server, companyDNS, "")
}

func ruleDNSResolversWithDefault(server, companyDNS, defaultDoH string) []string {
	server = strings.TrimSpace(server)
	if server == "" {
		// A rule without an explicit resolver must not fall back to the source
		// profile's nameserver, which a subscription can route through its proxy
		// group and turn into fake-IP or HTTP 500. Prefer the configured company
		// resolver so private zones keep resolving; only a profile without one
		// needs the public DoH fallback.
		server = strings.TrimSpace(companyDNS)
		if server == "" {
			fallback := strings.TrimSpace(defaultDoH)
			if fallback == "" {
				fallback = defaultRuleDoH
			}
			return []string{fallback + "#DIRECT"}
		}
	}
	if strings.Contains(server, "://") {
		return []string{server + "#DIRECT"}
	}
	if doh, ok := publicDoH[server]; ok {
		return []string{doh + "#DIRECT", server + "#DIRECT"}
	}
	return []string{server + "#DIRECT"}
}

var publicDoH = map[string]string{
	"223.5.5.5":    "https://dns.alidns.com/dns-query",
	"223.6.6.6":    "https://dns.alidns.com/dns-query",
	"119.29.29.29": "https://doh.pub/dns-query",
	"1.1.1.1":      "https://cloudflare-dns.com/dns-query",
	"8.8.8.8":      "https://dns.google/dns-query",
	"9.9.9.9":      "https://dns.quad9.net/dns-query",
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

// putFold updates or inserts a YAML mapping entry matching keys
// case-insensitively so domain policies and hosts never keep duplicate
// uppercase/lowercase variants.
func putFold(n *yaml.Node, key string, value any) {
	var next yaml.Node
	_ = next.Encode(value)
	matched := false
	out := make([]*yaml.Node, 0, len(n.Content)+2)
	for i := 0; i+1 < len(n.Content); i += 2 {
		if strings.EqualFold(n.Content[i].Value, key) {
			if !matched {
				n.Content[i].Value = key
				out = append(out, n.Content[i], &next)
				matched = true
			}
			continue
		}
		out = append(out, n.Content[i], n.Content[i+1])
	}
	if !matched {
		out = append(out, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, &next)
	}
	n.Content = out
}

// orderCategoryPoliciesLast moves category entries (geosite:, rule-set:) behind
// explicit names, keeping the relative order inside each group.
func orderCategoryPoliciesLast(policy *yaml.Node) {
	if policy == nil || policy.Kind != yaml.MappingNode {
		return
	}
	explicit := make([]*yaml.Node, 0, len(policy.Content))
	category := make([]*yaml.Node, 0, len(policy.Content))
	for i := 0; i+1 < len(policy.Content); i += 2 {
		key, value := policy.Content[i], policy.Content[i+1]
		name := strings.ToLower(key.Value)
		if strings.HasPrefix(name, "geosite:") || strings.HasPrefix(name, "rule-set:") {
			category = append(category, key, value)
			continue
		}
		explicit = append(explicit, key, value)
	}
	if len(category) == 0 {
		return
	}
	policy.Content = append(explicit, category...)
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

// managedDNSPattern accepts only names whose overlap can be decided locally.
// External rule sets and arbitrary wildcards cannot safely be assumed disjoint.
func managedDNSPattern(value string) (base string, suffix, wildcard bool, err error) {
	base = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	if strings.HasPrefix(base, "+.") {
		suffix, base = true, strings.TrimPrefix(base, "+.")
	} else if strings.HasPrefix(base, "*.") {
		suffix, wildcard, base = true, true, strings.TrimPrefix(base, "*.")
	}
	if base == "" {
		return "", false, false, errors.New("empty domain")
	}
	for _, label := range strings.Split(base, ".") {
		if label == "" {
			return "", false, false, errors.New("empty domain label")
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", false, false, fmt.Errorf("unsupported domain pattern %q", value)
			}
		}
	}
	return base, suffix, wildcard, nil
}

func managedDNSWithin(name, domain string) bool {
	return name == domain || strings.HasSuffix(name, "."+domain)
}

func applyManagedDNSProfile(root, dns, policy *yaml.Node, settings ManagedDNSSettings, domains []string) error {
	address, err := netip.ParseAddrPort(strings.TrimSpace(settings.ListenAddress))
	if err != nil || !address.Addr().Is4() || !address.Addr().IsLoopback() || address.Port() == 0 {
		return errors.New("managed DNS 监听地址须为 IPv4 回环地址和非零端口")
	}
	// Reject merged mappings rather than overlook inherited hosts or DNS policy.
	for _, node := range []*yaml.Node{root, dns} {
		if field(node, "<<") != nil {
			return errors.New("managed DNS 不支持根节点或 dns 的 YAML 合并，请展开配置")
		}
	}
	for i, value := range domains {
		base, suffix, _, parseErr := managedDNSPattern(value)
		if parseErr != nil || suffix {
			return fmt.Errorf("managed DNS 受管域名无效：%s", value)
		}
		domains[i] = base
	}
	filter := func(node *yaml.Node, hosts bool) error {
		if node == nil {
			return nil
		}
		if node.Kind != yaml.MappingNode {
			return errors.New("managed DNS 要求 hosts 和 nameserver-policy 使用普通映射")
		}
		kept := make([]*yaml.Node, 0, len(node.Content))
		for i := 0; i+1 < len(node.Content); i += 2 {
			key := node.Content[i].Value
			lowerKey := strings.ToLower(key)
			if !hosts && (strings.HasPrefix(lowerKey, "geosite:") || strings.HasPrefix(lowerKey, "rule-set:")) {
				// Mihomo evaluates these matchers in YAML order. The managed
				// suffix trie is prepended below, before every source matcher.
				kept = append(kept, node.Content[i], node.Content[i+1])
				continue
			}
			base, suffix, wildcard, parseErr := managedDNSPattern(key)
			if parseErr != nil {
				return fmt.Errorf("managed DNS 无法判定配置键 %q 的覆盖范围，请展开为明确域名：%w", key, parseErr)
			}
			remove := false
			for _, domain := range domains {
				if managedDNSWithin(base, domain) {
					remove = true
				} else if suffix && managedDNSWithin(domain, base) {
					// A parent suffix policy loses to the more specific managed
					// suffix. Hosts bypass DNS entirely, and parent wildcards have
					// different matching rules: reject those broad conflicts so
					// unrelated domains retain their source behavior.
					if hosts || wildcard {
						return fmt.Errorf("managed DNS 配置键 %q 同时覆盖受管及其他域名，请拆分该条目", key)
					}
				}
			}
			if !remove {
				kept = append(kept, node.Content[i], node.Content[i+1])
			}
		}
		node.Content = kept
		return nil
	}
	if err := filter(policy, false); err != nil {
		return err
	}
	if err := filter(field(root, "hosts"), true); err != nil {
		return err
	}
	var fakeFilter []string
	if node := field(dns, "fake-ip-filter"); node != nil {
		if err := node.Decode(&fakeFilter); err != nil {
			return errors.New("fake-ip-filter 格式错误")
		}
	}
	// v1.19.33 preserves YAML policy order and builds a trie for each run of
	// explicit names, separated by geosite/rule-set matchers. Put our suffixes
	// first; appending them would let an earlier source matcher bypass the proxy.
	// Keep all remaining entries in their original order for ordinary domains.
	managedPolicy := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, domain := range domains {
		// #DIRECT pins the built-in direct outbound. Without it, a source
		// profile with dns.respect-rules=true turns this loopback resolver into
		// "RULES" and may send it through a proxy or a bound interface.
		putFold(managedPolicy, "+."+domain, []string{address.String() + "#DIRECT"})
		if !containsString(fakeFilter, "+."+domain) {
			fakeFilter = append(fakeFilter, "+."+domain)
		}
	}
	policy.Content = append(managedPolicy.Content, policy.Content...)
	put(dns, "fake-ip-filter", fakeFilter)
	put(dns, "use-system-hosts", false)
	put(dns, "fake-ip-filter-mode", "blacklist")
	return nil
}

func TransformProfile(raw []byte, options ProfileOptions) ([]byte, ProfileSummary, error) {
	// Preview, export and subscription checks call this directly, so the
	// encoding conversion has to live here as well as in the apply path. A
	// plain UTF-8 document is left untouched.
	if needsProfileNormalization(raw) {
		raw = normalizeProfileYAML(raw)
	}
	wifi, exclusions := options.Wifi, options.Exclusions
	summary := ProfileSummary{}
	mode := strings.TrimSpace(options.Mode)
	if mode == "" {
		mode = "split"
	}
	if mode != "split" && mode != "wired" && mode != "wifi" {
		return nil, summary, errors.New("不支持的代理运行模式")
	}
	if mode == "wifi" && strings.TrimSpace(wifi) == "" {
		return nil, summary, errors.New("请先选择无线网卡")
	}
	if mode == "wired" && strings.TrimSpace(options.Wired) == "" {
		return nil, summary, errors.New("请先选择主线路网卡")
	}
	if mode == "split" {
		if strings.TrimSpace(options.Wired) == "" && strings.TrimSpace(wifi) == "" {
			return nil, summary, errors.New("请先选择至少一张可用网卡")
		}
		// Single-NIC split mode: when only one adapter is configured/active,
		// both direct traffic and proxy nodes bind to that sole adapter.
		if strings.TrimSpace(options.Wired) == "" {
			options.Wired = wifi
		}
		if strings.TrimSpace(wifi) == "" {
			wifi = options.Wired
		}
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
	cacheKey, cacheable := profileTransformCacheKey(raw, options)
	if cacheable {
		if cachedData, cachedSummary, hit := lookupProfileTransformCache(cacheKey); hit {
			return cachedData, cachedSummary, nil
		}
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
	if yamlNodeHasDuplicateKeys(root) {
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
	if hasProviders {
		providerInterface := options.Wired
		if mode == "split" || mode == "wifi" {
			providerInterface = wifi
		}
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
			put(override, "interface-name", providerInterface)
		}
	}
	prefixes := []string{}
	seen := map[string]bool{}
	for _, line := range strings.Fields(exclusions) {
		p, err := netip.ParsePrefix(line)
		// Mihomo accepts IPv4 and IPv6 in tun.route-exclude-address; the tunnel
		// itself stays IPv4-only, but the caller may pass VPN-side IPv6 prefixes.
		if err != nil || p.Bits() == 0 || p != p.Masked() {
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
	// Keep the resolvers that rule domains name outside the tunnel. A captured
	// UDP/TCP query loops back into the core and comes back as a fake-IP answer,
	// which then leaks into routes and access rules; excluding the resolver
	// address keeps the lookup on the physical line for any resolver, public or
	// intranet, including ones this build has no DoH mapping for.
	for _, server := range ruleDNSHosts(options.RouteRules, options.CompanyDNS) {
		if seen[server] {
			continue
		}
		seen[server] = true
		prefixes = append(prefixes, server)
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
	addedGuards := make(map[string]bool, len(options.DirectProcesses)+len(options.Programs)+len(options.DomainRules)+len(options.RouteRules)+32)
	existingSet := make(map[string]struct{}, len(existing))
	for _, r := range existing {
		existingSet[r] = struct{}{}
	}
	hasExisting := func(g string) bool {
		_, ok := existingSet[g]
		return ok
	}
	for _, process := range options.DirectProcesses {
		guard := "PROCESS-NAME," + process + ",DIRECT"
		if !hasExisting(guard) && !addedGuards[guard] {
			guards = append(guards, guard)
			addedGuards[guard] = true
		}
	}
	// Rules may target a group, a single proxy or a provider, so every legal
	// target name has to be recognised before one is reported as missing.
	targetNames := proxyTargetNameSet(root)
	fallbackGroup := defaultRuleProxyGroup(root, targetNames)
	for _, program := range options.Programs {
		if !program.Enabled {
			continue
		}
		target := "DIRECT"
		if program.Mode == "proxy" {
			target = resolveRuleProxyGroup(program.ProxyGroup, targetNames, fallbackGroup, &summary.Warnings)
		}
		guardsFor, guardErr := programRuleGuards(program, target)
		if guardErr != nil {
			summary.Warnings = append(summary.Warnings, guardErr.Error()+"；已跳过该程序规则")
			continue
		}
		for _, guard := range guardsFor {
			if !hasExisting(guard) && !addedGuards[guard] {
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
			target = resolveRuleProxyGroup(rule.ProxyGroup, targetNames, fallbackGroup, &summary.Warnings)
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
		if !hasExisting(guard) && !addedGuards[guard] {
			guards = append(guards, guard)
			addedGuards[guard] = true
		}
	}
	verificationDomains := []string{}
	for _, rule := range options.RouteRules {
		if !rule.Enabled || rule.Kind != "domain" || strings.TrimSpace(rule.Match) == "" {
			continue
		}
		directDomainSuffixes = append(directDomainSuffixes, rule.Match)
		verificationDomains = append(verificationDomains, rule.Match)
	}
	put(root, "x-net-router-domain-rules", uniqueSortedDomains(verificationDomains))
	directDomainSuffixes = uniqueSortedDomains(directDomainSuffixes)
	for _, domain := range directDomainSuffixes {
		guard := "DOMAIN-SUFFIX," + domain + ",DIRECT"
		if !hasExisting(guard) && !addedGuards[guard] {
			guards = append(guards, guard)
			addedGuards[guard] = true
		}
	}
	for _, prefix := range strings.Fields(exclusions) {
		guard := "IP-CIDR," + prefix + ",DIRECT,no-resolve"
		if !hasExisting(guard) && !addedGuards[guard] {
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
			// Every enabled rule domain gets an explicit policy, even when the
			// rule has no DNS of its own. A subscription update can replace the
			// whole dns.nameserver-policy map; relying only on non-empty rule.DNS
			// would leave those domains on the source resolver and reintroduce
			// fake-IP or a proxy-group DoH that answers HTTP 500.
			if domain := strings.ToLower(strings.TrimSpace(rule.Match)); domain != "" {
				domainPolicies[domain] = strings.TrimSpace(rule.DNS)
			}
		}
		if !hasExisting(guard) && !addedGuards[guard] {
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
	// Mihomo persists fake-IP leases in cache.db when store-fake-ip is true, so a
	// stale lease survives reloads, cache flushes and restarts. The router always
	// regenerates the mapping and must never let an old lease outlive a reload.
	profile, err := mapping(root, "profile")
	if err != nil {
		return nil, summary, err
	}
	put(profile, "store-fake-ip", false)
	dns, err := mapping(root, "dns")
	if err != nil {
		return nil, summary, err
	}
	policy, err := mapping(dns, "nameserver-policy")
	if err != nil {
		return nil, summary, err
	}
	put(dns, "ipv6", false)
	// Default to real-IP resolution (redir-host) with TLS/HTTP/QUIC sniffing
	// unless ProfileOverrides explicitly chooses another DNS enhanced-mode or
	// sniffer configuration. Returning real IPs ensures domains resolving to
	// excluded LAN/VPN subnets (such as OpenVPN 10.x/172.16-31.x endpoints)
	// route straight through the OS routing table instead of being hijacked as
	// fake-IPs into proxy rules or bound to the physical direct interface.
	if !profileOverrideSetsKey(options.ProfileOverrides, "dns", "enhanced-mode") {
		put(dns, "enhanced-mode", "redir-host")
	}
	if !profileOverrideSetsKey(options.ProfileOverrides, "sniffer") {
		if err := ensureRedirHostSniffer(root); err != nil {
			return nil, summary, err
		}
	}
	if mode := field(dns, "fake-ip-filter-mode"); mode != nil && mode.Value != "blacklist" {
		return nil, summary, errors.New("此版本仅支持 blacklist 模式的 fake-ip-filter，请先核对源配置")
	}
	if companyDNS.IsValid() {
		localSuffixes := options.LocalDomainSuffixes
		if localSuffixes == nil {
			localSuffixes = []string{"+.lan"}
		}
		for _, suffix := range localSuffixes {
			suffix = strings.ToLower(strings.TrimSpace(suffix))
			if suffix == "" {
				continue
			}
			putFold(policy, suffix, []string{options.CompanyDNS + "#DIRECT"})
		}
		for _, domain := range directDomainSuffixes {
			putFold(policy, "+."+domain, []string{options.CompanyDNS + "#DIRECT"})
		}
	}
	policyDomains := make([]string, 0, len(domainPolicies))
	for domain := range domainPolicies {
		policyDomains = append(policyDomains, domain)
	}
	sort.Strings(policyDomains)
	for _, domain := range policyDomains {
		putFold(policy, "+."+domain, ruleDNSResolversWithDefault(domainPolicies[domain], options.CompanyDNS, options.DefaultRuleDoH))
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
	if options.ManagedDNS.Enabled && len(verificationDomains) > 0 {
		if err := applyManagedDNSProfile(root, dns, policy, options.ManagedDNS, uniqueSortedDomains(verificationDomains)); err != nil {
			return nil, summary, err
		}
	}
	if pinned, pinErr := parseHostOverrides(options.HostOverrides); pinErr != nil {
		return nil, summary, pinErr
	} else if len(pinned) > 0 {
		hostsNode, mapErr := mapping(root, "hosts")
		if mapErr != nil {
			return nil, summary, mapErr
		}
		names := make([]string, 0, len(pinned))
		for name := range pinned {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			putFold(hostsNode, name, pinned[name])
		}
		// Mihomo only consults hosts when use-hosts is on. A subscription that
		// disabled it would otherwise turn every pinned address into a silent
		// no-op while the settings page still reports success.
		put(dns, "use-hosts", true)
	}
	put(root, "allow-lan", false)
	put(root, "bind-address", "127.0.0.1")
	// Mihomo matches nameserver-policy in configuration order, so a category
	// entry (geosite:, rule-set:) placed before an explicit domain decides for
	// every domain inside that category. Explicit names carry the site's own
	// resolver and must win; categories stay the catch-all behind them. Managed
	// DNS may replace the whole policy mapping, so re-read the live node.
	orderCategoryPoliciesLast(field(dns, "nameserver-policy"))
	for _, resolver := range plainDNSHosts(dns) {
		if !seen[resolver] {
			seen[resolver] = true
			prefixes = append(prefixes, resolver)
		}
	}
	put(tun, "route-exclude-address", prefixes)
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
	outBytes := out.Bytes()
	if cacheable {
		storeProfileTransformCache(cacheKey, outBytes, summary)
	}
	return outBytes, summary, nil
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

// proxyTargetNameSet collects every name a rule target may legally use: proxy
// group names and individual proxy names. Provider keys are only referenced by
// a group's use: entry, and built-in policies are handled separately. A
// subscription may write "MATCH,US-Node-1" or point a rule at a node, and
// calling that missing would reroute traffic it deliberately sends to a proxy.
func proxyTargetNameSet(root *yaml.Node) map[string]bool {
	names := proxyGroupNameSet(root)
	if proxies := field(root, "proxies"); proxies != nil && proxies.Kind == yaml.SequenceNode {
		for _, node := range proxies.Content {
			if name := field(node, "name"); name != nil {
				if trimmed := validRuleTarget(name.Value); trimmed != "" {
					names[trimmed] = true
				}
			}
		}
	}
	return names
}

// validRuleTarget returns the trimmed name when it can appear in a rule, and ""
// when a comma or line break would truncate the rule.
func validRuleTarget(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || strings.ContainsAny(trimmed, ",\r\n") {
		return ""
	}
	return trimmed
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

// defaultRuleProxyGroup returns the target the subscription itself uses for
// unmatched traffic. Only its MATCH rule expresses that intent, and that target
// may be a built-in policy (DIRECT, REJECT) instead of a group; both are
// returned as written, because substituting an unrelated group would send
// traffic the subscription keeps off the proxy. Without a usable MATCH rule the
// first group in sorted order is used; targets also accepts single proxy names,
// which a MATCH rule may legally point at.
func defaultRuleProxyGroup(root *yaml.Node, targets map[string]bool) string {
	rules := field(root, "rules")
	if rules != nil && rules.Kind == yaml.SequenceNode {
		// mihomo applies the first MATCH rule it reaches, so scan forward.
		for _, rule := range rules.Content {
			var value string
			if rule.Decode(&value) != nil {
				continue
			}
			parts := strings.Split(value, ",")
			if len(parts) < 2 || !strings.EqualFold(strings.TrimSpace(parts[0]), "MATCH") {
				continue
			}
			target := strings.TrimSpace(parts[1])
			if targets[target] || isBuiltinRuleTarget(target) {
				return target
			}
			break
		}
	}
	// The replacement is always a group: picking a single node would bypass the
	// group's selection, health checks and failover.
	first := ""
	for candidate := range proxyGroupNameSet(root) {
		if first == "" || candidate < first {
			first = candidate
		}
	}
	return first
}

// isBuiltinRuleTarget reports whether a rule target is a built-in policy rather
// than a proxy group name.
func isBuiltinRuleTarget(value string) bool {
	switch strings.ToUpper(strings.TrimSpace(value)) {
	case "DIRECT", "REJECT", "REJECT-DROP", "PASS", "PASS-RULE", "COMPATIBLE", "GLOBAL":
		return true
	}
	return false
}

// resolveRuleProxyGroup keeps a rule usable after the subscription renames or
// removes its proxy group. Failing the whole profile would leave the previous
// runtime in place indefinitely, so fall back to the subscription's MATCH target
// and record a warning; only a subscription without any group becomes DIRECT.
// The warning names the group rather than the rule, so a subscription-wide
// rename produces one message instead of one per rule.
func resolveRuleProxyGroup(requested string, groups map[string]bool, fallback string, warnings *[]string) string {
	name := strings.TrimSpace(requested)
	if name != "" && groups[name] {
		return name
	}
	subject := fmt.Sprintf("代理组 %s 不存在", name)
	if name == "" {
		subject = "有规则未指定代理组"
	}
	message := ""
	switch {
	case fallback == "":
		fallback = "DIRECT"
		message = subject + "，已改为直连"
	case isBuiltinRuleTarget(fallback):
		message = fmt.Sprintf("%s，已按订阅 MATCH 规则改为 %s", subject, fallback)
	default:
		message = fmt.Sprintf("%s，已改用代理组 %s", subject, fallback)
	}
	if warnings != nil && !containsString(*warnings, message) {
		*warnings = append(*warnings, message)
	}
	return fallback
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

func profileOverrideSetsKey(overrides string, path ...string) bool {
	if strings.TrimSpace(overrides) == "" || len(path) == 0 {
		return false
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(overrides), &doc); err != nil || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return false
	}
	cur := doc.Content[0]
	for _, key := range path {
		if cur == nil || cur.Kind != yaml.MappingNode {
			return false
		}
		cur = field(cur, key)
	}
	return cur != nil
}

func ensureRedirHostSniffer(root *yaml.Node) error {
	sniffer, err := mapping(root, "sniffer")
	if err != nil {
		return err
	}
	put(sniffer, "enable", true)
	put(sniffer, "parse-pure-ip", true)
	put(sniffer, "override-destination", true)
	sniff, err := mapping(sniffer, "sniff")
	if err != nil {
		return err
	}
	httpNode, err := mapping(sniff, "HTTP")
	if err != nil {
		return err
	}
	if field(httpNode, "ports") == nil {
		put(httpNode, "ports", []any{80, "8080-8880"})
	}
	if field(httpNode, "override-destination") == nil {
		put(httpNode, "override-destination", true)
	}
	tlsNode, err := mapping(sniff, "TLS")
	if err != nil {
		return err
	}
	if field(tlsNode, "ports") == nil {
		put(tlsNode, "ports", []any{443, 8443})
	}
	quicNode, err := mapping(sniff, "QUIC")
	if err != nil {
		return err
	}
	if field(quicNode, "ports") == nil {
		put(quicNode, "ports", []any{443, 8443})
	}
	return nil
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
