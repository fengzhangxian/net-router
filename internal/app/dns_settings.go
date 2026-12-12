package app

import (
	"fmt"
	"net/netip"
	"net/url"
	"reflect"
	"runtime"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
	"net-router/internal/network"
)

const (
	dnsSchemeHTTPS = "https"
	dnsSchemeTLS   = "tls"
	dnsSchemeTCP   = "tcp"
)

type DNSSettings struct {
	Enabled        bool
	DirectAuto     bool
	NodeAuto       bool
	DirectViaWifi  bool
	NodeViaWired   bool
	DirectServers  string
	NodeServers    string
	DomesticDirect bool
	FollowPolicy   bool
	// HostOverrides pins chosen names to fixed addresses. It exists because a
	// resolver can return an address that is unreachable on this line, and
	// rewriting the answer is the only option left on the client side.
	HostOverrides string
}

func defaultDNSSettings() DNSSettings {
	return DNSSettings{DirectAuto: true, NodeAuto: true, DomesticDirect: true}
}

// parseDNSServers parses the compact server list shown in the DNS form. Plain
// IPv4 literals remain the default form; https:// selects DoH, tls:// selects
// DoT and tcp:// selects plain DNS over TCP.
func parseDNSServers(value string) ([]string, error) {
	var servers []string
	seen := map[string]bool{}
	for _, field := range splitDNSServerFields(value) {
		server, err := parseDNSServer(field)
		if err != nil {
			return nil, err
		}
		if !seen[server] {
			servers = append(servers, server)
			seen[server] = true
		}
	}
	return servers, nil
}

// splitDNSServerFields keeps a scheme-prefixed endpoint in one piece because a
// DoH URL query can contain the characters that separate plain addresses. Such
// an endpoint runs to the next whitespace, while plain addresses still accept
// commas, semicolons and whitespace as separators.
func splitDNSServerFields(value string) []string {
	var fields []string
	for i := 0; i < len(value); {
		for i < len(value) && dnsListSeparator(value[i]) {
			i++
		}
		if i >= len(value) {
			break
		}
		start := i
		if _, ok := dnsServerScheme(value[i:]); ok {
			for i < len(value) && !dnsSpace(value[i]) {
				i++
			}
		} else {
			for i < len(value) && !dnsListSeparator(value[i]) {
				i++
			}
		}
		fields = append(fields, value[start:i])
	}
	return fields
}

func dnsListSeparator(b byte) bool {
	return b == ',' || b == ';' || dnsSpace(b)
}

func dnsSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

func dnsServerScheme(value string) (string, bool) {
	lower := strings.ToLower(value)
	for _, scheme := range []string{dnsSchemeHTTPS, dnsSchemeTLS, dnsSchemeTCP} {
		if strings.HasPrefix(lower, scheme+"://") {
			return scheme, true
		}
	}
	return "", false
}

func parseDNSServer(value string) (string, error) {
	if scheme, ok := dnsServerScheme(value); ok {
		return normalizeDNSEndpoint(value, scheme)
	}
	if strings.Contains(value, "://") {
		return "", fmt.Errorf("不支持的 DNS 协议：%s（支持 IPv4、https://、tls:// 或 tcp://）", value)
	}
	ip, err := netip.ParseAddr(value)
	if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() {
		return "", fmt.Errorf("请输入有效的 DNS IPv4 地址：%s", value)
	}
	return ip.String(), nil
}

// normalizeDNSEndpoint validates a DoH/DoT/TCP endpoint. The generated profile
// binds a server to a line with a '#' suffix, so fragments and user info would
// collide with that syntax and are rejected. DoT and TCP carry no path or
// query; only DoH keeps them.
func normalizeDNSEndpoint(value, scheme string) (string, error) {
	formatError := fmt.Errorf("请输入有效的 DNS 服务器（IPv4、https:// DoH、tls:// DoT 或 tcp:// DNS）：%s", value)
	if strings.Contains(value, "#") {
		return "", fmt.Errorf("DNS 服务器地址不能包含 # 片段，线路由程序自动追加：%s", value)
	}
	endpoint, err := url.Parse(value)
	if err != nil || !strings.EqualFold(endpoint.Scheme, scheme) || endpoint.Opaque != "" {
		return "", formatError
	}
	if endpoint.User != nil {
		return "", fmt.Errorf("DNS 服务器地址不能包含用户名或密码：%s", value)
	}
	host := endpoint.Hostname()
	if host == "" {
		return "", fmt.Errorf("DNS 服务器地址缺少主机名：%s", value)
	}
	address, addressErr := netip.ParseAddr(host)
	if strings.HasPrefix(endpoint.Host, "[") {
		if addressErr != nil || !address.Is6() {
			return "", formatError
		}
	} else if strings.Contains(host, ":") || !validDNSEndpointHostname(host) {
		return "", formatError
	}
	if addressErr == nil {
		address = address.Unmap()
		if address.IsUnspecified() || address.IsMulticast() || address.IsLoopback() {
			return "", fmt.Errorf("DNS 服务器不能使用回环、未指定或组播地址：%s", value)
		}
	}
	if strings.HasSuffix(endpoint.Host, ":") {
		return "", fmt.Errorf("DNS 服务器端口无效：%s", value)
	}
	if port := endpoint.Port(); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number == 0 {
			return "", fmt.Errorf("DNS 服务器端口无效：%s", value)
		}
	}
	if scheme != dnsSchemeHTTPS && (endpoint.Path != "" || endpoint.RawQuery != "" || endpoint.ForceQuery) {
		return "", fmt.Errorf("tls:// 和 tcp:// 地址不支持路径或查询参数：%s", value)
	}
	normalized := scheme + "://" + strings.ToLower(endpoint.Host)
	if scheme == dnsSchemeHTTPS {
		normalized += endpoint.EscapedPath()
		if endpoint.ForceQuery || endpoint.RawQuery != "" {
			normalized += "?" + endpoint.RawQuery
		}
	}
	return normalized, nil
}

// validDNSEndpointHostname accepts single-label and underscore-containing local
// names as well as fully qualified DNS names, without resolving them here.
func validDNSEndpointHostname(host string) bool {
	host = strings.TrimSuffix(host, ".")
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// parseHostOverrides reads "name address" lines. Spaces, tabs, '=' and ',' all
// separate the two columns, blank lines and '#' comments are ignored, and a
// leading "*." keeps a wildcard name. Later lines win when a name repeats.
func parseHostOverrides(value string) (map[string]string, error) {
	hosts := map[string]string{}
	for _, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.FieldsFunc(line, func(r rune) bool {
			return r == ' ' || r == '\t' || r == '=' || r == ','
		})
		if len(fields) != 2 {
			return nil, fmt.Errorf("域名地址每行填写“域名 地址”：%s", line)
		}
		name := strings.ToLower(strings.TrimSuffix(fields[0], "."))
		if trimmed := strings.TrimPrefix(name, "*."); trimmed != name {
			name = "*." + trimmed
		}
		if !validDNSEndpointHostname(strings.TrimPrefix(name, "*.")) {
			return nil, fmt.Errorf("域名地址中的域名无效：%s", fields[0])
		}
		address, err := netip.ParseAddr(fields[1])
		if err != nil || address.IsUnspecified() || address.IsMulticast() || address.IsLoopback() {
			return nil, fmt.Errorf("域名地址中的地址无效：%s", fields[1])
		}
		hosts[name] = address.String()
	}
	return hosts, nil
}

func applyHostOverrides(root map[string]any, hosts map[string]string) map[string]any {
	if len(hosts) == 0 {
		return root
	}
	existing := map[string]any{}
	if current, ok := root["hosts"].(map[string]any); ok {
		existing = current
	}
	for name, address := range hosts {
		existing[name] = address
	}
	root["hosts"] = existing
	return root
}

// Recognize only the simple legacy DNS block generated by the prior repair.
// Other advanced overrides are preserved verbatim.
func migrateDNSSettings(s *AppSettings) error {
	if s.DNS != nil {
		return validateDNSSettings(*s.DNS)
	}
	if strings.TrimSpace(s.ProfileOverrides) == "" {
		return nil
	}
	var root map[string]any
	if err := yaml.Unmarshal([]byte(s.ProfileOverrides), &root); err != nil {
		return err
	}
	dns, ok := root["dns"].(map[string]any)
	if !ok {
		return nil
	}
	read := func(key string) (string, bool, bool) {
		list, ok := dns[key].([]any)
		if !ok || len(list) == 0 {
			return "", false, false
		}
		var servers []string
		wifi := false
		for _, v := range list {
			raw, ok := v.(string)
			if !ok {
				return "", false, false
			}
			ip, line, found := strings.Cut(raw, "#")
			if !found {
				return "", false, false
			}
			// Only the plain IPv4 block written by the prior repair is migrated.
			// DoH/DoT/TCP endpoints are user overrides and stay verbatim.
			if !validIPv4Literal(ip) {
				return "", false, false
			}
			wifi = line != "DIRECT"
			servers = append(servers, strings.TrimSpace(ip))
		}
		return strings.Join(servers, "\n"), wifi, true
	}
	direct, directWifi, ok := read("direct-nameserver")
	if !ok {
		return nil
	}
	node, nodeWifi, ok := read("proxy-server-nameserver")
	if !ok {
		return nil
	}
	cfg := defaultDNSSettings()
	cfg.Enabled = true
	cfg.DirectAuto = false
	cfg.NodeAuto = false
	cfg.DirectServers = direct
	cfg.NodeServers = node
	cfg.DirectViaWifi = directWifi
	cfg.NodeViaWired = !nodeWifi
	if follow, ok := dns["direct-nameserver-follow-policy"].(bool); ok {
		cfg.FollowPolicy = follow
	}
	cfg.DomesticDirect = false
	if policy, ok := dns["nameserver-policy"].(map[string]any); ok {
		if list, ok := policy["geosite:cn"].([]any); ok && len(list) > 0 {
			same := reflect.DeepEqual(list, dns["direct-nameserver"])
			if same {
				cfg.DomesticDirect = true
				delete(policy, "geosite:cn")
				if len(policy) == 0 {
					delete(dns, "nameserver-policy")
				}
			}
		}
	}
	delete(dns, "direct-nameserver")
	delete(dns, "proxy-server-nameserver")
	delete(dns, "direct-nameserver-follow-policy")
	if len(dns) == 0 {
		delete(root, "dns")
	}
	s.ProfileOverrides = ""
	if len(root) > 0 {
		raw, err := yaml.Marshal(root)
		if err != nil {
			return err
		}
		s.ProfileOverrides = string(raw)
	}
	s.DNS = &cfg
	return nil
}

func validateDNSSettings(d DNSSettings) error {
	// Host overrides are written only while Net Router manages DNS, but an
	// invalid line is still reported when the form is saved.
	if _, err := parseHostOverrides(d.HostOverrides); err != nil {
		return err
	}
	if !d.Enabled {
		return nil
	}
	for _, item := range []struct {
		auto bool
		text string
	}{{d.DirectAuto, d.DirectServers}, {d.NodeAuto, d.NodeServers}} {
		if item.auto {
			continue
		}
		servers, err := parseDNSServers(item.text)
		if err != nil {
			return err
		}
		if len(servers) == 0 {
			return fmt.Errorf("手动 DNS 至少填写一个服务器地址")
		}
	}
	return nil
}

// pinnedHostOverrides returns the fixed addresses from the DNS page. They are
// applied after the managed DNS filter so an explicit entry is never dropped
// silently, and they follow the DNS feature switch.
func pinnedHostOverrides(s AppSettings) string {
	if s.DNS == nil || !s.DNS.Enabled {
		return ""
	}
	return s.DNS.HostOverrides
}

func settingsProfileOverrides(s AppSettings, scheme DesktopScheme, snapshot network.Snapshot) (string, error) {
	if s.DNS == nil || !s.DNS.Enabled {
		return s.ProfileOverrides, nil
	}
	if err := validateDNSSettings(*s.DNS); err != nil {
		return "", err
	}
	scheme = resolveSchemeAdapters(scheme, snapshot)
	wiredUsable := adapterCarriesTraffic(snapshot, scheme.WiredID)
	wifiUsable := scheme.WifiID != "" && scheme.WifiID != scheme.WiredID && adapterCarriesTraffic(snapshot, scheme.WifiID)
	singleNIC := scheme.WifiID == "" || scheme.WifiID == scheme.WiredID || !hasPhysicalWifiAdapter(snapshot, scheme)
	resolve := func(auto bool, manual string, wantWifi bool) ([]string, error) {
		origWantWifi := wantWifi
		useWifi := wantWifi && scheme.Mode != "wired"
		if scheme.Mode == "wifi" {
			useWifi = true
		}
		// Single-NIC adaptation: when only one physical line is active, route
		// both direct and node DNS over that sole active line cleanly. Only
		// switch to DHCP auto-DNS when a dual-NIC machine falls back from a
		// missing secondary line; on a single-NIC machine preserve explicit
		// manual DNS servers configured by the user.
		if useWifi && !wifiUsable && wiredUsable {
			useWifi = false
			if !singleNIC {
				auto = true
			}
		} else if !useWifi && !wiredUsable && wifiUsable {
			useWifi = true
			if !singleNIC {
				auto = true
			}
		}
		if origWantWifi && scheme.Mode == "wired" {
			auto = true
		}
		if !origWantWifi && scheme.Mode == "wifi" && !singleNIC {
			auto = true
		}
		id, name := scheme.WiredID, scheme.WiredName
		if useWifi {
			id, name = scheme.WifiID, scheme.WifiName
		}
		adapter, err := adapterByIDOrName(snapshot, id, name)
		if err != nil {
			return nil, err
		}
		if !adapter.Up {
			return nil, fmt.Errorf("DNS 线路 %s 未连接", name)
		}
		var servers []string
		if auto {
			servers = usableIPv4DNS(adapter.DNS)
		} else {
			servers, err = parseDNSServers(manual)
			if err != nil {
				return nil, err
			}
		}
		if len(servers) == 0 {
			return nil, fmt.Errorf("线路 %s 没有可用 DNS，请填写服务器地址", name)
		}
		suffix := "#DIRECT"
		if useWifi {
			if bind := proxyBindInterfaceName(adapter.ID, adapter.Name); bind != "" {
				suffix = "#" + bind
			}
		}
		for i := range servers {
			servers[i] += suffix
		}
		return servers, nil
	}
	d := s.DNS
	direct, err := resolve(d.DirectAuto, d.DirectServers, d.DirectViaWifi)
	if err != nil {
		return "", err
	}
	node, err := resolve(d.NodeAuto, d.NodeServers, !d.NodeViaWired)
	if err != nil {
		return "", err
	}
	root := map[string]any{}
	if strings.TrimSpace(s.ProfileOverrides) != "" {
		if err = yaml.Unmarshal([]byte(s.ProfileOverrides), &root); err != nil {
			return "", err
		}
	}
	if root == nil {
		root = map[string]any{}
	}
	dns, ok := root["dns"].(map[string]any)
	if !ok {
		dns = map[string]any{}
		root["dns"] = dns
	}
	dns["direct-nameserver"] = direct
	dns["direct-nameserver-follow-policy"] = d.FollowPolicy
	dns["proxy-server-nameserver"] = node
	if d.DomesticDirect {
		policy, ok := dns["nameserver-policy"].(map[string]any)
		if !ok {
			policy = map[string]any{}
			dns["nameserver-policy"] = policy
		}
		policy["geosite:cn"] = direct
	}
	hosts, err := parseHostOverrides(d.HostOverrides)
	if err != nil {
		return "", err
	}
	root = applyHostOverrides(root, hosts)
	raw, err := yaml.Marshal(root)
	return string(raw), err
}

// proxyBindInterfaceName returns the interface identifier expected by
// Mihomo/Clash `interface-name`: BSD device name (`en0`, `en5`) on macOS,
// and Windows friendly adapter name (`以太网`, `WLAN`) on Windows.
func proxyBindInterfaceName(id, name string) string {
	return proxyBindInterfaceNameForOS(runtime.GOOS, id, name)
}

func proxyBindInterfaceNameForOS(goos, id, name string) string {
	if goos == "darwin" {
		if v := strings.TrimSpace(id); v != "" {
			return v
		}
	}
	return strings.TrimSpace(name)
}

func profileOptionsForMode(settings AppSettings, scheme DesktopScheme, snapshot network.Snapshot, base ProfileOptions, mode string) (ProfileOptions, error) {
	scheme = resolveSchemeAdapters(scheme, snapshot)
	scheme.Mode = mode
	base.Mode = mode
	if mode == "split" {
		proxyID, proxyName, _ := splitProxyAdapter(scheme, snapshot)
		proxyBind := proxyBindInterfaceName(proxyID, proxyName)
		if wiredBind := proxyBindInterfaceName(scheme.WiredID, scheme.WiredName); wiredBind != "" {
			base.Wired = wiredBind
		} else {
			base.Wired = proxyBind
		}
		// On single-NIC machines proxyBind equals base.Wired, binding both
		// direct and proxy egress to the sole active adapter.
		base.Wifi = proxyBind
	} else if mode == "wired" {
		if wiredBind := proxyBindInterfaceName(scheme.WiredID, scheme.WiredName); wiredBind != "" {
			base.Wired = wiredBind
		}
	} else if mode == "wifi" {
		if wifiBind := proxyBindInterfaceName(scheme.WifiID, scheme.WifiName); wifiBind != "" {
			base.Wifi = wifiBind
		}
	}
	if mode == "wifi" {
		// 外出或有线异常时办公室有线 DNS 不可达，nameserver-policy 的回退 DNS 必须来自 Wi-Fi。
		// 直连策略不使用 FlClash DNS，缺少 Wi-Fi DNS 时沿用已保存的回退地址。
		dns, err := wifiAdapterDNS(scheme, snapshot)
		if err != nil {
			if !base.DirectOnly {
				return ProfileOptions{}, err
			}
		} else {
			base.CompanyDNS = dns
		}
		// 仅无线模式下有线不可用：剥离绑定在有线网卡上的公网访问规则与对应排除网段，
		// 避免直连流量绕过 TUN 误入失效有线；内网/VPN 私网网段与非有线规则保持原样。
		base = stripWiredPublicExclusionsForWifi(base, scheme, snapshot)
	}
	if probeExclusions := lineProbeExclusionPrefixes(settings); len(probeExclusions) > 0 {
		base.Exclusions = mergeExclusionLines(base.Exclusions, strings.Join(probeExclusions, "\n"))
	}
	effective := settings
	if base.DirectOnly && mode == "wifi" {
		// 直连策略不经过 FlClash 解析，跳过依赖线路的 DNS 覆盖。
		effective.DNS = nil
	}
	overrides, err := settingsProfileOverrides(effective, scheme, snapshot)
	if err != nil {
		return ProfileOptions{}, err
	}
	base.ProfileOverrides = overrides
	base.HostOverrides = pinnedHostOverrides(effective)
	return base, nil
}

func isWiredTargetRouteRule(rule RouteRule, scheme DesktopScheme, snapshot network.Snapshot) bool {
	if scheme.WiredID != "" && rule.TargetID != "" && strings.EqualFold(strings.TrimSpace(rule.TargetID), strings.TrimSpace(scheme.WiredID)) {
		return true
	}
	if rule.TargetID == "" && scheme.WiredName != "" && strings.EqualFold(strings.TrimSpace(rule.TargetName), strings.TrimSpace(scheme.WiredName)) {
		return true
	}
	if rule.TargetID == "" && rule.TargetName != "" && scheme.WiredID != "" {
		if adapter, err := adapterByIDOrName(snapshot, "", rule.TargetName); err == nil && adapter.ID == scheme.WiredID {
			return true
		}
	}
	return false
}

func isPublicIPv4Prefix(raw string) (string, bool) {
	p, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		if addr, addrErr := netip.ParseAddr(strings.TrimSpace(raw)); addrErr == nil && addr.Is4() {
			p = netip.PrefixFrom(addr, 32)
		} else {
			return "", false
		}
	}
	if !p.Addr().Is4() || p.Bits() == 0 {
		return "", false
	}
	p = p.Masked()
	addr := p.Addr()
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return "", false
	}
	// Preserve RFC 6598 CGNAT / overlay ranges (100.64.0.0/10) often used by VPNs.
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	if cgnat.Contains(addr) {
		return "", false
	}
	return p.String(), true
}

func stripWiredPublicExclusionsForWifi(options ProfileOptions, scheme DesktopScheme, snapshot network.Snapshot) ProfileOptions {
	if len(options.RouteRules) == 0 {
		return options
	}
	dropPrefixes := make(map[string]bool)
	keptRules := make([]RouteRule, 0, len(options.RouteRules))
	for _, rule := range options.RouteRules {
		if !isWiredTargetRouteRule(rule, scheme, snapshot) {
			keptRules = append(keptRules, rule)
			continue
		}
		if rule.Kind == "ip" {
			if canonical, ok := isPublicIPv4Prefix(rule.Match); ok {
				dropPrefixes[canonical] = true
			}
		}
		for _, last := range rule.LastAddress {
			if canonical, ok := isPublicIPv4Prefix(last); ok {
				dropPrefixes[canonical] = true
			}
		}
	}
	options.RouteRules = keptRules
	if len(dropPrefixes) == 0 {
		return options
	}
	if len(options.RulePrefixes) > 0 {
		kept := make([]string, 0, len(options.RulePrefixes))
		for _, prefix := range options.RulePrefixes {
			if canonical, ok := isPublicIPv4Prefix(prefix); ok && dropPrefixes[canonical] {
				continue
			}
			kept = append(kept, prefix)
		}
		options.RulePrefixes = kept
	}
	if strings.TrimSpace(options.Exclusions) != "" {
		fields := strings.Fields(options.Exclusions)
		kept := make([]string, 0, len(fields))
		for _, field := range fields {
			if canonical, ok := isPublicIPv4Prefix(field); ok && dropPrefixes[canonical] {
				continue
			}
			kept = append(kept, field)
		}
		options.Exclusions = strings.Join(kept, "\n")
	}
	return options
}

func wifiAdapterDNS(scheme DesktopScheme, snapshot network.Snapshot) (string, error) {
	adapter, err := adapterByIDOrName(snapshot, scheme.WifiID, scheme.WifiName)
	if err != nil {
		return "", fmt.Errorf("Wi-Fi 模式找不到无线网卡 %s", scheme.WifiName)
	}
	if !adapter.Up {
		return "", fmt.Errorf("Wi-Fi 模式的无线网卡 %s 未连接", adapter.Name)
	}
	if dns := firstUsableIPv4DNS(adapter.DNS); dns != "" {
		return dns, nil
	}
	return "", fmt.Errorf("Wi-Fi 模式的无线网卡 %s 没有可用的 IPv4 DNS", adapter.Name)
}

// detectLineDNS returns the DNS of the line that carries traffic: the wired
// line in split and wired modes, the wireless line in the temporary wifi
// mode. It falls back to the other line when the preferred one has no DNS.
func detectLineDNS(scheme DesktopScheme, snapshot network.Snapshot, mode string) string {
	ids := [][2]string{{scheme.WiredID, scheme.WiredName}, {scheme.WifiID, scheme.WifiName}}
	if mode == "wifi" {
		ids[0], ids[1] = ids[1], ids[0]
	}
	for _, pair := range ids {
		adapter, err := adapterByIDOrName(snapshot, pair[0], pair[1])
		if err != nil || !adapter.Up {
			continue
		}
		if dns := firstUsableIPv4DNS(adapter.DNS); dns != "" {
			return dns
		}
	}
	return ""
}

// effectiveCompanyDNS resolves the fallback DNS used for .lan and direct
// domains. A manual value wins; otherwise it follows the current line, which
// keeps the configuration usable after switching networks.
func effectiveCompanyDNS(scheme DesktopScheme, snapshot network.Snapshot, mode string) string {
	stored := strings.TrimSpace(scheme.CompanyDNS)
	if scheme.CompanyDNSManual && validIPv4Literal(stored) {
		return stored
	}
	if dns := detectLineDNS(scheme, snapshot, mode); dns != "" {
		return dns
	}
	return stored
}

func validIPv4Literal(value string) bool {
	ip, err := netip.ParseAddr(strings.TrimSpace(value))
	return err == nil && ip.Is4() && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsMulticast()
}

// usableIPv4DNS filters an adapter's DNS list to addresses that can actually
// be used as a resolver. Every consumer uses this filter so the preview, the
// applied overrides and the fallback DNS agree on the same server.
func usableIPv4DNS(servers []string) []string {
	out := make([]string, 0, len(servers))
	for _, server := range servers {
		if !validIPv4Literal(server) {
			continue
		}
		ip, _ := netip.ParseAddr(strings.TrimSpace(server))
		out = append(out, ip.String())
	}
	return out
}

// firstUsableIPv4DNS is the single rule for picking an adapter DNS server, so
// the preview, the apply and the endpoint resolution all choose the same one.
func firstUsableIPv4DNS(servers []string) string {
	if usable := usableIPv4DNS(servers); len(usable) > 0 {
		return usable[0]
	}
	return ""
}
