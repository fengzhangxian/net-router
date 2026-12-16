package app

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"net-router/internal/gateway"
	"net-router/internal/logging"
	"net-router/internal/network"
)

var gatewayRuntimes = struct {
	sync.Mutex
	items        map[string]*gateway.Engine
	lastErrors   map[string]string
	shuttingDown map[string]bool
}{
	items:        make(map[string]*gateway.Engine),
	lastErrors:   make(map[string]string),
	shuttingDown: make(map[string]bool),
}

var (
	gatewayLifecycleMu     sync.Mutex
	gatewaySuppressRuntime atomic.Bool
)

var netRouterDefaultTunnelIP = func() netip.Addr {
	p, err := netip.ParsePrefix(gateway.DefaultTunnelCIDR)
	if err != nil {
		return netip.Addr{}
	}
	return p.Addr()
}()

func gatewayRuntimeKey(dataRoot string) string {
	trimmed := strings.TrimSpace(dataRoot)
	if trimmed == "" {
		return ""
	}
	return filepath.Clean(trimmed)
}

func activeGatewayEngine(dataRoot string) *gateway.Engine {
	key := gatewayRuntimeKey(dataRoot)
	gatewayRuntimes.Lock()
	defer gatewayRuntimes.Unlock()
	if eng := gatewayRuntimes.items[key]; eng != nil {
		return eng
	}
	if key == "" {
		for _, eng := range gatewayRuntimes.items {
			if eng != nil && eng.Running() {
				return eng
			}
		}
	}
	return nil
}

func activeGatewayLUID(dataRoot string) uint64 {
	eng := activeGatewayEngine(dataRoot)
	if eng == nil {
		return 0
	}
	return eng.TunnelLUID()
}

func markGatewayShuttingDown(dataRoot string, shuttingDown bool) {
	key := gatewayRuntimeKey(dataRoot)
	gatewayRuntimes.Lock()
	if shuttingDown {
		gatewayRuntimes.shuttingDown[key] = true
	} else {
		delete(gatewayRuntimes.shuttingDown, key)
	}
	gatewayRuntimes.Unlock()
}

func isGatewayShuttingDown(dataRoot string) bool {
	key := gatewayRuntimeKey(dataRoot)
	gatewayRuntimes.Lock()
	v := gatewayRuntimes.shuttingDown[key]
	gatewayRuntimes.Unlock()
	return v
}

var activeGatewayStatsTestHook func(dataRoot string) (gateway.Stats, bool)

func activeGatewayStats(dataRoot string) gateway.Stats {
	if activeGatewayStatsTestHook != nil {
		if st, ok := activeGatewayStatsTestHook(dataRoot); ok {
			return st
		}
	}
	key := gatewayRuntimeKey(dataRoot)
	gatewayRuntimes.Lock()
	eng := gatewayRuntimes.items[key]
	lastErr := gatewayRuntimes.lastErrors[key]
	if eng == nil && key == "" {
		for _, candidate := range gatewayRuntimes.items {
			if candidate != nil && candidate.Running() {
				eng = candidate
				break
			}
		}
	}
	gatewayRuntimes.Unlock()
	if eng == nil {
		return gateway.Stats{LastError: lastErr}
	}
	st := eng.Stats()
	if st.LastError == "" && lastErr != "" {
		st.LastError = lastErr
	}
	return st
}

// gatewayRoutesHealthy verifies that Net Router's WinTUN adapter is still up
// and retains both /1 priority routes in the live Windows routing table.
func gatewayRoutesHealthy(dataRoot string, snapshot network.Snapshot) bool {
	luid := activeGatewayLUID(dataRoot)
	var gwID string
	for _, ad := range snapshot.Adapters {
		if ad.Up && isNetRouterGatewayAdapter(ad, luid) {
			gwID = ad.ID
			break
		}
	}
	if gwID == "" {
		return false
	}
	hasLow, hasHigh := false, false
	for _, r := range snapshot.Routes {
		if r.InterfaceID != gwID {
			continue
		}
		if r.Prefix == "0.0.0.0/1" {
			hasLow = true
		} else if r.Prefix == "128.0.0.0/1" {
			hasHigh = true
		}
		if hasLow && hasHigh {
			return true
		}
	}
	return false
}

func activeGatewayState(dataRoot string) (bool, *gateway.PolicySnapshot) {
	eng := activeGatewayEngine(dataRoot)
	if eng == nil || !eng.Running() {
		return false, nil
	}
	return true, eng.Policy()
}

func restoreGatewayState(dataRoot string, wasRunning bool, prevPolicy *gateway.PolicySnapshot) error {
	if !wasRunning {
		stopGatewayRuntime(dataRoot)
		return nil
	}
	if prevPolicy == nil || gatewaySuppressRuntime.Load() || isGatewayShuttingDown(dataRoot) {
		return nil
	}
	gatewayLifecycleMu.Lock()
	defer gatewayLifecycleMu.Unlock()
	if isGatewayShuttingDown(dataRoot) {
		return nil
	}

	key := gatewayRuntimeKey(dataRoot)
	gatewayRuntimes.Lock()
	eng := gatewayRuntimes.items[key]
	gatewayRuntimes.Unlock()
	if eng != nil && eng.Running() {
		eng.UpdatePolicy(prevPolicy)
		return nil
	}
	eng = gateway.NewEngine(gateway.Config{
		DataRoot:   dataRoot,
		EnableNRPT: true,
		LogFunc: func(msg string) {
			logging.AppendRuntimeLog(dataRoot, "[透明网关] "+msg)
		},
	})
	if err := eng.Start(prevPolicy); err != nil {
		gatewayRuntimes.Lock()
		gatewayRuntimes.lastErrors[key] = err.Error()
		gatewayRuntimes.Unlock()
		return err
	}
	gatewayRuntimes.Lock()
	gatewayRuntimes.items[key] = eng
	delete(gatewayRuntimes.lastErrors, key)
	gatewayRuntimes.Unlock()
	return nil
}

// isNetRouterGatewayAdapter reports whether ad is Net Router's own transparent
// gateway WinTUN adapter, so proxy-tunnel / VPN detection and exclusion logic
// never misclassifies it as an external proxy or VPN interface.
func isNetRouterGatewayAdapter(ad network.Adapter, gatewayLUID uint64) bool {
	if gatewayLUID != 0 && ad.LUID != 0 && ad.LUID == gatewayLUID {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(ad.Name), gateway.DefaultAdapterName) {
		return true
	}
	if netRouterDefaultTunnelIP.IsValid() {
		for _, raw := range ad.Addresses {
			raw = strings.TrimSpace(raw)
			if p, err := netip.ParsePrefix(raw); err == nil {
				if p.Addr().Unmap() == netRouterDefaultTunnelIP {
					return true
				}
				continue
			}
			if ip, err := netip.ParseAddr(raw); err == nil && ip.Unmap() == netRouterDefaultTunnelIP {
				return true
			}
		}
	}
	return false
}

// isAnyNetRouterGatewayAdapter checks against every active in-process gateway
// engine LUID as well as the canonical adapter name and tunnel IP.
func isAnyNetRouterGatewayAdapter(ad network.Adapter) bool {
	if isNetRouterGatewayAdapter(ad, 0) {
		return true
	}
	if ad.LUID == 0 {
		return false
	}
	gatewayRuntimes.Lock()
	defer gatewayRuntimes.Unlock()
	for _, eng := range gatewayRuntimes.items {
		if eng != nil && eng.TunnelLUID() == ad.LUID {
			return true
		}
	}
	return false
}

// normalizeGatewayUpstreamProxy validates and normalizes a user-configured
// upstream proxy endpoint supporting SOCKS5 ("socks5://host:port"), HTTP
// CONNECT ("http://host:port"), or bare "host:port" (auto SOCKS5 / HTTP).
func normalizeGatewayUpstreamProxy(raw string) (string, uint16, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", 0, nil
	}
	scheme := ""
	hostPort := trimmed
	if strings.Contains(trimmed, "://") {
		u, err := url.Parse(trimmed)
		if err != nil || u.Host == "" {
			return "", 0, errors.New("上游代理地址格式无效，请填写如 127.0.0.1:7890、socks5://127.0.0.1:10808 或 http://127.0.0.1:10809")
		}
		switch strings.ToLower(u.Scheme) {
		case "socks5", "socks5h", "socks":
			scheme = "socks5"
		case "http":
			scheme = "http"
		default:
			return "", 0, errors.New("上游代理仅支持 SOCKS5 或 HTTP（如 127.0.0.1:7890、socks5://... 或 http://...）")
		}
		if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return "", 0, errors.New("上游代理地址不能包含账号、查询参数或片段")
		}
		hostPort = u.Host
	}
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return "", 0, errors.New("上游代理地址必须包含端口，如 127.0.0.1:7890")
	}
	host = strings.TrimSpace(host)
	if host == "" {
		host = "127.0.0.1"
	}
	portNum, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || portNum < 1 || portNum > 65535 {
		return "", 0, errors.New("上游代理端口须在 1–65535 之间")
	}
	normalized := net.JoinHostPort(host, strconv.Itoa(portNum))
	if scheme != "" {
		normalized = scheme + "://" + normalized
	}
	return normalized, uint16(portNum), nil
}

// discoverGatewayUpstreamProxy resolves Tier 1 (explicit user-configured
// SOCKS5/HTTP upstream proxy). When left blank, Tier 2 automatically forwards
// traffic directly into any detected external Proxy TUN adapter.
func discoverGatewayUpstreamProxy(settings AppSettings) (string, uint16) {
	if addr, port, err := normalizeGatewayUpstreamProxy(settings.GatewayUpstreamProxy); err == nil && addr != "" {
		return addr, port
	}
	return "", 0
}

func adapterToGatewayBinding(ad network.Adapter) gateway.AdapterBinding {
	ip := firstUsableAdapterIPv4(ad.Addresses)
	dnsServers := make([]string, 0, len(ad.DNS))
	for _, srv := range ad.DNS {
		if normalized := normalizeGatewayDNSServer(srv); normalized != "" {
			dnsServers = append(dnsServers, normalized)
		}
	}
	return gateway.AdapterBinding{
		ID:         ad.ID,
		Name:       ad.Name,
		Index:      ad.Index,
		LUID:       ad.LUID,
		LocalIP:    ip,
		DNSServers: dnsServers,
		IsTunnel:   adapterIsTunnel(ad),
	}
}

func normalizeGatewayDNSServer(raw string) string {
	s := strings.TrimSuffix(strings.TrimSpace(raw), "#DIRECT")
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "quic://") || strings.HasPrefix(lower, "dhcp://") {
		return ""
	}
	if strings.HasPrefix(lower, "https://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			if ip, ipErr := netip.ParseAddr(u.Hostname()); ipErr == nil && ip.Unmap().Is4() {
				return s
			}
		}
		return ""
	}
	if strings.HasPrefix(lower, "tls://") {
		rest := strings.TrimSpace(s[len("tls://"):])
		host, port, err := net.SplitHostPort(rest)
		if err != nil {
			host, port = rest, "853"
		}
		if ip, ipErr := netip.ParseAddr(strings.Trim(host, "[]")); ipErr == nil && ip.Unmap().Is4() {
			return "tls://" + net.JoinHostPort(ip.Unmap().String(), port)
		}
		return ""
	}
	if strings.HasPrefix(lower, "udp://") {
		s = s[len("udp://"):]
	} else if strings.HasPrefix(lower, "tcp://") {
		s = s[len("tcp://"):]
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		if ap.Addr().Unmap().Is4() {
			return ap.String()
		}
		return ""
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		if ip.Unmap().Is4() {
			return net.JoinHostPort(ip.Unmap().String(), "53")
		}
		return ""
	}
	return ""
}

func splitGatewayDNSServerList(raw string) []string {
	return strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\r' || r == '\n'
	})
}

func collectGatewayDNSServers(rawServers []string, extra ...[]string) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0, len(rawServers)+4)
	addList := func(list []string) {
		for _, raw := range list {
			norm := normalizeGatewayDNSServer(raw)
			if norm == "" {
				continue
			}
			if _, ok := seen[norm]; ok {
				continue
			}
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	addList(rawServers)
	for _, list := range extra {
		addList(list)
	}
	return out
}

func buildGatewayPolicySnapshot(
	dataRoot string,
	scheme DesktopScheme,
	snapshot network.Snapshot,
	settings AppSettings,
	effectiveMode string,
	rules []RouteRule,
	policy NetworkPolicy,
) *gateway.PolicySnapshot {
	scheme = resolveSchemeAdapters(scheme, snapshot)
	if effectiveMode == "" {
		effectiveMode = scheme.Mode
	}
	if effectiveMode == "" {
		effectiveMode = "split"
	}

	// 1. Direct NIC binding.
	directID, directName := scheme.WiredID, scheme.WiredName
	if effectiveMode == "wifi" && scheme.WifiID != "" {
		directID, directName = scheme.WifiID, scheme.WifiName
	} else if directID == "" && scheme.WifiID != "" {
		directID, directName = scheme.WifiID, scheme.WifiName
	}
	var directBinding gateway.AdapterBinding
	if ad, err := adapterByIDOrName(snapshot, directID, directName); err == nil && ad.Up && !isAnyNetRouterGatewayAdapter(ad) {
		directBinding = adapterToGatewayBinding(ad)
	} else if fallbackAd, ok := defaultPhysicalEgressAdapter(snapshot); ok && !isAnyNetRouterGatewayAdapter(fallbackAd) {
		directBinding = adapterToGatewayBinding(fallbackAd)
	}

	// 2. Proxy Uplink NIC binding (used for proxy core anti-loop & split uplink).
	proxyUplinkBinding := directBinding
	if effectiveMode == "split" {
		if upID, upName, ok := splitProxyAdapter(scheme, snapshot); ok {
			if ad, err := adapterByIDOrName(snapshot, upID, upName); err == nil && ad.Up && !isAnyNetRouterGatewayAdapter(ad) {
				proxyUplinkBinding = adapterToGatewayBinding(ad)
			}
		}
	} else if effectiveMode == "wifi" && scheme.WifiID != "" {
		if ad, err := adapterByIDOrName(snapshot, scheme.WifiID, scheme.WifiName); err == nil && ad.Up && !isAnyNetRouterGatewayAdapter(ad) {
			proxyUplinkBinding = adapterToGatewayBinding(ad)
		}
	}

	// 3. Two-tier universal proxy upstream:
	//    Tier 1: User-configured SOCKS5 / HTTP proxy address
	//    Tier 2: Detected external Proxy TUN adapter (direct TUN-to-TUN forwarding)
	upstreamAddr := ""
	var upstreamPort uint16
	var proxyTUNBinding gateway.AdapterBinding
	if effectiveMode != "wired" && !settings.ProxyCoreDisabled {
		upstreamAddr, upstreamPort = discoverGatewayUpstreamProxy(settings)
		proxyTUNBinding = resolveGatewayProxyTUN(dataRoot, snapshot, settings)
	}

	// 4. Anti-loop sets: self PID, live upstream proxy PID, generically detected
	//    local SOCKS5/HTTP proxy listeners, and user-configured proxy executables.
	//    Zero built-in vendor process lists are hardcoded.
	upstreamPIDs := make(map[uint32]bool)
	exemptProxyProcs := userConfiguredProxyExeSet(settings)
	addProxyExe := func(name string) {
		base := strings.ToLower(strings.TrimSpace(filepath.Base(name)))
		if base != "" && base != "." {
			exemptProxyProcs[base] = true
		}
	}

	if upstreamPort > 0 {
		if proc, ok := gateway.FindTCPListenerProcess(upstreamPort); ok && proc.PID > 0 {
			upstreamPIDs[proc.PID] = true
			addProxyExe(proc.Name)
		}
	}
	if !testing.Testing() {
		for _, ln := range discoverCachedLocalProxyListeners() {
			if ln.PID > 0 {
				upstreamPIDs[ln.PID] = true
			}
			// Only exempt by process basename for verified SOCKS5 listeners or the
			// configured upstream port; HTTP-only listeners are exempted by exact PID
			// so unrelated processes sharing a generic runtime name aren't bypassed.
			if ln.Protocol == "socks5" || (upstreamPort > 0 && ln.Port == upstreamPort) {
				addProxyExe(ln.ProcessName)
			}
		}
	}

	vpnProcs := map[string]bool{}

	// 5. Program rules (supporting default proxy, direct NIC, or pinned VPN/secondary Proxy TUN).
	progRules := make([]gateway.ProgramRule, 0, len(policy.Programs))
	for _, p := range policy.Programs {
		if !p.Enabled {
			continue
		}
		mode := strings.ToLower(strings.TrimSpace(p.Mode))
		if mode != "proxy" {
			mode = "direct"
		}
		var targetBinding gateway.AdapterBinding
		offlineReject := false
		if mode != "proxy" && (strings.TrimSpace(p.TargetID) != "" || strings.TrimSpace(p.TargetName) != "") {
			if targetAd, err := adapterByIDOrName(snapshot, p.TargetID, p.TargetName); err == nil && targetAd.Up && !isAnyNetRouterGatewayAdapter(targetAd) {
				b := adapterToGatewayBinding(targetAd)
				if b.Valid() {
					b.IsProxyTUN = isCandidateProxyTUN(dataRoot, snapshot, settings, targetAd)
					targetBinding = b
				}
			}
			if !targetBinding.Valid() {
				// Pinned VPN / secondary proxy TUN / NIC is offline: fail closed
				// instead of silently leaking program traffic out DirectNIC.
				offlineReject = true
			}
		}
		progRules = append(progRules, gateway.ProgramRule{
			ID:            p.ID,
			Process:       strings.TrimSpace(p.Process),
			Path:          strings.TrimSpace(p.Path),
			Mode:          mode,
			TargetAdapter: targetBinding,
			OfflineReject: offlineReject,
		})
	}

	// 6. Domain/IP policy rules (plus legacy DirectDomains).
	domainRules := make([]gateway.DomainRule, 0, len(policy.DomainRules)+len(policy.DirectDomains))
	seenDirectDomain := make(map[string]struct{})
	for _, d := range policy.DomainRules {
		if !d.Enabled || strings.TrimSpace(d.Target) == "" {
			continue
		}
		kind := strings.ToLower(strings.TrimSpace(d.Kind))
		if kind != "ip" {
			kind = "domain"
		}
		mode := strings.ToLower(strings.TrimSpace(d.Mode))
		if mode != "proxy" {
			mode = "direct"
		}
		target := strings.TrimSpace(d.Target)
		if kind == "domain" && mode == "direct" {
			seenDirectDomain[strings.ToLower(target)] = struct{}{}
		}
		domainRules = append(domainRules, gateway.DomainRule{
			ID:     d.ID,
			Target: target,
			Kind:   kind,
			Mode:   mode,
		})
	}
	for _, raw := range policy.DirectDomains {
		d := strings.TrimSpace(raw)
		if d == "" {
			continue
		}
		if _, exists := seenDirectDomain[strings.ToLower(d)]; exists {
			continue
		}
		seenDirectDomain[strings.ToLower(d)] = struct{}{}
		domainRules = append(domainRules, gateway.DomainRule{
			Target: d,
			Kind:   "domain",
			Mode:   "direct",
		})
	}

	// 7. RouteRules (domain & IP rules pinned to specific NICs or VPN tunnels).
	gwRouteRules := make([]gateway.RouteRule, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled || strings.TrimSpace(r.Match) == "" {
			continue
		}
		kind := strings.ToLower(strings.TrimSpace(r.Kind))
		if kind != "ip" {
			kind = "domain"
		}
		target, err := effectiveRuleAdapter(snapshot, r)
		var binding gateway.AdapterBinding
		if err == nil && target.Up && !isAnyNetRouterGatewayAdapter(target) {
			b := adapterToGatewayBinding(target)
			if b.Valid() {
				b.IsProxyTUN = isCandidateProxyTUN(dataRoot, snapshot, settings, target)
				binding = b
			}
		}
		if !binding.Valid() {
			if !r.BuiltIn && effectiveOfflinePolicy(r) == OfflineBlock {
				gwRouteRules = append(gwRouteRules, gateway.RouteRule{
					ID:            r.ID,
					Match:         strings.TrimSpace(r.Match),
					Kind:          kind,
					DNS:           normalizeGatewayDNSServer(r.DNS),
					OfflineReject: true,
				})
			}
			continue
		}
		gwRouteRules = append(gwRouteRules, gateway.RouteRule{
			ID:            r.ID,
			Match:         strings.TrimSpace(r.Match),
			Kind:          kind,
			DNS:           normalizeGatewayDNSServer(r.DNS),
			TargetAdapter: binding,
		})
	}

	// 8. DNS server pools & configured Fake-IP ranges.
	var cfgDirectDNS, cfgProxyDNS []string
	if settings.DNS != nil {
		cfgDirectDNS = splitGatewayDNSServerList(settings.DNS.DirectServers)
		cfgProxyDNS = filterPublicGatewayDNSServers(splitGatewayDNSServerList(settings.DNS.NodeServers))
	}
	var directDNS []string
	if len(cfgDirectDNS) > 0 {
		if hasIPLiteralEncryptedDNS(cfgDirectDNS) {
			directDNS = collectGatewayDNSServers(cfgDirectDNS, directBinding.DNSServers)
		} else {
			// User configured hostname-based DoH/DoT or plain IP:53 (which can be
			// blocked by an external proxy's WFP port-53 filter): append IP-literal
			// encrypted fallbacks so bootstrap never deadlocks.
			directDNS = collectGatewayDNSServers(
				cfgDirectDNS,
				[]string{"https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query", "tls://223.5.5.5:853"},
				directBinding.DNSServers,
			)
		}
	} else {
		directDNS = collectGatewayDNSServers(
			[]string{"https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query", "tls://223.5.5.5:853"},
			directBinding.DNSServers,
			[]string{"223.5.5.5:53", "119.29.29.29:53"},
		)
	}
	var proxyDNS []string
	if len(cfgProxyDNS) > 0 {
		proxyDNS = collectGatewayDNSServers(cfgProxyDNS)
	} else {
		proxyDNS = collectGatewayDNSServers([]string{"1.1.1.1:53", "8.8.8.8:53"})
	}
	fakeRanges, _ := effectiveFakeIPRanges(settings.FakeIPRanges)

	// In Gateway mode, WinTUN intercepts /1 flows directly and routes RouteRule
	// domains to TargetAdapter via IPDomainCache + Decide — no legacy /32 route
	// publication or persistent WFP Target Guards needed on every DNS lookup.
	gwSnap := &gateway.PolicySnapshot{
		Mode:                 effectiveMode,
		SelfPID:              uint32(os.Getpid()),
		DirectNIC:            directBinding,
		ProxyUplinkNIC:       proxyUplinkBinding,
		ProxyTUNAdapter:      proxyTUNBinding,
		UpstreamProxyAddr:    upstreamAddr,
		UpstreamProxyPort:    upstreamPort,
		UpstreamProxyPIDs:    upstreamPIDs,
		ExemptProxyProcesses: exemptProxyProcs,
		VPNProcesses:         vpnProcs,
		FakeIPRanges:         fakeRanges,
		ProgramRules:         progRules,
		DomainRules:          domainRules,
		RouteRules:           gwRouteRules,
		DirectDNSServers:     directDNS,
		ProxyDNSServers:      proxyDNS,
		DirectByDefault:      effectiveMode == "wired" || settings.ProxyCoreDisabled,
	}
	gwSnap.Prepare()
	return gwSnap
}

// syncGatewayRuntime starts, updates, or stops the high-priority transparent
// gateway for dataRoot according to settings.GatewayEnabled.
func syncGatewayRuntime(
	dataRoot string,
	scheme DesktopScheme,
	snapshot network.Snapshot,
	settings AppSettings,
	effectiveMode string,
	rules []RouteRule,
	policy NetworkPolicy,
) (gateway.Stats, error) {
	if !settings.GatewayEnabled {
		stopGatewayRuntime(dataRoot)
		return gateway.Stats{}, nil
	}
	if gatewaySuppressRuntime.Load() || isGatewayShuttingDown(dataRoot) {
		return gateway.Stats{}, nil
	}
	policySnap := buildGatewayPolicySnapshot(dataRoot, scheme, snapshot, settings, effectiveMode, rules, policy)

	gatewayLifecycleMu.Lock()
	defer gatewayLifecycleMu.Unlock()
	if gatewaySuppressRuntime.Load() || isGatewayShuttingDown(dataRoot) {
		return gateway.Stats{}, nil
	}

	key := gatewayRuntimeKey(dataRoot)
	gatewayRuntimes.Lock()
	eng := gatewayRuntimes.items[key]
	gatewayRuntimes.Unlock()

	if eng != nil && eng.Running() {
		eng.UpdatePolicy(policySnap)
		if !gatewayRoutesHealthy(dataRoot, snapshot) {
			if repErr := eng.RepairRoutes(); repErr != nil {
				logging.AppendRuntimeLog(dataRoot, "[透明网关] 自动修复 /1 路由失败："+repErr.Error())
				gatewayRuntimes.Lock()
				gatewayRuntimes.lastErrors[key] = repErr.Error()
				gatewayRuntimes.Unlock()
				return eng.Stats(), repErr
			}
		} else {
			eng.RetryNRPT()
		}
		gatewayRuntimes.Lock()
		delete(gatewayRuntimes.lastErrors, key)
		gatewayRuntimes.Unlock()
		startGatewayCrashWatchdog(dataRoot)
		return eng.Stats(), nil
	}

	eng = gateway.NewEngine(gateway.Config{
		DataRoot:   dataRoot,
		EnableNRPT: true,
		LogFunc: func(msg string) {
			logging.AppendRuntimeLog(dataRoot, "[透明网关] "+msg)
		},
	})
	if err := eng.Start(policySnap); err != nil {
		gatewayRuntimes.Lock()
		gatewayRuntimes.lastErrors[key] = err.Error()
		gatewayRuntimes.Unlock()
		return eng.Stats(), err
	}
	logging.AppendRuntimeLog(dataRoot, "[透明网关] "+formatGatewayPolicySummary(policySnap))
	gatewayRuntimes.Lock()
	gatewayRuntimes.items[key] = eng
	delete(gatewayRuntimes.lastErrors, key)
	gatewayRuntimes.Unlock()
	startGatewayCrashWatchdog(dataRoot)
	return eng.Stats(), nil
}

// adapterPushesPrivateSubnets reports whether a tunnel adapter installs
// non-default RFC1918/CGNAT split subnets (characteristic of corporate/mesh VPN
// tunnels rather than proxy TUNs) purely from routing table topology, ignoring
// the adapter's own connected interface subnet (e.g. Windows's automatic on-link
// /30 route for a 172.19.0.1/30 point-to-point proxy TUN).
func adapterPushesPrivateSubnets(snapshot network.Snapshot, ad network.Adapter) bool {
	if strings.TrimSpace(ad.ID) == "" {
		return false
	}
	ownSubnets := make(map[netip.Prefix]bool, len(ad.Addresses))
	for _, raw := range ad.Addresses {
		if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil && p.Addr().Unmap().Is4() {
			ownSubnets[netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()] = true
		}
	}
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	for _, r := range snapshot.Routes {
		if !strings.EqualFold(r.InterfaceID, ad.ID) {
			continue
		}
		p, err := netip.ParsePrefix(strings.TrimSpace(r.Prefix))
		if err != nil || !p.Addr().Unmap().Is4() {
			continue
		}
		bits := p.Bits()
		if bits <= 1 || bits >= 31 {
			continue
		}
		masked := netip.PrefixFrom(p.Addr().Unmap(), bits).Masked()
		if ownSubnets[masked] {
			continue
		}
		hop := strings.TrimSpace(r.NextHop)
		if bits >= 29 && (hop == "" || hop == "0.0.0.0") {
			continue
		}
		addr := masked.Addr()
		if addr.IsPrivate() || cgnat.Contains(addr) {
			return true
		}
	}
	return false
}

// isCandidateProxyTUN reports whether an external tunnel adapter looks like a
// third-party proxy client TUN (explicitly configured, Fake-IP range, OR
// /29../32 point-to-point TUN holding a default route without private split
// subnets), excluding Net Router's own gateway WinTUN.
func isCandidateProxyTUN(dataRoot string, snapshot network.Snapshot, settings AppSettings, ad network.Adapter) bool {
	if isAnyNetRouterGatewayAdapter(ad) || !adapterIsTunnel(ad) {
		return false
	}
	if configured := strings.TrimSpace(settings.ProxyTunnelInterface); configured != "" {
		if adapterMatchesInterface(ad, configured) {
			return true
		}
	}
	ranges, _ := effectiveFakeIPRanges(settings.FakeIPRanges)
	if adapterUsesFakeIP(ad, ranges) {
		return true
	}
	if adapterPushesPrivateSubnets(snapshot, ad) {
		return false
	}
	return adapterHoldsDefaultIPv4Route(snapshot, ad.ID) && adapterHasPointToPointTUNPrefix(ad)
}

// listGatewayProxyTUNCandidates returns every detected external proxy TUN
// adapter on the host (online first, sorted by name) so users with multiple
// proxy apps can pick the default Proxy TUN cleanly from a dropdown.
func listGatewayProxyTUNCandidates(dataRoot string, snapshot network.Snapshot, settings AppSettings) []network.Adapter {
	seen := make(map[string]struct{}, 4)
	out := make([]network.Adapter, 0, 4)
	for _, ad := range snapshot.Adapters {
		if isAnyNetRouterGatewayAdapter(ad) || !adapterIsTunnel(ad) {
			continue
		}
		if !isCandidateProxyTUN(dataRoot, snapshot, settings, ad) {
			continue
		}
		if _, dup := seen[ad.ID]; dup {
			continue
		}
		seen[ad.ID] = struct{}{}
		out = append(out, ad)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Up != out[j].Up {
			return out[i].Up
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

var localProxyListenerCache = struct {
	mu    sync.Mutex
	items []gateway.LocalProxyListener
	at    time.Time
}{}

func discoverCachedLocalProxyListeners() []gateway.LocalProxyListener {
	localProxyListenerCache.mu.Lock()
	if !localProxyListenerCache.at.IsZero() && time.Since(localProxyListenerCache.at) < 5*time.Second {
		out := append([]gateway.LocalProxyListener(nil), localProxyListenerCache.items...)
		localProxyListenerCache.mu.Unlock()
		return out
	}
	localProxyListenerCache.mu.Unlock()

	found := gateway.DiscoverLocalProxyListeners(nil)
	localProxyListenerCache.mu.Lock()
	localProxyListenerCache.items = append([]gateway.LocalProxyListener(nil), found...)
	localProxyListenerCache.at = time.Now()
	localProxyListenerCache.mu.Unlock()
	return found
}

// userConfiguredProxyExeSet builds the lowercase executable set strictly from
// user-configured anti-loop settings (zero built-in proxy client lists).
func userConfiguredProxyExeSet(settings AppSettings) map[string]bool {
	set := make(map[string]bool, 4)
	add := func(name string) {
		base := strings.ToLower(strings.TrimSpace(filepath.Base(name)))
		if base != "" && base != "." {
			set[base] = true
		}
	}
	for _, extra := range strings.FieldsFunc(settings.ProxyExecutableName, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n'
	}) {
		add(extra)
	}
	add(settings.ProxyExecutablePath)
	return set
}

// resolveGatewayProxyTUN finds Tier 2's external Proxy TUN adapter generically.
// When the user explicitly pinned ProxyTunnelInterface, it is honored strictly
// (never silently hopping to a different proxy TUN if the chosen one is offline).
func resolveGatewayProxyTUN(dataRoot string, snapshot network.Snapshot, settings AppSettings) gateway.AdapterBinding {
	if configured := strings.TrimSpace(settings.ProxyTunnelInterface); configured != "" {
		tunnel := resolveConfiguredProxyTunnel(snapshot, configured)
		if tunnel.Online() && !isAnyNetRouterGatewayAdapter(tunnel.Adapter) {
			if b := adapterToGatewayBinding(tunnel.Adapter); b.Valid() {
				b.IsProxyTUN = true
				return b
			}
		}
		return gateway.AdapterBinding{}
	}
	if tunnel := ResolveProxyTunnel(dataRoot, snapshot, settings); tunnel.Online() && !isAnyNetRouterGatewayAdapter(tunnel.Adapter) {
		if b := adapterToGatewayBinding(tunnel.Adapter); b.Valid() {
			b.IsProxyTUN = true
			return b
		}
	}
	for _, ad := range snapshot.Adapters {
		if !ad.Up || isAnyNetRouterGatewayAdapter(ad) || !adapterIsTunnel(ad) || adapterPushesPrivateSubnets(snapshot, ad) {
			continue
		}
		if !adapterHoldsDefaultIPv4Route(snapshot, ad.ID) || !adapterHasPointToPointTUNPrefix(ad) {
			continue
		}
		if b := adapterToGatewayBinding(ad); b.Valid() {
			b.IsProxyTUN = true
			return b
		}
	}
	return gateway.AdapterBinding{}
}

func adapterHasPointToPointTUNPrefix(ad network.Adapter) bool {
	for _, raw := range ad.Addresses {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || !p.Addr().Unmap().Is4() {
			continue
		}
		if p.Bits() >= 29 { // /30 (sing-box/Clash/v2rayN TUN), /31, /32
			return true
		}
	}
	return false
}

func hasIPLiteralEncryptedDNS(servers []string) bool {
	for _, raw := range servers {
		norm := normalizeGatewayDNSServer(raw)
		lower := strings.ToLower(norm)
		var host string
		switch {
		case strings.HasPrefix(lower, "https://"):
			if u, err := url.Parse(norm); err == nil {
				host = u.Hostname()
			}
		case strings.HasPrefix(lower, "tls://"):
			h, _, err := net.SplitHostPort(strings.TrimPrefix(norm, "tls://"))
			if err != nil {
				h = strings.TrimPrefix(norm, "tls://")
			}
			host = h
		default:
			continue
		}
		if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
			return true
		}
	}
	return false
}

func filterPublicGatewayDNSServers(rawServers []string) []string {
	out := make([]string, 0, len(rawServers))
	for _, raw := range rawServers {
		norm := normalizeGatewayDNSServer(raw)
		if norm == "" {
			continue
		}
		host := norm
		if strings.HasPrefix(strings.ToLower(norm), "https://") {
			if u, err := url.Parse(norm); err == nil {
				host = u.Hostname()
			}
		} else if strings.HasPrefix(strings.ToLower(norm), "tls://") {
			h, _, err := net.SplitHostPort(strings.TrimPrefix(norm, "tls://"))
			if err == nil {
				host = h
			}
		} else if h, _, err := net.SplitHostPort(norm); err == nil {
			host = h
		}
		ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if !ip.Is4() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			continue
		}
		out = append(out, norm)
	}
	return out
}

func formatGatewayPolicySummary(snap *gateway.PolicySnapshot) string {
	if snap == nil {
		return "策略为空"
	}
	tunText := "无"
	if snap.ProxyTUNAdapter.Valid() {
		tunText = snap.ProxyTUNAdapter.Name + "(" + snap.ProxyTUNAdapter.LocalIP.String() + ")"
	}
	return "策略已同步：模式=" + snap.Mode +
		"，直连出口=" + snap.DirectNIC.Name + "(" + snap.DirectNIC.LocalIP.String() + ")" +
		"，代理出口=" + snap.ProxyUplinkNIC.Name + "(" + snap.ProxyUplinkNIC.LocalIP.String() + ")" +
		"，上游代理=" + snap.UpstreamProxyAddr +
		"，代理TUN=" + tunText +
		"，访问规则=" + strconv.Itoa(len(snap.RouteRules)) +
		"，域名规则=" + strconv.Itoa(len(snap.DomainRules)) +
		"，程序规则=" + strconv.Itoa(len(snap.ProgramRules)) +
		"，豁免代理PID=" + strconv.Itoa(len(snap.UpstreamProxyPIDs))
}

func stopGatewayRuntime(dataRoot string) {
	gatewayLifecycleMu.Lock()
	defer gatewayLifecycleMu.Unlock()

	key := gatewayRuntimeKey(dataRoot)
	gatewayRuntimes.Lock()
	eng := gatewayRuntimes.items[key]
	delete(gatewayRuntimes.items, key)
	delete(gatewayRuntimes.lastErrors, key)
	gatewayRuntimes.Unlock()

	if eng != nil {
		eng.Stop()
	}
	stopGatewayCrashWatchdog(dataRoot)
}

func cleanupGatewayOrphanState() {
	_ = gateway.CleanupNRPT()
}
