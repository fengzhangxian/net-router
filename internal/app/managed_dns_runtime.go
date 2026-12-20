package app

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"net-router/internal/logging"
	"net-router/internal/network"
)

const defaultRuleDoH = "https://dns.alidns.com/dns-query"

var publicDoH = map[string]string{
	"223.5.5.5":    "https://dns.alidns.com/dns-query",
	"223.6.6.6":    "https://dns.alidns.com/dns-query",
	"119.29.29.29": "https://doh.pub/dns-query",
	"1.1.1.1":      "https://cloudflare-dns.com/dns-query",
	"8.8.8.8":      "https://dns.google/dns-query",
	"9.9.9.9":      "https://dns.quad9.net/dns-query",
}

func ruleDNSResolvers(server, companyDNS string) []string {
	server = strings.TrimSpace(server)
	if server == "" {
		server = strings.TrimSpace(companyDNS)
		if server == "" {
			return []string{defaultRuleDoH + "#DIRECT"}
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

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

// Policy updates retain the publication ledger: answers already held by clients
// remain protected through listener reconfiguration and transaction rollback.
type managedDNSRuntime struct {
	server           *ManagedDNSServer
	settings         ManagedDNSSettings
	mu               sync.RWMutex
	generation       uint64
	retired          bool
	rules            []RouteRule
	companyDNS       string
	appSettings      AppSettings
	root             string
	exchangeUpstream func(context.Context, []byte, string) ([]byte, error)
	snapshot         func() (network.Snapshot, error)
	// publishBatch 由测试注入；生产路径直接调用批量发布。
	// 返回跳过的域名集合，调用方据此决定是否更新最近地址缓存。
	publishBatch func(context.Context, []RouteRule, []managedDNSAnswer, AppSettings) (managedDNSBatchResult, error)
	publish      func(context.Context, string, network.Snapshot, []RouteRule, string, []netip.Addr, AppSettings) error
}

var managedDNSRuntimes = struct {
	sync.Mutex
	items map[string]*managedDNSRuntime
}{items: make(map[string]*managedDNSRuntime)}

func managedDNSRule(rules []RouteRule, domain string) (RouteRule, error) {
	return matchingManagedDNSRule(rules, domain)
}

func (r *managedDNSRuntime) policy() ([]RouteRule, string, AppSettings) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]RouteRule(nil), r.rules...), r.companyDNS, r.appSettings
}

// 每个运行时（含独立候选）拥有自己的代次空间；提交在发布锁内校验。
type managedDNSPolicyContextKey struct{}

func (r *managedDNSRuntime) publicationPolicy(ctx context.Context) (context.Context, []RouteRule, AppSettings) {
	r.mu.RLock()
	generation := r.generation
	rules, settings := append([]RouteRule(nil), r.rules...), r.appSettings
	r.mu.RUnlock()
	check := func() error {
		r.mu.RLock()
		defer r.mu.RUnlock()
		if r.retired || r.generation != generation {
			return fmt.Errorf("managed DNS policy changed")
		}
		return nil
	}
	return context.WithValue(ctx, managedDNSPolicyContextKey{}, check), rules, settings
}

// 同一代次内可继续应答；推进代次后，等待过发布锁的旧提交在校验时即失败关闭。
func (r *managedDNSRuntime) updatePolicy(rules []RouteRule, companyDNS string, settings AppSettings) error {
	unlock, err := LockManagedDNSPublication(5 * time.Second)
	if err != nil {
		return err
	}
	defer unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	// 代次与规则必须一起切换，避免新代次携带旧规则进入提交。
	r.generation++
	r.rules = append([]RouteRule(nil), rules...)
	r.companyDNS = companyDNS
	r.appSettings = settings
	return nil
}

// retire 用于监听器被替换或关闭：此后任何按旧策略发起的提交都不得落地。
func (r *managedDNSRuntime) retire() error {
	unlock, err := LockManagedDNSPublication(5 * time.Second)
	if err != nil {
		return err
	}
	defer unlock()
	r.mu.Lock()
	r.retired = true
	r.generation++
	r.mu.Unlock()
	return nil
}

func (r *managedDNSRuntime) unretire() {
	r.mu.Lock()
	r.retired = false
	r.mu.Unlock()
}

// Canonicalize numeric endpoints before comparing. HTTPS uses a distinct TLS
// protocol; reject literal self endpoints there too. Hostname DoH bootstrap is
// performed by the upstream transport, never by the managed listener itself.
func managedDNSCheckUpstream(upstream, listener string) error {
	endpoint, err := netip.ParseAddrPort(listener)
	if err != nil {
		return err
	}
	var remote netip.AddrPort
	if strings.HasPrefix(upstream, "https://") {
		u, e := url.Parse(upstream)
		if e != nil || u.User != nil || u.Hostname() == "" {
			return fmt.Errorf("invalid managed DNS upstream")
		}
		ip, e := netip.ParseAddr(u.Hostname())
		if e != nil {
			return nil
		}
		port := u.Port()
		if port == "" {
			port = "443"
		}
		remote, err = netip.ParseAddrPort(net.JoinHostPort(ip.String(), port))
	} else {
		address, e := managedDNSUpstreamAddress(upstream)
		if e != nil {
			return e
		}
		remote, err = netip.ParseAddrPort(address)
	}
	if err != nil {
		return err
	}
	if remote.Port() == endpoint.Port() && remote.Addr().Unmap() == endpoint.Addr().Unmap() {
		return fmt.Errorf("managed DNS upstream points to its own listener")
	}
	return nil
}

// Bound both log volume and memory under arbitrary subdomain traffic. Only
// failures are logged, with a shared per-root/phase interval across candidates.
var managedDNSFailureLogs = struct {
	sync.Mutex
	last map[string]time.Time
}{last: make(map[string]time.Time)}

var managedDNSLogURL = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^\s<>"']+`)

func (r *managedDNSRuntime) logFailure(domain, phase string, err error) {
	logManagedDNSFailure(r.root, domain, phase, err)
}

// logManagedDNSFailure 与运行时共用同一份限流表，批量发布的逐域跳过也按
// root/phase 去重，避免冷查询风暴放大日志。
func logManagedDNSFailure(root, domain, phase string, err error) {
	if err == nil || root == "" {
		return
	}
	now := time.Now()
	key := root + "|" + phase
	managedDNSFailureLogs.Lock()
	if now.Sub(managedDNSFailureLogs.last[key]) < 10*time.Second {
		managedDNSFailureLogs.Unlock()
		return
	}
	if len(managedDNSFailureLogs.last) >= 128 {
		for k, at := range managedDNSFailureLogs.last {
			if now.Sub(at) >= 10*time.Second {
				delete(managedDNSFailureLogs.last, k)
			}
		}
		if len(managedDNSFailureLogs.last) >= 128 {
			managedDNSFailureLogs.Unlock()
			return
		}
	}
	managedDNSFailureLogs.last[key] = now
	managedDNSFailureLogs.Unlock()
	// url.Error includes a complete URL, potentially with query credentials.
	// Strip all URL-shaped spans even when wrapped by other error types.
	detail := managedDNSLogURL.ReplaceAllString(err.Error(), "[upstream URL redacted]")
	clean := func(text string, limit int) string {
		text = strings.Map(func(c rune) rune {
			if c < 32 || c == 127 {
				return ' '
			}
			return c
		}, text)
		runes := []rune(text)
		if len(runes) > limit {
			return string(runes[:limit]) + "…"
		}
		return text
	}
	logging.AppendRuntimeLog(root, fmt.Sprintf("managed DNS failure domain=%s phase=%s error=%s", clean(domain, 253), phase, clean(detail, 768)))
}

func (r *managedDNSRuntime) exchange(ctx context.Context, wire []byte) (answer []byte, resultErr error) {
	domain := "<invalid-question>"
	defer func() { r.logFailure(domain, "exchange", resultErr) }()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var request dnsmessage.Message
	if err := request.Unpack(wire); err != nil {
		return nil, err
	}
	if request.Response || len(request.Questions) != 1 {
		return nil, fmt.Errorf("managed DNS requires one question")
	}
	domain = request.Questions[0].Name.String()
	rules, company, _ := r.policy()
	rule, err := managedDNSRule(rules, request.Questions[0].Name.String())
	if err != nil {
		return nil, err
	}
	servers := ruleDNSResolvers(rule.DNS, company)
	if len(servers) == 0 {
		return nil, fmt.Errorf("managed DNS upstream is not configured")
	}
	exchange := r.exchangeUpstream
	if exchange == nil {
		exchange = exchangeManagedDNS
	}
	var lastErr error
	for _, rawServer := range servers {
		if ctx.Err() != nil {
			break
		}
		upstream := strings.TrimSuffix(rawServer, "#DIRECT")
		if err = managedDNSCheckUpstream(upstream, r.settings.ListenAddress); err != nil {
			lastErr = err
			continue
		}
		answer, err = exchange(ctx, wire, upstream)
		if err == nil {
			if err = ctx.Err(); err != nil {
				return nil, err
			}
			return answer, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, ctx.Err()
}

func managedDNSValidateAddresses(addresses []netip.Addr, settings AppSettings, extraFakeIPRanges ...string) error {
	if len(addresses) == 0 {
		return fmt.Errorf("managed DNS has no safe IPv4 answer")
	}
	if _, err := normalizeFakeIPRanges(settings.FakeIPRanges); err != nil {
		return err
	}
	mergedRanges := append(append([]string(nil), settings.FakeIPRanges...), extraFakeIPRanges...)
	ranges, _ := effectiveFakeIPRanges(mergedRanges)
	for _, ip := range addresses {
		if !ip.Is4() || !ip.IsGlobalUnicast() || isFakeIPAddress(ip, ranges) {
			return fmt.Errorf("managed DNS has an unsafe address")
		}
	}
	return nil
}

func (r *managedDNSRuntime) publishAddresses(ctx context.Context, snapshot network.Snapshot, rules []RouteRule, domain string, addresses []netip.Addr, settings AppSettings) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := managedDNSValidateAddresses(addresses, settings, mergedRuntimeFakeIPRanges(r.root, nil)...); err != nil {
		return err
	}
	publish := r.publish
	if publish == nil {
		publish = PublishManagedDNSAddresses
	}
	if err := publish(ctx, r.root, snapshot, rules, domain, addresses, settings); err != nil {
		return err
	}
	return ctx.Err()
}

func (r *managedDNSRuntime) prepare(ctx context.Context, domain string, addresses []netip.Addr, ttl time.Duration) (resultErr error) {
	defer func() { r.logFailure(domain, "prepare", resultErr) }()
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx, rules, settings := r.publicationPolicy(ctx)
	ctx = context.WithValue(ctx, managedDNSTTLContextKey{}, ttl)
	// publishAddresses validates addresses against merged runtime fake-IP ranges
	// once; avoid duplicating the validation pass here.
	return r.publishAddresses(ctx, network.Snapshot{}, rules, domain, addresses, settings)
}

func (r *managedDNSRuntime) start() error {
	server, err := StartManagedDNSServer(ManagedDNSConfig{Address: r.settings.ListenAddress, Timeout: time.Duration(r.settings.QueryTimeoutMilliseconds) * time.Millisecond, MaxConcurrent: r.settings.MaxConcurrent, Exchange: r.exchange, Prepare: r.prepare})
	if err != nil {
		return fmt.Errorf("start managed DNS: %w", err)
	}
	r.server = server
	return nil
}

// activeManagedDNSPolicy returns the listener policy currently serving queries.
// A caller that prepares a new policy keeps this snapshot so a failed apply can
// restore what clients were already using without re-resolving the roots.
func activeManagedDNSPolicy(root string) (AppSettings, []RouteRule, string, bool) {
	managedDNSRuntimes.Lock()
	current := managedDNSRuntimes.items[root]
	managedDNSRuntimes.Unlock()
	if current == nil {
		return AppSettings{}, nil, "", false
	}
	rules, company, settings := current.policy()
	return settings, rules, company, true
}

func restoreManagedDNSPolicy(root string, settings AppSettings, rules []RouteRule, companyDNS string) error {
	if _, err := ensureManagedDNSRuntime(root, settings, rules, companyDNS); err != nil {
		return err
	}
	return nil
}

// stopManagedDNSRuntime retires and closes any active in-process managed DNS
// listener for root so cleanup cannot race with live query publication.
func stopManagedDNSRuntime(root string) error {
	managedDNSLifecycleMu.Lock()
	defer managedDNSLifecycleMu.Unlock()

	managedDNSRuntimes.Lock()
	current := managedDNSRuntimes.items[root]
	managedDNSRuntimes.Unlock()
	if current == nil {
		return nil
	}
	if err := current.retire(); err != nil {
		return err
	}
	var closeErr error
	if current.server != nil {
		closeErr = current.server.Close()
	}
	managedDNSRuntimes.Lock()
	if managedDNSRuntimes.items[root] == current {
		delete(managedDNSRuntimes.items, root)
	}
	managedDNSRuntimes.Unlock()
	return closeErr
}

// managedDNSLifecycleMu serializes listener start/retire/close transitions
// outside managedDNSRuntimes.Mutex so UI-thread reads (activeManagedDNSPolicy)
// never block behind 5-second publication drains or server.Close().
var managedDNSLifecycleMu sync.Mutex

func ensureManagedDNSRuntime(root string, settings AppSettings, rules []RouteRule, companyDNS string) (*managedDNSRuntime, error) {
	normalized, err := normalizeManagedDNSSettings(settings.ManagedDNS)
	if err != nil {
		return nil, err
	}
	settings.ManagedDNS = normalized
	managedDNSLifecycleMu.Lock()
	defer managedDNSLifecycleMu.Unlock()

	managedDNSRuntimes.Lock()
	current := managedDNSRuntimes.items[root]
	managedDNSRuntimes.Unlock()
	if !normalized.Enabled {
		if current != nil {
			if err = current.retire(); err != nil {
				return nil, err
			}
			if err = current.server.Close(); err != nil {
				return nil, err
			}
			managedDNSRuntimes.Lock()
			if managedDNSRuntimes.items[root] == current {
				delete(managedDNSRuntimes.items, root)
			}
			managedDNSRuntimes.Unlock()
		}
		return nil, nil
	}
	if current != nil && current.settings == normalized {
		// 就地换策略：先推进代次，持发布锁等待的旧提交随后校验失败。
		if err = current.updatePolicy(rules, companyDNS, settings); err != nil {
			return nil, err
		}
		return current, nil
	}
	candidate := &managedDNSRuntime{root: root, settings: normalized, rules: append([]RouteRule(nil), rules...), companyDNS: companyDNS, appSettings: settings}
	// Different addresses can be bound before closing the previous listener, but
	// the old policy stops accepting publications before the new one is started.
	sameAddress := current != nil && current.settings.ListenAddress == normalized.ListenAddress
	if current != nil {
		if err = current.retire(); err != nil {
			return nil, err
		}
	}
	if sameAddress {
		if err = current.server.Close(); err != nil {
			current.unretire()
			return nil, err
		}
	}
	if err = candidate.start(); err != nil {
		if current != nil {
			current.unretire()
		}
		if sameAddress {
			if restoreErr := current.start(); restoreErr != nil {
				managedDNSRuntimes.Lock()
				if managedDNSRuntimes.items[root] == current {
					delete(managedDNSRuntimes.items, root)
				}
				managedDNSRuntimes.Unlock()
				return nil, fmt.Errorf("%w; restore managed DNS: %v", err, restoreErr)
			}
		}
		return nil, err
	}
	if current != nil && !sameAddress {
		_ = current.server.Close()
	}
	managedDNSRuntimes.Lock()
	managedDNSRuntimes.items[root] = candidate
	managedDNSRuntimes.Unlock()
	return candidate, nil
}

// 先维持在线监听，再用独立候选准备。失败时保留监听及台账，单查询仍严格校验。
// 返回 mutated 表示本次预备是否实际运行了 prepareRoots（可能写入新路由/保护），
// 供调用方精确决定是否需要重新采样网络快照。
func prepareManagedDNSRuntime(root string, settings AppSettings, snapshot network.Snapshot, rules []RouteRule, companyDNS string) (bool, error) {
	normalized, err := normalizeManagedDNSSettings(settings.ManagedDNS)
	if err != nil {
		return false, err
	}
	settings.ManagedDNS = normalized
	// DoH upstreams must never be dialed at a fake-IP answer: under TUN
	// capture that connection goes back into the tunnel instead of the
	// resolver, which surfaces as TLS/certificate or reset errors.
	setManagedDNSFakeIPRanges(mergedRuntimeFakeIPRanges(root, settings.FakeIPRanges))
	if !normalized.Enabled {
		_, err = ensureManagedDNSRuntime(root, settings, rules, companyDNS)
		return false, err
	}
	prevSettings, prevRules, prevCompany, active := activeManagedDNSPolicy(root)
	if !active || prevSettings.ManagedDNS != normalized || prevCompany != companyDNS {
		resetManagedDoHConnections()
	}
	if !active {
		// 冷启动先使用空策略提供 fail-closed 应答，候选准备成功后才切换。
		if _, err = ensureManagedDNSRuntime(root, settings, nil, companyDNS); err != nil {
			return false, err
		}
	}
	// Fast path for warm mode switches: if the listener is already running with
	// matching settings and unchanged domain rule DNS/targets, and every enabled
	// domain rule already has a non-expired, domain-matching prepared ledger entry
	// whose route is present in the live snapshot on the current target LUID,
	// update the registered runtime in-place with zero extra goroutines and zero
	// upstream DNS blocking.
	if active && prevSettings.ManagedDNS == normalized && prevCompany == companyDNS &&
		managedDNSDomainRulesUnchanged(prevRules, rules) && managedDNSRootsReady(root, snapshot, rules) {
		if _, err = ensureManagedDNSRuntime(root, settings, rules, companyDNS); err != nil {
			return false, err
		}
		return false, nil
	}
	candidate := &managedDNSRuntime{root: root, settings: normalized, rules: append([]RouteRule(nil), rules...), companyDNS: companyDNS, appSettings: settings}
	if err = candidate.prepareRoots(snapshot); err != nil {
		return true, err
	}
	if _, err = ensureManagedDNSRuntime(root, settings, candidate.rules, companyDNS); err != nil {
		return true, err
	}
	copy(rules, candidate.rules)
	return true, nil
}

// managedDNSDomainRulesUnchanged reports whether every enabled domain rule's
// upstream DNS and routing identity matches the previously active runtime so
// warm applies never skip re-resolving after a rule.DNS or target edit.
func managedDNSDomainRulesUnchanged(prev, next []RouteRule) bool {
	type domainKey struct {
		match, dns, targetID, fallbackID, offlinePolicy string
	}
	prevMap := make(map[string]domainKey, len(prev))
	for _, r := range prev {
		if !r.Enabled || r.Kind != "domain" {
			continue
		}
		prevMap[r.ID] = domainKey{
			match:         normalizeManagedDNSDomain(r.Match),
			dns:           strings.TrimSpace(r.DNS),
			targetID:      r.TargetID,
			fallbackID:    r.FallbackID,
			offlinePolicy: r.OfflinePolicy,
		}
	}
	count := 0
	for _, r := range next {
		if !r.Enabled || r.Kind != "domain" {
			continue
		}
		count++
		want := domainKey{
			match:         normalizeManagedDNSDomain(r.Match),
			dns:           strings.TrimSpace(r.DNS),
			targetID:      r.TargetID,
			fallbackID:    r.FallbackID,
			offlinePolicy: r.OfflinePolicy,
		}
		if got, ok := prevMap[r.ID]; !ok || got != want {
			return false
		}
	}
	return count == len(prevMap)
}

// managedDNSRootsReady reports whether every enabled domain rule whose target
// is currently online already has a non-expired, domain-matching prepared
// publication entry whose route is actively present in the live snapshot on
// the adapter's current LUID.
func managedDNSRootsReady(root string, snapshot network.Snapshot, rules []RouteRule) bool {
	if len(snapshot.Adapters) == 0 {
		return false
	}
	state, err := loadManagedDNSPublications(root)
	if err != nil {
		return false
	}
	now := managedDNSNow()
	byRule := make(map[string][]managedDNSPublication, len(state.Entries))
	for _, e := range state.Entries {
		if e.Prepared && !managedDNSPublicationExpired(e, now) {
			byRule[e.RuleID] = append(byRule[e.RuleID], e)
		}
	}
	for _, rule := range rules {
		if !rule.Enabled || rule.Kind != "domain" || strings.TrimSpace(rule.Match) == "" {
			continue
		}
		target, err := adapterByIDOrName(snapshot, rule.TargetID, rule.TargetName)
		if err != nil {
			if rule.OfflinePolicy == OfflineBackup {
				target, err = adapterByIDOrName(snapshot, rule.FallbackID, rule.FallbackName)
			}
			if err != nil {
				continue
			}
		}
		if !target.Up && rule.OfflinePolicy == OfflineBackup {
			if fallback, fbErr := adapterByIDOrName(snapshot, rule.FallbackID, rule.FallbackName); fbErr == nil {
				target = fallback
			}
		}
		if !target.Up || target.LUID == 0 {
			continue
		}
		wantDomain := normalizeManagedDNSDomain(rule.Match)
		matched := false
		for _, e := range byRule[rule.ID] {
			if e.Domain == wantDomain && e.TargetID == target.ID && e.TargetLUID == target.LUID && routeInSnapshot(snapshot, e.Route) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// snapshotOrDefault 只在发布器需要时枚举一次网络状态。
func (r *managedDNSRuntime) snapshotOrDefault() func() (network.Snapshot, error) {
	if r.snapshot != nil {
		return r.snapshot
	}
	return network.DefaultNetwork().Snapshot
}

func (r *managedDNSRuntime) prepareRoots(_ network.Snapshot) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Duration(r.settings.QueryTimeoutMilliseconds)*time.Millisecond)
	defer cancel()
	type result struct {
		index int
		ips   []netip.Addr
		ttl   time.Duration
		err   error
	}
	results := make(chan result, len(r.rules))
	sem := make(chan struct{}, 8)
	count := 0
launch:
	for i, rule := range r.rules {
		if !rule.Enabled || rule.Kind != "domain" {
			continue
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			r.logFailure("<roots>", "prepare-root", ctx.Err())
			break launch
		}
		count++
		go func(i int, rule RouteRule) {
			defer func() { <-sem }()
			item := result{index: i}
			defer func() { results <- item }()
			name, err := dnsmessage.NewName(strings.TrimSuffix(rule.Match, ".") + ".")
			if err != nil {
				item.err = err
				return
			}
			request := dnsmessage.Message{Header: dnsmessage.Header{ID: 1, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
			wire, err := request.Pack()
			if err != nil {
				item.err = err
				return
			}
			queryCtx, queryCancel := context.WithTimeout(ctx, time.Duration(r.settings.QueryTimeoutMilliseconds)*time.Millisecond)
			defer queryCancel()
			answer, err := r.exchange(queryCtx, wire)
			if err != nil {
				item.err = err
				return
			}
			var response dnsmessage.Message
			if err = response.Unpack(answer); err != nil {
				item.err = err
				return
			}
			if response.Truncated || response.RCode != dnsmessage.RCodeSuccess {
				item.err = fmt.Errorf("managed DNS upstream has no complete answer")
				return
			}
			response, err = managedDNSIPv4Response(response)
			if err != nil {
				item.err = err
				return
			}
			item.ips, item.ttl, item.err = managedDNSAddresses(response)
			if item.err == nil {
				item.err = managedDNSValidateAddresses(item.ips, r.appSettings, mergedRuntimeFakeIPRanges(r.root, nil)...)
			}
		}(i, rule)
	}
	resolved := make([]result, len(r.rules))
collect:
	for n := 0; n < count; n++ {
		select {
		case item := <-results:
			// 单条域名失败只跳过该域名，其余地址照常提交。
			if item.err != nil {
				r.logFailure(r.rules[item.index].Match, "prepare-root", item.err)
				continue
			}
			resolved[item.index] = item
		case <-ctx.Done():
			r.logFailure("<roots>", "prepare-root", ctx.Err())
			break collect
		}
	}
	var answers []managedDNSAnswer
	for i, item := range resolved {
		if len(item.ips) > 0 {
			answers = append(answers, managedDNSAnswer{domain: r.rules[i].Match, addresses: item.ips, ttl: item.ttl})
		}
	}
	if len(answers) == 0 {
		return nil
	}
	// 解析有各自上限；网络提交单独使用较宽预算，整批仅取一次新快照。
	publishCtx, publishCancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer publishCancel()
	publishCtx, rules, settings := r.publicationPolicy(publishCtx)
	var batchResult managedDNSBatchResult
	var err error
	// 快照由发布器在发布锁内统一读取一次；这里不再预先枚举，避免一次提交两次全量扫描。
	if r.publishBatch != nil {
		batchResult, err = r.publishBatch(publishCtx, rules, answers, settings)
	} else {
		batchResult, err = publishManagedDNSBatchWithOperators(publishCtx, r.root, network.Snapshot{}, rules, answers, settings, windowsManagedRouteOperator{}, defaultTargetGuardOperator(), r.snapshotOrDefault())
	}
	if err != nil {
		r.logFailure("<roots>", "prepare-root", err)
		return fmt.Errorf("prepare managed DNS batch: %w", err)
	}
	r.mu.Lock()
	for i, item := range resolved {
		// 目标网卡离线而跳过发布的域名没有新地址，保留原有最近地址缓存供
		// 离线回退与保护推导使用，不写入本次解析结果。
		if i >= len(r.rules) || len(item.ips) == 0 || batchResult.skipped(r.rules[i].Match) {
			continue
		}
		r.rules[i].LastAddress = nil
		for _, ip := range item.ips {
			r.rules[i].LastAddress = append(r.rules[i].LastAddress, netip.PrefixFrom(ip, 32).String())
		}
	}
	r.mu.Unlock()
	return nil
}
