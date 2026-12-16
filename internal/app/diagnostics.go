package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"net-router/internal/network"
)

// Built-in diagnostic targets. They are only fallbacks: every one of them can
// be overridden in settings so no particular host is baked into behaviour.
const (
	defaultDiagnosticsDNSHost  = "www.baidu.com"
	defaultDiagnosticsDelayURL = "https://www.gstatic.com/generate_204"
	defaultDiagnosticsMTUHost  = "www.baidu.com"
	defaultDiagnosticsSpeedURL = "https://speed.cloudflare.com/__down?bytes=5000000"
)

func diagnosticsDNSHost(settings AppSettings) string {
	if host := strings.TrimSpace(settings.DiagnosticsDNSHost); host != "" {
		return host
	}
	return defaultDiagnosticsDNSHost
}

func diagnosticsDelayURL(settings AppSettings) string {
	if target := strings.TrimSpace(settings.DiagnosticsDelayURL); target != "" {
		return target
	}
	return defaultDiagnosticsDelayURL
}

func diagnosticsMTUHost(settings AppSettings) string {
	if host := strings.TrimSpace(settings.DiagnosticsMTUHost); host != "" {
		return host
	}
	return defaultDiagnosticsMTUHost
}

func diagnosticsSpeedURL(settings AppSettings) string {
	if target := strings.TrimSpace(settings.DiagnosticsSpeedURL); target != "" {
		return target
	}
	return defaultDiagnosticsSpeedURL
}

type DiagnosticItem struct {
	Name   string
	Status string
	Detail string
}

type DiagnosticReport struct {
	GeneratedAt string
	Items       []DiagnosticItem
	Warnings    []string
}

func RunNetworkDiagnostics(dataRoot string, scheme *DesktopScheme, settings AppSettings, snapshot network.Snapshot) DiagnosticReport {
	report := DiagnosticReport{GeneratedAt: time.Now().Format(time.RFC3339)}
	add := func(name, status, detail string) {
		report.Items = append(report.Items, DiagnosticItem{Name: name, Status: status, Detail: detail})
	}
	if snapshot.Elevated {
		add("管理员权限", "ok", "已具备修改路由和保护状态所需的权限")
	} else {
		add("管理员权限", "warn", "当前未提权，写入类诊断和修复不可用")
	}
	var resolvedScheme *DesktopScheme
	if scheme == nil {
		add("网络方案", "warn", "尚未配置网络方案")
	} else {
		resolved := resolveSchemeAdapters(*scheme, snapshot)
		resolvedScheme = &resolved
		schemeSummary := fmt.Sprintf("%s · %s", resolved.Name, resolved.Mode)
		if settings.ProxyCoreDisabled {
			schemeSummary = fmt.Sprintf("%s · 系统路由", fallbackText(resolved.Name, "通用网络路由"))
		}
		add("网络方案", "ok", schemeSummary)
		if resolved.WiredID != "" {
			checkAdapterWithSettings(&report, snapshot, settings, "主线路", resolved.WiredID)
		}
		if resolved.WifiID != "" && resolved.WifiID != resolved.WiredID {
			if secAd, secErr := snapshot.Adapter(resolved.WifiID); secErr == nil {
				label := "备用线路"
				if secAd.Kind == "Wi-Fi" {
					label = "备用无线"
				}
				if adapterCarriesTraffic(snapshot, resolved.WiredID) && !secAd.Up {
					report.Items = append(report.Items, DiagnosticItem{
						Name: label, Status: "info", Detail: diagnosticAdapterLabel(settings, secAd) + " 未连接（备用待机）",
					})
				} else {
					checkAdapterWithSettings(&report, snapshot, settings, label, resolved.WifiID)
				}
			} else if hasPhysicalWifiAdapter(snapshot, resolved) {
				checkAdapterWithSettings(&report, snapshot, settings, "备用无线", resolved.WifiID)
			}
		}
		if extraTotal, extraOnline := countExtraPhysicalAdapters(snapshot, resolved); extraTotal > 0 {
			add("扩展备用网卡", "info", fmt.Sprintf("共 %d 块（%d 块已联网，%d 块待机）", extraTotal, extraOnline, extraTotal-extraOnline))
		}
	}
	// Run independent network-I/O probes (adapter DNS lookups + proxy controller
	// /configs) concurrently while local routing/IPv6 checks run synchronously,
	// then append items in the exact deterministic order.
	var (
		probeWG       sync.WaitGroup
		dnsReport     DiagnosticReport
		ctrlConfig    map[string]json.RawMessage
		controllerErr error
	)
	probeWG.Add(1)
	go func() {
		defer probeWG.Done()
		checkDNS(&dnsReport, snapshot, resolvedScheme, settings)
	}()
	if !settings.ProxyCoreDisabled && !settings.GatewayEnabled {
		probeWG.Add(1)
		go func() {
			defer probeWG.Done()
			_, ctrlConfig, controllerErr = controllerConfig(dataRoot)
		}()
	}

	checkIPv6(&report, dataRoot, snapshot, resolvedScheme, settings)
	var managedRoutesReport DiagnosticReport
	checkManagedRoutes(&managedRoutesReport, dataRoot, snapshot)
	var conflicts []NetworkConflict
	if resolvedScheme != nil {
		conflicts = DetectNetworkConflictsWithSettings(dataRoot, snapshot, *resolvedScheme, settings)
	}

	probeWG.Wait()
	report.Items = append(report.Items, dnsReport.Items...)
	report.Items = append(report.Items, managedRoutesReport.Items...)
	if settings.ProxyCoreDisabled {
		add("透明网关", "ok", "已关闭（纯路由模式）")
	} else if settings.GatewayEnabled {
		if eng := activeGatewayEngine(dataRoot); eng != nil && eng.Running() {
			st := eng.Stats()
			detail := fmt.Sprintf("运行中 · 上游 %s · NRPT %t · 活动会话 TCP=%d UDP=%d",
				fallbackText(st.UpstreamProxy, "自动"), st.NRPTActive, st.ActiveTCP, st.ActiveUDP)
			add("透明网关", "ok", detail)
		} else {
			add("透明网关", "warn", "已开启但当前未运行，请确认已以管理员权限运行并应用方案")
		}
	} else {
		if controllerErr != nil {
			add("代理内核控制器", "warn", controllerErr.Error())
		} else {
			add("代理内核控制器", "ok", "控制器可访问")
		}
		checkFakeIPFromConfig(&report, ctrlConfig, controllerErr)
	}
	for _, conflict := range conflicts {
		add("VPN / TUN 冲突", conflict.Severity, conflict.Adapter+"："+conflict.Detail)
	}
	if !settings.ProxyCoreDisabled && !settings.GatewayEnabled {
		add("TUN MTU", "info", fmt.Sprintf("配置 MTU=%s，栈=%s；请结合下方路径 MTU 探测判断是否过大", tunMTUText(settings), tunStackText(settings)))
	}
	return report
}

func countExtraPhysicalAdapters(snapshot network.Snapshot, resolved DesktopScheme) (total, online int) {
	seen := map[string]bool{}
	if resolved.WiredID != "" {
		seen[resolved.WiredID] = true
	}
	if resolved.WifiID != "" {
		seen[resolved.WifiID] = true
	}
	for _, ad := range snapshot.Adapters {
		if !isPhysicalAdapter(ad) || seen[ad.ID] {
			continue
		}
		seen[ad.ID] = true
		total++
		if ad.Up && egressHasDefaultRoute(snapshot, ad.ID) {
			online++
		}
	}
	return total, online
}

func diagnosticAdapterLabel(settings AppSettings, adapter network.Adapter) string {
	label := settings.AdapterLabel(adapter.ID, adapter.Name)
	if label != "" && label != adapter.Name {
		return fmt.Sprintf("%s（%s）", label, adapter.Name)
	}
	return adapter.Name
}

func checkAdapter(report *DiagnosticReport, snapshot network.Snapshot, label, id string) {
	checkAdapterWithSettings(report, snapshot, AppSettings{}, label, id)
}

func checkAdapterWithSettings(report *DiagnosticReport, snapshot network.Snapshot, settings AppSettings, label, id string) {
	adapter, err := snapshot.Adapter(id)
	if err != nil {
		report.Items = append(report.Items, DiagnosticItem{Name: label, Status: "error", Detail: "网卡不存在"})
		return
	}
	adLabel := diagnosticAdapterLabel(settings, adapter)
	if !adapter.Up {
		report.Items = append(report.Items, DiagnosticItem{Name: label, Status: "error", Detail: adLabel + " 未连接"})
		return
	}
	gateway := ""
	for _, route := range snapshot.Routes {
		if route.InterfaceID == id && route.Prefix == "0.0.0.0/0" {
			gateway = route.NextHop
			break
		}
	}
	if gateway == "" {
		report.Items = append(report.Items, DiagnosticItem{Name: label, Status: "error", Detail: adLabel + " 没有 IPv4 默认网关"})
		return
	}
	report.Items = append(report.Items, DiagnosticItem{Name: label, Status: "ok",
		Detail: fmt.Sprintf("%s · 网关 %s · 跃点 %d · MTU %d", adLabel, gateway, adapter.Metric, adapter.MTU)})
}

func checkIPv6(report *DiagnosticReport, dataRoot string, snapshot network.Snapshot, scheme *DesktopScheme, settings AppSettings) {
	ids := []string{}
	if scheme != nil {
		ids = append(ids, scheme.WiredID, scheme.WifiID)
	}
	defaults := ipv6DefaultRoutes(snapshot.IPv6Routes, ids)
	_, guardExists, _ := peekIPv6EgressGuardState(filepath.Join(dataRoot, ipv6EgressGuardFileName))
	if len(defaults) == 0 {
		report.Items = append(report.Items, DiagnosticItem{Name: "IPv6 默认路由", Status: "info", Detail: "所选网卡没有 IPv6 默认路由；这是路由表检查，未执行外网 IPv6 泄漏探测"})
		return
	}
	detail := fmt.Sprintf("%d 条 IPv6 默认路由", len(defaults))
	for _, route := range defaults {
		detail += fmt.Sprintf("；%s via %s", route.InterfaceName, route.NextHop)
	}
	// 保护按已保存的分流方案启用，临时的仅无线模式同样受保护；保存的方案
	// 本身是主线路优先时不需要 IPv6 保护。
	if settings.BlockIPv6Egress && scheme != nil && scheme.Mode == "split" && proxyCoreActive(settings, *scheme) {
		if guardExists {
			report.Items = append(report.Items, DiagnosticItem{Name: "IPv6 默认路由", Status: "warn", Detail: "保护状态存在但默认路由仍在，存在直连风险：" + detail})
		} else {
			report.Items = append(report.Items, DiagnosticItem{Name: "IPv6 默认路由", Status: "error", Detail: "分流模式存在 IPv6 直连风险：" + detail})
		}
		return
	}
	if settings.ProxyCoreDisabled {
		report.Items = append(report.Items, DiagnosticItem{Name: "IPv6 出口", Status: "info", Detail: "纯路由模式直连正常：" + detail})
		return
	}
	report.Items = append(report.Items, DiagnosticItem{Name: "IPv6 出口", Status: "warn", Detail: "存在 IPv6 直连风险（仅依据路由表）：" + detail})
}

func checkDNS(report *DiagnosticReport, snapshot network.Snapshot, scheme *DesktopScheme, settings AppSettings) {
	probeHost := diagnosticsDNSHost(settings)
	ids := []string{}
	if scheme != nil {
		ids = append(ids, scheme.WiredID, scheme.WifiID)
	}
	type dnsSlot struct {
		present bool
		item    DiagnosticItem
	}
	slots := make([]dnsSlot, len(ids))
	checked := 0
	var wg sync.WaitGroup
	for i, id := range ids {
		adapter, err := snapshot.Adapter(id)
		if err != nil {
			continue
		}
		// Use the same selection rule as the generated profile, so the
		// diagnostic checks the resolver the apply actually uses.
		server := firstUsableIPv4DNS(adapter.DNS)
		if server == "" {
			slots[i] = dnsSlot{
				present: true,
				item:    DiagnosticItem{Name: "DNS · " + adapter.Name, Status: "warn", Detail: "没有配置 IPv4 DNS"},
			}
			continue
		}
		checked++
		wg.Add(1)
		go func(idx int, adapterName, dnsServer string) {
			defer wg.Done()
			lookup, elapsed, lookupErr := lookupWithDNS(probeHost, dnsServer)
			if lookupErr != nil {
				slots[idx] = dnsSlot{
					present: true,
					item: DiagnosticItem{
						Name:   "DNS · " + adapterName,
						Status: "error",
						Detail: fmt.Sprintf("%s 解析失败：%v（%s）；查询未绑定网卡", dnsServer, lookupErr, elapsed),
					},
				}
				return
			}
			slots[idx] = dnsSlot{
				present: true,
				item: DiagnosticItem{
					Name:   "DNS · " + adapterName,
					Status: "ok",
					Detail: fmt.Sprintf("%s 解析 %s → %s（%s）；请求未绑定 %s 网卡", dnsServer, probeHost, strings.Join(lookup, ","), elapsed, adapterName),
				},
			}
		}(i, adapter.Name, server)
	}
	wg.Wait()
	for _, slot := range slots {
		if slot.present {
			report.Items = append(report.Items, slot.item)
		}
	}
	if checked == 0 {
		report.Items = append(report.Items, DiagnosticItem{Name: "DNS", Status: "warn", Detail: "没有可用的 IPv4 DNS 服务器"})
	}
}

func lookupWithDNS(name, server string) ([]string, string, error) {
	started := time.Now()
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, networkName, _ string) (net.Conn, error) {
		dialer := net.Dialer{Timeout: 1500 * time.Millisecond}
		return dialer.DialContext(ctx, networkName, net.JoinHostPort(server, "53"))
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addresses, err := resolver.LookupHost(ctx, name)
	return addresses, time.Since(started).Round(time.Millisecond).String(), err
}

func checkManagedRoutes(report *DiagnosticReport, dataRoot string, snapshot network.Snapshot) {
	state := peekProxyRouteState(filepath.Join(dataRoot, proxyRoutesFileName))
	snapshotRoutes := buildRouteSnapshotIndex(snapshot)
	missing := 0
	for _, route := range state.Routes {
		if !snapshotRoutes.contains(route) {
			missing++
		}
	}
	status := "ok"
	detail := fmt.Sprintf("%d 条专用路由", len(state.Routes))
	if missing > 0 {
		status = "warn"
		detail += fmt.Sprintf("，其中 %d 条当前缺失", missing)
	}
	report.Items = append(report.Items, DiagnosticItem{Name: "专用路由", Status: status, Detail: detail})
}

type SpeedProbe struct {
	URL       string
	Bytes     int64
	Elapsed   string
	BytesPerS float64
	Error     string
}

func ProbeDownload(ctx context.Context, targetURL string, limit int64) SpeedProbe {
	return probeDownloadWithProxy(ctx, targetURL, limit, nil)
}

func probeDownloadWithProxy(ctx context.Context, targetURL string, limit int64, proxy *url.URL) SpeedProbe {
	result := SpeedProbe{URL: targetURL}
	if limit <= 0 {
		limit = 5 * 1024 * 1024
	}
	transport := &http.Transport{Proxy: http.ProxyURL(proxy)}
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: 15 * time.Second, Transport: transport}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	started := time.Now()
	response, err := client.Do(request)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		result.Error = fmt.Sprintf("HTTP %d", response.StatusCode)
		return result
	}
	read, err := io.Copy(io.Discard, io.LimitReader(response.Body, limit))
	result.Bytes = read
	result.Elapsed = time.Since(started).Round(time.Millisecond).String()
	if err != nil {
		result.Error = err.Error()
		return result
	}
	seconds := time.Since(started).Seconds()
	if seconds > 0 {
		result.BytesPerS = float64(read) / seconds
	}
	return result
}

type mtuProbeOutcome uint8

const (
	mtuProbeReply mtuProbeOutcome = iota
	mtuProbeTooBig
	mtuProbeTimeout
	mtuProbeUnreachable
)

const (
	icmpStatusSuccess = 0
	ipPacketTooBig    = 11009
	wsaMessageSize    = 10040 // fragmentation required, reported by Winsock
	ipRequestTimedOut = 11010
)

func classifyMTUStatus(status uint32) mtuProbeOutcome {
	switch status {
	case icmpStatusSuccess:
		return mtuProbeReply
	case ipPacketTooBig, wsaMessageSize:
		return mtuProbeTooBig
	case ipRequestTimedOut:
		return mtuProbeTimeout
	default:
		return mtuProbeUnreachable
	}
}

// newMTUProbeSessionHook is optionally registered by platform-specific init()
// to resolve the target IPv4 address and open the OS ICMP handle once per probe.
var newMTUProbeSessionHook func(ctx context.Context, host string) (probe func(context.Context, string, int) (mtuProbeOutcome, error), closeFn func(), err error)

func ProbePathMTU(ctx context.Context, host string, min, max int) (int, error) {
	if newMTUProbeSessionHook != nil {
		probe, closeFn, err := newMTUProbeSessionHook(ctx, host)
		if err != nil {
			return 0, err
		}
		if closeFn != nil {
			defer closeFn()
		}
		return probePathMTU(ctx, host, min, max, probe)
	}
	return probePathMTU(ctx, host, min, max, runMTUPing)
}

func probePathMTU(ctx context.Context, host string, min, max int, probe func(context.Context, string, int) (mtuProbeOutcome, error)) (int, error) {
	if min < 576 {
		min = 576
	}
	if min > 9000 {
		min = 9000
	}
	if max > 9000 {
		max = 9000
	}
	if max < min {
		if min <= 1500 {
			max = 1500
		} else {
			max = min
		}
	}
	best := 0
	silentDrops := 0
	tryMTU := func(mtu int) (bool, error) {
		outcome, err := probe(ctx, host, mtu)
		if err != nil {
			return false, err
		}
		if outcome == mtuProbeReply {
			return true, nil
		}
		if outcome == mtuProbeTooBig {
			return false, nil
		}
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		// No reply: either a PMTU black hole silently dropped the large
		// packet or the probe was lost. Retry once to tell a lost reply
		// apart, then treat the size as too large and keep narrowing.
		if outcome == mtuProbeUnreachable {
			return false, fmt.Errorf("ICMP destination unreachable: %s", host)
		}
		retry, retryErr := probe(ctx, host, mtu)
		if retryErr != nil {
			return false, retryErr
		}
		if retry == mtuProbeUnreachable {
			return false, fmt.Errorf("ICMP destination unreachable: %s", host)
		}
		if retry == mtuProbeReply {
			return true, nil
		}
		silentDrops++
		return false, nil
	}

	// 1-RTT fast path: probe max MTU first (succeeds in 1 RTT on healthy Ethernet/Wi-Fi).
	ok, err := tryMTU(max)
	if err != nil {
		return 0, err
	}
	if ok {
		return max, nil
	}
	max--

	for min <= max {
		mtu := (min + max) / 2
		ok, err := tryMTU(mtu)
		if err != nil {
			return 0, err
		}
		if ok {
			best = mtu
			min = mtu + 1
		} else {
			max = mtu - 1
		}
	}
	if best == 0 {
		if silentDrops > 0 {
			return 0, fmt.Errorf("路径 MTU 探测无法判断（%s）：ICMP 探测未收到有效响应", host)
		}
		return 0, fmt.Errorf("路径 MTU 探测失败（%s）", host)
	}
	return best, nil
}

func controllerConfig(dataRoot string) (flClashController, map[string]json.RawMessage, error) {
	controller, err := configuredFlClashController(dataRoot)
	if err != nil {
		return controller, nil, err
	}
	config := map[string]json.RawMessage{}
	err = getFlClashControllerJSON(newFlClashHTTPClient(4*time.Second), controller, "/configs", &config)
	return controller, config, err
}

func checkFakeIP(report *DiagnosticReport, dataRoot string) {
	_, config, err := controllerConfig(dataRoot)
	checkFakeIPFromConfig(report, config, err)
}

func checkFakeIPFromConfig(report *DiagnosticReport, config map[string]json.RawMessage, err error) {
	item := DiagnosticItem{Name: "fake-ip", Status: "info", Detail: "控制器未提供可确认的运行时 DNS 模式；无法判断 fake-ip 状态"}
	if err != nil {
		item.Detail = "控制器不可访问，无法验证 fake-ip：" + err.Error()
	} else if raw, ok := config["dns"]; ok {
		var dns struct {
			EnhancedMode string `json:"enhanced-mode"`
		}
		if json.Unmarshal(raw, &dns) == nil && dns.EnhancedMode != "" {
			item.Detail = "控制器报告 DNS 模式：" + dns.EnhancedMode
			if dns.EnhancedMode == "redir-host" {
				item.Status = "ok"
				item.Detail = "控制器报告 DNS 模式：redir-host（真实 IP 模式，避免私网/VPN 域名被 fake-ip 劫持）"
			} else if dns.EnhancedMode == "fake-ip" {
				item.Status = "ok"
			}
		}
	}
	report.Items = append(report.Items, item)
}

func proxyProbeConfig(dataRoot string) (*url.URL, error) {
	_, config, err := controllerConfig(dataRoot)
	if err != nil {
		return nil, err
	}
	var port int
	if err := json.Unmarshal(config["mixed-port"], &port); err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("控制器未提供有效 mixed-port，无法验证显式代理测速")
	}
	return &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}, nil
}

func probeProxyDelay(dataRoot string) DiagnosticItem {
	item := DiagnosticItem{Name: "代理延迟", Status: "info"}
	controller, err := configuredFlClashController(dataRoot)
	if err != nil {
		item.Detail = err.Error()
		return item
	}
	settings, err := (AppSettingsStore{Root: dataRoot}).Load()
	if err != nil {
		item.Detail = err.Error()
		return item
	}
	// A saved default group wins when the runtime still has it; otherwise use
	// the first group the runtime declares, so the probe keeps a target instead
	// of asking the controller for a group that no longer exists.
	groups := loadProxyGroups(dataRoot)
	group := strings.TrimSpace(settings.DefaultProxyGroup)
	if !runtimeHasProxyGroup(dataRoot, group) {
		group = ""
	}
	if group == "" && len(groups) > 0 {
		group = groups[0]
	}
	if group == "" {
		item.Detail = "运行配置中没有可用的代理组，无法指定延迟测试目标"
		return item
	}
	path := "/proxies/" + url.PathEscape(group) + "/delay?timeout=4000&url=" + url.QueryEscape(diagnosticsDelayURL(settings))
	var result struct {
		Delay int `json:"delay"`
	}
	if err := getFlClashControllerJSON(newFlClashHTTPClient(5*time.Second), controller, path, &result); err != nil {
		item.Status, item.Detail = "warn", err.Error()
	} else if result.Delay <= 0 {
		item.Status, item.Detail = "warn", "控制器未返回有效延迟"
	} else {
		item.Status, item.Detail = "ok", fmt.Sprintf("%s：%d ms（控制器测试 URL）", group, result.Delay)
	}
	return item
}

func tunMTUText(settings AppSettings) string {
	if settings.TunMTU > 0 {
		return strconv.Itoa(settings.TunMTU)
	}
	return "沿用源配置"
}

func tunStackText(settings AppSettings) string {
	if settings.TunStack != "" {
		return settings.TunStack
	}
	return "沿用源配置"
}

func controllerReachableInReport(report DiagnosticReport) bool {
	for _, item := range report.Items {
		if item.Name == "代理内核控制器" || item.Name == "FlClash 控制器" {
			return item.Status == "ok"
		}
	}
	return false
}

func (a *App) runNetworkDiagnostics() {
	if a.diagnosticRunning {
		return
	}
	a.diagnosticRunning = true
	go func() {
		snapshot, snapshotErr := a.engine.Net.Snapshot()
		scheme, _ := a.schemeStore.Load()
		settings, _ := a.appSettingsStore.Load()
		report := DiagnosticReport{GeneratedAt: time.Now().Format(time.RFC3339)}
		if snapshotErr != nil {
			report.Items = append(report.Items, DiagnosticItem{Name: "网络快照", Status: "error", Detail: snapshotErr.Error()})
		} else {
			report = RunNetworkDiagnostics(a.engine.Store.Root, scheme, settings, snapshot)
			if !settings.ProxyCoreDisabled && !settings.GatewayEnabled {
				if controllerReachableInReport(report) {
					report.Items = append(report.Items, probeProxyDelay(a.engine.Store.Root))
				} else {
					report.Items = append(report.Items, DiagnosticItem{Name: "代理延迟", Status: "info", Detail: "控制器不可访问，已跳过代理延迟测试"})
				}
			}
		}
		finish := func() {
			a.diagnosticReport = report
			a.diagnosticRunning = false
			a.status = "网络诊断完成"
		}
		if a.win != nil {
			a.win.Update(finish)
		} else {
			finish()
		}
	}()
}

func (a *App) runSpeedProbe() {
	if a.diagnosticRunning {
		return
	}
	target := strings.TrimSpace(a.speedURL)
	if target == "" {
		target = diagnosticsSpeedURL(a.appSettings)
	}
	if _, err := normalizeDiagnosticsSettings(AppSettings{DiagnosticsSpeedURL: target}); err != nil {
		a.speedProbe = SpeedProbe{URL: target, Error: err.Error()}
		a.status = err.Error()
		return
	}
	a.diagnosticRunning = true
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		settings, _ := a.appSettingsStore.Load()
		direct := ProbeDownload(ctx, target, 5*1024*1024)
		var proxy SpeedProbe
		includeProxy := !settings.ProxyCoreDisabled
		if includeProxy && settings.GatewayEnabled {
			rawUpstream := strings.TrimSpace(settings.GatewayUpstreamProxy)
			if rawUpstream == "" {
				includeProxy = false
			} else {
				proxyURLStr := rawUpstream
				if !strings.Contains(proxyURLStr, "://") {
					proxyURLStr = "http://" + proxyURLStr
				}
				parsedURL, parseErr := url.Parse(proxyURLStr)
				if parseErr != nil || parsedURL.Host == "" {
					includeProxy = false
				} else {
					proxy = probeDownloadWithProxy(ctx, target, 5*1024*1024, parsedURL)
				}
			}
		} else if includeProxy {
			proxyURL, proxyErr := proxyProbeConfig(a.engine.Store.Root)
			proxy = SpeedProbe{URL: target}
			if proxyErr != nil {
				proxy.Error = proxyErr.Error()
			} else {
				proxy = probeDownloadWithProxy(ctx, target, 5*1024*1024, proxyURL)
			}
		}
		finish := func() {
			a.speedProbe = direct
			a.diagnosticRunning = false
			items := make([]DiagnosticItem, 0, len(a.diagnosticReport.Items)+2)
			for _, item := range a.diagnosticReport.Items {
				if item.Name != "系统路由测速" && item.Name != "显式代理测速" {
					items = append(items, item)
				}
			}
			items = append(items, speedProbeItem("系统路由测速", direct, settings.ProxyCoreDisabled))
			if includeProxy {
				items = append(items, speedProbeItem("显式代理测速", proxy, false))
				a.status = "两条路径测速完成（结果见网络诊断）"
			} else {
				a.status = "系统路由测速完成（结果见网络诊断）"
			}
			a.diagnosticReport.Items = items
		}
		if a.win != nil {
			a.win.Update(finish)
		} else {
			finish()
		}
	}()
}

func speedProbeItem(name string, probe SpeedProbe, proxyDisabled bool) DiagnosticItem {
	if probe.Error != "" {
		return DiagnosticItem{Name: name, Status: "warn", Detail: probe.Error}
	}
	if probe.Bytes == 0 {
		return DiagnosticItem{Name: name, Status: "warn", Detail: "响应内容为空，无法计算吞吐"}
	}
	detail := fmt.Sprintf("%.2f MB/s · %d 字节 · %s", probe.BytesPerS/1024/1024, probe.Bytes, probe.Elapsed)
	if name == "系统路由测速" {
		if proxyDisabled {
			detail += "（系统路由直连）"
		} else {
			detail += "（无显式 HTTP 代理；系统路由可能仍经过 TUN）"
		}
	} else {
		detail += "（通过控制器当前 mixed-port）"
	}
	return DiagnosticItem{Name: name, Status: "ok", Detail: detail}
}

func (a *App) runPathMTU() {
	if a.diagnosticRunning {
		return
	}
	host := strings.TrimSpace(a.mtuHost)
	if host == "" {
		host = diagnosticsMTUHost(a.appSettings)
	}
	if _, err := normalizeDiagnosticsSettings(AppSettings{DiagnosticsMTUHost: host}); err != nil {
		a.mtuResult = err.Error()
		a.status = err.Error()
		return
	}
	a.diagnosticRunning = true
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		mtu, err := ProbePathMTU(ctx, host, 576, 1500)
		finish := func() {
			a.diagnosticRunning = false
			if err != nil {
				a.mtuResult = err.Error()
				a.status = "路径 MTU 探测失败"
			} else {
				a.mtuResult = fmt.Sprintf("%s 的 IPv4 路径 MTU 约 %d 字节（已计入 28 字节 IP/ICMP 头；仅代表本次 ICMP 路径）", host, mtu)
				a.status = "路径 MTU 探测完成"
			}
		}
		if a.win != nil {
			a.win.Update(finish)
		} else {
			finish()
		}
	}()
}
