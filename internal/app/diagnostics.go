package app

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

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
		add("网络方案", "ok", fmt.Sprintf("%s · %s", resolved.Name, resolved.Mode))
		if resolved.WiredID != "" {
			checkAdapter(&report, snapshot, "主线路", resolved.WiredID)
		}
		if resolved.WifiID != "" && resolved.WifiID != resolved.WiredID && hasPhysicalWifiAdapter(snapshot, resolved) {
			checkAdapter(&report, snapshot, "备用无线", resolved.WifiID)
		}
	}
	checkIPv6(&report, dataRoot, snapshot, resolvedScheme, settings)
	checkDNS(&report, snapshot, resolvedScheme, settings)
	checkManagedRoutes(&report, dataRoot, snapshot)
	if settings.ProxyCoreDisabled {
		add("代理内核", "ok", "已关闭联动（纯路由模式）")
	} else {
		_, config, controllerErr := controllerConfig(dataRoot)
		if controllerErr != nil {
			add("代理内核控制器", "warn", controllerErr.Error())
		} else {
			add("代理内核控制器", "ok", "控制器可访问")
		}
		checkFakeIPFromConfig(&report, config, controllerErr)
	}
	if resolvedScheme != nil {
		for _, conflict := range DetectNetworkConflictsWithSettings(dataRoot, snapshot, *resolvedScheme, settings) {
			add("VPN / TUN 冲突", conflict.Severity, conflict.Adapter+"："+conflict.Detail)
		}
	}
	if !settings.ProxyCoreDisabled {
		add("TUN MTU", "info", fmt.Sprintf("配置 MTU=%s，栈=%s；请结合下方路径 MTU 探测判断是否过大", tunMTUText(settings), tunStackText(settings)))
	}
	return report
}

func checkAdapter(report *DiagnosticReport, snapshot network.Snapshot, label, id string) {
	adapter, err := snapshot.Adapter(id)
	if err != nil {
		report.Items = append(report.Items, DiagnosticItem{Name: label, Status: "error", Detail: "网卡不存在"})
		return
	}
	if !adapter.Up {
		report.Items = append(report.Items, DiagnosticItem{Name: label, Status: "error", Detail: adapter.Name + " 未连接"})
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
		report.Items = append(report.Items, DiagnosticItem{Name: label, Status: "error", Detail: adapter.Name + " 没有 IPv4 默认网关"})
		return
	}
	report.Items = append(report.Items, DiagnosticItem{Name: label, Status: "ok",
		Detail: fmt.Sprintf("%s · 网关 %s · 跃点 %d · MTU %d", adapter.Name, gateway, adapter.Metric, adapter.MTU)})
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
	report.Items = append(report.Items, DiagnosticItem{Name: "IPv6 出口", Status: "warn", Detail: "存在 IPv6 直连风险（仅依据路由表）：" + detail})
}

func checkDNS(report *DiagnosticReport, snapshot network.Snapshot, scheme *DesktopScheme, settings AppSettings) {
	probeHost := diagnosticsDNSHost(settings)
	ids := []string{}
	if scheme != nil {
		ids = append(ids, scheme.WiredID, scheme.WifiID)
	}
	checked := 0
	for _, id := range ids {
		adapter, err := snapshot.Adapter(id)
		if err != nil {
			continue
		}
		// Use the same selection rule as the generated profile, so the
		// diagnostic checks the resolver the apply actually uses.
		server := firstUsableIPv4DNS(adapter.DNS)
		if server == "" {
			report.Items = append(report.Items, DiagnosticItem{Name: "DNS · " + adapter.Name, Status: "warn", Detail: "没有配置 IPv4 DNS"})
			continue
		}
		checked++
		lookup, elapsed, err := lookupWithDNS(probeHost, server)
		if err != nil {
			report.Items = append(report.Items, DiagnosticItem{Name: "DNS · " + adapter.Name, Status: "error",
				Detail: fmt.Sprintf("%s 解析失败：%v（%s）；查询未绑定网卡", server, err, elapsed)})
			continue
		}
		report.Items = append(report.Items, DiagnosticItem{Name: "DNS · " + adapter.Name, Status: "ok",
			Detail: fmt.Sprintf("%s 解析 %s → %s（%s）；请求未绑定 %s 网卡", server, probeHost, strings.Join(lookup, ","), elapsed, adapter.Name)})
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
	missing := 0
	for _, route := range state.Routes {
		if !routeInSnapshot(snapshot, route) {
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

type icmpIPOptions struct {
	TTL, TOS, Flags, OptionsSize uint8
	OptionsData                  uintptr
}

type icmpEchoReply struct {
	Address, Status, RoundTripTime uint32
	DataSize, Reserved             uint16
	Data                           uintptr
	Options                        icmpIPOptions
}

var (
	mtuIphlpapiDLL      = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile  = mtuIphlpapiDLL.NewProc("IcmpCreateFile")
	procIcmpCloseHandle = mtuIphlpapiDLL.NewProc("IcmpCloseHandle")
	procIcmpSendEcho2   = mtuIphlpapiDLL.NewProc("IcmpSendEcho2")
)

// IcmpSendEcho2 returns IP_STATUS values, independent of console language.
func runMTUPing(ctx context.Context, host string, mtu int) (mtuProbeOutcome, error) {
	addresses, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		return mtuProbeUnreachable, err
	}
	if len(addresses) == 0 {
		return mtuProbeUnreachable, errors.New("no IPv4 address")
	}
	create, closeHandle, send := procIcmpCreateFile, procIcmpCloseHandle, procIcmpSendEcho2
	for _, proc := range []*windows.LazyProc{create, closeHandle, send} {
		if err := proc.Find(); err != nil {
			return mtuProbeUnreachable, err
		}
	}
	handle, _, err := create.Call()
	if handle == ^uintptr(0) {
		return mtuProbeUnreachable, err
	}
	defer closeHandle.Call(handle)
	if err := ctx.Err(); err != nil {
		return mtuProbeUnreachable, err
	}
	timeout := 1500 * time.Millisecond
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < timeout {
		timeout = time.Until(deadline)
	}
	if timeout <= 0 {
		return mtuProbeUnreachable, context.DeadlineExceeded
	}
	if mtu <= 28 {
		mtu = 29
	}
	ip4 := addresses[0].To4()
	if ip4 == nil {
		return mtuProbeUnreachable, errors.New("no IPv4 address")
	}
	payload := make([]byte, mtu-28)
	reply := make([]byte, int(unsafe.Sizeof(icmpEchoReply{}))+len(payload)+8)
	options := icmpIPOptions{TTL: 128, Flags: 2} // IP_FLAG_DF
	count, _, callErr := send.Call(handle, 0, 0, 0,
		uintptr(binary.LittleEndian.Uint32(ip4)),
		uintptr(unsafe.Pointer(&payload[0])), uintptr(len(payload)),
		uintptr(unsafe.Pointer(&options)), uintptr(unsafe.Pointer(&reply[0])),
		uintptr(len(reply)), uintptr(max(1, int(timeout/time.Millisecond))))
	if err := ctx.Err(); err != nil {
		return mtuProbeUnreachable, err
	}
	if count == 0 {
		var code syscall.Errno
		if errors.As(callErr, &code) {
			outcome := classifyMTUStatus(uint32(code))
			if outcome == mtuProbeTimeout || outcome == mtuProbeTooBig {
				return outcome, nil
			}
		}
		return mtuProbeUnreachable, callErr
	}
	return classifyMTUStatus((*icmpEchoReply)(unsafe.Pointer(&reply[0])).Status), nil
}

func ProbePathMTU(ctx context.Context, host string, min, max int) (int, error) {
	return probePathMTU(ctx, host, min, max, runMTUPing)
}

func probePathMTU(ctx context.Context, host string, min, max int, probe func(context.Context, string, int) (mtuProbeOutcome, error)) (int, error) {
	if min < 576 {
		min = 576
	}
	if max > 9000 || max < min {
		max = 1500
	}
	best := 0
	silentDrops := 0
	for min <= max {
		mtu := (min + max) / 2
		outcome, err := probe(ctx, host, mtu)
		if err != nil {
			return 0, err
		}
		if outcome == mtuProbeReply {
			best = mtu
			min = mtu + 1
		} else if outcome == mtuProbeTooBig {
			max = mtu - 1
		} else {
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			// No reply: either a PMTU black hole silently dropped the large
			// packet or the probe was lost. Retry once to tell a lost reply
			// apart, then treat the size as too large and keep narrowing.
			if outcome == mtuProbeUnreachable {
				return 0, fmt.Errorf("ICMP destination unreachable: %s", host)
			}
			retry, retryErr := probe(ctx, host, mtu)
			if retryErr != nil {
				return 0, retryErr
			}
			if retry == mtuProbeUnreachable {
				return 0, fmt.Errorf("ICMP destination unreachable: %s", host)
			}
			if retry == mtuProbeReply {
				best = mtu
				min = mtu + 1
				continue
			}
			silentDrops++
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
			if !settings.ProxyCoreDisabled {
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
		if includeProxy {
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
			items = append(items, speedProbeItem("系统路由测速", direct))
			if includeProxy {
				items = append(items, speedProbeItem("显式代理测速", proxy))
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

func speedProbeItem(name string, probe SpeedProbe) DiagnosticItem {
	if probe.Error != "" {
		return DiagnosticItem{Name: name, Status: "warn", Detail: probe.Error}
	}
	if probe.Bytes == 0 {
		return DiagnosticItem{Name: name, Status: "warn", Detail: "响应内容为空，无法计算吞吐"}
	}
	detail := fmt.Sprintf("%.2f MB/s · %d 字节 · %s", probe.BytesPerS/1024/1024, probe.Bytes, probe.Elapsed)
	if name == "系统路由测速" {
		detail += "（无显式 HTTP 代理；系统路由可能仍经过 TUN）"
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
