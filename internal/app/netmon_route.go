package app

import (
	"fmt"
	"net/netip"
	"strings"

	"net-router/internal/gateway"
	"net-router/internal/netmon"
	"net-router/internal/network"
)

// netMonRouteContext is an immutable, lock-free snapshot of active routing state
// used by the network monitor to tag every observed flow with its outbound path.
type netMonRouteContext struct {
	SnapshotVersion  uint64
	LabelVersion     uint64
	GatewayEngine    *gateway.Engine
	GatewayRunning   bool
	GatewayPolicy    *gateway.PolicySnapshot
	GatewayLUID      uint64
	GatewayTunnelIPs map[netip.Addr]bool
	ProxyDisabled    bool
	Mode             string
	Snapshot         network.Snapshot
	AdapterByID      map[string]network.Adapter
	AdapterByIP      map[netip.Addr]network.Adapter
	LabelByID        map[string]string
	LabelByOSName    map[string]string
	ProxyTunnelID    string
	ProxyTunnelName  string
	ProxyUplinkName  string
}

func (a *App) refreshNetMonRouteContext() *netMonRouteContext {
	dataRoot := a.engine.Store.Root
	gwEng := activeGatewayEngine(dataRoot)
	gwRunning := gwEng != nil && gwEng.Running()
	var gwPolicy *gateway.PolicySnapshot
	var gwLUID uint64
	if gwRunning {
		gwPolicy = gwEng.Policy()
		gwLUID = gwEng.TunnelLUID()
	}
	snap := a.snapshot
	settings := a.appSettings
	scheme := resolveSchemeAdapters(schemeOrDefault(a.scheme), snap)
	mode := a.currentModeOrDefault(scheme)

	labelByID := make(map[string]string, len(snap.Adapters))
	labelByOSName := make(map[string]string, len(snap.Adapters))
	for _, ad := range snap.Adapters {
		disp := strings.TrimSpace(a.adapterDisplayNameByID(ad.ID, ad.Name))
		if disp == "" {
			continue
		}
		if ad.ID != "" {
			labelByID[ad.ID] = disp
		}
		if osName := strings.TrimSpace(ad.Name); osName != "" {
			labelByOSName[strings.ToLower(osName)] = disp
		}
	}

	ctx := buildNetMonRouteContext(a.snapshotVersion, dataRoot, snap, settings, scheme, mode, gwRunning, gwPolicy, gwLUID, labelByID, labelByOSName)
	ctx.LabelVersion = a.netMonLabelVersion
	ctx.GatewayEngine = gwEng
	a.netMonRouteCtx.Store(ctx)
	if a.netMonitor != nil {
		a.netMonitor.BackfillEmptyRoutes()
	}
	return ctx
}

func (a *App) ensureNetMonRouteContextFresh() *netMonRouteContext {
	cur := a.netMonRouteCtx.Load()
	dataRoot := a.engine.Store.Root
	gwRunning, gwPolicy := activeGatewayState(dataRoot)
	if cur != nil &&
		cur.SnapshotVersion == a.snapshotVersion &&
		cur.LabelVersion == a.netMonLabelVersion &&
		cur.GatewayRunning == gwRunning &&
		cur.GatewayPolicy == gwPolicy &&
		cur.ProxyDisabled == a.appSettings.ProxyCoreDisabled {
		return cur
	}
	return a.refreshNetMonRouteContext()
}

func buildNetMonRouteContext(
	snapVer uint64,
	dataRoot string,
	snap network.Snapshot,
	settings AppSettings,
	scheme DesktopScheme,
	mode string,
	gwRunning bool,
	gwPolicy *gateway.PolicySnapshot,
	gwLUID uint64,
	labelByID map[string]string,
	labelByOSName map[string]string,
) *netMonRouteContext {
	adapterByID := make(map[string]network.Adapter, len(snap.Adapters))
	adapterByIP := make(map[netip.Addr]network.Adapter, len(snap.Adapters)*2)
	gwTunnelIPs := make(map[netip.Addr]bool, 4)
	if netRouterDefaultTunnelIP.IsValid() {
		gwTunnelIPs[netRouterDefaultTunnelIP.Unmap()] = true
	}

	for _, ad := range snap.Adapters {
		if ad.ID != "" {
			adapterByID[ad.ID] = ad
		}
		isGW := isNetRouterGatewayAdapter(ad, gwLUID)
		for _, raw := range ad.Addresses {
			addr, ok := parseAdapterAddress(raw)
			if !ok {
				continue
			}
			if isGW {
				gwTunnelIPs[addr] = true
				continue
			}
			if prev, exists := adapterByIP[addr]; !exists || (!prev.Up && ad.Up) {
				adapterByIP[addr] = ad
			}
		}
	}

	proxyTunnelID := ""
	proxyTunnelName := ""
	proxyUplink := ""
	if !settings.ProxyCoreDisabled {
		tunnel := ResolveProxyTunnel(dataRoot, snap, settings)
		if tunnel.Online() {
			proxyTunnelID = tunnel.Adapter.ID
			proxyTunnelName = tunnel.Adapter.Name
		}
		if gwPolicy != nil && gwPolicy.ProxyUplinkNIC.Name != "" {
			proxyUplink = gwPolicy.ProxyUplinkNIC.Name
		} else if mode == "split" {
			_, proxyUplink, _ = splitProxyAdapter(scheme, snap)
		} else {
			proxyUplink = proxyUplinkName(scheme, mode)
		}
	}

	return &netMonRouteContext{
		SnapshotVersion:  snapVer,
		GatewayRunning:   gwRunning,
		GatewayPolicy:    gwPolicy,
		GatewayLUID:      gwLUID,
		GatewayTunnelIPs: gwTunnelIPs,
		ProxyDisabled:    settings.ProxyCoreDisabled,
		Mode:             mode,
		Snapshot:         snap,
		AdapterByID:      adapterByID,
		AdapterByIP:      adapterByIP,
		LabelByID:        labelByID,
		LabelByOSName:    labelByOSName,
		ProxyTunnelID:    proxyTunnelID,
		ProxyTunnelName:  proxyTunnelName,
		ProxyUplinkName:  strings.TrimSpace(proxyUplink),
	}
}

func (ctx *netMonRouteContext) displayAdapterName(id, osName string) string {
	if ctx != nil {
		if id != "" {
			if lbl := strings.TrimSpace(ctx.LabelByID[id]); lbl != "" {
				return lbl
			}
		}
		if key := strings.ToLower(strings.TrimSpace(osName)); key != "" {
			if lbl := strings.TrimSpace(ctx.LabelByOSName[key]); lbl != "" {
				return lbl
			}
		}
	}
	if name := strings.TrimSpace(osName); name != "" {
		return name
	}
	return strings.TrimSpace(id)
}

func parseAdapterAddress(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Addr().Unmap(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap(), true
	}
	return netip.Addr{}, false
}

func (a *App) resolveNetMonRoute(q netmon.RouteQuery) netmon.RouteInfo {
	ctx := a.netMonRouteCtx.Load()
	if ctx == nil {
		return netmon.RouteInfo{}
	}
	return ctx.resolve(q)
}

func (ctx *netMonRouteContext) resolve(q netmon.RouteQuery) netmon.RouteInfo {
	if ctx == nil {
		return netmon.RouteInfo{}
	}
	srcIP := q.SrcIP.Unmap()
	dstIP := q.DstIP.Unmap()

	// 1. If the socket's actual source IP belongs to a specific non-gateway OS
	// adapter (e.g. direct LAN, specific VPN subnet route, anti-loop socket, or
	// gateway-off mode), report the exact adapter that carried the packet.
	if srcIP.IsValid() && !srcIP.IsUnspecified() && !ctx.GatewayTunnelIPs[srcIP] {
		if ad, ok := ctx.AdapterByIP[srcIP]; ok {
			return ctx.classifyAdapter(ad, "本机源 IP "+srcIP.String())
		}
	}

	// 2. When the high-priority transparent gateway is running, traffic entering
	// WinTUN (or records without SrcIP that do not hit a more-specific OS route)
	// follows the exact same gateway.Decide engine as the live data plane.
	gwRunning := ctx.GatewayRunning
	gwPolicy := ctx.GatewayPolicy
	if ctx.GatewayEngine != nil {
		gwRunning = ctx.GatewayEngine.Running()
		if gwRunning {
			if livePol := ctx.GatewayEngine.Policy(); livePol != nil {
				gwPolicy = livePol
			}
		} else {
			gwPolicy = nil
		}
	}
	if gwRunning && gwPolicy != nil {
		if (!srcIP.IsValid() || srcIP.IsUnspecified() || !ctx.GatewayTunnelIPs[srcIP]) && dstIP.IsValid() && dstIP.Is4() {
			if osRoute, ok := lookupBestOSRoute(ctx.Snapshot, dstIP); ok && osRoute.PrefixBits >= 1 && !isGatewayOSRoute(ctx.Snapshot, osRoute, ctx.GatewayLUID) {
				return ctx.classifyOSRoute(osRoute)
			}
		}
		dec := gateway.Decide(gwPolicy, gateway.FlowRequest{
			Proto:       strings.ToLower(q.Protocol),
			SrcIP:       srcIP,
			SrcPort:     q.SrcPort,
			DstIP:       dstIP,
			DstPort:     q.DstPort,
			Domain:      q.Domain,
			ProcessName: q.Process,
			ProcessPath: q.ProcessPath,
			PID:         q.PID,
		})
		return ctx.formatGatewayDecision(dec)
	}

	// 3. Fallback to OS routing table lookup (IPv4 or IPv6).
	if dstIP.IsValid() {
		if dstIP.Is4() {
			if osRoute, ok := lookupBestOSRoute(ctx.Snapshot, dstIP); ok {
				return ctx.classifyOSRoute(osRoute)
			}
		} else if dstIP.Is6() {
			if osRoute, ok := lookupBestOSIPv6Route(ctx.Snapshot, dstIP); ok {
				return ctx.classifyOSRoute(osRoute)
			}
		}
	}
	return netmon.RouteInfo{}
}

func (ctx *netMonRouteContext) classifyAdapter(ad network.Adapter, basis string) netmon.RouteInfo {
	name := ctx.displayAdapterName(ad.ID, ad.Name)
	if ctx.ProxyTunnelID != "" && strings.EqualFold(ad.ID, ctx.ProxyTunnelID) {
		uplink := ctx.displayAdapterName("", ctx.ProxyUplinkName)
		path := "代理 → " + name
		chain := "代理隧道 (" + name + ")"
		if uplink != "" && !strings.EqualFold(uplink, name) {
			path = "代理 → " + uplink
			chain = "代理隧道 (" + name + ") → " + uplink
		}
		return netmon.RouteInfo{
			Path:   path,
			Kind:   "proxy",
			Detail: fmt.Sprintf("路由路径：%s\n依据：%s", chain, basis),
		}
	}
	if network.IsTunnel(ad) {
		return netmon.RouteInfo{
			Path:   "隧道 → " + name,
			Kind:   "vpn",
			Detail: fmt.Sprintf("路由路径：VPN / 隧道 → %s\n依据：%s", name, basis),
		}
	}
	return netmon.RouteInfo{
		Path:   "直连 → " + name,
		Kind:   "direct",
		Detail: fmt.Sprintf("路由路径：系统直连 → %s\n依据：%s", name, basis),
	}
}

func (ctx *netMonRouteContext) classifyOSRoute(osRoute osRouteMatch) netmon.RouteInfo {
	basis := fmt.Sprintf("系统路由 %s（下一跳 %s）", osRoute.Prefix, fallbackText(osRoute.NextHop, "直连"))
	if ad, ok := ctx.AdapterByID[osRoute.InterfaceID]; ok {
		return ctx.classifyAdapter(ad, basis)
	}
	name := fallbackText(ctx.displayAdapterName(osRoute.InterfaceID, osRoute.AdapterName), "默认网卡")
	if osRoute.IsTunnel {
		return netmon.RouteInfo{
			Path:   "隧道 → " + name,
			Kind:   "vpn",
			Detail: fmt.Sprintf("路由路径：VPN / 隧道 → %s\n依据：%s", name, basis),
		}
	}
	return netmon.RouteInfo{
		Path:   "直连 → " + name,
		Kind:   "direct",
		Detail: fmt.Sprintf("路由路径：系统直连 → %s\n依据：%s", name, basis),
	}
}

func (ctx *netMonRouteContext) formatGatewayDecision(dec gateway.Decision) netmon.RouteInfo {
	switch dec.Action {
	case gateway.ActionReject:
		detail := "路由路径：NetRouter 透明网关 → 已拦截"
		if dec.MatchedRule != "" {
			detail += "\n命中规则：" + dec.MatchedRule
		}
		if dec.Reason != "" {
			detail += "\n原因：" + dec.Reason
		}
		return netmon.RouteInfo{
			Path:   "已拦截",
			Kind:   "reject",
			Detail: detail,
		}
	case gateway.ActionProxy:
		uplink := ctx.displayAdapterName(dec.Adapter.ID, fallbackText(dec.Adapter.Name, ctx.ProxyUplinkName))
		proxyTUN := ctx.displayAdapterName(dec.ProxyTUNAdapter.ID, dec.ProxyTUNAdapter.Name)
		path := "代理"
		switch {
		case uplink != "":
			path = "代理 → " + uplink
		case dec.ProxyTUNAdapter.Valid() && proxyTUN != "":
			path = "代理 → " + proxyTUN
		case dec.UpstreamProxy != "":
			path = "代理 → " + dec.UpstreamProxy
		}
		hops := []string{"NetRouter 透明网关"}
		switch {
		case dec.UpstreamProxy != "":
			hops = append(hops, "上游代理 ("+dec.UpstreamProxy+")")
		case dec.ProxyTUNAdapter.Valid() && proxyTUN != "":
			hops = append(hops, "代理隧道 ("+proxyTUN+")")
		default:
			hops = append(hops, "上游代理")
		}
		if uplink != "" {
			hops = append(hops, uplink)
		}
		detail := "路由路径：" + strings.Join(hops, " → ")
		if dec.MatchedRule != "" {
			detail += "\n命中规则：" + dec.MatchedRule
		}
		if dec.Reason != "" {
			detail += "\n原因：" + dec.Reason
		}
		return netmon.RouteInfo{
			Path:   path,
			Kind:   "proxy",
			Detail: detail,
		}
	default:
		adName := ctx.displayAdapterName(dec.Adapter.ID, dec.Adapter.Name)
		kind := "direct"
		prefix := "直连"
		if dec.Adapter.IsProxyTUN {
			kind = "proxy"
			prefix = "代理"
		} else if dec.Adapter.IsTunnel {
			kind = "vpn"
			prefix = "隧道"
		}
		path := prefix
		if adName != "" {
			path = prefix + " → " + adName
		}
		detail := "路由路径：NetRouter 透明网关 → " + path
		if dec.MatchedRule != "" {
			detail += "\n命中规则：" + dec.MatchedRule
		}
		if dec.Reason != "" {
			detail += "\n原因：" + dec.Reason
		}
		return netmon.RouteInfo{
			Path:   path,
			Kind:   kind,
			Detail: detail,
		}
	}
}

func lookupBestOSIPv6Route(snapshot network.Snapshot, addr netip.Addr) (osRouteMatch, bool) {
	addr = addr.Unmap()
	if !addr.Is6() || len(snapshot.IPv6Routes) == 0 {
		return osRouteMatch{}, false
	}
	adapterByID := make(map[string]network.Adapter, len(snapshot.Adapters))
	for _, ad := range snapshot.Adapters {
		adapterByID[ad.ID] = ad
	}
	var best osRouteMatch
	found := false
	for _, route := range snapshot.IPv6Routes {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(route.Prefix))
		if err != nil || !prefix.Addr().Is6() || !prefix.Contains(addr) {
			continue
		}
		ad, ok := adapterByID[route.InterfaceID]
		if !ok || !ad.Up {
			continue
		}
		bits := prefix.Bits()
		cost := uint64(route.Metric) + uint64(ad.Metric)
		cand := osRouteMatch{
			Prefix:      prefix.String(),
			PrefixBits:  bits,
			NextHop:     strings.TrimSpace(route.NextHop),
			InterfaceID: ad.ID,
			AdapterName: fallbackText(ad.Name, route.InterfaceName),
			AdapterKind: ad.Kind,
			IsTunnel:    adapterIsTunnel(ad),
			TotalMetric: cost,
		}
		if !found || cand.PrefixBits > best.PrefixBits || (cand.PrefixBits == best.PrefixBits && cand.TotalMetric < best.TotalMetric) {
			best = cand
			found = true
		}
	}
	return best, found
}

func formatNetMonSpeed(bps float64) string {
	switch {
	case bps >= 1024*1024*1024:
		return fmt.Sprintf("%.1f GB/s", bps/(1024*1024*1024))
	case bps >= 1024*1024:
		return fmt.Sprintf("%.1f MB/s", bps/(1024*1024))
	case bps >= 1024:
		return fmt.Sprintf("%.0f KB/s", bps/1024)
	case bps >= 1:
		return fmt.Sprintf("%.0f B/s", bps)
	default:
		return "0 B/s"
	}
}

func formatNetMonBytes(bytes uint64) string {
	switch {
	case bytes >= 1024*1024*1024:
		return fmt.Sprintf("%.2f GB", float64(bytes)/(1024*1024*1024))
	case bytes >= 1024*1024:
		return fmt.Sprintf("%.1f MB", float64(bytes)/(1024*1024))
	case bytes >= 1024:
		return fmt.Sprintf("%.1f KB", float64(bytes)/1024)
	case bytes > 0:
		return fmt.Sprintf("%d B", bytes)
	default:
		return "0 B"
	}
}

func buildNetMonRouteTooltip(routeDetail, routePath string, isLive bool, upBPS, downBPS float64, bytesUp, bytesDown uint64) string {
	var parts []string
	if strings.TrimSpace(routeDetail) != "" {
		parts = append(parts, routeDetail)
	} else if routePath != "" && routePath != "-" {
		parts = append(parts, "路由路径："+routePath)
	} else {
		parts = append(parts, "路由路径：暂未解析")
	}
	if isLive {
		parts = append(parts, fmt.Sprintf("实时网速：↓ %s · ↑ %s", formatNetMonSpeed(downBPS), formatNetMonSpeed(upBPS)))
	}
	if bytesUp > 0 || bytesDown > 0 {
		parts = append(parts, fmt.Sprintf("累计流量：↓ %s · ↑ %s", formatNetMonBytes(bytesDown), formatNetMonBytes(bytesUp)))
	}
	return strings.Join(parts, "\n")
}
