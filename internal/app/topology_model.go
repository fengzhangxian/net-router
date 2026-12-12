package app

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

const (
	topoNodeDefault  = "src:default"
	topoNodePrograms = "src:programs"
	topoNodeRules    = "src:rules"
	topoNodeProxy    = "mid:proxy"
	topoNodeDirect   = "mid:direct"
	topoNodeVPNPref  = "mid:vpn:"
	topoNodeNICPref  = "nic:"
)

// topoDragKind distinguishes draggable items on the interactive flow canvas.
type topoDragKind string

const (
	topoDragDefault topoDragKind = "default"
	topoDragProgram topoDragKind = "program"
	topoDragDomain  topoDragKind = "domain"
	topoDragRoute   topoDragKind = "route"
	topoDragProxy   topoDragKind = "proxy"
	topoDragNIC     topoDragKind = "nic"
)

type topoDragPayload struct {
	Kind  topoDragKind
	ID    string
	Label string
}

type routeRuleTargetDraft struct {
	ID   string
	Name string
}

// TopologyDraft holds staged drag-and-drop or quick-action edits before the
// user clicks "应用变更". Keeping mutations in a draft guarantees experimenting
// with the topology never causes accidental disconnects.
type TopologyDraft struct {
	ModeOverride      string
	ProxyCoreDisabled *bool
	PrimaryNICID      string
	ProxyUplinkNICID  string // "" = unchanged, "auto" = automatic dual-NIC, or specific adapter ID
	ProgramModes      map[string]string
	DomainModes       map[string]string
	RouteRuleTargets  map[string]routeRuleTargetDraft
}

func (d *TopologyDraft) Reset() {
	*d = TopologyDraft{}
}

func (d *TopologyDraft) ChangeCount() int {
	n := 0
	if d.ModeOverride != "" {
		n++
	}
	if d.ProxyCoreDisabled != nil {
		n++
	}
	if d.PrimaryNICID != "" {
		n++
	}
	if d.ProxyUplinkNICID != "" {
		n++
	}
	n += len(d.ProgramModes) + len(d.DomainModes) + len(d.RouteRuleTargets)
	return n
}

func (d *TopologyDraft) Dirty() bool {
	return d.ChangeCount() > 0
}

func (d *TopologyDraft) SetProgramMode(id, mode string) {
	if d.ProgramModes == nil {
		d.ProgramModes = make(map[string]string)
	}
	d.ProgramModes[id] = mode
}

func (d *TopologyDraft) SetDomainMode(id, mode string) {
	if d.DomainModes == nil {
		d.DomainModes = make(map[string]string)
	}
	d.DomainModes[id] = mode
}

func (d *TopologyDraft) SetRouteRuleTarget(id, targetID, targetName string) {
	if d.RouteRuleTargets == nil {
		d.RouteRuleTargets = make(map[string]routeRuleTargetDraft)
	}
	d.RouteRuleTargets[id] = routeRuleTargetDraft{ID: targetID, Name: targetName}
}

// TopologyWorkbenchState owns interactive canvas UI state on App.
type TopologyWorkbenchState struct {
	SelectedNodeID string
	DrawerOpen     bool
	TraceInput     string
	TraceLastInput string
	TraceResult    *SimulationResult
	DrawerFilter   string
	QuickRuleInput string
	QuickRuleMode  string // "proxy", "direct", or adapter ID
	Draft          TopologyDraft
	Anchors        map[string]topoAnchor
}

type topoAnchor struct {
	LeftX   float32
	RightX  float32
	CenterY float32
}

// FlowChip represents one draggable rule item inside a source card.
type FlowChip struct {
	ID         string
	Kind       topoDragKind // topoDragProgram, topoDragDomain, topoDragRoute
	Label      string
	TargetNode string // mid:proxy, mid:direct, mid:vpn:..., or nic:...
	TargetText string
	Modified   bool
}

// FlowVPNNode represents one live non-proxy VPN tunnel detected on the host.
type FlowVPNNode struct {
	ID          string
	NodeID      string
	Name        string
	IPv4        string
	RouteCount  int
	SampleCIDRs []string
}

// FlowNICHealth classifies live reachability of a physical adapter.
type FlowNICHealth string

const (
	nicHealthHealthy  FlowNICHealth = "healthy"
	nicHealthDegraded FlowNICHealth = "degraded"
	nicHealthDown     FlowNICHealth = "down"
	nicHealthOffline  FlowNICHealth = "offline"
)

// FlowNICNode represents one physical network adapter in Column 3.
type FlowNICNode struct {
	ID            string
	NodeID        string
	Name          string
	DisplayName   string
	KindLabel     string // "有线" / "无线" / "物理网卡"
	IPv4          string
	Gateway       string
	Metric        uint32
	Priority      int
	Up            bool
	HasDefault    bool
	Health        FlowNICHealth
	HealthLabel   string
	CarriesDirect bool
	CarriesProxy  bool
	IsPrimary     bool
	IsSecondary   bool
}

// FlowEdge connects two node IDs across adjacent columns.
type FlowEdge struct {
	FromID      string
	ToID        string
	Kind        string // "proxy", "direct", "vpn", "failover", "draft"
	Label       string
	Dashed      bool
	Highlighted bool
	Dimmed      bool
}

// FlowGraph is the complete pure snapshot rendered by the 3-column topology canvas.
type FlowGraph struct {
	Environment        NetworkEnvironment
	EffectiveMode      string // "split", "wired", "wifi"
	PersistedMode      string
	FallbackReason     string
	WifiAutoFailover   bool
	ProxyEnabled       bool
	ProxyOnline        bool
	ProxyStatusLabel   string
	ProxyUplinkNICID   string
	ProxyUplinkName    string
	DirectNICID        string
	DirectNICName      string
	ProgramChips       []FlowChip
	DomainAndRuleChips []FlowChip
	TotalPrograms      int
	TotalRules         int
	VPNs               []FlowVPNNode
	NICs               []FlowNICNode
	Edges              []FlowEdge
	TraceActive        bool
	TraceHighlightNode map[string]bool
	TraceSummary       string
}

// BuildFlowGraph constructs the live 3-column network topology from current
// Windows state, saved rules, gateway health, and any staged drag-and-drop draft.
func (a *App) BuildFlowGraph() FlowGraph {
	snapshot := a.snapshot
	settings := a.appSettings
	if a.topo.Draft.ProxyCoreDisabled != nil {
		settings.ProxyCoreDisabled = *a.topo.Draft.ProxyCoreDisabled
	}
	env := EvaluateNetworkEnvironment(a.engine.Store.Root, snapshot, settings, a.envProbe)

	baseScheme := DesktopScheme{
		Mode:          "split",
		Enabled:       true,
		AutoAdaptNICs: !a.manualSingleNIC,
	}
	if a.scheme != nil {
		baseScheme = *a.scheme
	} else {
		if env.HasPrimary {
			baseScheme.WiredID, baseScheme.WiredName = env.PrimaryAdapter.ID, env.PrimaryAdapter.Name
		}
		if env.HasSecondary {
			baseScheme.WifiID, baseScheme.WifiName = env.SecondaryAdapter.ID, env.SecondaryAdapter.Name
		}
	}

	// Apply staged draft overrides to an in-memory working scheme.
	workingScheme := resolveSchemeAdapters(baseScheme, snapshot)
	if a.topo.Draft.ModeOverride != "" {
		workingScheme.Mode = a.topo.Draft.ModeOverride
	}
	if a.topo.Draft.PrimaryNICID != "" {
		if primaryAdapter, err := snapshot.Adapter(a.topo.Draft.PrimaryNICID); err == nil {
			oldPrimaryID, oldPrimaryName := workingScheme.WiredID, workingScheme.WiredName
			workingScheme.WiredID = primaryAdapter.ID
			workingScheme.WiredName = primaryAdapter.Name
			if workingScheme.WifiID == primaryAdapter.ID {
				workingScheme.WifiID = oldPrimaryID
				workingScheme.WifiName = oldPrimaryName
			}
			workingScheme.AutoAdaptNICs = false
		}
	}
	if a.topo.Draft.ProxyUplinkNICID != "" {
		if a.topo.Draft.ProxyUplinkNICID == "auto" {
			workingScheme.AutoAdaptNICs = true
			workingScheme = resolveSchemeAdapters(workingScheme, snapshot)
		} else if target, err := snapshot.Adapter(a.topo.Draft.ProxyUplinkNICID); err == nil {
			if target.ID == workingScheme.WiredID {
				workingScheme.WifiID, workingScheme.WifiName = "", ""
			} else {
				workingScheme.WifiID, workingScheme.WifiName = target.ID, target.Name
			}
			workingScheme.AutoAdaptNICs = false
		}
	}

	wiredDown, wifiDown, upstreamOnly := a.lineGateways.unavailableDetail(snapshot, workingScheme)
	effectiveMode, fallbackReason := resolveEffectiveModeWithGateways(a.engine.Store.Root, workingScheme, snapshot, settings, wiredDown, wifiDown)
	if upstreamOnly {
		if wiredDown && effectiveMode == "wifi" {
			fallbackReason = "有线线路无法连通外网，使用无线线路"
		} else if wifiDown && effectiveMode == "split" {
			fallbackReason = "备用无线线路无法连通外网，代理临时改走主线路"
		}
	}
	effectiveScheme := workingScheme
	effectiveScheme.Mode = effectiveMode
	effectiveScheme = effectiveSplitSchemeForGateways(effectiveScheme, snapshot, wiredDown, wifiDown)

	proxyEnabled := !settings.ProxyCoreDisabled && env.ProxyState != EnvProxyNotInstalled
	proxyOnline := proxyEnabled && env.ProxyState == EnvProxyTunnelOnline
	proxyActiveFlow := proxyEnabled && proxyOnline && effectiveMode != "wired"

	g := FlowGraph{
		Environment:        env,
		EffectiveMode:      effectiveMode,
		PersistedMode:      workingScheme.Mode,
		FallbackReason:     fallbackReason,
		WifiAutoFailover:   wifiDown && !wiredDown && effectiveMode == "split" && workingScheme.WifiID != "" && workingScheme.WifiID != workingScheme.WiredID,
		ProxyEnabled:       proxyEnabled,
		ProxyOnline:        proxyOnline,
		ProxyStatusLabel:   env.ProxyLabel,
		TraceHighlightNode: make(map[string]bool),
	}

	// Determine Direct NIC and Proxy Uplink NIC.
	directID, directName := effectiveScheme.WiredID, effectiveScheme.WiredName
	if effectiveMode == "wifi" && effectiveScheme.WifiID != "" {
		directID, directName = effectiveScheme.WifiID, effectiveScheme.WifiName
	} else if directID == "" && effectiveScheme.WifiID != "" {
		directID, directName = effectiveScheme.WifiID, effectiveScheme.WifiName
	}
	g.DirectNICID = directID
	g.DirectNICName = a.displayAdapterName(directName)

	proxyUplinkID, proxyUplinkName, _ := splitProxyAdapter(effectiveScheme, snapshot)
	if effectiveMode == "wifi" && effectiveScheme.WifiID != "" {
		proxyUplinkID, proxyUplinkName = effectiveScheme.WifiID, effectiveScheme.WifiName
	}
	if proxyUplinkID == "" {
		proxyUplinkID, proxyUplinkName = directID, directName
	}
	g.ProxyUplinkNICID = proxyUplinkID
	g.ProxyUplinkName = a.displayAdapterName(proxyUplinkName)

	// Collect physical NICs (Column 3), ordered by role & health.
	var nics []FlowNICNode
	for _, ad := range snapshot.Adapters {
		if !isPhysicalAdapter(ad) {
			continue
		}
		ipv4 := firstUsableAdapterIPv4(ad.Addresses)
		ipText := ""
		if ipv4.IsValid() {
			ipText = ipv4.String()
		}
		gwTarget, _ := defaultGatewayTarget(snapshot, ad.ID)
		gwText := ""
		if gwTarget.address.IsValid() {
			gwText = gwTarget.address.String()
		}
		hasDefault := gwTarget.address.IsValid()
		kindLabel := "物理网卡"
		switch ad.Kind {
		case "Ethernet":
			kindLabel = "有线"
		case "Wi-Fi":
			kindLabel = "无线"
		}
		health := nicHealthHealthy
		healthLabel := "在线 · 正常"
		switch {
		case !ad.Up:
			health = nicHealthOffline
			healthLabel = "已断开"
		case !hasDefault:
			health = nicHealthDegraded
			healthLabel = "仅内网（无默认网关）"
		case ad.ID == workingScheme.WiredID && wiredDown:
			health = nicHealthDown
			if upstreamOnly {
				healthLabel = "外网不通 · 已绕开"
			} else {
				healthLabel = "网关无应答 · 已绕开"
			}
		case ad.ID == workingScheme.WifiID && wifiDown:
			health = nicHealthDown
			if upstreamOnly {
				healthLabel = "外网不通 · 已绕开"
			} else {
				healthLabel = "网关无应答 · 已绕开"
			}
		}

		isPrimary := ad.ID == workingScheme.WiredID
		isSecondary := ad.ID != workingScheme.WiredID && ad.ID == workingScheme.WifiID
		nics = append(nics, FlowNICNode{
			ID:            ad.ID,
			NodeID:        topoNodeNICPref + ad.ID,
			Name:          ad.Name,
			DisplayName:   a.displayAdapterName(ad.Name),
			KindLabel:     kindLabel,
			IPv4:          ipText,
			Gateway:       gwText,
			Metric:        ad.Metric,
			Up:            ad.Up,
			HasDefault:    hasDefault,
			Health:        health,
			HealthLabel:   healthLabel,
			CarriesDirect: ad.ID == directID,
			CarriesProxy:  proxyActiveFlow && ad.ID == proxyUplinkID,
			IsPrimary:     isPrimary,
			IsSecondary:   isSecondary,
		})
	}
	sort.SliceStable(nics, func(i, j int) bool {
		rank := func(n FlowNICNode) int {
			if n.IsPrimary {
				return 0
			}
			if n.IsSecondary {
				return 1
			}
			if n.Up && n.HasDefault {
				return 2
			}
			if n.Up {
				return 3
			}
			return 4
		}
		ri, rj := rank(nics[i]), rank(nics[j])
		if ri != rj {
			return ri < rj
		}
		return nics[i].Metric < nics[j].Metric
	})
	for i := range nics {
		nics[i].Priority = i + 1
	}
	g.NICs = nics

	// Collect active non-proxy VPN tunnels (Column 2).
	proxyTunnelID := env.ProxyTunnel.Adapter.ID
	routeCountByAdapter := make(map[string][]string)
	for _, r := range snapshot.Routes {
		if r.Prefix == "0.0.0.0/0" || strings.HasPrefix(r.Prefix, "224.") || strings.HasPrefix(r.Prefix, "255.") || strings.HasPrefix(r.Prefix, "127.") {
			continue
		}
		if p, err := netip.ParsePrefix(r.Prefix); err == nil && p.Addr().Is4() && !p.Addr().IsMulticast() {
			routeCountByAdapter[r.InterfaceID] = append(routeCountByAdapter[r.InterfaceID], r.Prefix)
		}
	}
	for _, ad := range snapshot.Adapters {
		if !ad.Up || !adapterIsTunnel(ad) || ad.ID == proxyTunnelID {
			continue
		}
		ipv4 := firstUsableAdapterIPv4(ad.Addresses)
		ipText := ""
		if ipv4.IsValid() {
			ipText = ipv4.String()
		}
		cidrs := uniqueStrings(routeCountByAdapter[ad.ID])
		sort.Strings(cidrs)
		sample := cidrs
		if len(sample) > 6 {
			sample = sample[:6]
		}
		g.VPNs = append(g.VPNs, FlowVPNNode{
			ID:          ad.ID,
			NodeID:      topoNodeVPNPref + ad.ID,
			Name:        ad.Name,
			IPv4:        ipText,
			RouteCount:  len(cidrs),
			SampleCIDRs: sample,
		})
	}
	sort.SliceStable(g.VPNs, func(i, j int) bool { return g.VPNs[i].Name < g.VPNs[j].Name })

	// Collect draggable Program chips (Column 1).
	for _, prog := range a.programs {
		if !prog.Enabled {
			continue
		}
		g.TotalPrograms++
		mode := prog.Mode
		modified := false
		if override, ok := a.topo.Draft.ProgramModes[prog.ID]; ok {
			mode = override
			modified = override != prog.Mode
		}
		targetNode := topoNodeDirect
		targetText := "直连"
		if mode == "proxy" && proxyEnabled {
			targetNode = topoNodeProxy
			targetText = "代理"
		}
		g.ProgramChips = append(g.ProgramChips, FlowChip{
			ID:         prog.ID,
			Kind:       topoDragProgram,
			Label:      prog.Process,
			TargetNode: targetNode,
			TargetText: targetText,
			Modified:   modified,
		})
	}

	// Collect draggable Domain + user RouteRule chips (Column 1).
	for _, dom := range a.domainRules {
		if !dom.Enabled {
			continue
		}
		g.TotalRules++
		mode := dom.Mode
		modified := false
		if override, ok := a.topo.Draft.DomainModes[dom.ID]; ok {
			mode = override
			modified = override != dom.Mode
		}
		targetNode := topoNodeDirect
		targetText := "直连"
		if mode == "proxy" && proxyEnabled {
			targetNode = topoNodeProxy
			targetText = "代理"
		}
		g.DomainAndRuleChips = append(g.DomainAndRuleChips, FlowChip{
			ID:         dom.ID,
			Kind:       topoDragDomain,
			Label:      dom.Target,
			TargetNode: targetNode,
			TargetText: targetText,
			Modified:   modified,
		})
	}
	for _, rr := range a.routeRules {
		if !rr.Enabled {
			continue
		}
		g.TotalRules++
		if rr.BuiltIn {
			continue
		}
		targetID, targetName := rr.TargetID, rr.TargetName
		modified := false
		if override, ok := a.topo.Draft.RouteRuleTargets[rr.ID]; ok {
			targetID, targetName = override.ID, override.Name
			modified = targetID != rr.TargetID
		}
		targetNode := topoNodeDirect
		if targetID != "" {
			if ad, err := snapshot.Adapter(targetID); err == nil && adapterIsTunnel(ad) && ad.ID != proxyTunnelID {
				targetNode = topoNodeVPNPref + targetID
			} else if targetID != directID {
				targetNode = topoNodeNICPref + targetID
			}
		}
		g.DomainAndRuleChips = append(g.DomainAndRuleChips, FlowChip{
			ID:         rr.ID,
			Kind:       topoDragRoute,
			Label:      rr.Match,
			TargetNode: targetNode,
			TargetText: a.displayAdapterName(fallbackText(targetName, "主线路")),
			Modified:   modified,
		})
	}

	// Build Flow Edges (Column 1 -> Column 2, Column 2 -> Column 3).
	draftEdge := a.topo.Draft.ModeOverride != "" || a.topo.Draft.ProxyCoreDisabled != nil || a.topo.Draft.ProxyUplinkNICID != "" || a.topo.Draft.PrimaryNICID != ""
	// 1. Default traffic -> Proxy (only when TUN is actually online) or Direct
	if proxyActiveFlow {
		g.Edges = append(g.Edges, FlowEdge{
			FromID: topoNodeDefault,
			ToID:   topoNodeProxy,
			Kind:   "proxy",
			Label:  "智能分流",
			Dashed: a.topo.Draft.ModeOverride != "" || a.topo.Draft.ProxyCoreDisabled != nil,
		})
	} else {
		g.Edges = append(g.Edges, FlowEdge{
			FromID: topoNodeDefault,
			ToID:   topoNodeDirect,
			Kind:   "direct",
			Label:  "系统直连",
			Dashed: a.topo.Draft.ModeOverride != "" || a.topo.Draft.ProxyCoreDisabled != nil,
		})
	}

	// 2. Programs -> Direct / Proxy (summarized cleanly so wires stay crisp)
	hasProgProxy, hasProgDirect := false, false
	for _, ch := range g.ProgramChips {
		if ch.TargetNode == topoNodeProxy {
			hasProgProxy = true
		} else {
			hasProgDirect = true
		}
	}
	if hasProgProxy && proxyActiveFlow {
		g.Edges = append(g.Edges, FlowEdge{FromID: topoNodePrograms, ToID: topoNodeProxy, Kind: "proxy", Dashed: len(a.topo.Draft.ProgramModes) > 0})
	}
	if hasProgDirect || (hasProgProxy && !proxyActiveFlow) {
		g.Edges = append(g.Edges, FlowEdge{FromID: topoNodePrograms, ToID: topoNodeDirect, Kind: "direct", Dashed: len(a.topo.Draft.ProgramModes) > 0})
	}

	// 3. Domain & Route Rules -> Direct / Proxy / VPNs
	hasRuleProxy, hasRuleDirect := false, false
	ruleVPNs := make(map[string]bool)
	for _, ch := range g.DomainAndRuleChips {
		switch {
		case ch.TargetNode == topoNodeProxy:
			hasRuleProxy = true
		case strings.HasPrefix(ch.TargetNode, topoNodeVPNPref):
			ruleVPNs[ch.TargetNode] = true
		default:
			hasRuleDirect = true
		}
	}
	if hasRuleProxy && proxyActiveFlow {
		g.Edges = append(g.Edges, FlowEdge{FromID: topoNodeRules, ToID: topoNodeProxy, Kind: "proxy", Dashed: len(a.topo.Draft.DomainModes) > 0})
	}
	if hasRuleDirect || g.TotalRules > 0 {
		g.Edges = append(g.Edges, FlowEdge{FromID: topoNodeRules, ToID: topoNodeDirect, Kind: "direct", Dashed: len(a.topo.Draft.RouteRuleTargets) > 0})
	}
	for vpnNodeID := range ruleVPNs {
		g.Edges = append(g.Edges, FlowEdge{FromID: topoNodeRules, ToID: vpnNodeID, Kind: "vpn", Dashed: len(a.topo.Draft.RouteRuleTargets) > 0})
	}
	// VPNs also auto-capture matching traffic from default traffic.
	for _, vpn := range g.VPNs {
		if vpn.RouteCount > 0 && !ruleVPNs[vpn.NodeID] {
			g.Edges = append(g.Edges, FlowEdge{FromID: topoNodeRules, ToID: vpn.NodeID, Kind: "vpn", Dashed: true})
		}
	}

	// 4. Column 2 -> Column 3 (Handlers -> Physical NICs)
	if proxyActiveFlow && g.ProxyUplinkNICID != "" {
		edgeKind := "proxy"
		edgeLabel := "代理出口"
		dashed := draftEdge
		if g.WifiAutoFailover {
			edgeKind = "failover"
			edgeLabel = "自动切回主线路"
			dashed = true
		}
		g.Edges = append(g.Edges, FlowEdge{
			FromID: topoNodeProxy,
			ToID:   topoNodeNICPref + g.ProxyUplinkNICID,
			Kind:   edgeKind,
			Label:  edgeLabel,
			Dashed: dashed,
		})
	}
	if g.DirectNICID != "" {
		g.Edges = append(g.Edges, FlowEdge{
			FromID: topoNodeDirect,
			ToID:   topoNodeNICPref + g.DirectNICID,
			Kind:   "direct",
			Label:  "主出口",
			Dashed: a.topo.Draft.PrimaryNICID != "",
		})
	}
	for _, vpn := range g.VPNs {
		if g.DirectNICID != "" {
			g.Edges = append(g.Edges, FlowEdge{
				FromID: vpn.NodeID,
				ToID:   topoNodeNICPref + g.DirectNICID,
				Kind:   "vpn",
				Dashed: false,
			})
		}
	}

	// Apply live path trace highlight if user typed a target in the tracer bar.
	a.applyTraceHighlight(&g, workingScheme)
	return g
}

func (a *App) applyTraceHighlight(g *FlowGraph, scheme DesktopScheme) {
	query := strings.TrimSpace(a.topo.TraceInput)
	if query == "" {
		a.topo.TraceLastInput = ""
		a.topo.TraceResult = nil
		return
	}
	if query != a.topo.TraceLastInput || a.topo.TraceResult == nil {
		res := SimulateRouting(a.engine.Store.Root, scheme, a.snapshot, query, "auto")
		a.topo.TraceLastInput = query
		a.topo.TraceResult = &res
	}
	res := a.topo.TraceResult
	if res == nil {
		return
	}
	g.TraceActive = true
	srcNode := topoNodeDefault
	switch res.Kind {
	case "process":
		srcNode = topoNodePrograms
	case "ip", "domain":
		if res.Matched != "" && res.Matched != "MATCH" && res.Matched != "系统路由" {
			srcNode = topoNodeRules
		}
	}
	midNode := topoNodeDirect
	if res.Line != "" && res.Line != "直连" && g.ProxyEnabled && g.EffectiveMode != "wired" {
		midNode = topoNodeProxy
	}
	// Check if matched adapter is a live VPN tunnel
	nicNode := ""
	for _, vpn := range g.VPNs {
		if strings.EqualFold(vpn.Name, res.Adapter) {
			midNode = vpn.NodeID
			if g.DirectNICID != "" {
				nicNode = topoNodeNICPref + g.DirectNICID
			}
			break
		}
	}
	if nicNode == "" {
		for _, nic := range g.NICs {
			if strings.EqualFold(nic.Name, res.Adapter) || strings.EqualFold(nic.DisplayName, res.Adapter) {
				nicNode = nic.NodeID
				break
			}
		}
	}
	if nicNode == "" {
		if midNode == topoNodeProxy && g.ProxyUplinkNICID != "" {
			nicNode = topoNodeNICPref + g.ProxyUplinkNICID
		} else if g.DirectNICID != "" {
			nicNode = topoNodeNICPref + g.DirectNICID
		}
	}

	g.TraceHighlightNode[srcNode] = true
	g.TraceHighlightNode[midNode] = true
	if nicNode != "" {
		g.TraceHighlightNode[nicNode] = true
	}

	matchedFirst := false
	matchedSecond := false
	for i := range g.Edges {
		e := &g.Edges[i]
		if e.FromID == srcNode && e.ToID == midNode {
			e.Highlighted = true
			matchedFirst = true
		} else if e.FromID == midNode && e.ToID == nicNode {
			e.Highlighted = true
			matchedSecond = true
		} else {
			e.Dimmed = true
		}
	}
	if !matchedFirst {
		g.Edges = append(g.Edges, FlowEdge{FromID: srcNode, ToID: midNode, Kind: "proxy", Highlighted: true})
	}
	if !matchedSecond && nicNode != "" {
		g.Edges = append(g.Edges, FlowEdge{FromID: midNode, ToID: nicNode, Kind: "proxy", Highlighted: true})
	}

	lineLabel := fallbackText(res.Line, "直连")
	adapterLabel := a.displayAdapterName(fallbackText(res.Adapter, g.DirectNICName))
	g.TraceSummary = fmt.Sprintf("%s → %s → %s", query, lineLabel, adapterLabel)
}

// applyTopologyDraft commits all staged drag-and-drop policy changes atomically
// and synchronizes the live Windows routes & proxy core in one pass.
func (a *App) applyTopologyDraft() {
	if a.busy || !a.topo.Draft.Dirty() {
		return
	}
	draft := a.topo.Draft
	a.topo.Draft.Reset()

	// 1. Update in-memory program & domain rules if changed
	policyChanged := false
	if len(draft.ProgramModes) > 0 {
		for i := range a.programs {
			if newMode, ok := draft.ProgramModes[a.programs[i].ID]; ok {
				a.programs[i].Mode = newMode
				if newMode == "proxy" && a.programs[i].ProxyGroup == "" {
					a.programs[i].ProxyGroup = a.defaultProxyGroup
				}
				policyChanged = true
			}
		}
	}
	if len(draft.DomainModes) > 0 {
		for i := range a.domainRules {
			if newMode, ok := draft.DomainModes[a.domainRules[i].ID]; ok {
				a.domainRules[i].Mode = newMode
				if newMode == "proxy" && a.domainRules[i].ProxyGroup == "" {
					a.domainRules[i].ProxyGroup = a.defaultProxyGroup
				}
				policyChanged = true
			}
		}
	}

	// 2. Update route rules if dragged to another NIC/VPN
	routeRulesChanged := false
	if len(draft.RouteRuleTargets) > 0 {
		for i := range a.routeRules {
			if target, ok := draft.RouteRuleTargets[a.routeRules[i].ID]; ok {
				a.routeRules[i].TargetID = target.ID
				a.routeRules[i].TargetName = target.Name
				routeRulesChanged = true
			}
		}
	}

	// 3. Update proxy core toggle if changed
	proxyCoreChanged := false
	newProxyDisabled := a.proxyCoreDisabled
	if draft.ProxyCoreDisabled != nil && *draft.ProxyCoreDisabled != a.proxyCoreDisabled {
		a.proxyCoreDisabled = *draft.ProxyCoreDisabled
		newProxyDisabled = *draft.ProxyCoreDisabled
		proxyCoreChanged = true
	}

	// 4. Update primary / proxy uplink adapter selection
	if draft.PrimaryNICID != "" {
		if ad, err := a.snapshot.Adapter(draft.PrimaryNICID); err == nil {
			oldWired := a.wired
			a.wired = ad.Name
			if a.wifi == ad.Name {
				a.wifi = oldWired
			}
			a.manualSingleNIC = a.wifi == "" || a.wifi == a.wired
			a.syncAdapterChoices()
		}
	}
	if draft.ProxyUplinkNICID != "" {
		if draft.ProxyUplinkNICID == "auto" {
			a.manualSingleNIC = false
			topo := DetectNetworkTopology(a.snapshot)
			if topo.HasPrimary {
				a.wired = topo.Primary.Name
			}
			if topo.HasSecondary && topo.Secondary.Name != a.wired {
				a.wifi = topo.Secondary.Name
			} else {
				a.wifi = ""
			}
			a.syncAdapterChoices()
		} else if ad, err := a.snapshot.Adapter(draft.ProxyUplinkNICID); err == nil {
			if ad.Name == a.wired {
				a.wifi = ""
				a.manualSingleNIC = true
			} else {
				a.wifi = ad.Name
				a.manualSingleNIC = false
			}
			a.syncAdapterChoices()
		}
	}

	targetMode := "split"
	if a.scheme != nil && a.scheme.Mode != "" {
		targetMode = a.scheme.Mode
	}
	if draft.ModeOverride != "" {
		targetMode = draft.ModeOverride
	}

	programsCopy := append([]ProgramRule(nil), a.programs...)
	domainsCopy := append([]DomainRule(nil), a.domainRules...)
	routesCopy := append([]RouteRule(nil), a.routeRules...)

	// Persist policy/rule/settings changes synchronously before triggering applyMode.
	if policyChanged {
		policy, _ := a.routingPolicyStore.Load()
		policy.Programs = programsCopy
		policy.DomainRules = domainsCopy
		if err := a.routingPolicyStore.Save(policy); err != nil {
			a.status = "保存分流策略失败：" + err.Error()
			return
		}
	}
	if routeRulesChanged {
		if err := a.ruleStore.Save(routesCopy); err != nil {
			a.status = "保存访问规则失败：" + err.Error()
			return
		}
	}
	if proxyCoreChanged {
		saved, err := a.appSettingsStore.Update(func(s *AppSettings) error {
			s.ProxyCoreDisabled = newProxyDisabled
			return nil
		})
		if err != nil {
			a.status = "保存代理开关失败：" + err.Error()
			return
		}
		a.applyAppSettings(saved)
	}

	a.applyMode(targetMode)
}
