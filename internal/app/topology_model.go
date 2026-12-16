package app

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	topoNodeDefault  = "src:default"
	topoNodePrograms = "src:programs"
	topoNodeRules    = "src:rules"
	topoNodeProxy    = "mid:proxy"
	topoNodeDirect   = "mid:direct"
	topoNodeVPNPref  = "mid:vpn:"
	topoNodeNICPref  = "nic:"
	topoGrpProgPref  = "grp:prog:"
	topoGrpRulePref  = "grp:rule:"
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
	Revision          uint64
	ModeOverride      string
	ProxyCoreDisabled *bool
	PrimaryNICID      string
	ProxyUplinkNICID  string // "" = unchanged, "auto" = automatic dual-NIC, or specific adapter ID
	ProgramModes      map[string]string
	DomainModes       map[string]string
	RouteRuleTargets  map[string]routeRuleTargetDraft
}

func (d *TopologyDraft) Reset() {
	rev := d.Revision + 1
	*d = TopologyDraft{Revision: rev}
}

func (d *TopologyDraft) SetModeOverride(mode string) {
	d.ModeOverride = mode
	d.Revision++
}

func (d *TopologyDraft) SetProxyCoreDisabled(disabled bool) {
	v := disabled
	d.ProxyCoreDisabled = &v
	d.Revision++
}

func (d *TopologyDraft) SetPrimaryNIC(id string) {
	d.PrimaryNICID = id
	d.Revision++
}

func (d *TopologyDraft) SetProxyUplinkNIC(id string) {
	d.ProxyUplinkNICID = id
	d.Revision++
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
	d.Revision++
}

func (d *TopologyDraft) SetDomainMode(id, mode string) {
	if d.DomainModes == nil {
		d.DomainModes = make(map[string]string)
	}
	d.DomainModes[id] = mode
	d.Revision++
}

func (d *TopologyDraft) SetRouteRuleTarget(id, targetID, targetName string) {
	if d.RouteRuleTargets == nil {
		d.RouteRuleTargets = make(map[string]routeRuleTargetDraft)
	}
	d.RouteRuleTargets[id] = routeRuleTargetDraft{ID: targetID, Name: targetName}
	d.Revision++
}

// TopologyWorkbenchState owns interactive canvas UI state on App.
type TopologyWorkbenchState struct {
	SelectedNodeID     string
	SelectedGroupKey   string
	DrawerGroupTarget  string // optional target node filter when opening rules/programs drawer from a sub-group
	DrawerGroupLabel   string
	DrawerOpen         bool
	ShowOfflineNICs    bool
	TraceInput         string
	TraceLastInput     string
	TracePendingInput  string
	TraceResult        *SimulationResult
	DrawerFilter       string
	DrawerRenameID     string
	DrawerRenameText   string
	QuickRuleInput     string
	QuickRuleMode      string // "proxy", "direct", or adapter ID
	Draft              TopologyDraft
	rulesRev           uint64
	traceTimerMu       sync.Mutex
	traceTimer         *time.Timer
	Anchors            map[string]topoAnchor
	AnchorsVersion     uint64
	CanvasOriginX      float32
	CanvasOriginY      float32
	cachedGraphKey     topoGraphCacheKey
	cachedGraphEgress  []EgressPreference
	cachedGraphValid   bool
	cachedGraph        FlowGraph
	cachedEdgeVersion  uint64
	cachedEdgeCount    int
	cachedEdgeCurves   []topoCachedEdge
}

const topoBezierSamples = 13

type topoGraphCacheKey struct {
	lastRefresh        string
	snapHash           uint64
	adaptersLen        int
	routesLen          int
	elevated           bool
	tunnelState        ProxyTunnelState
	tunnelAdapterID    string
	tunnelAdapterName  string
	tunnelAdapterLUID  uint64
	hasScheme          bool
	schemeMode         string
	schemeWiredID      string
	schemeWiredName    string
	schemeWifiID       string
	schemeWifiName     string
	schemeEnabled       bool
	schemeAutoAdapt     bool
	schemeProfileActive bool
	wired               string
	wifi               string
	wiredDisplay       string
	wifiDisplay        string
	adapterNamesRev    uint64
	proxyDisabled      bool
	autoFallback       bool
	proxyClientID      string
	proxyExeName       string
	proxyExePath       string
	flClashExePath     string
	probeProbedAt      int64
	probeCtrlOK        bool
	probeExe           string
	gatewayStamp       uint64
	programsLen        int
	domainsLen         int
	routeRulesLen      int
	rulesRev           uint64
	draftRevision      uint64
	draftChanges       int
	draftMode          string
	draftPrimary       string
	draftProxyUp       string
	draftProxyOff      int8 // -1 unset, 0 false, 1 true
	selectedNode       string
	selectedGroup      string
	drawerOpen         bool
	traceInput         string
	traceResultPresent bool
	traceResultInput   string
	traceResultKind    string
	traceResultMatched string
	traceResultLine    string
	traceResultAdapter string
}

type topoCachedEdge struct {
	sx, sy, c1x, c1y, c2x, c2y, ex, ey float32
	pts                                [topoBezierSamples][2]float32
	kind                               string
	dashed                             bool
	highlighted                        bool
	dimmed                             bool
	trafficBPS                         float64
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

// FlowRuleGroup partitions source rules by their actual destination handler or
// VPN tunnel so each destination renders its own labelled lane and dedicated curve.
type FlowRuleGroup struct {
	Key        string // anchor ID: grp:prog:<target> or grp:rule:<target>
	TargetNode string
	TargetName string
	Kind       string // "proxy", "direct", "vpn"
	Chips      []FlowChip
	Modified   bool
}

// FlowVPNNode represents one live non-proxy VPN tunnel detected on the host.
type FlowVPNNode struct {
	ID          string
	NodeID      string
	Name        string
	DisplayName string
	IPv4        string
	RouteCount  int
	SampleCIDRs []string
	TrafficBPS  float64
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
	TrafficBPS    float64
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
	TrafficBPS  float64
}

// FlowGraph is the complete pure snapshot rendered by the 3-column topology canvas.
type FlowGraph struct {
	Environment        NetworkEnvironment
	EffectiveMode      string // "split", "wired", "wifi"
	PersistedMode      string
	FallbackReason     string
	WifiAutoFailover   bool
	ProxyFeatureEnabled bool
	ProxyEnabled        bool
	ProxyOnline         bool
	ProxyStatusLabel    string
	ProxyNodeTitle      string
	ProxyTrafficBPS     float64
	ProxyUplinkNICID   string
	ProxyUplinkName    string
	DirectNICID        string
	DirectNICName      string
	DirectTrafficBPS   float64
	ProgramChips       []FlowChip
	DomainAndRuleChips []FlowChip
	ProgramGroups      []FlowRuleGroup
	RuleGroups         []FlowRuleGroup
	TotalPrograms      int
	TotalRules         int
	VPNs               []FlowVPNNode
	NICs               []FlowNICNode
	Edges              []FlowEdge
	TraceActive        bool
	TraceHighlightNode map[string]bool
	TraceSummary       string
	hasTraffic         bool
}

func rawEgressPrefsEqual(a, b []EgressPreference) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// BuildFlowGraph constructs (or returns the cached) live 3-column network
// topology from current Windows state, saved rules, gateway health, and any
// staged drag-and-drop draft. Purely in-memory: zero disk or HTTP I/O on UI thread.
func (a *App) BuildFlowGraph() FlowGraph {
	snapshot := a.snapshot
	settings := a.appSettings
	settings.ProxyCoreDisabled = a.proxyCoreDisabled
	if a.topo.Draft.ProxyCoreDisabled != nil {
		settings.ProxyCoreDisabled = *a.topo.Draft.ProxyCoreDisabled
	}

	baseScheme := DesktopScheme{
		Mode:          "split",
		Enabled:       true,
		AutoAdaptNICs: !a.manualSingleNIC,
	}
	if a.scheme != nil {
		baseScheme = *a.scheme
	}

	var draftProxyOff int8 = -1
	if a.topo.Draft.ProxyCoreDisabled != nil {
		if *a.topo.Draft.ProxyCoreDisabled {
			draftProxyOff = 1
		} else {
			draftProxyOff = 0
		}
	}
	tunnel := a.cachedProxyTunnel()
	traceResPresent := false
	traceResInput, traceResKind, traceResMatched, traceResLine, traceResAdapter := "", "", "", "", ""
	if a.topo.TraceResult != nil {
		traceResPresent = true
		traceResInput = a.topo.TraceResult.Input
		traceResKind = a.topo.TraceResult.Kind
		traceResMatched = a.topo.TraceResult.Matched
		traceResLine = a.topo.TraceResult.Line
		traceResAdapter = a.topo.TraceResult.Adapter
	}
	cacheKey := topoGraphCacheKey{
		lastRefresh:        a.lastRefresh,
		snapHash:           uiCacheSnapshotHash(snapshot),
		adaptersLen:        len(snapshot.Adapters),
		routesLen:          len(snapshot.Routes),
		elevated:           snapshot.Elevated,
		tunnelState:        tunnel.State,
		tunnelAdapterID:    tunnel.Adapter.ID,
		tunnelAdapterName:  tunnel.Adapter.Name,
		tunnelAdapterLUID:  tunnel.Adapter.LUID,
		hasScheme:          a.scheme != nil,
		schemeMode:         baseScheme.Mode,
		schemeWiredID:      baseScheme.WiredID,
		schemeWiredName:    baseScheme.WiredName,
		schemeWifiID:       baseScheme.WifiID,
		schemeWifiName:     baseScheme.WifiName,
		schemeEnabled:       baseScheme.Enabled,
		schemeAutoAdapt:     baseScheme.AutoAdaptNICs,
		schemeProfileActive: profileConfigured(baseScheme),
		wired:               a.wired,
		wifi:               a.wifi,
		wiredDisplay:       a.wiredDisplayName,
		wifiDisplay:        a.wifiDisplayName,
		adapterNamesRev:    a.adapterNamesRev,
		proxyDisabled:      settings.ProxyCoreDisabled,
		autoFallback:       settings.AutoFallback,
		proxyClientID:      settings.ProxyClientID,
		proxyExeName:       settings.ProxyExecutableName,
		proxyExePath:       settings.ProxyExecutablePath,
		flClashExePath:     settings.FlClashExePath,
		probeProbedAt:      a.envProbe.ProbedAt.UnixNano(),
		probeCtrlOK:        a.envProbe.ControllerOK,
		probeExe:           a.envProbe.ExecutablePath,
		gatewayStamp:       a.lineGateways.stateStamp(),
		programsLen:        len(a.programs),
		domainsLen:         len(a.domainRules),
		routeRulesLen:      len(a.routeRules),
		rulesRev:           a.topo.rulesRev,
		draftRevision:      a.topo.Draft.Revision,
		draftChanges:       a.topo.Draft.ChangeCount(),
		draftMode:          a.topo.Draft.ModeOverride,
		draftPrimary:       a.topo.Draft.PrimaryNICID,
		draftProxyUp:       a.topo.Draft.ProxyUplinkNICID,
		draftProxyOff:      draftProxyOff,
		selectedNode:       a.topo.SelectedNodeID,
		selectedGroup:      a.topo.SelectedGroupKey,
		drawerOpen:         a.topo.DrawerOpen,
		traceInput:         strings.TrimSpace(a.topo.TraceInput),
		traceResultPresent: traceResPresent,
		traceResultInput:   traceResInput,
		traceResultKind:    traceResKind,
		traceResultMatched: traceResMatched,
		traceResultLine:    traceResLine,
		traceResultAdapter: traceResAdapter,
	}
	if a.topo.cachedGraphValid && a.topo.cachedGraphKey == cacheKey && rawEgressPrefsEqual(a.topo.cachedGraphEgress, baseScheme.DefaultEgress) {
		a.refreshFlowGraphTraffic(&a.topo.cachedGraph)
		return a.topo.cachedGraph
	}

	env := EvaluateNetworkEnvironmentWithTunnel(snapshot, settings, tunnel, a.envProbe)

	if a.scheme == nil {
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
			if len(workingScheme.DefaultEgress) > 0 {
				if reordered := EgressOrderWithFirst(workingScheme.DefaultEgress, primaryAdapter.ID); len(reordered) > 0 {
					workingScheme.DefaultEgress = reordered
				} else {
					workingScheme.DefaultEgress = append([]EgressPreference{{ID: primaryAdapter.ID, Name: primaryAdapter.Name}}, workingScheme.DefaultEgress...)
				}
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
				if len(workingScheme.DefaultEgress) > 0 {
					workingScheme.DefaultEgress = egressOrderWithSecondary(workingScheme.DefaultEgress, workingScheme.WiredID, target.ID, target.Name)
				}
			}
			workingScheme.AutoAdaptNICs = false
		}
	}

	wiredDown, wifiDown, upstreamOnly := a.lineGateways.unavailableDetail(snapshot, workingScheme)
	controllerOK := a.envProbe.ControllerOK || tunnel.State == ProxyTunnelOnline
	effectiveMode, fallbackReason := resolveEffectiveModeInMemory(workingScheme, snapshot, settings, tunnel, controllerOK, wiredDown, wifiDown)
	if upstreamOnly {
		if wiredDown && effectiveMode == "wifi" {
			fallbackReason = primaryFailoverReason(snapshot, workingScheme, true, true)
		} else if wifiDown && effectiveMode == "split" {
			fallbackReason = secondaryFailoverReason(snapshot, workingScheme, settings, true)
		}
	}
	// When the primary NIC is simply unplugged (e.g. a laptop using Wi-Fi with no
	// cable attached) and another physical NIC carries traffic normally, do not
	// show a persistent warning banner; reserve the notice strip for genuine
	// outages (offline, fake-online gateway/upstream failures, or proxy errors).
	if effectiveMode == "wifi" && !wiredDown {
		fallbackReason = ""
	}
	effectiveScheme := workingScheme
	effectiveScheme.Mode = effectiveMode
	effectiveScheme = effectiveSplitSchemeForGateways(effectiveScheme, snapshot, wiredDown, wifiDown)

	proxyEnabled := !settings.ProxyCoreDisabled && env.ProxyState != EnvProxyNotInstalled
	proxyOnline := proxyEnabled && env.ProxyState == EnvProxyTunnelOnline
	proxyActiveFlow := proxyEnabled && proxyOnline && effectiveMode != "wired"

	g := FlowGraph{
		Environment:         env,
		EffectiveMode:       effectiveMode,
		PersistedMode:       workingScheme.Mode,
		FallbackReason:      fallbackReason,
		WifiAutoFailover:    wifiDown && !wiredDown && effectiveMode == "split" && workingScheme.WifiID != "" && workingScheme.WifiID != workingScheme.WiredID,
		ProxyFeatureEnabled: !settings.ProxyCoreDisabled,
		ProxyEnabled:        proxyEnabled,
		ProxyOnline:         proxyOnline,
		ProxyStatusLabel:    env.ProxyLabel,
		ProxyNodeTitle:      a.activeProxyNodeTitle(),
		TraceHighlightNode:  make(map[string]bool),
	}

	// Determine Direct NIC and Proxy Uplink NIC.
	directID, directName := effectiveScheme.WiredID, effectiveScheme.WiredName
	if effectiveMode == "wifi" && effectiveScheme.WifiID != "" {
		directID, directName = effectiveScheme.WifiID, effectiveScheme.WifiName
	} else if directID == "" && effectiveScheme.WifiID != "" {
		directID, directName = effectiveScheme.WifiID, effectiveScheme.WifiName
	}
	g.DirectNICID = directID
	g.DirectNICName = a.topologyAdapterLabelByID(directID, directName)

	proxyUplinkID, proxyUplinkName, _ := splitProxyAdapter(effectiveScheme, snapshot)
	if effectiveMode == "wifi" && effectiveScheme.WifiID != "" {
		proxyUplinkID, proxyUplinkName = effectiveScheme.WifiID, effectiveScheme.WifiName
	}
	if proxyUplinkID == "" {
		proxyUplinkID, proxyUplinkName = directID, directName
	}
	g.ProxyUplinkNICID = proxyUplinkID
	g.ProxyUplinkName = a.topologyAdapterLabelByID(proxyUplinkID, proxyUplinkName)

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
			DisplayName:   a.topologyAdapterLabelByID(ad.ID, ad.Name),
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
	// Order physical NICs by explicit DefaultEgress priority when configured,
	// otherwise use online-first RecommendedPhysicalOrder so Topology Column 3
	// always matches the top bar pills and Settings priority list.
	egressOrderRank := make(map[string]int)
	if len(workingScheme.DefaultEgress) > 0 {
		for idx, pref := range EffectiveEgressOrder(snapshot, workingScheme.DefaultEgress) {
			egressOrderRank[pref.ID] = idx
		}
	} else {
		for idx, pref := range RecommendedPhysicalOrder(snapshot) {
			egressOrderRank[pref.ID] = idx
		}
	}
	sort.SliceStable(nics, func(i, j int) bool {
		if a.topo.Draft.PrimaryNICID != "" {
			if nics[i].ID == a.topo.Draft.PrimaryNICID && nics[j].ID != a.topo.Draft.PrimaryNICID {
				return true
			}
			if nics[j].ID == a.topo.Draft.PrimaryNICID && nics[i].ID != a.topo.Draft.PrimaryNICID {
				return false
			}
		}
		if len(egressOrderRank) > 0 {
			ri, oki := egressOrderRank[nics[i].ID]
			rj, okj := egressOrderRank[nics[j].ID]
			if oki && okj && ri != rj {
				return ri < rj
			}
			if oki != okj {
				return oki
			}
		}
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
	vpnIndexByID := make(map[string]int, 4)
	vpnAdapterIndices := make([]int, 0, 4)
	for i, ad := range snapshot.Adapters {
		if !ad.Up || !adapterIsTunnel(ad) || ad.ID == proxyTunnelID {
			continue
		}
		vpnIndexByID[ad.ID] = len(vpnAdapterIndices)
		vpnAdapterIndices = append(vpnAdapterIndices, i)
	}
	if len(vpnAdapterIndices) > 0 {
		type parsedVPNRoute struct {
			cidr string
			bits int
		}
		routesByVPN := make([][]parsedVPNRoute, len(vpnAdapterIndices))
		seenByVPN := make([]map[string]struct{}, len(vpnAdapterIndices))
		for _, r := range snapshot.Routes {
			vpnSlot, ok := vpnIndexByID[r.InterfaceID]
			if !ok {
				continue
			}
			if r.Prefix == "0.0.0.0/0" || strings.HasPrefix(r.Prefix, "224.") || strings.HasPrefix(r.Prefix, "255.") || strings.HasPrefix(r.Prefix, "127.") || strings.HasPrefix(r.Prefix, "169.254.") {
				continue
			}
			seen := seenByVPN[vpnSlot]
			if seen == nil {
				seen = make(map[string]struct{}, 16)
				seenByVPN[vpnSlot] = seen
			}
			if _, dup := seen[r.Prefix]; dup {
				continue
			}
			if p, err := netip.ParsePrefix(r.Prefix); err == nil && p.Addr().Is4() && !p.Addr().IsMulticast() {
				// Skip subnet broadcast /32 host routes (e.g. 10.0.0.255/32) generated by Windows.
				if p.Bits() == 32 && p.Addr().As4()[3] == 255 {
					continue
				}
				seen[r.Prefix] = struct{}{}
				routesByVPN[vpnSlot] = append(routesByVPN[vpnSlot], parsedVPNRoute{
					cidr: r.Prefix,
					bits: p.Bits(),
				})
			}
		}
		for slot, adIdx := range vpnAdapterIndices {
			ad := snapshot.Adapters[adIdx]
			ipv4 := firstUsableAdapterIPv4(ad.Addresses)
			ipText := ""
			if ipv4.IsValid() {
				ipText = ipv4.String()
			}
			parsed := routesByVPN[slot]
			sort.SliceStable(parsed, func(i, j int) bool {
				if parsed[i].bits != parsed[j].bits {
					return parsed[i].bits < parsed[j].bits
				}
				return parsed[i].cidr < parsed[j].cidr
			})
			sampleN := min(len(parsed), 6)
			var sample []string
			if sampleN > 0 {
				sample = make([]string, sampleN)
				for i := 0; i < sampleN; i++ {
					sample[i] = parsed[i].cidr
				}
			}
			g.VPNs = append(g.VPNs, FlowVPNNode{
				ID:          ad.ID,
				NodeID:      topoNodeVPNPref + ad.ID,
				Name:        ad.Name,
				DisplayName: a.topologyAdapterLabelByID(ad.ID, ad.Name),
				IPv4:        ipText,
				RouteCount:  len(parsed),
				SampleCIDRs: sample,
			})
		}
		sort.SliceStable(g.VPNs, func(i, j int) bool { return g.VPNs[i].Name < g.VPNs[j].Name })
	}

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
		targetText := "系统直连"
		if mode == "proxy" && proxyActiveFlow {
			targetNode = topoNodeProxy
			targetText = "代理内核"
		} else if mode == "proxy" && proxyEnabled {
			targetText = "系统直连（代理待生效）"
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
		mode := dom.Mode
		modified := false
		if override, ok := a.topo.Draft.DomainModes[dom.ID]; ok {
			mode = override
			modified = override != dom.Mode
		}
		targetNode := topoNodeDirect
		targetText := "系统直连"
		if mode == "proxy" && proxyActiveFlow {
			targetNode = topoNodeProxy
			targetText = "代理内核"
		} else if mode == "proxy" && proxyEnabled {
			targetText = "系统直连（代理待生效）"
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
		if !rr.Enabled || rr.BuiltIn {
			continue
		}
		targetID, targetName := rr.TargetID, rr.TargetName
		modified := false
		if override, ok := a.topo.Draft.RouteRuleTargets[rr.ID]; ok {
			targetID, targetName = override.ID, override.Name
			modified = targetID != rr.TargetID
		}
		targetNode := topoNodeDirect
		targetText := "系统直连"
		resolvedVPN := ""
		resolvedVPNName := ""
		for _, vpn := range g.VPNs {
			if (targetID != "" && vpn.ID == targetID) || (targetName != "" && strings.EqualFold(vpn.Name, targetName)) {
				resolvedVPN = vpn.NodeID
				resolvedVPNName = fallbackText(vpn.DisplayName, vpn.Name)
				break
			}
		}
		if resolvedVPN != "" {
			targetNode = resolvedVPN
			targetText = resolvedVPNName
		} else if targetID != "" && targetID != directID {
			if ad, err := snapshot.Adapter(targetID); err == nil && isPhysicalAdapter(ad) {
				targetNode = topoNodeNICPref + ad.ID
				targetText = a.topologyAdapterLabelByID(ad.ID, ad.Name)
			}
		}
		g.DomainAndRuleChips = append(g.DomainAndRuleChips, FlowChip{
			ID:         rr.ID,
			Kind:       topoDragRoute,
			Label:      rr.Match,
			TargetNode: targetNode,
			TargetText: targetText,
			Modified:   modified,
		})
	}
	g.TotalRules = len(g.DomainAndRuleChips)

	g.ProgramGroups = buildFlowRuleGroups(topoGrpProgPref, g.ProgramChips)
	g.RuleGroups = buildFlowRuleGroups(topoGrpRulePref, g.DomainAndRuleChips)

	// Sample live per-interface throughput from Windows MIB_IF_ROW2 counters.
	now := time.Now()
	if proxyActiveFlow {
		g.ProxyTrafficBPS = a.traffic.BPS(now, proxyTunnelID, trafficMinBPSTunnel)
	}
	vpnBPSByNode := make(map[string]float64, len(g.VPNs))
	totalVPNBPS := 0.0
	for i := range g.VPNs {
		bps := a.traffic.BPS(now, g.VPNs[i].ID, trafficMinBPSTunnel)
		g.VPNs[i].TrafficBPS = bps
		vpnBPSByNode[g.VPNs[i].NodeID] = bps
		totalVPNBPS += bps
	}
	nicBPSByNode := make(map[string]float64, len(g.NICs))
	for i := range g.NICs {
		bps := a.traffic.BPS(now, g.NICs[i].ID, trafficMinBPSPhysical)
		g.NICs[i].TrafficBPS = bps
		nicBPSByNode[g.NICs[i].NodeID] = bps
	}
	// Subtract overlay tunnels carried on DirectNIC so VPN-only traffic lights up
	// the VPN curve without falsely animating "系统直连".
	directOverlayBPS := totalVPNBPS
	if proxyActiveFlow && g.ProxyUplinkNICID == g.DirectNICID {
		directOverlayBPS += g.ProxyTrafficBPS
	}
	directNICBPS := nicBPSByNode[topoNodeNICPref+g.DirectNICID]
	directBPS := directNICBPS - directOverlayBPS*1.12
	if directBPS < trafficMinBPSPhysical {
		directBPS = 0
	}
	g.DirectTrafficBPS = directBPS

	targetTrafficBPS := func(targetNode string) float64 {
		switch {
		case targetNode == topoNodeProxy:
			return g.ProxyTrafficBPS
		case targetNode == topoNodeDirect:
			return directBPS
		case strings.HasPrefix(targetNode, topoNodeVPNPref):
			return vpnBPSByNode[targetNode]
		case strings.HasPrefix(targetNode, topoNodeNICPref):
			return nicBPSByNode[targetNode]
		default:
			return 0
		}
	}

	// Build Flow Edges (Column 1 -> Column 2/3, Column 2 -> Column 3).
	draftEdge := a.topo.Draft.ModeOverride != "" || a.topo.Draft.ProxyCoreDisabled != nil || a.topo.Draft.ProxyUplinkNICID != "" || a.topo.Draft.PrimaryNICID != ""
	// 1. Default traffic -> Proxy (only when TUN is actually online) or Direct
	if proxyActiveFlow {
		g.Edges = append(g.Edges, FlowEdge{
			FromID:     topoNodeDefault,
			ToID:       topoNodeProxy,
			Kind:       "proxy",
			Label:      "智能分流",
			Dashed:     a.topo.Draft.ModeOverride != "" || a.topo.Draft.ProxyCoreDisabled != nil,
			TrafficBPS: g.ProxyTrafficBPS,
		})
	} else {
		g.Edges = append(g.Edges, FlowEdge{
			FromID:     topoNodeDefault,
			ToID:       topoNodeDirect,
			Kind:       "direct",
			Label:      "系统直连",
			Dashed:     a.topo.Draft.ModeOverride != "" || a.topo.Draft.ProxyCoreDisabled != nil,
			TrafficBPS: directBPS,
		})
	}

	// 2. Programs -> dedicated edge per actual destination group
	for _, grp := range g.ProgramGroups {
		g.Edges = append(g.Edges, FlowEdge{
			FromID:     grp.Key,
			ToID:       grp.TargetNode,
			Kind:       grp.Kind,
			Label:      fmt.Sprintf("%d", len(grp.Chips)),
			Dashed:     grp.Modified,
			TrafficBPS: targetTrafficBPS(grp.TargetNode),
		})
	}

	// 3. Domain & Route Rules -> dedicated edge ONLY to actual destination groups.
	vpnHasRuleGroup := make(map[string]bool, len(g.VPNs))
	for _, grp := range g.RuleGroups {
		if strings.HasPrefix(grp.TargetNode, topoNodeVPNPref) {
			vpnHasRuleGroup[grp.TargetNode] = true
		}
		g.Edges = append(g.Edges, FlowEdge{
			FromID:     grp.Key,
			ToID:       grp.TargetNode,
			Kind:       grp.Kind,
			Label:      fmt.Sprintf("%d", len(grp.Chips)),
			Dashed:     grp.Modified,
			TrafficBPS: targetTrafficBPS(grp.TargetNode),
		})
	}
	// 3b. Active VPN tunnels that automatically capture OS subnet routes without
	// explicit manual rules receive an auto-subnet inflow edge from Default
	// Traffic so traffic entering the VPN tunnel is always visually connected on
	// both sides with a smooth solid VPN curve (lighting up with pulses when live).
	for _, vpn := range g.VPNs {
		if vpnHasRuleGroup[vpn.NodeID] {
			continue
		}
		g.Edges = append(g.Edges, FlowEdge{
			FromID:     topoNodeDefault,
			ToID:       vpn.NodeID,
			Kind:       "vpn",
			Label:      "自动专网路由",
			Dashed:     false,
			TrafficBPS: vpn.TrafficBPS,
		})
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
		proxyEdgeBPS := g.ProxyTrafficBPS
		if proxyEdgeBPS <= 0 && g.ProxyUplinkNICID != g.DirectNICID {
			proxyEdgeBPS = nicBPSByNode[topoNodeNICPref+g.ProxyUplinkNICID]
		}
		g.Edges = append(g.Edges, FlowEdge{
			FromID:     topoNodeProxy,
			ToID:       topoNodeNICPref + g.ProxyUplinkNICID,
			Kind:       edgeKind,
			Label:      edgeLabel,
			Dashed:     dashed,
			TrafficBPS: proxyEdgeBPS,
		})
	}
	if g.DirectNICID != "" {
		g.Edges = append(g.Edges, FlowEdge{
			FromID:     topoNodeDirect,
			ToID:       topoNodeNICPref + g.DirectNICID,
			Kind:       "direct",
			Label:      "主出口",
			Dashed:     a.topo.Draft.PrimaryNICID != "",
			TrafficBPS: directBPS,
		})
	}
	for _, vpn := range g.VPNs {
		if g.DirectNICID != "" {
			g.Edges = append(g.Edges, FlowEdge{
				FromID:     vpn.NodeID,
				ToID:       topoNodeNICPref + g.DirectNICID,
				Kind:       "vpn",
				Dashed:     false,
				TrafficBPS: vpn.TrafficBPS,
			})
		}
	}

	// Apply live path trace highlight if user typed a target in the tracer bar,
	// otherwise highlight edges connected to the currently selected node or rule group.
	a.applyTraceHighlight(&g, workingScheme)
	a.applySelectionHighlight(&g)

	// Keep traffic sampler scoped strictly to visible topology adapters and prune
	// stale anchor entries for removed NICs/VPNs/rule groups.
	tracked := make([]string, 0, len(g.NICs)+len(g.VPNs)+1)
	if proxyTunnelID != "" {
		tracked = append(tracked, proxyTunnelID)
	}
	for _, nic := range g.NICs {
		tracked = append(tracked, nic.ID)
	}
	for _, vpn := range g.VPNs {
		tracked = append(tracked, vpn.ID)
	}
	a.traffic.SetTrackedAdapters(tracked)
	a.pruneTopoAnchors(g)

	hasTraffic := g.ProxyTrafficBPS > 0 || g.DirectTrafficBPS > 0
	if !hasTraffic {
		for i := range g.NICs {
			if g.NICs[i].TrafficBPS > 0 {
				hasTraffic = true
				break
			}
		}
	}
	if !hasTraffic {
		for i := range g.VPNs {
			if g.VPNs[i].TrafficBPS > 0 {
				hasTraffic = true
				break
			}
		}
	}
	if !hasTraffic {
		for i := range g.Edges {
			if g.Edges[i].TrafficBPS > 0 {
				hasTraffic = true
				break
			}
		}
	}
	g.hasTraffic = hasTraffic

	a.topo.cachedGraph = g
	a.topo.cachedGraphKey = cacheKey
	a.topo.cachedGraphEgress = append(a.topo.cachedGraphEgress[:0], baseScheme.DefaultEgress...)
	a.topo.cachedGraphValid = true
	a.topo.cachedEdgeVersion = 0 // refresh cached edge geometry on next paint
	return g
}

// refreshFlowGraphTraffic updates only the live TrafficBPS numbers on an
// already-built FlowGraph in O(NICs + VPNs + Edges) with zero allocations.
func (a *App) refreshFlowGraphTraffic(g *FlowGraph) {
	if !a.traffic.hasSamples.Load() {
		if !g.hasTraffic {
			return
		}
		g.ProxyTrafficBPS = 0
		g.DirectTrafficBPS = 0
		for i := range g.VPNs {
			g.VPNs[i].TrafficBPS = 0
		}
		for i := range g.NICs {
			g.NICs[i].TrafficBPS = 0
		}
		for i := range g.Edges {
			g.Edges[i].TrafficBPS = 0
		}
		g.hasTraffic = false
		return
	}
	now := time.Now()
	anyTraffic := false
	proxyActiveFlow := g.ProxyEnabled && g.ProxyOnline && g.EffectiveMode != "wired"
	proxyTunnelID := g.Environment.ProxyTunnel.Adapter.ID
	if proxyActiveFlow {
		g.ProxyTrafficBPS = a.traffic.BPS(now, proxyTunnelID, trafficMinBPSTunnel)
		if g.ProxyTrafficBPS > 0 {
			anyTraffic = true
		}
	} else {
		g.ProxyTrafficBPS = 0
	}
	totalVPNBPS := 0.0
	for i := range g.VPNs {
		bps := a.traffic.BPS(now, g.VPNs[i].ID, trafficMinBPSTunnel)
		g.VPNs[i].TrafficBPS = bps
		totalVPNBPS += bps
		if bps > 0 {
			anyTraffic = true
		}
	}
	directNICBPS := 0.0
	proxyUplinkNICBPS := 0.0
	for i := range g.NICs {
		bps := a.traffic.BPS(now, g.NICs[i].ID, trafficMinBPSPhysical)
		g.NICs[i].TrafficBPS = bps
		if bps > 0 {
			anyTraffic = true
		}
		if g.NICs[i].ID == g.DirectNICID {
			directNICBPS = bps
		}
		if g.NICs[i].ID == g.ProxyUplinkNICID {
			proxyUplinkNICBPS = bps
		}
	}
	directOverlayBPS := totalVPNBPS
	if proxyActiveFlow && g.ProxyUplinkNICID == g.DirectNICID {
		directOverlayBPS += g.ProxyTrafficBPS
	}
	directBPS := directNICBPS - directOverlayBPS*1.12
	if directBPS < trafficMinBPSPhysical {
		directBPS = 0
	} else {
		anyTraffic = true
	}
	g.DirectTrafficBPS = directBPS
	lookupNodeBPS := func(nodeID string) float64 {
		switch {
		case nodeID == topoNodeProxy:
			return g.ProxyTrafficBPS
		case nodeID == topoNodeDirect:
			return directBPS
		case strings.HasPrefix(nodeID, topoNodeVPNPref):
			for i := range g.VPNs {
				if g.VPNs[i].NodeID == nodeID {
					return g.VPNs[i].TrafficBPS
				}
			}
		case strings.HasPrefix(nodeID, topoNodeNICPref):
			for i := range g.NICs {
				if g.NICs[i].NodeID == nodeID {
					return g.NICs[i].TrafficBPS
				}
			}
		}
		return 0
	}
	for i := range g.Edges {
		e := &g.Edges[i]
		switch {
		case e.FromID == topoNodeProxy:
			bps := g.ProxyTrafficBPS
			if bps <= 0 && g.ProxyUplinkNICID != g.DirectNICID {
				bps = proxyUplinkNICBPS
			}
			e.TrafficBPS = bps
		case e.FromID == topoNodeDirect:
			e.TrafficBPS = directBPS
		case strings.HasPrefix(e.FromID, topoNodeVPNPref):
			e.TrafficBPS = lookupNodeBPS(e.FromID)
		case e.FromID == topoNodeDefault && strings.HasPrefix(e.ToID, topoNodeVPNPref):
			e.TrafficBPS = lookupNodeBPS(e.ToID)
		default:
			e.TrafficBPS = lookupNodeBPS(e.ToID)
		}
		if e.TrafficBPS > 0 {
			anyTraffic = true
		}
	}
	g.hasTraffic = anyTraffic
}

func (a *App) pruneTopoAnchors(g FlowGraph) {
	if len(a.topo.Anchors) == 0 {
		return
	}
	valid := make(map[string]struct{}, 8+len(g.NICs)+len(g.VPNs)+len(g.ProgramGroups)+len(g.RuleGroups))
	valid[topoNodeDefault] = struct{}{}
	valid[topoNodePrograms] = struct{}{}
	valid[topoNodeRules] = struct{}{}
	valid[topoNodeProxy] = struct{}{}
	valid[topoNodeDirect] = struct{}{}
	for _, n := range g.NICs {
		valid[n.NodeID] = struct{}{}
	}
	for _, v := range g.VPNs {
		valid[v.NodeID] = struct{}{}
	}
	for _, grp := range g.ProgramGroups {
		valid[grp.Key] = struct{}{}
	}
	for _, grp := range g.RuleGroups {
		valid[grp.Key] = struct{}{}
	}
	for k := range a.topo.Anchors {
		if _, ok := valid[k]; !ok {
			delete(a.topo.Anchors, k)
		}
	}
}

func buildFlowRuleGroups(prefix string, chips []FlowChip) []FlowRuleGroup {
	if len(chips) == 0 {
		return nil
	}
	byTarget := make(map[string]*FlowRuleGroup)
	order := make([]string, 0, 4)
	for _, ch := range chips {
		grp, ok := byTarget[ch.TargetNode]
		if !ok {
			kind := "direct"
			if ch.TargetNode == topoNodeProxy {
				kind = "proxy"
			} else if strings.HasPrefix(ch.TargetNode, topoNodeVPNPref) {
				kind = "vpn"
			}
			grp = &FlowRuleGroup{
				Key:        prefix + ch.TargetNode,
				TargetNode: ch.TargetNode,
				TargetName: fallbackText(ch.TargetText, "系统直连"),
				Kind:       kind,
			}
			byTarget[ch.TargetNode] = grp
			order = append(order, ch.TargetNode)
		}
		grp.Chips = append(grp.Chips, ch)
		if ch.Modified {
			grp.Modified = true
		}
	}
	groups := make([]FlowRuleGroup, 0, len(order))
	for _, target := range order {
		groups = append(groups, *byTarget[target])
	}
	rank := func(grp FlowRuleGroup) int {
		switch {
		case grp.TargetNode == topoNodeProxy:
			return 0
		case grp.TargetNode == topoNodeDirect:
			return 1
		case strings.HasPrefix(grp.TargetNode, topoNodeVPNPref):
			return 2
		default:
			return 3
		}
	}
	sort.SliceStable(groups, func(i, j int) bool {
		ri, rj := rank(groups[i]), rank(groups[j])
		if ri != rj {
			return ri < rj
		}
		return groups[i].TargetName < groups[j].TargetName
	})
	return groups
}

// applySelectionHighlight dims unrelated edges when the user selects a specific
// destination sub-group, tunnel, handler, or NIC so its path stands out clearly.
func (a *App) applySelectionHighlight(g *FlowGraph) {
	if g.TraceActive || !a.topo.DrawerOpen {
		return
	}
	focus := a.topo.SelectedGroupKey
	if focus == "" {
		focus = a.topo.SelectedNodeID
	}
	if focus == "" {
		return
	}
	matched := make([]bool, len(g.Edges))
	anyMatch := false

	// Collect directly incident edges and 2-hop continuation for selected sub-group or middle node.
	var midFocus string
	if strings.HasPrefix(focus, topoGrpProgPref) {
		midFocus = strings.TrimPrefix(focus, topoGrpProgPref)
	} else if strings.HasPrefix(focus, topoGrpRulePref) {
		midFocus = strings.TrimPrefix(focus, topoGrpRulePref)
	}

	for i, e := range g.Edges {
		hit := false
		switch {
		case focus == topoNodePrograms:
			hit = strings.HasPrefix(e.FromID, topoGrpProgPref)
		case focus == topoNodeRules:
			hit = strings.HasPrefix(e.FromID, topoGrpRulePref)
		case midFocus != "":
			hit = e.FromID == focus || e.FromID == midFocus
		default:
			hit = e.FromID == focus || e.ToID == focus
		}
		if hit {
			matched[i] = true
			anyMatch = true
		}
	}
	if !anyMatch {
		return
	}
	for i := range g.Edges {
		if matched[i] {
			g.Edges[i].Highlighted = true
		} else {
			g.Edges[i].Dimmed = true
		}
	}
}

func (a *App) applyTraceHighlight(g *FlowGraph, scheme DesktopScheme) {
	query := strings.TrimSpace(a.topo.TraceInput)
	if query == "" {
		a.topo.TraceLastInput = ""
		a.topo.TracePendingInput = ""
		a.topo.TraceResult = nil
		return
	}
	if query != a.topo.TraceLastInput || a.topo.TraceResult == nil {
		if a.win == nil {
			// Headless test mode: evaluate synchronously for deterministic assertions.
			res := SimulateRouting(a.engine.Store.Root, scheme, a.snapshot, query, "auto")
			a.topo.TraceLastInput = query
			a.topo.TraceResult = &res
		} else if a.topo.TracePendingInput != query {
			// Live GUI: debounce typing by 200ms and run off the UI thread so
			// rapid keystrokes never spawn dozens of concurrent simulations.
			a.topo.TracePendingInput = query
			root := a.engine.Store.Root
			snap := a.snapshot
			q := query
			a.topo.traceTimerMu.Lock()
			if a.topo.traceTimer != nil {
				a.topo.traceTimer.Stop()
			}
			a.topo.traceTimer = time.AfterFunc(200*time.Millisecond, func() {
				if a.isQuitting() {
					return
				}
				res := SimulateRouting(root, scheme, snap, q, "auto")
				a.postUI(func() {
					if strings.TrimSpace(a.topo.TraceInput) != q {
						return
					}
					a.topo.TraceLastInput = q
					a.topo.TracePendingInput = ""
					a.topo.TraceResult = &res
					a.topo.cachedGraphValid = false
				})
			})
			a.topo.traceTimerMu.Unlock()
		}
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
		if res.Matched != "" && res.Matched != "MATCH" && res.Matched != "系统路由" && res.Matched != "本地/内网直连" && res.Matched != "GEOIP,LAN,DIRECT" {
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
	srcEdgeMatch := func(fromID string) bool {
		if fromID == srcNode {
			return true
		}
		if srcNode == topoNodePrograms && strings.HasPrefix(fromID, topoGrpProgPref) {
			return true
		}
		if srcNode == topoNodeRules && strings.HasPrefix(fromID, topoGrpRulePref) {
			return true
		}
		return false
	}
	for i := range g.Edges {
		e := &g.Edges[i]
		if srcEdgeMatch(e.FromID) && e.ToID == midNode {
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
// topologyAdapterLabel prefers the real OS adapter name (e.g. "以太网", "WLAN")
// over generic legacy slot names ("主线路", "无线线路", "备用线路") so multi-NIC
// topologies always distinguish every physical NIC clearly.
func (a *App) topologyAdapterLabel(actual string) string {
	actual = strings.TrimSpace(actual)
	if actual == "" {
		return ""
	}
	custom := strings.TrimSpace(a.displayAdapterName(actual))
	if isGenericLegacySlotLabel(custom) {
		return actual
	}
	return custom
}

func (a *App) topologyAdapterLabelByID(id, actual string) string {
	if custom := a.adapterCustomName(id); custom != "" {
		return custom
	}
	return a.topologyAdapterLabel(actual)
}

func (s *TopologyWorkbenchState) stopTraceTimer() {
	s.traceTimerMu.Lock()
	if s.traceTimer != nil {
		s.traceTimer.Stop()
		s.traceTimer = nil
	}
	s.traceTimerMu.Unlock()
}

func egressOrderWithSecondary(order []EgressPreference, primaryID, secondaryID, secondaryName string) []EgressPreference {
	normalized := normalizeEgressPreferences(order)
	if len(normalized) == 0 || secondaryID == "" || secondaryID == primaryID {
		return normalized
	}
	var primaryPref *EgressPreference
	var secondaryPref *EgressPreference
	rest := make([]EgressPreference, 0, len(normalized))
	for _, pref := range normalized {
		p := pref
		switch pref.ID {
		case primaryID:
			primaryPref = &p
		case secondaryID:
			secondaryPref = &p
		default:
			rest = append(rest, p)
		}
	}
	if secondaryPref == nil {
		secondaryPref = &EgressPreference{ID: secondaryID, Name: secondaryName}
	}
	out := make([]EgressPreference, 0, len(normalized)+1)
	if primaryPref != nil {
		out = append(out, *primaryPref)
	}
	out = append(out, *secondaryPref)
	out = append(out, rest...)
	return out
}

func (a *App) applyTopologyDraft() {
	if a.busy || !a.topo.Draft.Dirty() {
		return
	}
	draft := a.topo.Draft

	// 1. Build candidate rule/policy/settings snapshots and validate/persist
	// BEFORE clearing the draft or mutating in-memory UI state, so any
	// validation or I/O error keeps UI and disk completely aligned.
	nextPrograms := append([]ProgramRule(nil), a.programs...)
	nextDomains := append([]DomainRule(nil), a.domainRules...)
	policyChanged := false
	if len(draft.ProgramModes) > 0 {
		for i := range nextPrograms {
			if newMode, ok := draft.ProgramModes[nextPrograms[i].ID]; ok {
				nextPrograms[i].Mode = newMode
				if newMode == "proxy" && nextPrograms[i].ProxyGroup == "" {
					nextPrograms[i].ProxyGroup = a.defaultProxyGroup
				}
				policyChanged = true
			}
		}
	}
	if len(draft.DomainModes) > 0 {
		for i := range nextDomains {
			if newMode, ok := draft.DomainModes[nextDomains[i].ID]; ok {
				nextDomains[i].Mode = newMode
				if newMode == "proxy" && nextDomains[i].ProxyGroup == "" {
					nextDomains[i].ProxyGroup = a.defaultProxyGroup
				}
				policyChanged = true
			}
		}
	}

	nextRoutes := append([]RouteRule(nil), a.routeRules...)
	routeRulesChanged := false
	if len(draft.RouteRuleTargets) > 0 {
		for i := range nextRoutes {
			if target, ok := draft.RouteRuleTargets[nextRoutes[i].ID]; ok {
				nextRoutes[i].TargetID = target.ID
				nextRoutes[i].TargetName = target.Name
				routeRulesChanged = true
			}
		}
	}

	proxyCoreChanged := false
	newProxyDisabled := a.proxyCoreDisabled
	if draft.ProxyCoreDisabled != nil && *draft.ProxyCoreDisabled != a.proxyCoreDisabled {
		newProxyDisabled = *draft.ProxyCoreDisabled
		proxyCoreChanged = true
	}

	if policyChanged {
		policy, _ := a.routingPolicyStore.Load()
		policy.Programs = nextPrograms
		policy.DomainRules = nextDomains
		if err := a.routingPolicyStore.Save(policy); err != nil {
			a.status = "保存分流策略失败：" + err.Error()
			return
		}
	}
	if routeRulesChanged {
		if err := a.ruleStore.Save(nextRoutes); err != nil {
			a.status = "保存访问规则失败：" + err.Error()
			return
		}
	}
	var savedSettings AppSettings
	if proxyCoreChanged {
		var err error
		savedSettings, err = a.appSettingsStore.Update(func(s *AppSettings) error {
			s.ProxyCoreDisabled = newProxyDisabled
			return nil
		})
		if err != nil {
			a.status = "保存代理开关失败：" + err.Error()
			return
		}
	}

	// All persistence succeeded: commit in-memory state and clear draft.
	a.topo.Draft.Reset()
	if policyChanged {
		a.programs = nextPrograms
		a.domainRules = nextDomains
		a.topo.rulesRev++
	}
	if routeRulesChanged {
		a.routeRules = nextRoutes
		a.topo.rulesRev++
	}
	if proxyCoreChanged {
		a.applyAppSettings(savedSettings)
	}

	// Update primary / proxy uplink adapter selection (keeping egressEdit aligned).
	if draft.PrimaryNICID != "" {
		if ad, err := a.snapshot.Adapter(draft.PrimaryNICID); err == nil {
			oldWired := a.wired
			a.wired = ad.Name
			if a.wifi == ad.Name {
				a.wifi = oldWired
			}
			if ed := a.ensureEgressEditor(); ed != nil {
				_ = ed.SetPhysicalPrimary(a.snapshot, ad.ID, ad.Name)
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
			if ed := a.ensureEgressEditor(); ed != nil {
				_ = ed.ResetPhysicalOrder(a.snapshot, RecommendedPhysicalOrder(a.snapshot))
			}
			a.syncAdapterChoices()
		} else if ad, err := a.snapshot.Adapter(draft.ProxyUplinkNICID); err == nil {
			if ad.Name == a.wired {
				a.wifi = ""
				a.manualSingleNIC = true
			} else {
				a.wifi = ad.Name
				a.manualSingleNIC = false
				if ed := a.ensureEgressEditor(); ed != nil {
					primaryID := ""
					if wiredAd, wErr := a.named(a.wired); wErr == nil {
						primaryID = wiredAd.ID
					}
					if primaryID != "" {
						baseOrder := ed.Working
						if len(baseOrder) == 0 {
							baseOrder = RecommendedPhysicalOrder(a.snapshot)
						}
						_ = ed.ReplaceOrder(egressOrderWithSecondary(baseOrder, primaryID, ad.ID, ad.Name))
					}
				}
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

	a.applyMode(targetMode)
}
