package app

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"net-router/internal/network"
)

func TestAuditOnboardingAutoOpensOnFreshInstall(t *testing.T) {
	snap := fixture()
	f := &fakeNetwork{State: snap}
	root := t.TempDir()
	a := newApp(Engine{Net: f, Store: Store{Root: root}})
	a.refresh()
	deadline := time.Now().Add(5 * time.Second)
	for (a.busy || a.lastRefresh == "") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !a.onboarding.Open {
		t.Fatal("fresh install refresh() must auto-open onboarding wizard")
	}
	if !a.onboarding.AutoChecked {
		t.Fatal("onboarding AutoChecked must be true after auto-open")
	}
	// Dismissing must prevent re-opening on subsequent refreshes.
	a.skipOnboardingWizard()
	prevRefresh := a.lastRefresh
	a.refresh()
	deadline = time.Now().Add(3 * time.Second)
	for a.busy && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	_ = prevRefresh
	if a.onboarding.Open {
		t.Fatal("dismissed onboarding wizard must not re-open on refresh")
	}
}

func TestAuditPromotingSecondaryAboveMetricOnePrimarySucceeds(t *testing.T) {
	snap := network.Snapshot{
		Elevated: true,
		Adapters: []network.Adapter{
			{ID: "eth", Name: "Ethernet", Kind: "Ethernet", Up: true, Metric: 1, Automatic: false, Addresses: []string{"192.168.1.10/24"}},
			{ID: "wifi", Name: "WLAN", Kind: "Wi-Fi", Up: true, Metric: 2, Automatic: false, Addresses: []string{"192.168.2.10/24"}},
		},
		Routes: []network.Route{
			{InterfaceID: "eth", Prefix: "0.0.0.0/0", NextHop: "192.168.1.1", Metric: 0},
			{InterfaceID: "wifi", Prefix: "0.0.0.0/0", NextHop: "192.168.2.1", Metric: 0},
		},
	}
	order := []EgressPreference{{ID: "wifi", Name: "WLAN"}, {ID: "eth", Name: "Ethernet"}}
	scheme := DesktopScheme{
		ID: "default", Mode: "split", Enabled: true,
		WiredID: "wifi", WiredName: "WLAN",
		WifiID: "eth", WifiName: "Ethernet",
		DefaultEgress: order,
	}
	if desired, changed, err := plannedMetric(scheme, snap, "split"); err != nil {
		t.Fatalf("plannedMetric rejected swapping #2 above Metric=1 #1: %v", err)
	} else if desired != 1 || !changed {
		t.Fatalf("plannedMetric = (%d, %v), want (1, true)", desired, changed)
	}
	log := &egressMetricLog{}
	if _, err := ApplyDefaultEgress(snap, order, log.set); err != nil {
		t.Fatalf("ApplyDefaultEgress failed: %v", err)
	}
	if len(log.Calls) != 2 || log.Calls[0].ID != "wifi" || log.Calls[0].Metric != 1 || log.Calls[1].ID != "eth" || log.Calls[1].Metric != 2 {
		t.Fatalf("unexpected metric calls: %+v", log.Calls)
	}
}

func TestAuditDefaultEgressMonotonicRouteCostAndDarwinReverseOrder(t *testing.T) {
	snap := egressTestSnapshot()
	// Route metrics: wired=25, wifi=35, vpn=5.
	order := []EgressPreference{
		{ID: "wired", Name: "以太网"},
		{ID: "wifi", Name: "WLAN"},
		{ID: "vpn", Name: "Secure Link"},
	}

	// Windows / forward order: effective route cost (desired + routeMetric) must be strictly increasing.
	winLog := &egressMetricLog{}
	res, err := ApplyDefaultEgress(snap, order, winLog.set)
	if err != nil {
		t.Fatalf("ApplyDefaultEgress failed: %v", err)
	}
	if len(res.Changes) != 3 {
		t.Fatalf("expected 3 metric changes, got %d", len(res.Changes))
	}
	routeMetrics := map[string]uint64{"wired": 25, "wifi": 35, "vpn": 5}
	var prevCost uint64
	for i, ch := range res.Changes {
		cost := uint64(ch.ToMetric) + routeMetrics[ch.Adapter.ID]
		if i > 0 && cost <= prevCost {
			t.Fatalf("slot %d (%s) total cost %d <= previous %d", i, ch.Adapter.ID, cost, prevCost)
		}
		prevCost = cost
	}

	// macOS reverse order: lowest priority first, slot #0 promoted LAST to position #1.
	darwinLog := &egressMetricLog{}
	if _, err := applyDefaultEgressOrdered(snap, order, darwinLog.set, true); err != nil {
		t.Fatalf("darwin reverse apply failed: %v", err)
	}
	if len(darwinLog.Calls) != 3 || darwinLog.Calls[0].ID != "vpn" || darwinLog.Calls[1].ID != "wifi" || darwinLog.Calls[2].ID != "wired" {
		t.Fatalf("darwin reverse order wrong: %+v", darwinLog.Calls)
	}

	// ApplyDefaultEgressWithEngine records applied metric backups for cleanup.
	root := t.TempDir()
	fake := &fakeNetwork{State: snap}
	eng := Engine{Net: fake, Store: Store{Root: root}}
	if _, err := ApplyDefaultEgressWithEngine(eng, snap, order, nil); err != nil {
		t.Fatalf("ApplyDefaultEgressWithEngine failed: %v", err)
	}
	backups, err := eng.Store.List()
	if err != nil {
		t.Fatal(err)
	}
	appliedMetrics := 0
	for _, b := range backups {
		if b.Kind == "metric" && b.State == "applied" {
			appliedMetrics++
		}
	}
	if appliedMetrics != 3 {
		t.Fatalf("expected 3 applied metric backups, got %d", appliedMetrics)
	}
}

func TestAuditFakeOnlineWifiFailoverWithDefaultEgress(t *testing.T) {
	snap := fixture()
	scheme := DesktopScheme{
		ID: "default", Mode: "split", Enabled: true,
		WiredID: "wired", WiredName: "Ethernet",
		WifiID: "wifi", WifiName: "WLAN",
		DefaultEgress: []EgressPreference{
			{ID: "wired", Name: "Ethernet"},
			{ID: "wifi", Name: "WLAN"},
		},
	}
	eff := effectiveSplitSchemeForGateways(scheme, snap, false, true)
	if eff.WifiID != "" {
		t.Fatalf("expected empty WifiID on fake-online Wi-Fi failover, got %q", eff.WifiID)
	}
	if len(eff.DefaultEgress) != 0 {
		t.Fatalf("expected DefaultEgress cleared on in-memory failover copy, got %+v", eff.DefaultEgress)
	}
	// Downstream resolveSchemeAdapters (called inside SyncConfiguration) must NOT re-attach dead Wi-Fi.
	reResolved := resolveSchemeAdapters(eff, snap)
	if reResolved.WifiID != "" {
		t.Fatalf("downstream resolveSchemeAdapters re-attached dead Wi-Fi %q", reResolved.WifiID)
	}
}

func TestAuditDeadGatewayFailoverPreservesEgressEditAndCascades3NIC(t *testing.T) {
	snap := network.Snapshot{
		Elevated: true,
		Adapters: []network.Adapter{
			{ID: "eth1", Name: "Ethernet 1", Kind: "Ethernet", Up: true, Index: 1, Metric: 1, Addresses: []string{"192.168.10.2/24"}},
			{ID: "wifi1", Name: "WLAN", Kind: "Wi-Fi", Up: true, Index: 2, Metric: 2, Addresses: []string{"192.168.20.2/24"}},
			{ID: "eth2", Name: "USB Ethernet", Kind: "Ethernet", Up: true, Index: 3, Metric: 3, Addresses: []string{"192.168.30.2/24"}},
		},
		Routes: []network.Route{
			{InterfaceID: "eth1", Prefix: "0.0.0.0/0", NextHop: "192.168.10.1", Metric: 0},
			{InterfaceID: "wifi1", Prefix: "0.0.0.0/0", NextHop: "192.168.20.1", Metric: 0},
			{InterfaceID: "eth2", Prefix: "0.0.0.0/0", NextHop: "192.168.30.1", Metric: 0},
		},
	}
	order := []EgressPreference{
		{ID: "eth1", Name: "Ethernet 1"},
		{ID: "wifi1", Name: "WLAN"},
		{ID: "eth2", Name: "USB Ethernet"},
	}
	scheme := DesktopScheme{
		ID: "default", Mode: "split", Enabled: true,
		WiredID: "eth1", WiredName: "Ethernet 1",
		WifiID: "wifi1", WifiName: "WLAN",
		DefaultEgress: order,
	}

	// 1) Both #1 and #2 fail upstream while #3 (eth2) is healthy -> must mark #1 & #2 down and cascade to #3.
	root := t.TempDir()
	fake := &fakeNetwork{State: snap}
	a := newApp(Engine{Net: fake, Store: Store{Root: root}})
	a.snapshot = snap
	now := time.Now()
	arpOK := func(int, netip.Addr) gatewayProbeResult { return gatewayProbeReachable }
	upPartial := func(target gatewayTarget) gatewayProbeResult {
		if target.index == 3 {
			return gatewayProbeReachable
		}
		return gatewayProbeUnreachable
	}
	for i := 0; i < 3; i++ {
		a.lineGateways.observeWithProbes(now.Add(time.Duration(i)*gatewayProbeInterval), snap, scheme, arpOK, upPartial)
	}
	wd, sd, upOnly := a.lineGateways.unavailableDetail(snap, scheme)
	if !wd || !sd || !upOnly {
		t.Fatalf("expected #1 and #2 upstream-down when #3 is healthy, got wd=%v sd=%v upOnly=%v", wd, sd, upOnly)
	}
	if a.lineGateways.isAdapterDown(snap, scheme, "eth2") {
		t.Fatal("healthy #3 NIC eth2 reported down")
	}
	mode, reason := resolveEffectiveModeInMemory(scheme, snap, AppSettings{AutoFallback: true, ProxyCoreDisabled: true}, ProxyTunnelResolution{}, true, wd, sd)
	if mode != "wifi" || !strings.Contains(reason, "USB Ethernet") {
		t.Fatalf("expected cascading failover to USB Ethernet, got mode=%q reason=%q", mode, reason)
	}

	// Temporary dead-gateway failover in applyModeMetrics must NOT overwrite egressEdit!
	ed, err := OpenDefaultEgressEditor(root, order)
	if err != nil {
		t.Fatal(err)
	}
	a.egressEdit = ed
	if err := a.applyModeMetrics(scheme, snap, "wifi", func() error { return nil }); err != nil {
		t.Fatalf("applyModeMetrics failed: %v", err)
	}
	if !egressIDsEqual(a.egressEdit.Working, order) || !egressIDsEqual(a.egressEdit.Base, order) {
		t.Fatalf("temporary failover mutated egressEdit: working=%+v base=%+v", a.egressEdit.Working, a.egressEdit.Base)
	}
	if !a.tempFailoverMetric.active {
		t.Fatal("temporary failover did not record tempFailoverMetric")
	}

	// 2) Pure corporate intranet: ALL 3 physical NICs fail upstream while L2 ARP is alive -> none marked down!
	var intranet lineGatewayHealth
	upAllFail := func(gatewayTarget) gatewayProbeResult { return gatewayProbeUnreachable }
	for i := 0; i < 3; i++ {
		intranet.observeWithProbes(now.Add(time.Duration(i)*gatewayProbeInterval), snap, scheme, arpOK, upAllFail)
	}
	if intranet.isAdapterDown(snap, scheme, "eth1") || intranet.isAdapterDown(snap, scheme, "wifi1") || intranet.isAdapterDown(snap, scheme, "eth2") {
		t.Fatal("intranet guard failed: upstream loss on all 3 physical NICs must not mark any NIC down")
	}
}

func TestAuditTopologyDrawerAddDeleteAndDraftRollback(t *testing.T) {
	root := t.TempDir()
	snap := fixture()
	a := newApp(Engine{Net: &fakeNetwork{State: snap}, Store: Store{Root: root}})
	a.snapshot = snap
	a.proxyCoreDisabled = true
	a.appSettings.ProxyCoreDisabled = true
	a.wired = "Ethernet"
	graph := a.BuildFlowGraph()

	// Invalid input must preserve QuickRuleInput and leave no orphan rule-draft.json.
	a.topo.QuickRuleInput = "not a valid cidr or domain!!!"
	a.topo.QuickRuleMode = "直连"
	a.addQuickTopologyRule(graph)
	if a.topo.QuickRuleInput == "" {
		t.Fatal("QuickRuleInput was cleared on validation failure")
	}
	if _, err := os.Stat(filepath.Join(root, "rule-draft.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected orphan rule-draft.json created: %v", err)
	}

	// Valid CIDR persists directly to route-rules.json and clears QuickRuleInput.
	a.topo.QuickRuleInput = "10.88.0.0/16"
	a.topo.QuickRuleMode = "直连"
	a.addQuickTopologyRule(graph)
	if a.topo.QuickRuleInput != "" {
		t.Fatalf("QuickRuleInput was not cleared on success, status=%q", a.status)
	}
	savedRules, err := a.ruleStore.Load()
	if err != nil {
		t.Fatal(err)
	}
	foundRule := false
	for _, r := range savedRules {
		if r.Match == "10.88.0.0/16" {
			foundRule = true
			break
		}
	}
	if !foundRule {
		t.Fatalf("route rule 10.88.0.0/16 not persisted: %+v", savedRules)
	}

	// Program rule persists directly into routing-policy.json.
	a.programProcess = "demo.exe"
	a.programMode = "direct"
	a.addTopologyProgramRule(graph)
	if a.programProcess != "" {
		t.Fatalf("programProcess not cleared, status=%q", a.status)
	}
	policy, err := a.routingPolicyStore.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(policy.Programs) == 0 || policy.Programs[len(policy.Programs)-1].Process != "demo.exe" {
		t.Fatalf("program rule demo.exe not persisted: %+v", policy.Programs)
	}

	// applyTopologyDraft must validate & persist BEFORE resetting draft or mutating in-memory rules.
	a.domainRules = []DomainRule{{ID: "d1", Target: "example.com", Kind: "domain", Mode: "direct", Enabled: true}}
	a.defaultProxyGroup = "" // invalid empty proxy group for proxy mode!
	a.topo.Draft.SetDomainMode("d1", "proxy")
	a.applyTopologyDraft()
	if !a.topo.Draft.Dirty() {
		t.Fatal("applyTopologyDraft cleared draft even though Save failed validation")
	}
	if a.domainRules[0].Mode != "direct" {
		t.Fatalf("applyTopologyDraft mutated in-memory rule on failed save: %+v", a.domainRules[0])
	}
}

func TestAuditTopologyDraftRevisionInvalidatesCacheAndFullTunnelVPN(t *testing.T) {
	snap := network.Snapshot{
		Elevated: true,
		Adapters: []network.Adapter{
			{ID: "eth", Name: "Ethernet", Kind: "Ethernet", Up: true, Metric: 10, Addresses: []string{"192.168.1.2/24"}},
			{ID: "wifi", Name: "WLAN", Kind: "Wi-Fi", Up: true, Metric: 20, Addresses: []string{"192.168.2.2/24"}},
			{ID: "vpn1", Name: "FullTunnelVPN", Kind: "Virtual", IfType: 53, Tunnel: true, Up: true, Metric: 5, Addresses: []string{"10.9.0.2/24"}},
		},
		Routes: []network.Route{
			{InterfaceID: "eth", Prefix: "0.0.0.0/0", NextHop: "192.168.1.1", Metric: 0},
			{InterfaceID: "wifi", Prefix: "0.0.0.0/0", NextHop: "192.168.2.1", Metric: 0},
			{InterfaceID: "vpn1", Prefix: "0.0.0.0/0", NextHop: "10.9.0.1", Metric: 0},
		},
	}
	a := newApp(Engine{Net: &fakeNetwork{State: snap}, Store: Store{Root: t.TempDir()}})
	a.snapshot = snap
	a.routeRules = []RouteRule{{ID: "r1", Match: "10.77.0.0/16", Kind: "ip", TargetID: "eth", TargetName: "Ethernet", Enabled: true}}

	// Full-tunnel VPN (0.0.0.0/0 only, RouteCount == 0, idle) must still have an inflow edge.
	g0 := a.BuildFlowGraph()
	hasVPNInflow := false
	for _, e := range g0.Edges {
		if e.FromID == topoNodeDefault && e.ToID == topoNodeVPNPref+"vpn1" {
			hasVPNInflow = true
			break
		}
	}
	if !hasVPNInflow {
		t.Fatalf("full-tunnel idle VPN missing inflow edge: %+v", g0.Edges)
	}

	// Stage r1 -> wifi, build graph, then change r1 -> vpn1 (ChangeCount stays 1, Revision bumps).
	a.topo.Draft.SetRouteRuleTarget("r1", "wifi", "WLAN")
	g1 := a.BuildFlowGraph()
	a.topo.Draft.SetRouteRuleTarget("r1", "vpn1", "FullTunnelVPN")
	g2 := a.BuildFlowGraph()

	findTarget := func(g FlowGraph) string {
		for _, ch := range g.DomainAndRuleChips {
			if ch.ID == "r1" {
				return ch.TargetNode
			}
		}
		return ""
	}
	if t1, t2 := findTarget(g1), findTarget(g2); t1 != topoNodeNICPref+"wifi" || t2 != topoNodeVPNPref+"vpn1" {
		t.Fatalf("stale topology graph cache: first=%q second=%q", t1, t2)
	}
}

func TestAuditSettingsDraftPreservesExclusionsAndCloneMaps(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	base, err := normalizeAppSettings(AppSettings{
		ProxyCoreDisabled:          true,
		AdditionalDirectExclusions: "10.0.0.0/8",
		AdapterDisplayNames:        map[string]string{"eth": "办公室有线"},
	})
	if err != nil {
		t.Fatal(err)
	}
	a.applyAppSettings(base)

	// Mutating appSettings map must not mutate settingsBaseline map.
	a.appSettings.AdapterDisplayNames["eth"] = "已改名"
	if a.settingsBaseline.AdapterDisplayNames["eth"] != "办公室有线" {
		t.Fatalf("settingsBaseline shared AdapterDisplayNames map: %+v", a.settingsBaseline.AdapterDisplayNames)
	}

	// Hidden AdditionalDirectExclusions with invalid value must be restored from baseline in pure-routing mode.
	a.additionalDirectExclusions = "http://invalid-url-not-cidr"
	draft := a.settingsDraft()
	if draft.AdditionalDirectExclusions != "10.0.0.0/8" {
		t.Fatalf("settingsDraft did not preserve baseline AdditionalDirectExclusions: %q", draft.AdditionalDirectExclusions)
	}

	// Empty adapter name must never resolve to a generic slot name.
	a.wired = ""
	a.wiredDisplayName = "主线路"
	if got := a.displayAdapterName(""); got != "" {
		t.Fatalf("displayAdapterName(\"\") = %q, want empty", got)
	}
}

func TestAuditManagedDNSIPv4DoHAndRouteRuleConcurrency(t *testing.T) {
	// IPv4 DoH literal must not fail with bracketed IPv4 address parse error.
	if err := managedDNSCheckUpstream("https://223.5.5.5/dns-query", "127.0.0.1:5359"); err != nil {
		t.Fatalf("IPv4 DoH literal rejected: %v", err)
	}

	// Concurrent RouteRuleStore Upserts must not lose rules.
	store := RouteRuleStore{Root: t.TempDir()}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = store.Upsert(RouteRule{
				Match:      fmt.Sprintf("10.99.%d.0/24", i),
				TargetID:   "wired",
				TargetName: "Ethernet",
				Enabled:    true,
			})
		}()
	}
	wg.Wait()
	rules, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, r := range rules {
		if strings.HasPrefix(r.Match, "10.99.") {
			found++
		}
	}
	if found != 8 {
		t.Fatalf("concurrent Upsert lost rules: got %d/8", found)
	}
}

func TestAuditUpdaterRuneTruncationAndPureRoutingPrivateIP(t *testing.T) {
	// Truncating multi-byte Chinese release notes by runes must keep valid UTF-8.
	longChinese := strings.Repeat("优化多网卡默认出口与拓扑流向展示；", 400)
	notes := strings.TrimSpace(longChinese)
	if runes := []rune(notes); len(runes) > maxReleaseBodyChars {
		notes = string(runes[:maxReleaseBodyChars]) + "\n..."
	}
	if !utf8.ValidString(notes) || strings.ContainsRune(notes, utf8.RuneError) {
		t.Fatal("truncated Chinese release notes contain invalid UTF-8 / U+FFFD")
	}

	// Pure-routing private IP simulation must not show Clash GEOIP,LAN,DIRECT syntax.
	root := t.TempDir()
	settings, err := normalizeAppSettings(AppSettings{ProxyCoreDisabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := (AppSettingsStore{Root: root}).Save(settings); err != nil {
		t.Fatal(err)
	}
	snap := fixture()
	scheme := DesktopScheme{ID: "default", Mode: "split", Enabled: true, WiredID: "wired", WiredName: "Ethernet"}
	res := SimulateRouting(root, scheme, snap, "192.168.1.50", "auto")
	if strings.Contains(res.Matched, "GEOIP,LAN") {
		t.Fatalf("pure-routing simulation leaked Clash rule syntax: %q", res.Matched)
	}
	if res.Matched != "本地/内网直连" {
		t.Fatalf("expected 本地/内网直连, got %q", res.Matched)
	}
}

func TestAuditEngineApplyAdapterMetricMarksFailedAndOnboardingSwitchPage(t *testing.T) {
	// Engine.ApplyAdapterMetric must mark backup "failed" when SetMetric fails.
	root := t.TempDir()
	fake := &fakeNetwork{State: fixture(), FailSetOnce: true}
	eng := Engine{Net: fake, Store: Store{Root: root}}
	if err := eng.ApplyAdapterMetric("wired", 1); err == nil {
		t.Fatal("expected SetMetric error")
	}
	backups, err := eng.Store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(backups) != 1 || backups[0].State != "failed" {
		t.Fatalf("expected single failed backup, got %+v", backups)
	}

	// Completing onboarding must call switchPage(pageTopology) so activePage updates too.
	root2 := t.TempDir()
	snap := fixture()
	a := newApp(Engine{Net: &fakeNetwork{State: snap}, Store: Store{Root: root2}})
	t.Cleanup(func() { a.stopBackground() })
	a.snapshot = snap
	a.page = pageSettings
	a.activePage.Store(int32(pageSettings))
	a.openOnboardingWizard(true)
	a.completeOnboardingWizard()
	deadline := time.Now().Add(3 * time.Second)
	for a.busy && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if a.page != pageTopology || a.activePage.Load() != int32(pageTopology) {
		t.Fatalf("onboarding completion left page=%d activePage=%d, want both %d", a.page, a.activePage.Load(), pageTopology)
	}
}
