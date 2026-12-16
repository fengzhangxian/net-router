//go:build windows

package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/egoist/mygo/ui"
	"net-router/internal/network"
)

// TestLiveRealMachineProfile timings against a real data directory when
// NET_ROUTER_LIVE_DATA is set (read-only: does not mutate OS routes or FlClash).
func TestLiveRealMachineProfile(t *testing.T) {
	dataDir := os.Getenv("NET_ROUTER_LIVE_DATA")
	if dataDir == "" {
		t.Skip("set NET_ROUTER_LIVE_DATA to run real-machine live timing probe")
	}
	netWin := network.WindowsNetwork{}

	t0 := time.Now()
	snap, err := netWin.Snapshot()
	snapDur := time.Since(t0)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}

	t1 := time.Now()
	v6, err := netWin.IPv6Routes()
	v6Dur := time.Since(t1)
	if err != nil {
		t.Fatalf("IPv6Routes: %v", err)
	}

	store := Store{Root: dataDir}
	t2 := time.Now()
	backups1, _ := store.List()
	storeCold := time.Since(t2)
	t3 := time.Now()
	backups2, _ := store.List()
	storeWarm := time.Since(t3)

	// Measure buildFlClashProfileWithSnapshot cold vs warm (cached proxy endpoints).
	subPath := filepath.Join(dataDir, "subscription-latest.yaml")
	var splitCold, splitWarm, wiredDur time.Duration
	var splitNodes, wiredNodes int
	if _, statErr := os.Stat(subPath); statErr == nil {
		scheme, _ := (SchemeStore{Root: dataDir}).Load()
		settings, _ := (AppSettingsStore{Root: dataDir}).Load()
		if scheme != nil {
			baseOpts := ProfileOptions{CompanyDNS: scheme.CompanyDNS, Exclusions: scheme.ProfileExclusions}
			splitOpts, oErr := profileOptionsForMode(settings, *scheme, snap, baseOpts, "split")
			if oErr != nil {
				splitOpts = baseOpts
				splitOpts.Mode = "split"
				splitOpts.Wired = scheme.WiredName
				splitOpts.Wifi = scheme.WifiName
			}
			ts := time.Now()
			built1, bErr := buildFlClashProfileWithSnapshot(dataDir, subPath, splitOpts, snap, nil)
			splitCold = time.Since(ts)
			if bErr == nil {
				splitNodes = built1.Summary.Nodes
			}
			ts2 := time.Now()
			_, _ = buildFlClashProfileWithSnapshot(dataDir, subPath, splitOpts, snap, nil)
			splitWarm = time.Since(ts2)

			wiredOpts, wErr := profileOptionsForMode(settings, *scheme, snap, baseOpts, "wired")
			if wErr != nil {
				wiredOpts = baseOpts
				wiredOpts.Mode = "wired"
				wiredOpts.Wired = scheme.WiredName
			}
			tw := time.Now()
			builtW, bErr := buildFlClashProfileWithSnapshot(dataDir, subPath, wiredOpts, snap, nil)
			wiredDur = time.Since(tw)
			if bErr == nil {
				wiredNodes = builtW.Summary.Nodes
			}
		}
	}

	// Measure live FlClash controller concurrent status read.
	var ctrlDur time.Duration
	var ctrlStatus string
	if ctrl, cErr := configuredFlClashController(dataDir); cErr == nil {
		client := newFlClashHTTPClient(3 * time.Second)
		tc := time.Now()
		var cfg flClashControllerConfig
		var rules flClashControllerRules
		var proxies flClashControllerProxySet
		err1 := getFlClashControllerJSON(client, ctrl, "/configs", &cfg)
		err2 := getFlClashControllerJSON(client, ctrl, "/rules", &rules)
		err3 := getFlClashControllerJSON(client, ctrl, "/proxies", &proxies)
		ctrlDur = time.Since(tc)
		if err1 == nil && err2 == nil && err3 == nil {
			ctrlStatus = fmt.Sprintf("ok (rules=%d proxies=%d tun=%t)", len(rules.Rules), len(proxies.Proxies), cfg.Tun.Enable)
		} else {
			ctrlStatus = fmt.Sprintf("err(%v / %v / %v)", err1, err2, err3)
		}
	}

	t.Logf("LIVE_METRICS: Snapshot=%v (adapters=%d routes=%d) | IPv6Routes=%v (n=%d) | StoreList(n=%d) cold=%v warm=%v (n2=%d) | SplitBuild(nodes=%d) cold=%v warm=%v | WiredBuild(nodes=%d)=%v | FlClashCtrl=%v [%s]",
		snapDur, len(snap.Adapters), len(snap.Routes),
		v6Dur, len(v6),
		len(backups1), storeCold, storeWarm, len(backups2),
		splitNodes, splitCold, splitWarm,
		wiredNodes, wiredDur,
		ctrlDur, ctrlStatus,
	)
}

func TestTargetGuardEnumTemplateABI(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("64-bit Windows ABI check only")
	}
	var tmpl tgFilterEnumTemplate
	for name, pair := range map[string][2]uintptr{
		"size":                    {unsafe.Sizeof(tmpl), 72},
		"providerKey":             {unsafe.Offsetof(tmpl.ProviderKey), 0},
		"layerKey":                {unsafe.Offsetof(tmpl.LayerKey), 8},
		"enumType":                {unsafe.Offsetof(tmpl.EnumType), 24},
		"flags":                   {unsafe.Offsetof(tmpl.Flags), 28},
		"providerContextTemplate": {unsafe.Offsetof(tmpl.ProviderContextTemplate), 32},
		"numFilterConditions":     {unsafe.Offsetof(tmpl.NumFilterConditions), 40},
		"filterCondition":         {unsafe.Offsetof(tmpl.FilterCondition), 48},
		"actionMask":              {unsafe.Offsetof(tmpl.ActionMask), 56},
		"calloutKey":              {unsafe.Offsetof(tmpl.CalloutKey), 64},
	} {
		if pair[0] != pair[1] {
			t.Errorf("FWPM_FILTER_ENUM_TEMPLATE0.%s: got %d want %d", name, pair[0], pair[1])
		}
	}
}

func TestTargetGuardReplaceDiffSkipsUnchanged(t *testing.T) {
	a := targetGuardFilter{"a", netip.MustParsePrefix("192.0.2.0/24"), 1}
	b := targetGuardFilter{"b", netip.MustParsePrefix("198.51.100.0/24"), 2}
	c := targetGuardFilter{"c", netip.MustParsePrefix("203.0.113.0/24"), 3}
	native := &fakeTargetGuardNative{filters: []tgEntry{{tgFilterKey(a), a}, {tgFilterKey(b), b}}}
	op := windowsTargetGuardOperator{Native: native}

	// Unchanged set: zero deletes and zero adds.
	if err := op.Replace([]targetGuardFilter{a, b}); err != nil {
		t.Fatal(err)
	}
	for _, step := range native.log {
		if step == "delete-filter" || step == "filter" {
			t.Fatalf("unchanged replace mutated WFP: %v", native.log)
		}
	}

	// Partial update (keep a, replace b with c): exactly 1 delete and 1 add.
	native.log = nil
	if err := op.Replace([]targetGuardFilter{a, c}); err != nil {
		t.Fatal(err)
	}
	deletes, adds := 0, 0
	for _, step := range native.log {
		switch step {
		case "delete-filter":
			deletes++
		case "filter":
			adds++
		}
	}
	if deletes != 1 || adds != 1 {
		t.Fatalf("partial diff: deletes=%d adds=%d log=%v", deletes, adds, native.log)
	}
}

func TestManagedDNSPublicationGateImmediateWakeup(t *testing.T) {
	unlock, ok := TryLockManagedDNSPublication()
	if !ok {
		t.Fatal("failed to acquire idle gate")
	}
	done := make(chan time.Duration, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		start := time.Now()
		u, locked := awaitManagedDNSPublicationGate(ctx)
		if !locked {
			done <- -1
			return
		}
		elapsed := time.Since(start)
		u()
		done <- elapsed
	}()
	time.Sleep(5 * time.Millisecond)
	releaseAt := time.Now()
	unlock()
	elapsed := <-done
	if elapsed < 0 {
		t.Fatal("waiter failed to acquire gate")
	}
	if wakeup := time.Since(releaseAt); wakeup > 15*time.Millisecond {
		t.Fatalf("gate wakeup took %v, expected immediate channel wakeup (<15ms)", wakeup)
	}
}

func TestSerialRunnerPriorityPreemptsQueuedBackground(t *testing.T) {
	r := newSerialRunner()
	defer r.Close()
	block := make(chan struct{})
	started := make(chan struct{})
	go func() {
		_ = r.Do("blocker", func() error {
			close(started)
			<-block
			return nil
		})
	}()
	<-started

	order := make(chan string, 2)
	bgQueued := make(chan struct{})
	go func() {
		close(bgQueued)
		_ = r.Do("bg", func() error { order <- "bg"; return nil })
	}()
	<-bgQueued
	time.Sleep(5 * time.Millisecond)

	prioDone := make(chan struct{})
	go func() {
		_ = r.DoPriority("switch", func() error { order <- "switch"; return nil })
		close(prioDone)
	}()
	time.Sleep(5 * time.Millisecond)
	close(block)
	<-prioDone

	first := <-order
	second := <-order
	if first != "switch" || second != "bg" {
		t.Fatalf("expected priority switch before bg, got %q then %q", first, second)
	}
}

func BenchmarkWindowsNetworkSnapshot(b *testing.B) {
	netWin := network.WindowsNetwork{}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := netWin.Snapshot(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWindowsNetworkIPv6Routes(b *testing.B) {
	netWin := network.WindowsNetwork{}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := netWin.IPv6Routes(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStoreInventoryCached176(b *testing.B) {
	root := b.TempDir()
	store := Store{Root: root}
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 176; i++ {
		ts := base.Add(time.Duration(i) * time.Second)
		id := fmt.Sprintf("%s.%09d", ts.Format("20060102-150405"), i)
		if err := store.Save(Backup{
			Version: 1, ID: id, Kind: "metric", Created: ts.Format(time.RFC3339), State: "applied",
		}); err != nil {
			b.Fatal(err)
		}
	}
	// Warm cache once.
	if list, err := store.List(); err != nil || len(list) != 176 {
		b.Fatalf("warm list=%d err=%v", len(list), err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		list, err := store.List()
		if err != nil || len(list) != 176 {
			b.Fatalf("list=%d err=%v", len(list), err)
		}
	}
}

func BenchmarkViewRenderOverviewAndSettings(b *testing.B) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: b.TempDir()}})
	a.snapshot = fixture()
	a.wired = "Ethernet"
	a.wifi = "WLAN"
	a.applyAppSettings(testSettingsBaseline())
	tester := ui.NewTester(a.view, 1220, 860)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		a.page = pageTopology
		tester.Frame()
		a.page = pageSettings
		a.settingsTab = i % len(settingsTabTitles)
		tester.Frame()
	}
}

func benchmarkTopologyApp1200Routes(tb testing.TB) *App {
	snap := fixture()
	snap.Adapters = append(snap.Adapters,
		network.Adapter{ID: "tun-proxy", Name: "FlClash", Kind: "Tunnel", Tunnel: true, Up: true, Addresses: []string{"198.18.0.1/30"}},
		network.Adapter{ID: "vpn-1", Name: "OpenVPN #1", Kind: "Tunnel", Tunnel: true, Up: true, Addresses: []string{"10.8.0.11/24"}},
		network.Adapter{ID: "vpn-2", Name: "OpenVPN #2", Kind: "Tunnel", Tunnel: true, Up: true, Addresses: []string{"10.7.0.5/24"}},
		network.Adapter{ID: "vpn-3", Name: "NodeBabyLink", Kind: "Tunnel", Tunnel: true, Up: true, Addresses: []string{"10.222.222.1/24"}},
	)
	for i := 0; i < 1200; i++ {
		iface := snap.Adapters[0].ID
		if i%20 == 0 {
			iface = "vpn-1"
		} else if i%30 == 0 {
			iface = "vpn-2"
		}
		snap.Routes = append(snap.Routes, network.Route{
			InterfaceID: iface,
			Prefix:      fmt.Sprintf("10.%d.%d.0/24", (i/250)+1, i%250),
			NextHop:     "10.8.0.1",
			Metric:      10,
		})
	}
	a := newApp(Engine{Net: &fakeNetwork{State: snap}, Store: Store{Root: tb.TempDir()}})
	a.snapshot = snap
	a.wired, a.wifi = snap.Adapters[0].Name, snap.Adapters[1].Name
	a.lastRefresh = "18:30:00"
	a.scheme = &DesktopScheme{
		Mode: "split", Enabled: true,
		WiredID: snap.Adapters[0].ID, WiredName: snap.Adapters[0].Name,
		WifiID: snap.Adapters[1].ID, WifiName: snap.Adapters[1].Name,
		AutoAdaptNICs: true,
	}
	a.envProbe = ProxyEnvironmentProbe{ExecutablePath: `C:\FlClash.exe`, ControllerOK: true, ProbedAt: time.Now()}
	for i := 0; i < 12; i++ {
		a.programs = append(a.programs, ProgramRule{ID: fmt.Sprintf("p-%d", i), Process: fmt.Sprintf("app%d.exe", i), Mode: "direct", Enabled: true})
	}
	for i := 0; i < 35; i++ {
		a.domainRules = append(a.domainRules, DomainRule{ID: fmt.Sprintf("d-%d", i), Kind: "domain", Target: fmt.Sprintf("svc%d.example.com", i), Mode: "direct", Enabled: true})
	}
	for i := 0; i < 7; i++ {
		a.routeRules = append(a.routeRules, RouteRule{ID: fmt.Sprintf("r-%d", i), Kind: "ip", Match: fmt.Sprintf("10.80.0.%d/32", i+1), TargetID: "vpn-1", TargetName: "OpenVPN #1", Enabled: true})
	}
	return a
}

func BenchmarkBuildFlowGraphCached1200Routes(b *testing.B) {
	a := benchmarkTopologyApp1200Routes(b)
	// Warm structural graph cache once.
	_ = a.BuildFlowGraph()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		g := a.BuildFlowGraph()
		if len(g.Edges) == 0 {
			b.Fatal("empty edges")
		}
	}
}

func BenchmarkTransformProfileWarm(b *testing.B) {
	var sb strings.Builder
	sb.WriteString("mixed-port: 7890\nproxies:\n")
	for i := 0; i < 60; i++ {
		fmt.Fprintf(&sb, "  - {name: node-%02d, type: ss, server: 198.51.100.%d, port: 443, cipher: aes-128-gcm, password: secret}\n", i, (i%250)+1)
	}
	sb.WriteString("proxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n")
	for i := 0; i < 60; i++ {
		fmt.Fprintf(&sb, "      - node-%02d\n", i)
	}
	sb.WriteString("rules:\n")
	for i := 0; i < 120; i++ {
		fmt.Fprintf(&sb, "  - DOMAIN-SUFFIX,site%d.example.com,Proxy\n", i)
	}
	sb.WriteString("  - MATCH,Proxy\n")
	raw := []byte(sb.String())
	opts := ProfileOptions{Mode: "split", Wired: "Ethernet", Wifi: "WLAN", CompanyDNS: "192.168.30.1"}
	if _, _, err := TransformProfile(raw, opts); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := TransformProfile(raw, opts); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCompactFlClashRuntime(b *testing.B) {
	var sb strings.Builder
	sb.WriteString("mixed-port: 7890\nproxies:\n")
	for i := 0; i < 60; i++ {
		fmt.Fprintf(&sb, "  - {name: node-%02d, type: direct}\n", i)
	}
	sb.WriteString("\nrules:\n")
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&sb, "  - DOMAIN-SUFFIX,host%d.example.com,DIRECT\n", i)
	}
	raw := []byte(sb.String())
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := compactFlClashRuntime(raw); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDetectInstalledProxyClients(b *testing.B) {
	settings := defaultAppSettings()
	root := b.TempDir()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		clients := detectInstalledProxyClients(root, settings)
		if len(clients) == 0 {
			b.Fatal("empty catalog")
		}
	}
}

func BenchmarkAppSettingsStoreLoadCached(b *testing.B) {
	root := b.TempDir()
	store := AppSettingsStore{Root: root}
	if err := store.Save(defaultAppSettings()); err != nil {
		b.Fatal(err)
	}
	if _, err := store.Load(); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := store.Load(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkConfigurationHistoryRefreshCached20(b *testing.B) {
	root := b.TempDir()
	runner := newSerialRunner()
	defer runner.Close()
	h, err := NewConfigurationHistory(root, runner, 50)
	if err != nil {
		b.Fatal(err)
	}
	if err := (AppSettingsStore{Root: root}).Save(defaultAppSettings()); err != nil {
		b.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		if _, err := h.SaveBeforeApplyLocked(); err != nil {
			b.Fatal(err)
		}
	}
	if err := h.Refresh(); err != nil || len(h.CachedList()) == 0 {
		b.Fatalf("warm refresh: %d err=%v", len(h.CachedList()), err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := h.refreshLocked(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkComputeSubscriptionDiff120Nodes(b *testing.B) {
	var prevSB, nextSB strings.Builder
	prevSB.WriteString("proxies:\n")
	nextSB.WriteString("proxies:\n")
	for i := 0; i < 120; i++ {
		fmt.Fprintf(&prevSB, "  - {name: node-%03d, type: ss, server: 198.51.100.%d, port: 443, cipher: aes-128-gcm, password: secret}\n", i, (i%250)+1)
		port := 443
		if i == 10 {
			port = 8443
		}
		fmt.Fprintf(&nextSB, "  - {name: node-%03d, type: ss, server: 198.51.100.%d, port: %d, cipher: aes-128-gcm, password: secret}\n", i, (i%250)+1, port)
	}
	prevSB.WriteString("proxy-groups:\n  - {name: Proxy, type: select, proxies: [node-000, node-001]}\nrules:\n")
	nextSB.WriteString("proxy-groups:\n  - {name: Proxy, type: select, proxies: [node-000, node-001]}\nrules:\n")
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&prevSB, "  - DOMAIN-SUFFIX,svc%d.example.com,Proxy\n", i)
		fmt.Fprintf(&nextSB, "  - DOMAIN-SUFFIX,svc%d.example.com,Proxy\n", i)
	}
	prevRaw := []byte(prevSB.String())
	nextRaw := []byte(nextSB.String())
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		diff := computeSubscriptionDiff(prevRaw, nextRaw)
		if len(diff.ChangedProxies) != 1 {
			b.Fatalf("unexpected diff: %+v", diff)
		}
	}
}

func BenchmarkRouteSnapshotLookupLinear2000(b *testing.B) {
	snap := fixture()
	for i := 0; i < 2000; i++ {
		snap.Routes = append(snap.Routes, network.Route{
			InterfaceID: snap.Adapters[0].ID,
			Prefix:      fmt.Sprintf("10.%d.%d.0/24", i/250, i%250),
			NextHop:     "192.168.1.1",
			Metric:      10,
		})
	}
	target := ManagedNetworkRoute{InterfaceID: snap.Adapters[0].ID, Prefix: "10.7.240.0/24", NextHop: "192.168.1.1"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !routeInSnapshot(snap, target) {
			b.Fatal("expected hit")
		}
	}
}

func BenchmarkRouteSnapshotLookupIndexed2000(b *testing.B) {
	snap := fixture()
	for i := 0; i < 2000; i++ {
		snap.Routes = append(snap.Routes, network.Route{
			InterfaceID: snap.Adapters[0].ID,
			Prefix:      fmt.Sprintf("10.%d.%d.0/24", i/250, i%250),
			NextHop:     "192.168.1.1",
			Metric:      10,
		})
	}
	target := ManagedNetworkRoute{InterfaceID: snap.Adapters[0].ID, Prefix: "10.7.240.0/24", NextHop: "192.168.1.1"}
	idx := buildRouteSnapshotIndex(snap)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !idx.contains(target) {
			b.Fatal("expected hit")
		}
	}
}

func TestZeroMemoryAndGoroutineLeakStress(t *testing.T) {
	a := benchmarkTopologyApp1200Routes(t)
	defer a.stopBackground()

	// Settle runtime before capturing goroutine baseline.
	runtime.GC()
	baseG := runtime.NumGoroutine()

	now := time.Now()
	for i := 0; i < 300; i++ {
		// Feed ephemeral adapters into traffic tracker and verify eviction bounds it.
		totals := map[string]uint64{
			a.snapshot.Adapters[0].ID: uint64(i * 4096),
			fmt.Sprintf("{ephemeral-%d}", i): uint64(i * 1024),
		}
		a.traffic.Observe(now.Add(time.Duration(i)*time.Second), totals)
		_ = a.BuildFlowGraph()

		// Stress bounded failure caches with distinct URLs.
		recordProviderFetch(fmt.Sprintf("https://provider.invalid/%d", i), context.DeadlineExceeded)
		recordSubscriptionFetch(fmt.Sprintf("https://sub.invalid/%d", i), context.DeadlineExceeded)
		logManagedDNSFastPathMiss(a.engine.Store.Root, fmt.Sprintf("d%d.example.com", i), fmt.Sprintf("reason-%d", i))
	}

	// Verify all caches stay strictly bounded (zero unbounded growth).
	a.traffic.mu.Lock()
	trafficKeys := len(a.traffic.prevTotals)
	a.traffic.mu.Unlock()
	if trafficKeys > 16 {
		t.Fatalf("traffic tracker leaked ephemeral keys: %d", trafficKeys)
	}
	providerFailures.Lock()
	provCount := len(providerFailures.until)
	providerFailures.Unlock()
	if provCount > 128 {
		t.Fatalf("providerFailures exceeded cap: %d", provCount)
	}
	subscriptionFailures.Lock()
	subCount := len(subscriptionFailures.until)
	subscriptionFailures.Unlock()
	if subCount > 128 {
		t.Fatalf("subscriptionFailures exceeded cap: %d", subCount)
	}
	managedDNSFailureLogs.Lock()
	logCount := len(managedDNSFailureLogs.last)
	managedDNSFailureLogs.Unlock()
	if logCount > 128 {
		t.Fatalf("managedDNSFailureLogs exceeded cap: %d", logCount)
	}

	// Verify expired inspectedSubscriptionSlot (16MB buffer) is dropped even on root mismatch.
	stageInspectedSubscription(inspectedSubscription{
		dataRoot: "other-root",
		identity: "other-id",
		at:       now.Add(-inspectedSubscriptionTTL - time.Second),
		merged:   make([]byte, 1024),
	})
	_ = takeInspectedSubscriptionAt("my-root", "my-id", now)
	inspectedSubscriptionSlot.Lock()
	stillPinned := inspectedSubscriptionSlot.pending != nil
	inspectedSubscriptionSlot.Unlock()
	if stillPinned {
		t.Fatal("expired inspectedSubscriptionSlot remained pinned in memory on mismatch")
	}

	// Verify scheduleAppearanceSave timer cleans up cleanly on stopBackground.
	a.scheduleAppearanceSave()
	a.stopBackground()

	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	afterG := runtime.NumGoroutine()
	if afterG > baseG+2 {
		t.Fatalf("goroutine leak detected: before=%d after=%d", baseG, afterG)
	}
}

func TestAuditFixesCompactFlClashRuntimeInvalidUTF8(t *testing.T) {
	// Raw GBK bytes (invalid UTF-8) inside a YAML comment must still yield valid JSON.
	raw := append([]byte("mixed-port: 7890\n# "), 0xc4, 0xe3, 0xba, 0xc3, '\n')
	body, err := compactFlClashRuntime(raw)
	if err != nil {
		t.Fatalf("compactFlClashRuntime: %v", err)
	}
	var decoded struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("invalid JSON emitted for non-UTF-8 input: %v; body=%q", err, string(body))
	}
	if !strings.Contains(decoded.Payload, "\ufffd") {
		t.Fatalf("expected invalid UTF-8 bytes replaced with U+FFFD, got %q", decoded.Payload)
	}
}

func TestAuditFixesValidateProfileOverridesYAMLHardening(t *testing.T) {
	// 1. Invalid typed scalar must be rejected.
	if err := validateProfileOverridesYAML("port: !!int notanumber\n"); err == nil {
		t.Fatal("expected invalid !!int scalar to fail validation")
	}
	// 2. Invalid merge key must be rejected.
	if err := validateProfileOverridesYAML("<<: 123\n"); err == nil {
		t.Fatal("expected invalid << merge key to fail validation")
	}
	// 3. Duplicate mapping keys must be rejected.
	if err := validateProfileOverridesYAML("mixed-port: 7890\nmixed-port: 7891\n"); err == nil {
		t.Fatal("expected duplicate mapping keys to fail validation")
	}
	// 4. Exponential DAG alias bomb must not hang (yaml.v3 rejects alias-ratio DoS quickly).
	var bomb strings.Builder
	bomb.WriteString("a: &a [1, 1]\n")
	for i := 1; i < 26; i++ {
		prev := byte('a' + i - 1)
		cur := byte('a' + i)
		fmt.Fprintf(&bomb, "%c: &%c [*%c, *%c]\n", cur, cur, prev, prev)
	}
	start := time.Now()
	_ = validateProfileOverridesYAML(bomb.String())
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("alias bomb validation took %v (expected fast rejection)", elapsed)
	}
}

func TestAuditFixesComputeSubscriptionDiffMergeKeysAndNumerics(t *testing.T) {
	withMerge := []byte(`
x-base: &base
  type: ss
  server: 198.51.100.10
  port: 0x1bb
  cipher: aes-128-gcm
  password: secret
proxies:
  - <<: *base
    name: HK-1
proxy-groups:
  - name: Proxy
    type: select
    proxies: [HK-1]
rules:
  - MATCH,Proxy
`)
	inlined := []byte(`
proxies:
  - name: HK-1
    type: ss
    server: 198.51.100.10
    port: 443
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: Proxy
    type: select
    proxies: [HK-1]
rules:
  - MATCH,Proxy
`)
	diff := computeSubscriptionDiff(withMerge, inlined)
	if len(diff.ChangedProxies) != 0 || len(diff.AddedProxies) != 0 || len(diff.RemovedProxies) != 0 {
		t.Fatalf("expected equivalent merged vs inlined subscription to have zero proxy diff, got %+v", diff)
	}
}

func TestAuditFixesStoreInventoryDetectsInPlaceCorruption(t *testing.T) {
	root := t.TempDir()
	store := Store{Root: root}
	id := "20261216-010203.123456789"
	if err := store.Save(Backup{
		Version: 1, ID: id, Kind: "metric", Created: time.Now().Format(time.RFC3339), State: "applied",
	}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	backups, skipped, err := store.Inventory()
	if err != nil || len(backups) != 1 || skipped != 0 {
		t.Fatalf("initial Inventory: backups=%d skipped=%d err=%v", len(backups), skipped, err)
	}
	// Corrupt existing file in place (same directory, parent dir mtime unchanged on NTFS).
	if err := os.WriteFile(filepath.Join(root, id+".json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	backups2, skipped2, err := store.Inventory()
	if err != nil {
		t.Fatalf("Inventory after corruption: %v", err)
	}
	if len(backups2) != 0 || skipped2 != 1 {
		t.Fatalf("expected in-place corruption detected (backups=0 skipped=1), got backups=%d skipped=%d", len(backups2), skipped2)
	}
}

func TestAuditFixesProbePathMTUClampMinAbove1500(t *testing.T) {
	var probed []int
	mtu, err := probePathMTU(context.Background(), "1.1.1.1", 2000, 1800, func(_ context.Context, _ string, size int) (mtuProbeOutcome, error) {
		probed = append(probed, size)
		return mtuProbeReply, nil
	})
	if err != nil {
		t.Fatalf("probePathMTU: %v", err)
	}
	if mtu != 2000 {
		t.Fatalf("expected clamped mtu=2000, got %d (probed=%v)", mtu, probed)
	}
	for _, s := range probed {
		if s < 2000 {
			t.Fatalf("probed below min=2000: %v", probed)
		}
	}
}

func TestAuditFixesBuildFlowGraphMiddleRouteChangeInvalidates(t *testing.T) {
	a := benchmarkTopologyApp1200Routes(t)
	g1 := a.BuildFlowGraph()
	beforeCount := -1
	for _, v := range g1.VPNs {
		if v.ID == "vpn-1" {
			beforeCount = v.RouteCount
		}
	}
	if beforeCount <= 0 {
		t.Fatalf("expected vpn-1 in benchmark topology, got %d", beforeCount)
	}
	// Mutate a middle route in place (index 601, well outside first 8 / last 8,
	// currently owned by Ethernet) to vpn-1 without changing len(Routes) or lastRefresh.
	a.snapshot.Routes[601].InterfaceID = "vpn-1"
	a.snapshot.Routes[601].Prefix = "10.250.250.0/24"
	g2 := a.BuildFlowGraph()
	afterCount := -1
	for _, v := range g2.VPNs {
		if v.ID == "vpn-1" {
			afterCount = v.RouteCount
		}
	}
	if afterCount != beforeCount+1 {
		t.Fatalf("BuildFlowGraph served stale cache after middle route mutation: before=%d after=%d", beforeCount, afterCount)
	}
}
