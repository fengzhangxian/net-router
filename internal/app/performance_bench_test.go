package app

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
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
		a.page = pageOverview
		tester.Frame()
		a.page = pageSettings
		a.settingsTab = i % len(settingsTabTitles)
		tester.Frame()
	}
}
