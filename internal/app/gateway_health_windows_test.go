//go:build windows

package app

import (
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestGatewayHealthHoldsModeUntilConsecutiveResults(t *testing.T) {
	now := time.Unix(100, 0)
	snapshot := fixture()
	snapshot.Adapters[0].Index = 2
	snapshot.Adapters[1].Index = 3
	scheme := DesktopScheme{Mode: "split", WiredID: "wired", WifiID: "wifi"}
	wired, _ := defaultGatewayTarget(snapshot, scheme.WiredID)
	if !wired.address.IsValid() {
		t.Fatal("测试网卡没有默认网关")
	}
	root := t.TempDir()
	var health gatewayHealth
	for _, step := range []struct {
		after  time.Duration
		result gatewayProbeResult
		mode   string
	}{
		// Unknown/timeout preserves the existing failure or success streak so a
		// single slow ARP probe does not erase progress toward failover/recovery.
		{0, gatewayProbeUnreachable, "split"},
		{time.Second, gatewayProbeUnreachable, "split"},
		{10 * time.Second, gatewayProbeUnknown, "split"},
		{20 * time.Second, gatewayProbeUnreachable, "wifi"},
		{30 * time.Second, gatewayProbeReachable, "wifi"},
		{40 * time.Second, gatewayProbeUnknown, "wifi"},
		{50 * time.Second, gatewayProbeReachable, "split"},
	} {
		health.observe(now.Add(step.after), wired, func(index int, gateway netip.Addr) gatewayProbeResult {
			if index != int(wired.index) || gateway != wired.address {
				t.Fatalf("探测目标错误：接口 %d，网关 %s", index, gateway)
			}
			return step.result
		})
		mode, _ := resolveEffectiveModeWithGateways(root, scheme, snapshot, AppSettings{}, health.down, false)
		if mode != step.mode {
			t.Fatalf("%s 后模式为 %s，预期 %s", step.after, mode, step.mode)
		}
	}
}

func TestGatewayHealthResetsStreakOnlyOnOppositeResult(t *testing.T) {
	now := time.Unix(200, 0)
	snapshot := fixture()
	snapshot.Adapters[0].Index = 2
	wired, _ := defaultGatewayTarget(snapshot, "wired")
	var health gatewayHealth

	// Reachable resets failure streak.
	health.observe(now, wired, func(int, netip.Addr) gatewayProbeResult { return gatewayProbeUnreachable })
	health.observe(now.Add(10*time.Second), wired, func(int, netip.Addr) gatewayProbeResult { return gatewayProbeReachable })
	health.observe(now.Add(20*time.Second), wired, func(int, netip.Addr) gatewayProbeResult { return gatewayProbeUnreachable })
	if health.down {
		t.Fatal("reachable probe did not reset failure streak")
	}

	// Second consecutive unreachable triggers down.
	health.observe(now.Add(30*time.Second), wired, func(int, netip.Addr) gatewayProbeResult { return gatewayProbeUnreachable })
	if !health.down {
		t.Fatal("two consecutive unreachable probes did not mark gateway down")
	}

	// Unreachable resets recovery streak.
	health.observe(now.Add(40*time.Second), wired, func(int, netip.Addr) gatewayProbeResult { return gatewayProbeReachable })
	health.observe(now.Add(50*time.Second), wired, func(int, netip.Addr) gatewayProbeResult { return gatewayProbeUnreachable })
	health.observe(now.Add(60*time.Second), wired, func(int, netip.Addr) gatewayProbeResult { return gatewayProbeReachable })
	if !health.down {
		t.Fatal("unreachable probe did not reset recovery streak")
	}
}

func TestLineGatewayHealthResetClearsState(t *testing.T) {
	now := time.Unix(300, 0)
	snapshot := fixture()
	snapshot.Adapters[0].Index = 2
	snapshot.Adapters[1].Index = 3
	scheme := DesktopScheme{WiredID: "wired", WifiID: "wifi"}
	wiredTarget, _ := defaultGatewayTarget(snapshot, scheme.WiredID)
	wifiTarget, _ := defaultGatewayTarget(snapshot, scheme.WifiID)
	health := lineGatewayHealth{
		wired: gatewayHealth{target: wiredTarget, lastProbe: now, failures: 1, down: true},
		wifi:  gatewayHealth{target: wifiTarget, lastProbe: now, successes: 1, down: true},
	}
	health.reset()
	wiredDown, wifiDown := health.unavailable(snapshot, scheme)
	if wiredDown || wifiDown {
		t.Fatalf("reset did not clear down flags: wired=%t wifi=%t", wiredDown, wifiDown)
	}
	if health.wired.failures != 0 || health.wifi.successes != 0 || !health.wired.lastProbe.IsZero() {
		t.Fatalf("reset left stale fields: wired=%+v wifi=%+v", health.wired, health.wifi)
	}
}

func TestGatewayHealthDiscardsResultWhenGatewayChanges(t *testing.T) {
	now := time.Unix(100, 0)
	snapshot := fixture()
	snapshot.Adapters[0].Index = 2
	scheme := DesktopScheme{WiredID: "wired", WifiID: "wifi"}
	target, _ := defaultGatewayTarget(snapshot, scheme.WiredID)
	health := lineGatewayHealth{wired: gatewayHealth{target: target, lastProbe: now, down: true}}
	for i := range snapshot.Routes {
		if snapshot.Routes[i].InterfaceID == scheme.WiredID && snapshot.Routes[i].Prefix == "0.0.0.0/0" {
			snapshot.Routes[i].NextHop = "192.0.2.7"
		}
	}
	if down, _ := health.unavailable(snapshot, scheme); down {
		t.Fatal("旧网关的失联状态影响了新网关")
	}
}

func TestWifiGatewayFailoverTemporarilyLowersWiredPriority(t *testing.T) {
	state := fixture()
	state.Adapters[0].Index = 2
	state.Adapters[1].Index = 3
	state.Adapters[0].Metric = 1
	state.Adapters[0].Automatic = false
	fake := &fakeNetwork{State: state}
	a := newApp(Engine{Net: fake, Store: Store{Root: t.TempDir()}})
	scheme := DesktopScheme{Mode: "wired", WiredID: "wired", WifiID: "wifi"}
	wired, wiredCost := defaultGatewayTarget(state, scheme.WiredID)
	_, wifiCost := defaultGatewayTarget(state, scheme.WifiID)
	a.lineGateways.wired = gatewayHealth{target: wired, down: true}
	failure := errors.New("配置同步失败")
	if err := a.applyModeMetrics(scheme, fake.State, "wifi", func() error {
		if fake.State.Adapters[0].Metric+wiredCost <= fake.State.Adapters[1].Metric+wifiCost {
			t.Fatal("无线默认路由优先级没有超过失联有线")
		}
		return failure
	}); !errors.Is(err, failure) || fake.State.Adapters[0].Metric != 1 {
		t.Fatalf("同步失败未恢复有线跃点：%v，%d", err, fake.State.Adapters[0].Metric)
	}
	if err := a.applyModeMetrics(scheme, fake.State, "wifi", func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	a.lineGateways.wired.down = false
	if err := a.applyModeMetrics(scheme, fake.State, "wired", func() error { return nil }); err != nil || fake.State.Adapters[0].Metric != 1 {
		t.Fatalf("有线恢复未重建方案跃点：%v，%d", err, fake.State.Adapters[0].Metric)
	}
}

func TestRestoreTempFailoverMetricOnQuit(t *testing.T) {
	state := fixture()
	state.Adapters[0].Index = 2
	state.Adapters[1].Index = 3
	state.Adapters[0].Metric = 1
	state.Adapters[0].Automatic = false
	fake := &fakeNetwork{State: state}
	a := newApp(Engine{Net: fake, Store: Store{Root: t.TempDir()}})
	defer a.stopBackground()
	scheme := DesktopScheme{Mode: "wired", WiredID: "wired", WifiID: "wifi"}
	wired, _ := defaultGatewayTarget(state, scheme.WiredID)
	a.lineGateways.wired = gatewayHealth{target: wired, down: true}

	if err := a.applyModeMetrics(scheme, fake.State, "wifi", func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if fake.State.Adapters[0].Metric == 1 {
		t.Fatal("expected failover to raise wired metric")
	}

	// Restores original metric on quit when still matching the applied metric.
	a.restoreTempFailoverMetric()
	if fake.State.Adapters[0].Metric != 1 || fake.State.Adapters[0].Automatic {
		t.Fatalf("quit did not restore wired metric: metric=%d auto=%t", fake.State.Adapters[0].Metric, fake.State.Adapters[0].Automatic)
	}

	// If another tool modified the metric externally, quit must not overwrite it.
	if err := a.applyModeMetrics(scheme, fake.State, "wifi", func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	fake.State.Adapters[0].Metric = 999
	a.restoreTempFailoverMetric()
	if fake.State.Adapters[0].Metric != 999 {
		t.Fatalf("externally changed metric was overwritten: %d", fake.State.Adapters[0].Metric)
	}
}

func TestLineGatewayHealthUpstreamFailoverAndRecovery(t *testing.T) {
	now := time.Unix(1000, 0)
	snapshot := fixture()
	snapshot.Adapters[0].Index = 2
	snapshot.Adapters[0].Addresses = []string{"192.168.30.2/24"}
	snapshot.Adapters[1].Index = 18
	snapshot.Adapters[1].Addresses = []string{"192.168.0.41/24"}
	scheme := DesktopScheme{Mode: "split", WiredID: "wired", WifiID: "wifi"}
	var health lineGatewayHealth

	arpAlwaysOK := func(int, netip.Addr) gatewayProbeResult { return gatewayProbeReachable }
	wiredUp := gatewayProbeUnreachable
	wifiUp := gatewayProbeReachable
	upstreamProbe := func(target gatewayTarget) gatewayProbeResult {
		if target.id == "wired" {
			return wiredUp
		}
		return wifiUp
	}

	// First failure does not flip yet (anti-flap).
	health.observeWithProbes(now, snapshot, scheme, arpAlwaysOK, upstreamProbe)
	if wiredDown, wifiDown, _ := health.unavailableDetail(snapshot, scheme); wiredDown || wifiDown {
		t.Fatalf("single upstream failure flipped too early: wired=%t wifi=%t", wiredDown, wifiDown)
	}
	// Second consecutive upstream failure on wired while Wi-Fi upstream is healthy -> failover to wifi.
	changed := health.observeWithProbes(now.Add(10*time.Second), snapshot, scheme, arpAlwaysOK, upstreamProbe)
	wiredDown, wifiDown, upstreamOnly := health.unavailableDetail(snapshot, scheme)
	if !changed || !wiredDown || wifiDown || !upstreamOnly {
		t.Fatalf("upstream failover failed: changed=%t wired=%t wifi=%t upstreamOnly=%t", changed, wiredDown, wifiDown, upstreamOnly)
	}

	// Wired upstream recovers: requires 2 consecutive successes.
	wiredUp = gatewayProbeReachable
	health.observeWithProbes(now.Add(20*time.Second), snapshot, scheme, arpAlwaysOK, upstreamProbe)
	if wd, _, _ := health.unavailableDetail(snapshot, scheme); !wd {
		t.Fatal("single upstream success exited failover too early")
	}
	changed = health.observeWithProbes(now.Add(30*time.Second), snapshot, scheme, arpAlwaysOK, upstreamProbe)
	if wd, _, _ := health.unavailableDetail(snapshot, scheme); !changed || wd {
		t.Fatalf("two upstream successes did not recover wired: changed=%t wiredDown=%t", changed, wd)
	}
}

func TestLineGatewayHealthReappearedAdapterWithDeadUpstreamStaysInFailover(t *testing.T) {
	now := time.Unix(2000, 0)
	onlineSnap := fixture()
	onlineSnap.Adapters[0].Index = 2
	onlineSnap.Adapters[0].Addresses = []string{"192.168.30.2/24"}
	onlineSnap.Adapters[1].Index = 18
	onlineSnap.Adapters[1].Addresses = []string{"192.168.0.41/24"}
	offlineWiredSnap := fixture()
	offlineWiredSnap.Adapters[0].Index = 2
	offlineWiredSnap.Adapters[0].Up = false
	offlineWiredSnap.Adapters[1].Index = 18
	offlineWiredSnap.Adapters[1].Addresses = []string{"192.168.0.41/24"}

	scheme := DesktopScheme{Mode: "split", WiredID: "wired", WifiID: "wifi"}
	var health lineGatewayHealth
	arpOK := func(int, netip.Addr) gatewayProbeResult { return gatewayProbeReachable }

	// 1. Steady-state healthy.
	health.observeWithProbes(now, onlineSnap, scheme, arpOK, func(gatewayTarget) gatewayProbeResult { return gatewayProbeReachable })

	// 2. Power outage: wired link drops.
	health.observeWithProbes(now.Add(10*time.Second), offlineWiredSnap, scheme, arpOK, func(gatewayTarget) gatewayProbeResult { return gatewayProbeReachable })

	// 3. Company switch powers back on before ISP: wired link is Up and ARP works,
	//    but upstream internet is still dead. First probe MUST immediately mark wired down!
	health.observeWithProbes(now.Add(20*time.Second), onlineSnap, scheme, arpOK, func(target gatewayTarget) gatewayProbeResult {
		if target.id == "wired" {
			return gatewayProbeUnreachable
		}
		return gatewayProbeReachable
	})
	wiredDown, wifiDown, upstreamOnly := health.unavailableDetail(onlineSnap, scheme)
	if !wiredDown || wifiDown || !upstreamOnly {
		t.Fatalf("reappeared wired adapter with dead upstream was not held in failover: wired=%t wifi=%t upstreamOnly=%t", wiredDown, wifiDown, upstreamOnly)
	}
}

func TestLineGatewayHealthBothUpstreamBlockedKeepsIntranetAlive(t *testing.T) {
	now := time.Unix(3000, 0)
	snapshot := fixture()
	snapshot.Adapters[0].Index = 2
	snapshot.Adapters[0].Addresses = []string{"192.168.30.2/24"}
	snapshot.Adapters[1].Index = 18
	snapshot.Adapters[1].Addresses = []string{"192.168.0.41/24"}
	scheme := DesktopScheme{Mode: "split", WiredID: "wired", WifiID: "wifi"}
	var health lineGatewayHealth
	arpOK := func(int, netip.Addr) gatewayProbeResult { return gatewayProbeReachable }
	bothBlocked := func(gatewayTarget) gatewayProbeResult { return gatewayProbeUnreachable }

	health.observeWithProbes(now, snapshot, scheme, arpOK, bothBlocked)
	health.observeWithProbes(now.Add(10*time.Second), snapshot, scheme, arpOK, bothBlocked)
	if wiredDown, wifiDown := health.unavailable(snapshot, scheme); wiredDown || wifiDown {
		t.Fatalf("pure intranet with both upstreams blocked marked lines down: wired=%t wifi=%t", wiredDown, wifiDown)
	}
}

func TestNormalizeLineProbeSettings(t *testing.T) {
	got, err := normalizeLineProbeSettings(AppSettings{LineProbeTargets: []string{" 223.5.5.5:443 ", "1.12.12.12:443", "223.5.5.5:443"}})
	if err != nil || len(got.LineProbeTargets) != 2 || got.LineProbeTargets[0] != "223.5.5.5:443" {
		t.Fatalf("normalized=%+v err=%v", got.LineProbeTargets, err)
	}
	for _, bad := range []string{"127.0.0.1:443", "0.0.0.0:443", "223.5.5.5", "223.5.5.5:0", "example.com:443", "[::1]:443"} {
		if _, err := normalizeLineProbeSettings(AppSettings{LineProbeTargets: []string{bad}}); err == nil {
			t.Fatalf("accepted invalid line probe target %q", bad)
		}
	}
	if targets := effectiveLineProbeTargets(AppSettings{LineProbeDisabled: true}); len(targets) != 0 {
		t.Fatalf("disabled probe returned targets: %v", targets)
	}
	if targets := effectiveLineProbeTargets(AppSettings{}); len(targets) == 0 {
		t.Fatal("default line probe targets should not be empty")
	}
}

func TestFakeOnlineWifiRedirectsSplitProxyToWired(t *testing.T) {
	now := time.Unix(4000, 0)
	snapshot := fixture()
	snapshot.Adapters[0].Index = 2
	snapshot.Adapters[0].Addresses = []string{"192.168.30.2/24"}
	snapshot.Adapters[1].Index = 18
	snapshot.Adapters[1].Addresses = []string{"192.168.0.41/24"}
	scheme := DesktopScheme{
		Mode:          "split",
		WiredID:       "wired",
		WiredName:     "以太网",
		WifiID:        "wifi",
		WifiName:      "WLAN",
		AutoAdaptNICs: true,
	}

	a := newApp(Engine{Net: &fakeNetwork{State: snapshot}, Store: Store{Root: t.TempDir()}})
	// Simulate WLAN showing Up in Windows while its gateway ARP is unreachable.
	arpProbe := func(index int, _ netip.Addr) gatewayProbeResult {
		if index == 18 {
			return gatewayProbeUnreachable
		}
		return gatewayProbeReachable
	}
	upstreamProbe := func(target gatewayTarget) gatewayProbeResult {
		if target.id == "wifi" {
			return gatewayProbeUnreachable
		}
		return gatewayProbeReachable
	}

	a.lineGateways.observeWithProbes(now, snapshot, scheme, arpProbe, upstreamProbe)
	a.lineGateways.observeWithProbes(now.Add(10*time.Second), snapshot, scheme, arpProbe, upstreamProbe)

	mode, reason := a.resolveEffectiveMode(scheme, snapshot, AppSettings{AutoFallback: true})
	if mode != "split" || reason == "" {
		t.Fatalf("expected split mode with wifi failover reason, got mode=%q reason=%q", mode, reason)
	}
	effective := a.applyGatewayHealthToScheme(scheme, snapshot)
	if effective.WifiID != "" || effective.WifiName != "" || effective.AutoAdaptNICs {
		t.Fatalf("dead wifi was not detached from in-memory split scheme: %+v", effective)
	}
	// Downstream resolveSchemeAdapters and splitProxyAdapter must stay on wired.
	proxyID, proxyName, dualNIC := splitProxyAdapter(effective, snapshot)
	if proxyID != "wired" || proxyName != snapshot.Adapters[0].Name || dualNIC {
		t.Fatalf("splitProxyAdapter = (%q, %q, dual=%t), want wired single-NIC failover", proxyID, proxyName, dualNIC)
	}
	// Fingerprint must differ from the healthy dual-NIC state so health patrol triggers a re-sync.
	fpHealthy := networkFingerprint(scheme, snapshot, "split", "")
	fpFailover := networkFingerprint(effective, snapshot, mode, reason)
	if fpHealthy == fpFailover {
		t.Fatal("failover fingerprint must differ from healthy dual-NIC fingerprint")
	}

	// Once WLAN L2 ARP recovers (2 probes) and upstream passes 2 consecutive probes,
	// split mode automatically returns to dual-NIC.
	arpOK := func(int, netip.Addr) gatewayProbeResult { return gatewayProbeReachable }
	upOK := func(gatewayTarget) gatewayProbeResult { return gatewayProbeReachable }
	a.lineGateways.observeWithProbes(now.Add(20*time.Second), snapshot, scheme, arpOK, upOK)
	a.lineGateways.observeWithProbes(now.Add(30*time.Second), snapshot, scheme, arpOK, upOK)
	a.lineGateways.observeWithProbes(now.Add(40*time.Second), snapshot, scheme, arpOK, upOK)

	recovered := a.applyGatewayHealthToScheme(scheme, snapshot)
	proxyID, proxyName, dualNIC = splitProxyAdapter(recovered, snapshot)
	if proxyID != "wifi" || proxyName != snapshot.Adapters[1].Name || !dualNIC {
		t.Fatalf("recovered splitProxyAdapter = (%q, %q, dual=%t), want restored WLAN dual-NIC", proxyID, proxyName, dualNIC)
	}
}
