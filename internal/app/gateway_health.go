package app

import (
	"errors"
	"math"
	"net/netip"
	"sync"
	"time"

	"net-router/internal/network"
)

const (
	gatewayProbeInterval = 10 * time.Second
	gatewayProbeMinGap   = gatewayProbeInterval - time.Second
)

type gatewayTarget struct {
	id      string
	index   uint32
	luid    uint64
	address netip.Addr
	source  netip.Addr
}

func firstUsableAdapterIPv4(addresses []string) netip.Addr {
	for _, raw := range addresses {
		if prefix, err := netip.ParsePrefix(raw); err == nil {
			addr := prefix.Addr().Unmap()
			if addr.Is4() && !addr.IsLoopback() && !addr.IsUnspecified() && !addr.IsLinkLocalUnicast() && !addr.IsMulticast() {
				return addr
			}
		} else if addr, err := netip.ParseAddr(raw); err == nil {
			addr = addr.Unmap()
			if addr.Is4() && !addr.IsLoopback() && !addr.IsUnspecified() && !addr.IsLinkLocalUnicast() && !addr.IsMulticast() {
				return addr
			}
		}
	}
	return netip.Addr{}
}

// 选择该接口上跃点数最低的 IPv4 默认网关。
func defaultGatewayTarget(snapshot network.Snapshot, id string) (gatewayTarget, uint32) {
	if id == "" {
		return gatewayTarget{}, 0
	}
	adapter, err := snapshot.Adapter(id)
	if err != nil || !adapter.Up || adapter.Index == 0 || adapter.Tunnel || adapter.Loopback {
		return gatewayTarget{}, 0
	}
	target := gatewayTarget{
		id:     adapter.ID,
		index:  adapter.Index,
		luid:   adapter.LUID,
		source: firstUsableAdapterIPv4(adapter.Addresses),
	}
	var metric uint32
	for _, route := range snapshot.Routes {
		if route.InterfaceID != adapter.ID || route.Prefix != "0.0.0.0/0" {
			continue
		}
		address, err := netip.ParseAddr(route.NextHop)
		if err != nil || !address.Is4() || address.IsUnspecified() {
			continue
		}
		if !target.address.IsValid() || route.Metric < metric || (route.Metric == metric && address.Less(target.address)) {
			target.address = address
			metric = route.Metric
		}
	}
	return target, metric
}

type gatewayHealth struct {
	target    gatewayTarget
	lastProbe time.Time
	failures  int
	successes int
	down      bool
	// seen/wasAbsent detect a line that disappeared (e.g. switch power loss)
	// and just came back. If its first probe upon reappearing fails, mark it
	// down immediately so traffic is not prematurely sent to a half-booted router.
	seen      bool
	wasAbsent bool
}

func (h *gatewayHealth) observe(now time.Time, target gatewayTarget, probe func(int, netip.Addr) gatewayProbeResult) bool {
	return h.observeTarget(now, target, func(t gatewayTarget) gatewayProbeResult {
		return probe(int(t.index), t.address)
	})
}

func (h *gatewayHealth) observeTarget(now time.Time, target gatewayTarget, probe func(gatewayTarget) gatewayProbeResult) bool {
	previous := h.down
	if !target.address.IsValid() {
		wasSeen := h.seen
		*h = gatewayHealth{seen: wasSeen, wasAbsent: wasSeen}
		return h.down != previous
	}
	reappeared := false
	if h.target != target {
		wasAbsent := h.wasAbsent
		*h = gatewayHealth{target: target, seen: true, wasAbsent: wasAbsent}
		reappeared = wasAbsent
	} else {
		h.seen = true
	}
	if !h.lastProbe.IsZero() && now.Sub(h.lastProbe) < gatewayProbeMinGap {
		return h.down != previous
	}
	h.lastProbe = now
	switch probe(target) {
	case gatewayProbeReachable:
		h.failures = 0
		h.wasAbsent = false
		if h.down {
			h.successes++
			if h.successes >= 2 {
				h.down = false
				h.successes = 0
			}
		}
	case gatewayProbeUnreachable:
		h.successes = 0
		if !h.down {
			h.failures++
			if reappeared || h.failures >= 2 {
				h.down = true
				h.failures = 0
				h.wasAbsent = false
			}
		}
	default:
		// Unknown/timeout leaves existing failure/success streak intact so a
		// single slow probe does not erase progress toward failover or recovery.
	}
	return h.down != previous
}

// 只有巡检更新探测状态。预览和应用读取最近一次确认的结果，无需发起同步探测。
type lineGatewayHealth struct {
	mu            sync.RWMutex
	generation    uint64
	stateVersion  uint64
	wired         gatewayHealth
	wifi          gatewayHealth
	wiredUpstream gatewayHealth
	wifiUpstream  gatewayHealth
	extra         map[string]gatewayHealth
	extraUpstream map[string]gatewayHealth
}

func (h *lineGatewayHealth) reset() {
	h.mu.Lock()
	h.generation++
	h.stateVersion++
	h.wired = gatewayHealth{}
	h.wifi = gatewayHealth{}
	h.wiredUpstream = gatewayHealth{}
	h.wifiUpstream = gatewayHealth{}
	h.extra = nil
	h.extraUpstream = nil
	h.mu.Unlock()
}

func (h *lineGatewayHealth) stateStamp() uint64 {
	h.mu.RLock()
	v := h.stateVersion
	h.mu.RUnlock()
	return v
}

func (h *lineGatewayHealth) observe(now time.Time, snapshot network.Snapshot, scheme DesktopScheme, settings ...AppSettings) bool {
	var cfg AppSettings
	if len(settings) > 0 {
		cfg = settings[0]
	}
	targets := effectiveLineProbeTargets(cfg)
	return h.observeWithProbes(now, snapshot, scheme, probeIPv4Gateway, func(t gatewayTarget) gatewayProbeResult {
		if len(targets) == 0 {
			return gatewayProbeUnknown
		}
		return probeIPv4Upstream(int(t.index), t.source, targets)
	})
}

func (h *lineGatewayHealth) observeWithProbes(
	now time.Time,
	snapshot network.Snapshot,
	scheme DesktopScheme,
	arpProbe func(int, netip.Addr) gatewayProbeResult,
	upstreamProbe func(gatewayTarget) gatewayProbeResult,
) bool {
	h.mu.RLock()
	gen := h.generation
	wired, wifi := h.wired, h.wifi
	wiredUp, wifiUp := h.wiredUpstream, h.wifiUpstream
	prevExtra := make(map[string]gatewayHealth, len(h.extra))
	for k, v := range h.extra {
		prevExtra[k] = v
	}
	prevExtraUp := make(map[string]gatewayHealth, len(h.extraUpstream))
	for k, v := range h.extraUpstream {
		prevExtraUp[k] = v
	}
	h.mu.RUnlock()

	scheme = resolveSchemeAdapters(scheme, snapshot)
	wiredTarget, _ := defaultGatewayTarget(snapshot, scheme.WiredID)
	wifiTarget, _ := defaultGatewayTarget(snapshot, scheme.WifiID)

	probeLine := func(arp *gatewayHealth, upstream *gatewayHealth, target gatewayTarget) bool {
		arpChanged := arp.observe(now, target, arpProbe)
		if !target.address.IsValid() {
			upChanged := upstream.observeTarget(now, target, func(gatewayTarget) gatewayProbeResult { return gatewayProbeUnknown })
			return arpChanged || upChanged
		}
		if arp.down {
			// Gateway itself is unreachable at L2; no point probing upstream.
			upChanged := upstream.observeTarget(now, target, func(gatewayTarget) gatewayProbeResult { return gatewayProbeUnreachable })
			return arpChanged || upChanged
		}
		upChanged := upstream.observeTarget(now, target, upstreamProbe)
		return arpChanged || upChanged
	}

	wiredResult := make(chan bool, 1)
	go func() { wiredResult <- probeLine(&wired, &wiredUp, wiredTarget) }()
	wifiChanged := probeLine(&wifi, &wifiUp, wifiTarget)
	wiredChanged := <-wiredResult

	// Also probe additional physical NICs (#3, #4, ...) concurrently when
	// DefaultEgress has 3+ physical adapters so cascading failover knows which
	// fallback is healthy without multiplying probe latency.
	extraChanged := false
	nextExtra := make(map[string]gatewayHealth)
	nextExtraUp := make(map[string]gatewayHealth)
	if len(scheme.DefaultEgress) > 0 {
		type extraProbeJob struct {
			id     string
			target gatewayTarget
			arp    gatewayHealth
			up     gatewayHealth
		}
		var jobs []extraProbeJob
		for _, pref := range EffectiveEgressOrder(snapshot, scheme.DefaultEgress) {
			if pref.ID == "" || pref.ID == scheme.WiredID || pref.ID == scheme.WifiID {
				continue
			}
			ad, err := snapshot.Adapter(pref.ID)
			if err != nil || !isPhysicalAdapter(ad) {
				continue
			}
			target, _ := defaultGatewayTarget(snapshot, ad.ID)
			if !target.address.IsValid() {
				continue
			}
			jobs = append(jobs, extraProbeJob{
				id:     ad.ID,
				target: target,
				arp:    prevExtra[ad.ID],
				up:     prevExtraUp[ad.ID],
			})
		}
		if len(jobs) > 0 {
			var wg sync.WaitGroup
			var extraMu sync.Mutex
			for i := range jobs {
				job := jobs[i]
				wg.Add(1)
				go func() {
					defer wg.Done()
					changed := probeLine(&job.arp, &job.up, job.target)
					extraMu.Lock()
					if changed {
						extraChanged = true
					}
					nextExtra[job.id] = job.arp
					nextExtraUp[job.id] = job.up
					extraMu.Unlock()
				}()
			}
			wg.Wait()
		}
	}

	h.mu.Lock()
	if h.generation != gen {
		// A concurrent reset() (e.g. manual apply or wake) superseded these
		// in-flight probes; discard stale results so we never resurrect old outages.
		h.mu.Unlock()
		return false
	}
	h.wired, h.wifi = wired, wifi
	h.wiredUpstream, h.wifiUpstream = wiredUp, wifiUp
	if len(nextExtra) > 0 {
		h.extra, h.extraUpstream = nextExtra, nextExtraUp
	} else {
		h.extra, h.extraUpstream = nil, nil
	}
	changed := wiredChanged || wifiChanged || extraChanged
	if changed {
		h.stateVersion++
	}
	h.mu.Unlock()
	return changed
}

// isAdapterDown reports whether adapter id is confirmed unreachable by L2 ARP
// or upstream probe (while at least one other physical adapter remains healthy).
func (h *lineGatewayHealth) isAdapterDown(snapshot network.Snapshot, scheme DesktopScheme, id string) bool {
	if id == "" {
		return false
	}
	resolved := resolveSchemeAdapters(scheme, snapshot)
	if id == resolved.WiredID {
		wd, _ := h.unavailable(snapshot, resolved)
		return wd
	}
	if id == resolved.WifiID {
		_, sd := h.unavailable(snapshot, resolved)
		return sd
	}
	target, _ := defaultGatewayTarget(snapshot, id)
	if !target.address.IsValid() {
		return false
	}
	h.mu.RLock()
	arp := h.extra[id]
	up := h.extraUpstream[id]
	h.mu.RUnlock()
	if arp.down && arp.target == target {
		return true
	}
	if !(up.down && up.target == target) {
		return false
	}
	// Apply the same intranet guard as #1/#2: only treat upstream loss on #3+
	// as down if at least one other physical adapter carries traffic without
	// failing upstream probes.
	return h.hasHealthyPhysicalOtherThan(snapshot, resolved, id)
}

func (h *lineGatewayHealth) hasHealthyPhysicalOtherThan(snapshot network.Snapshot, resolved DesktopScheme, excludeID string) bool {
	wiredTarget, _ := defaultGatewayTarget(snapshot, resolved.WiredID)
	wifiTarget, _ := defaultGatewayTarget(snapshot, resolved.WifiID)
	h.mu.RLock()
	defer h.mu.RUnlock()
	checkSlot := func(id string, target gatewayTarget, arp, up gatewayHealth) bool {
		if id == "" || id == excludeID || !adapterCarriesTraffic(snapshot, id) {
			return false
		}
		if target.address.IsValid() {
			if arp.down && arp.target == target {
				return false
			}
			if up.down && up.target == target {
				return false
			}
		}
		return true
	}
	if checkSlot(resolved.WiredID, wiredTarget, h.wired, h.wiredUpstream) {
		return true
	}
	if resolved.WifiID != resolved.WiredID && checkSlot(resolved.WifiID, wifiTarget, h.wifi, h.wifiUpstream) {
		return true
	}
	if len(resolved.DefaultEgress) > 0 {
		for _, pref := range EffectiveEgressOrder(snapshot, resolved.DefaultEgress) {
			if pref.ID == "" || pref.ID == excludeID || pref.ID == resolved.WiredID || pref.ID == resolved.WifiID {
				continue
			}
			ad, err := snapshot.Adapter(pref.ID)
			if err != nil || !isPhysicalAdapter(ad) {
				continue
			}
			target, _ := defaultGatewayTarget(snapshot, ad.ID)
			if checkSlot(ad.ID, target, h.extra[ad.ID], h.extraUpstream[ad.ID]) {
				return true
			}
		}
	}
	return false
}

func (h *lineGatewayHealth) unavailable(snapshot network.Snapshot, scheme DesktopScheme) (wired, wifi bool) {
	wired, wifi, _ = h.unavailableDetail(snapshot, scheme)
	return wired, wifi
}

// unavailableDetail distinguishes L2 gateway loss from L3/L4 upstream loss.
// If ALL active physical lines fail upstream probes while their L2 gateways
// are alive (for example, a pure corporate intranet without public internet
// access), the upstream failure does not mark any line dead so intranet
// routing keeps working.
func (h *lineGatewayHealth) unavailableDetail(snapshot network.Snapshot, scheme DesktopScheme) (wiredDown, wifiDown bool, upstreamOnly bool) {
	scheme = resolveSchemeAdapters(scheme, snapshot)
	wiredTarget, _ := defaultGatewayTarget(snapshot, scheme.WiredID)
	wifiTarget, _ := defaultGatewayTarget(snapshot, scheme.WifiID)
	h.mu.RLock()
	wiredARPDown := wiredTarget.address.IsValid() && h.wired.down && h.wired.target == wiredTarget
	wifiARPDown := wifiTarget.address.IsValid() && h.wifi.down && h.wifi.target == wifiTarget
	wiredNetDown := wiredTarget.address.IsValid() && h.wiredUpstream.down && h.wiredUpstream.target == wiredTarget
	wifiNetDown := wifiTarget.address.IsValid() && h.wifiUpstream.down && h.wifiUpstream.target == wifiTarget
	h.mu.RUnlock()

	wiredDown = wiredARPDown
	wifiDown = wifiARPDown
	if !wiredDown && !wifiDown {
		wiredHasTraffic := adapterCarriesTraffic(snapshot, scheme.WiredID)
		wifiHasTraffic := adapterCarriesTraffic(snapshot, scheme.WifiID)
		if wiredNetDown && !wifiNetDown && wifiHasTraffic {
			return true, false, true
		}
		if wifiNetDown && !wiredNetDown && wiredHasTraffic {
			return false, true, true
		}
		if wiredNetDown && wifiNetDown && h.hasHealthyPhysicalOtherThan(snapshot, scheme, "") {
			// Neither #1 nor #2 can reach upstream, but a #3+ physical NIC is healthy.
			return true, true, true
		}
	}
	return wiredDown, wifiDown, false
}

// 网关失联时，原有默认路由可能仍在。临时降低有线优先级，
// 让未经过 TUN 的 IPv4 默认流量也能使用无线。恢复时由原方案重新设置跃点。
func (a *App) plannedWifiGatewayMetric(scheme DesktopScheme, snapshot network.Snapshot) (network.Adapter, uint32, error) {
	scheme = resolveSchemeAdapters(scheme, snapshot)
	wiredDown, wifiDown := a.lineGateways.unavailable(snapshot, scheme)
	if !wiredDown || wifiDown {
		return network.Adapter{}, 0, nil
	}
	wired, wiredErr := snapshot.Adapter(scheme.WiredID)
	wifi, wifiErr := snapshot.Adapter(scheme.WifiID)
	wifiTarget, wifiCost := defaultGatewayTarget(snapshot, scheme.WifiID)
	_, wiredCost := defaultGatewayTarget(snapshot, scheme.WiredID)
	if wiredErr != nil || wifiErr != nil || !wifiTarget.address.IsValid() || wired.ID == wifi.ID {
		return network.Adapter{}, 0, nil
	}
	wifiTotal := uint64(wifi.Metric) + uint64(wifiCost)
	if uint64(wired.Metric)+uint64(wiredCost) > wifiTotal {
		return network.Adapter{}, 0, nil
	}
	desired := wifiTotal - uint64(wiredCost) + 1
	if desired > math.MaxUint32 {
		return network.Adapter{}, 0, errors.New("无线默认路由成本过高，无法临时调整有线跃点")
	}
	return wired, uint32(desired), nil
}

// tempFailoverMetric tracks a temporary wired metric bump applied during
// gateway failover so quit() can restore the adapter if failover is still active.
type tempFailoverMetric struct {
	mu            sync.Mutex
	active        bool
	adapter       network.Adapter
	appliedMetric uint32
}

func (m *tempFailoverMetric) record(original network.Adapter, applied uint32) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Keep the earliest original metric if failover is re-applied to the same adapter.
	if !m.active || m.adapter.ID != original.ID {
		m.adapter = original
	}
	m.appliedMetric = applied
	m.active = true
}

func (m *tempFailoverMetric) clear() {
	m.mu.Lock()
	m.active = false
	m.adapter = network.Adapter{}
	m.appliedMetric = 0
	m.mu.Unlock()
}

func (a *App) applyWifiGatewayMetrics(scheme DesktopScheme, snapshot network.Snapshot, apply func() error) error {
	wired, desired, err := a.plannedWifiGatewayMetric(scheme, snapshot)
	if err != nil {
		return err
	}
	if desired == 0 {
		return apply()
	}
	if err := a.engine.ApplyAdapterMetric(wired.ID, desired); err != nil {
		return err
	}
	if err := applyWithMetricRollback(wired, a.engine.Net.SetMetric, apply, a.engine.Store); err != nil {
		return err
	}
	a.tempFailoverMetric.record(wired, desired)
	return nil
}

// restoreTempFailoverMetric restores the temporary wired metric change on exit
// if the adapter still holds the metric we applied during gateway failover.
func (a *App) restoreTempFailoverMetric() {
	a.tempFailoverMetric.mu.Lock()
	if !a.tempFailoverMetric.active {
		a.tempFailoverMetric.mu.Unlock()
		return
	}
	original := a.tempFailoverMetric.adapter
	applied := a.tempFailoverMetric.appliedMetric
	a.tempFailoverMetric.active = false
	a.tempFailoverMetric.mu.Unlock()

	if a.engine.Net == nil {
		return
	}
	snapshot, err := a.engine.Net.Snapshot()
	if err != nil {
		return
	}
	current, err := snapshot.Adapter(original.ID)
	if err != nil {
		return
	}
	if current.Automatic || current.Metric != applied {
		return
	}
	_ = a.engine.Net.SetMetric(original, original.Metric, original.Automatic)
}

func (a *App) resolveEffectiveMode(scheme DesktopScheme, snapshot network.Snapshot, settings AppSettings) (string, string) {
	wiredDown, wifiDown, upstreamOnly := a.lineGateways.unavailableDetail(snapshot, scheme)
	mode, reason := resolveEffectiveModeWithGateways(a.engine.Store.Root, scheme, snapshot, settings, wiredDown, wifiDown)
	if upstreamOnly {
		resolved := resolveSchemeAdapters(scheme, snapshot)
		if wiredDown && mode == "wifi" {
			reason = primaryFailoverReason(snapshot, resolved, true, true)
		} else if wifiDown && mode == "split" {
			reason = secondaryFailoverReason(snapshot, resolved, settings, true)
		} else if wifiDown && mode == "wired" && !settings.ProxyCoreDisabled {
			reason = "备用线路无法连通外网"
		}
	}
	return mode, reason
}

func (a *App) applyGatewayHealthToScheme(scheme DesktopScheme, snapshot network.Snapshot) DesktopScheme {
	wiredDown, wifiDown := a.lineGateways.unavailable(snapshot, scheme)
	return effectiveSplitSchemeForGateways(scheme, snapshot, wiredDown, wifiDown)
}
