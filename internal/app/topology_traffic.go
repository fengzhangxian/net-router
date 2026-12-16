package app

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	trafficSampleInterval = time.Second
	trafficActiveHold     = 2500 * time.Millisecond
	trafficMinBPSPhysical = 256.0
	trafficMinBPSTunnel   = 256.0
)

type interfaceTrafficSample struct {
	bps        float64
	lastActive time.Time
}

// interfaceTrafficTracker computes real per-interface throughput (bytes/sec)
// from OS interface octet counters so topology curves animate glowing pulses
// strictly when real traffic flows over that path.
type interfaceTrafficTracker struct {
	mu         sync.Mutex
	hasSamples atomic.Bool
	lastAt     time.Time
	prevTotals map[string]uint64
	samples    map[string]interfaceTrafficSample
	seen       map[string]struct{}
	tracked    map[string]struct{} // optional filter restricting tracking to topology-visible adapters
}

func normalizeTrafficAdapterKey(id string) string {
	return strings.ToLower(strings.TrimSpace(id))
}

// SetTrackedAdapters limits live traffic sampling to the adapters currently
// shown on the topology canvas (physical NICs, proxy TUN, and active VPNs) so
// unrelated loopback/virtual miniports never trigger animations or leak keys.
func (t *interfaceTrafficTracker) SetTrackedAdapters(ids []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(ids) == 0 {
		t.tracked = nil
		return
	}
	next := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if k := normalizeTrafficAdapterKey(id); k != "" {
			next[k] = struct{}{}
		}
	}
	t.tracked = next
	for k := range t.prevTotals {
		if _, ok := next[k]; !ok {
			delete(t.prevTotals, k)
		}
	}
	for k := range t.samples {
		if _, ok := next[k]; !ok {
			delete(t.samples, k)
		}
	}
	t.hasSamples.Store(len(t.samples) > 0)
}

func (t *interfaceTrafficTracker) Observe(now time.Time, totals map[string]uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.prevTotals == nil {
		t.prevTotals = make(map[string]uint64, len(totals))
		t.samples = make(map[string]interfaceTrafficSample, len(totals))
		for k, v := range totals {
			key := normalizeTrafficAdapterKey(k)
			if key == "" {
				continue
			}
			if t.tracked != nil {
				if _, ok := t.tracked[key]; !ok {
					continue
				}
			}
			t.prevTotals[key] = v
		}
		t.lastAt = now
		return
	}
	dt := now.Sub(t.lastAt).Seconds()
	if dt < 0.05 {
		return
	}
	if t.seen == nil {
		t.seen = make(map[string]struct{}, len(totals))
	} else {
		clear(t.seen)
	}
	seen := t.seen
	for rawKey, total := range totals {
		key := normalizeTrafficAdapterKey(rawKey)
		if key == "" {
			continue
		}
		if t.tracked != nil {
			if _, ok := t.tracked[key]; !ok {
				continue
			}
		}
		seen[key] = struct{}{}
		prev, existed := t.prevTotals[key]
		t.prevTotals[key] = total
		if !existed || total < prev {
			continue
		}
		instant := float64(total-prev) / dt
		cur := t.samples[key]
		if instant >= cur.bps {
			cur.bps = instant
		} else {
			cur.bps = cur.bps*0.45 + instant*0.55
		}
		if instant >= trafficMinBPSTunnel {
			cur.lastActive = now
		}
		t.samples[key] = cur
	}
	for k := range t.prevTotals {
		if _, ok := seen[k]; !ok {
			delete(t.prevTotals, k)
			delete(t.samples, k)
		}
	}
	t.hasSamples.Store(len(t.samples) > 0)
	t.lastAt = now
}

// BPS returns the effective live bytes/sec for adapterID if it had real traffic
// above minBPS within the active hold window, decaying cleanly to zero once idle.
func (t *interfaceTrafficTracker) BPS(now time.Time, adapterID string, minBPS float64) float64 {
	if !t.hasSamples.Load() || adapterID == "" {
		return 0
	}
	key := normalizeTrafficAdapterKey(adapterID)
	if key == "" {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.samples[key]
	if !ok || s.lastActive.IsZero() {
		return 0
	}
	return effectiveSampleBPS(now, s, minBPS)
}

// LookupMany acquires the tracker lock once and lets the caller query multiple
// adapter rates in a single critical section during UI frame rendering.
func (t *interfaceTrafficTracker) LookupMany(now time.Time, fn func(lookup func(adapterID string, minBPS float64) float64)) {
	if !t.hasSamples.Load() {
		fn(func(string, float64) float64 { return 0 })
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	fn(func(adapterID string, minBPS float64) float64 {
		if adapterID == "" {
			return 0
		}
		key := normalizeTrafficAdapterKey(adapterID)
		if key == "" {
			return 0
		}
		s, ok := t.samples[key]
		if !ok || s.lastActive.IsZero() {
			return 0
		}
		return effectiveSampleBPS(now, s, minBPS)
	})
}

func effectiveSampleBPS(now time.Time, s interfaceTrafficSample, minBPS float64) float64 {
	if s.lastActive.IsZero() {
		return 0
	}
	elapsed := now.Sub(s.lastActive)
	if elapsed < 0 || elapsed > trafficActiveHold {
		return 0
	}
	if elapsed <= trafficSampleInterval+500*time.Millisecond && s.bps >= minBPS {
		return s.bps
	}
	decay := 1.0 - float64(elapsed)/float64(trafficActiveHold)
	if s.bps >= minBPS {
		return s.bps * decay
	}
	return 0
}

// DisplayState reports whether any tracked interface has active traffic and
// whether any displayed rate label changed since the previous tick, updating
// prevLabels in place.
func (t *interfaceTrafficTracker) DisplayState(now time.Time, prevLabels map[string]string) (active bool, changed bool) {
	if !t.hasSamples.Load() {
		if prevLabels != nil && len(prevLabels) > 0 {
			clear(prevLabels)
			return false, true
		}
		return false, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	activeCount := 0
	for k, s := range t.samples {
		if s.lastActive.IsZero() {
			continue
		}
		elapsed := now.Sub(s.lastActive)
		if elapsed >= 0 && elapsed <= trafficActiveHold {
			active = true
		}
		bps := effectiveSampleBPS(now, s, trafficMinBPSTunnel)
		label := ""
		if bps >= trafficMinBPSTunnel {
			label = formatByteRate(bps)
		}
		if label == "" {
			continue
		}
		activeCount++
		if prev, ok := prevLabels[k]; !ok || prev != label {
			changed = true
		}
	}
	if activeCount != len(prevLabels) {
		changed = true
	}
	if changed && prevLabels != nil {
		clear(prevLabels)
		for k, s := range t.samples {
			bps := effectiveSampleBPS(now, s, trafficMinBPSTunnel)
			if bps >= trafficMinBPSTunnel {
				if label := formatByteRate(bps); label != "" {
					prevLabels[k] = label
				}
			}
		}
	}
	return active, changed
}

// HasActiveFlow reports whether any tracked interface had real traffic within
// the active hold window.
func (t *interfaceTrafficTracker) HasActiveFlow(now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, s := range t.samples {
		if s.lastActive.IsZero() {
			continue
		}
		elapsed := now.Sub(s.lastActive)
		if elapsed >= 0 && elapsed <= trafficActiveHold {
			return true
		}
	}
	return false
}

func formatByteRate(bps float64) string {
	switch {
	case bps >= 1024*1024:
		return fmt.Sprintf("%.1f MB/s", bps/(1024*1024))
	case bps >= 1024:
		return fmt.Sprintf("%.0f KB/s", bps/1024)
	case bps >= 1:
		return fmt.Sprintf("%.0f B/s", bps)
	default:
		return ""
	}
}

// startTrafficMonitor samples real interface throughput at 1 Hz ONLY while the
// window is visible on the Topology page. Smooth 30fps pulse dot motion is
// driven natively by MyGo partial repaint (`p.AnimationFrameRate(30)` inside
// DrawOver), so this monitor never forces 30fps full-view rebuilds.
func (a *App) startTrafficMonitor() {
	a.trafficWatchMu.Lock()
	if a.trafficWatch {
		a.trafficWatchMu.Unlock()
		return
	}
	a.trafficWatch = true
	a.trafficWatchMu.Unlock()

	go func() {
		sampleTicker := time.NewTicker(trafficSampleInterval)
		defer sampleTicker.Stop()

		stopCh := a.stopCh
		wasActive := false
		prevLabels := make(map[string]string, 8)
		for {
			select {
			case <-stopCh:
				return
			case <-sampleTicker.C:
				visibleOnTopo := a.win != nil && !a.windowHidden.Load() && a.activePage.Load() == pageTopology && !a.isQuitting()
				if !visibleOnTopo {
					if wasActive || len(prevLabels) > 0 {
						wasActive = false
						clear(prevLabels)
					}
					continue
				}
				totals, err := sampleInterfaceTraffic()
				if err != nil {
					continue
				}
				now := time.Now()
				a.traffic.Observe(now, totals)
				active, labelsChanged := a.traffic.DisplayState(now, prevLabels)
				if active != wasActive || labelsChanged {
					a.win.Invalidate()
				}
				wasActive = active
			}
		}
	}()
}
