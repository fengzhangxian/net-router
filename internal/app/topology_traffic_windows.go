package app

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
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
// from Windows MIB_IF_ROW2 octet counters so topology curves animate glowing
// pulses strictly when real traffic flows over that path.
type interfaceTrafficTracker struct {
	mu         sync.Mutex
	lastAt     time.Time
	prevTotals map[string]uint64
	samples    map[string]interfaceTrafficSample
	tracked    map[string]struct{} // optional filter restricting tracking to topology-visible adapters
}

func normalizeTrafficAdapterKey(id string) string {
	return strings.ToLower(strings.TrimSpace(id))
}

// SetTrackedAdapters limits live traffic sampling to the adapters currently
// shown on the topology canvas (physical NICs, proxy TUN, and active VPNs) so
// unrelated Loopback/WSL/Hyper-V miniports never trigger animations or leak keys.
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
	seen := make(map[string]struct{}, len(totals))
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
			// Respond immediately to traffic bursts so pulses appear without lag.
			cur.bps = instant
		} else {
			cur.bps = cur.bps*0.45 + instant*0.55
		}
		if instant >= trafficMinBPSTunnel {
			cur.lastActive = now
		}
		t.samples[key] = cur
	}
	// Evict disappeared adapters so prevTotals and samples stay strictly bounded.
	for k := range t.prevTotals {
		if _, ok := seen[k]; !ok {
			delete(t.prevTotals, k)
			delete(t.samples, k)
		}
	}
	t.lastAt = now
}

// BPS returns the effective live bytes/sec for adapterID if it had real traffic
// above minBPS within the active hold window, decaying cleanly to zero once idle.
func (t *interfaceTrafficTracker) BPS(now time.Time, adapterID string, minBPS float64) float64 {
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

// sampleWindowsInterfaceTraffic reads real InOctets + OutOctets for all Windows
// interfaces in a single native IP Helper API call (~0.2ms, no elevation needed).
func sampleWindowsInterfaceTraffic() (map[string]uint64, error) {
	rows, err := winipcfg.GetIfTable2Ex(winipcfg.MibIfEntryNormal)
	if err != nil {
		return nil, err
	}
	totals := make(map[string]uint64, len(rows))
	for i := range rows {
		r := &rows[i]
		key := normalizeTrafficAdapterKey(r.InterfaceGUID.String())
		if key == "" {
			continue
		}
		totals[key] = r.InOctets + r.OutOctets
	}
	return totals, nil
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
		for {
			select {
			case <-stopCh:
				return
			case <-sampleTicker.C:
				visibleOnTopo := a.win != nil && !a.windowHidden.Load() && a.activePage.Load() == pageTopology && !a.isQuitting()
				if !visibleOnTopo {
					wasActive = false
					continue
				}
				totals, err := sampleWindowsInterfaceTraffic()
				if err != nil {
					continue
				}
				now := time.Now()
				a.traffic.Observe(now, totals)
				active := a.traffic.HasActiveFlow(now)
				if active || wasActive {
					a.win.Invalidate()
				}
				wasActive = active
			}
		}
	}()
}
