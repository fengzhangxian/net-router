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
	trafficAnimInterval   = 33 * time.Millisecond // ~30 fps only while live traffic is visible on Topology page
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
}

func normalizeTrafficAdapterKey(id string) string {
	return strings.ToLower(strings.TrimSpace(id))
}

func (t *interfaceTrafficTracker) Observe(now time.Time, totals map[string]uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.prevTotals == nil {
		t.prevTotals = make(map[string]uint64, len(totals))
		t.samples = make(map[string]interfaceTrafficSample, len(totals))
		for k, v := range totals {
			t.prevTotals[normalizeTrafficAdapterKey(k)] = v
		}
		t.lastAt = now
		return
	}
	dt := now.Sub(t.lastAt).Seconds()
	if dt < 0.05 {
		return
	}
	for rawKey, total := range totals {
		key := normalizeTrafficAdapterKey(rawKey)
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

// startTrafficMonitor samples real interface throughput every second and drives
// smooth ~30fps pulse animations ONLY while the window is visible on the
// Topology page and at least one link has live traffic (0 wakeups when idle).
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

		var animTicker *time.Ticker
		var animC <-chan time.Time
		stopAnim := func() {
			if animTicker != nil {
				animTicker.Stop()
				animTicker = nil
				animC = nil
			}
		}
		defer stopAnim()

		stopCh := a.stopCh
		wasActive := false
		for {
			select {
			case <-stopCh:
				return
			case <-sampleTicker.C:
				visibleOnTopo := a.win != nil && !a.windowHidden.Load() && a.activePage.Load() == pageTopology && !a.isQuitting()
				if !visibleOnTopo {
					stopAnim()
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
				if active {
					if animTicker == nil {
						animTicker = time.NewTicker(trafficAnimInterval)
						animC = animTicker.C
					}
					a.win.Invalidate()
				} else {
					stopAnim()
					if wasActive {
						a.win.Invalidate()
					}
				}
				wasActive = active
			case <-animC:
				if a.win == nil || a.windowHidden.Load() || a.activePage.Load() != pageTopology || a.isQuitting() {
					stopAnim()
					wasActive = false
					continue
				}
				if !a.traffic.HasActiveFlow(time.Now()) {
					stopAnim()
					wasActive = false
					a.win.Invalidate()
					continue
				}
				a.win.Invalidate()
			}
		}
	}()
}
