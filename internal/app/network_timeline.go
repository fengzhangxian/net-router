package app

import (
	"fmt"
	"net-router/internal/network"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	networkTimelineLimit = 60
	// A skipped tick means the process stopped running (system sleep). Two
	// cadences plus a margin tolerate a slow inspection while still noticing
	// suspension promptly.
	networkWakeMargin = 30 * time.Second
	networkRetryDelay = 30 * time.Second

	networkPhaseWaiting    = "等待"
	networkPhaseRecovering = "恢复中"
	networkPhaseDone       = "完成"
)

// NetworkTimelineEvent is one bounded, human-readable inspection event. The
// event history explains waits and recoveries even after the status bar has
// moved on.
type NetworkTimelineEvent struct {
	At     time.Time
	Phase  string
	Reason string
}

type networkRecoveryState struct {
	mu                    sync.Mutex
	phase                 string
	lastReason            string
	fingerprint           string
	lastFailedFingerprint string
	heartbeatAt           time.Time
	retryAt               time.Time
	paused                bool
	pauseReason           string
	forceApply            bool
	proxyObservedAt       time.Time
	proxySelections       map[string]string
	events                []NetworkTimelineEvent
}

// heartbeat detects a suspended process. An inspection interval far beyond
// the normal cadence means the machine slept; the same network must be
// verified again because adapters and tunnels come back with new leases.
func (s *networkRecoveryState) heartbeat(now time.Time, cadence time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.heartbeatAt.IsZero() {
		s.heartbeatAt = now
		return false
	}
	woke := now.Sub(s.heartbeatAt) > 2*cadence+networkWakeMargin
	s.heartbeatAt = now
	if woke {
		s.phase = networkPhaseWaiting
		s.lastReason = "系统休眠唤醒，重新检查网络"
		s.fingerprint = ""
		s.retryAt = time.Time{}
		s.appendLocked(now, networkPhaseWaiting, s.lastReason)
	}
	return woke
}

func (s *networkRecoveryState) wait(now time.Time, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.phase = networkPhaseWaiting
	s.lastReason = reason
	s.retryAt = time.Time{}
	s.appendLocked(now, networkPhaseWaiting, reason)
}

func (s *networkRecoveryState) begin(now time.Time, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.phase = networkPhaseRecovering
	s.lastReason = reason
	s.appendLocked(now, networkPhaseRecovering, reason)
}

func (s *networkRecoveryState) complete(now time.Time, fingerprint, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := s.phase != networkPhaseDone || s.lastReason != reason
	s.phase = networkPhaseDone
	s.lastReason = reason
	s.fingerprint = fingerprint
	s.lastFailedFingerprint = ""
	s.retryAt = time.Time{}
	s.forceApply = false
	if changed {
		s.appendLocked(now, networkPhaseDone, reason)
	}
}

func (s *networkRecoveryState) fail(now time.Time, reason string) {
	s.failFor(now, "", reason)
}

func (s *networkRecoveryState) failFor(now time.Time, fingerprint, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.phase = networkPhaseWaiting
	s.lastReason = reason
	s.fingerprint = ""
	s.lastFailedFingerprint = fingerprint
	s.retryAt = now.Add(networkRetryDelay)
	s.appendLocked(now, networkPhaseWaiting, reason)
}

// pauseNetworkApply holds automatic configuration changes until the user
// confirms them. Restoring an old configuration must not silently re-route
// traffic; the inspection keeps protecting egress but stops applying here.
func (s *networkRecoveryState) pauseNetworkApply(now time.Time, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.paused = true
	s.pauseReason = reason
	s.phase = networkPhaseWaiting
	s.lastReason = reason
	s.fingerprint = ""
	s.retryAt = time.Time{}
	s.appendLocked(now, networkPhaseWaiting, reason)
}

// resumeNetworkApply is called only for an explicit user apply. The next
// inspection performs one full sync even when the mode and routes look
// unchanged, because the restored files may hold new rules.
func (s *networkRecoveryState) resumeNetworkApply(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.paused = false
	s.pauseReason = ""
	s.forceApply = true
	s.phase = networkPhaseWaiting
	s.lastReason = "已确认应用恢复的配置"
	s.fingerprint = ""
	s.retryAt = time.Time{}
	s.appendLocked(now, networkPhaseWaiting, s.lastReason)
}

func (s *networkRecoveryState) cancelNetworkApplyPause(now time.Time) {
	s.releaseNetworkApplyPause(now, "已取消应用等待，巡检将重新校验网络")
}

// releaseNetworkApplyPause is for a confirmation that already ran the normal
// explicit apply. It must not force a second sync on the next inspection.
func (s *networkRecoveryState) releaseNetworkApplyPause(now time.Time, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.paused = false
	s.pauseReason = ""
	s.forceApply = false
	s.phase = networkPhaseWaiting
	s.lastReason = reason
	s.fingerprint = ""
	s.retryAt = time.Time{}
	s.appendLocked(now, networkPhaseWaiting, reason)
}

func (s *networkRecoveryState) pausedNetworkApply() (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.paused, s.pauseReason
}

func (s *networkRecoveryState) needsForceApply() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.forceApply
}

// pauseNetworkApply is the integration point for history restore: call it
// before writing files so the serialized inspection cannot apply them.
func (a *App) pauseNetworkApply(reason string) {
	a.networkRecovery.pauseNetworkApply(time.Now(), reason)
}

// resumeNetworkApply must be called only from an explicit apply action.
func (a *App) resumeNetworkApply() {
	a.networkRecovery.resumeNetworkApply(time.Now())
}

// cancelNetworkApplyPause leaves the current saved configuration in place.
func (a *App) cancelNetworkApplyPause() {
	a.networkRecovery.cancelNetworkApplyPause(time.Now())
}

// networkAppliedExplicitly releases a restore pause after the caller already
// ran the normal explicit apply, avoiding a duplicate sync on the next poll.
func (a *App) networkAppliedExplicitly() {
	a.networkRecovery.releaseNetworkApplyPause(time.Now(), "配置已显式应用，巡检将复核网络")
}

func (a *App) networkApplyPaused() bool {
	paused, _ := a.networkRecovery.pausedNetworkApply()
	return paused
}

// needsRecovery reports whether the runtime must be verified for this network
// fingerprint. A completed recovery records the fingerprint so healthy poll
// ticks stay read-only and do not re-apply routes or reload FlClash.
func (s *networkRecoveryState) needsRecovery(fingerprint string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.phase != networkPhaseDone || s.fingerprint != fingerprint
}

func (s *networkRecoveryState) ready(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.retryAt.IsZero() || !now.Before(s.retryAt)
}

// readyFor allows an immediate retry when the live network fingerprint has
// changed since the failed attempt (for example, a dead gateway or adapter
// just recovered), while still backing off when nothing has changed.
func (s *networkRecoveryState) readyFor(now time.Time, fingerprint string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retryAt.IsZero() || !now.Before(s.retryAt) {
		return true
	}
	return fingerprint != "" && s.lastFailedFingerprint != "" && fingerprint != s.lastFailedFingerprint
}

func (s *networkRecoveryState) snapshot() []NetworkTimelineEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]NetworkTimelineEvent(nil), s.events...)
}

func (s *networkRecoveryState) status() (string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	phase := s.phase
	if phase == "" {
		phase = "尚未巡检"
	}
	return phase, s.lastReason
}

func (s *networkRecoveryState) appendLocked(now time.Time, phase, reason string) {
	if count := len(s.events); count > 0 {
		last := s.events[count-1]
		if last.Phase == phase && last.Reason == reason {
			return
		}
	}
	s.events = append(s.events, NetworkTimelineEvent{At: now, Phase: phase, Reason: reason})
	if len(s.events) > networkTimelineLimit {
		s.events = append([]NetworkTimelineEvent(nil), s.events[len(s.events)-networkTimelineLimit:]...)
	}
}

// networkFingerprint covers the inputs that change how traffic is carried but
// excludes metrics the app itself writes, so a successful recovery does not
// look like a new network on the next poll. Indexed in O(R + A) and filtered
// to routing-relevant adapters (scheme NICs, physical NICs, VPN/proxy tunnels,
// or adapters holding a default route) so WSL/Docker/Bluetooth churn never
// triggers spurious re-syncs or DNS cache flushes.
func networkFingerprint(scheme DesktopScheme, snapshot network.Snapshot, mode, fallbackReason string) string {
	scheme = resolveSchemeAdapters(scheme, snapshot)
	parts := make([]string, 0, len(snapshot.Adapters)+4)
	parts = append(parts, scheme.Mode, mode, fallbackReason)

	gatewaysByIface := make(map[string][]string, len(snapshot.Adapters))
	hasDefaultRoute := make(map[string]bool, 8)
	for _, route := range snapshot.Routes {
		if route.Prefix == "0.0.0.0/0" {
			hasDefaultRoute[route.InterfaceID] = true
			gatewaysByIface[route.InterfaceID] = append(gatewaysByIface[route.InterfaceID], route.NextHop+"@"+strconv.FormatUint(route.LUID, 10))
		} else if route.Prefix == "0.0.0.0/1" || route.Prefix == "128.0.0.0/1" {
			gatewaysByIface[route.InterfaceID] = append(gatewaysByIface[route.InterfaceID], route.Prefix+"="+route.NextHop+"@"+strconv.FormatUint(route.LUID, 10))
		}
	}

	adapterByID := make(map[string]network.Adapter, len(snapshot.Adapters))
	seen := make(map[string]bool, len(snapshot.Adapters)+2)
	ids := make([]string, 0, len(snapshot.Adapters)+2)
	addID := func(id string) {
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		ids = append(ids, id)
	}
	addID(scheme.WiredID)
	addID(scheme.WifiID)
	for _, adapter := range snapshot.Adapters {
		adapterByID[adapter.ID] = adapter
		if isAnyNetRouterGatewayAdapter(adapter) {
			continue
		}
		if isPhysicalAdapter(adapter) || adapterIsTunnel(adapter) || hasDefaultRoute[adapter.ID] {
			addID(adapter.ID)
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		adapter, ok := adapterByID[id]
		if !ok {
			parts = append(parts, id+":missing")
			continue
		}
		gateways := gatewaysByIface[id]
		if len(gateways) > 1 {
			sort.Strings(gateways)
		}
		addresses := append([]string(nil), adapter.Addresses...)
		sort.Strings(addresses)
		// The LUID identifies the live wire for WFP target guards. A reconnect can
		// keep the same adapter GUID while the LUID changes, so it must take part
		// in the fingerprint or guards would keep pointing at the old interface.
		parts = append(parts, fmt.Sprintf("%s:%t:%d:%d:%s:%s:%s", id, adapter.Up, adapter.Index, adapter.LUID, strings.Join(gateways, ","), strings.Join(addresses, ","), strings.Join(adapter.DNS, ",")))
	}
	return strings.Join(parts, "|")
}

type recoveryEvent struct {
	previousMode   string
	desiredMode    string
	fallbackReason string
	routeMissing   bool
	woke           bool
	forceApply     bool
}

func recoveryEventReason(event recoveryEvent) string {
	switch {
	case event.woke:
		return "休眠唤醒后校验网络与透明网关状态"
	case event.previousMode == "":
		return "开始巡检并校验网络与透明网关状态"
	case event.forceApply:
		return "用户确认应用恢复的配置"
	case event.previousMode != event.desiredMode:
		return "线路模式由" + modeName(event.previousMode) + "切换为" + modeName(event.desiredMode)
	case event.routeMissing:
		return "检测到专用路由缺失，重新计算网络配置"
	case event.fallbackReason != "":
		return event.fallbackReason
	default:
		return "网络变化，重新校验网络配置"
	}
}

func (a *App) recordConfigurationEvent(label string, err error) {
	phase, reason := networkPhaseDone, label+"完成"
	if err != nil {
		phase, reason = networkPhaseWaiting, label+"失败，请查看应用详情"
	}
	a.networkRecovery.mu.Lock()
	a.networkRecovery.appendLocked(time.Now(), phase, reason)
	a.networkRecovery.mu.Unlock()
}
