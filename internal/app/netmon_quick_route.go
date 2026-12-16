package app

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo/ui"
)

const (
	quickRouteUndoDuration = 10 * time.Second
	quickRoutePortalDwell  = 220 * time.Millisecond
)

type quickRouteTargetKind string

const (
	quickTargetProxy  quickRouteTargetKind = "proxy"
	quickTargetDirect quickRouteTargetKind = "direct"
	quickTargetVPN    quickRouteTargetKind = "vpn"
	quickTargetNIC    quickRouteTargetKind = "nic"
)

type quickRouteTarget struct {
	Kind        quickRouteTargetKind
	AdapterID   string
	AdapterName string
	DisplayName string
	Online      bool // for physical NICs; defaults true for proxy/direct/VPN
}

type quickRouteUndoSnapshot struct {
	ID            uint64
	ItemKind      topoDragKind
	ItemLabel     string
	TargetLabel   string
	FromMonitor   bool
	Applying      bool
	UndoQueued    bool
	ApplyErr      string
	CreatedAt     time.Time
	ExpiresAt     time.Time
	PrevPolicy    NetworkPolicy
	PolicyChanged bool
	PrevRoutes    []RouteRule
	RoutesChanged bool
}

type netMonQuickRouteState struct {
	activeDrag       *topoDragPayload
	sawDragThisFrame bool
	missedDragFrames int
	lastFrameAt      time.Time

	// Hover dwell on the top portal card so fast drop-on-portal reliably triggers
	// 1-click sticky pick while holding >=220ms seamlessly switches mid-drag.
	portalHoverSince time.Time
	portalHoverSeen  bool
	portalDwellTimer *time.Timer
	portalTimerMu    sync.Mutex

	// Active drop target hint displayed in the top guidance banner (avoids
	// growing card height / bouncing Bézier anchors during DragOver).
	hoverHint string

	// pendingPick activates if the user drops directly onto the top portal card
	// or sidebar topology item: clicking any destination card completes it in 1 click.
	pendingPick *topoDragPayload

	undoMu     sync.Mutex
	undoSeq    uint64
	undo       *quickRouteUndoSnapshot
	undoStopCh chan struct{}
}

func (a *App) beginQuickRouteFrame(now time.Time) {
	// MyGo can execute multiple layout passes within the same frame with identical
	// c.Now() timestamps. Only advance missed-frame tracking once per distinct frame.
	newFrame := a.quickRoute.lastFrameAt.IsZero() || !now.Equal(a.quickRoute.lastFrameAt)
	if newFrame {
		a.quickRoute.lastFrameAt = now
		if a.quickRoute.activeDrag != nil {
			if a.quickRoute.sawDragThisFrame {
				a.quickRoute.missedDragFrames = 0
			} else {
				a.quickRoute.missedDragFrames++
				if a.quickRoute.missedDragFrames >= 2 {
					a.quickRoute.activeDrag = nil
					a.quickRoute.missedDragFrames = 0
					a.resetPortalHoverDwell()
				}
			}
		}
		if !a.quickRoute.portalHoverSeen {
			a.resetPortalHoverDwell()
		}
		a.quickRoute.sawDragThisFrame = false
		a.quickRoute.portalHoverSeen = false
	}
	a.quickRoute.hoverHint = ""
}

func (a *App) resetPortalHoverDwell() {
	a.quickRoute.portalHoverSince = time.Time{}
	a.quickRoute.portalTimerMu.Lock()
	if a.quickRoute.portalDwellTimer != nil {
		a.quickRoute.portalDwellTimer.Stop()
		a.quickRoute.portalDwellTimer = nil
	}
	a.quickRoute.portalTimerMu.Unlock()
}

func (a *App) noteNetMonDragActive(p topoDragPayload) {
	if !p.FromNetMon() {
		return
	}
	cp := p
	a.quickRoute.activeDrag = &cp
	a.quickRoute.sawDragThisFrame = true
	a.quickRoute.missedDragFrames = 0
}

func (a *App) clearQuickRouteDrag() {
	a.quickRoute.activeDrag = nil
	a.quickRoute.sawDragThisFrame = false
	a.quickRoute.missedDragFrames = 0
	a.quickRoute.hoverHint = ""
	a.resetPortalHoverDwell()
}

func (a *App) cancelQuickRouteInteraction() {
	a.clearQuickRouteDrag()
	a.quickRoute.pendingPick = nil
}

func (a *App) activeNetMonQuickRoutePayload() (topoDragPayload, bool, bool) {
	if a.quickRoute.activeDrag != nil {
		return *a.quickRoute.activeDrag, true, false
	}
	if a.quickRoute.pendingPick != nil {
		return *a.quickRoute.pendingPick, true, true
	}
	return topoDragPayload{}, false, false
}

func (a *App) enterTopologyForQuickRoute(p topoDragPayload, stickyPick bool) {
	if !p.FromNetMon() {
		return
	}
	cp := p
	a.resetPortalHoverDwell()
	if stickyPick {
		a.clearQuickRouteDrag()
		a.quickRoute.pendingPick = &cp
	} else {
		a.quickRoute.pendingPick = nil
		a.noteNetMonDragActive(cp)
	}
	a.topo.DrawerOpen = false
	changed := a.page != pageTopology
	if changed {
		a.switchPage(pageTopology)
	}
	if changed && a.win != nil {
		a.win.Invalidate()
	}
}

func isDraggableNetMonProcess(name string) bool {
	s := strings.TrimSpace(name)
	if s == "" || strings.ContainsAny(s, `:/\`) {
		return false
	}
	return strings.HasSuffix(strings.ToLower(s), ".exe")
}

func netMonDragKindLabel(kind topoDragKind) string {
	switch kind {
	case topoDragNetMonProgram:
		return "程序"
	case topoDragNetMonDomain:
		return "域名"
	case topoDragNetMonIP:
		return "IP"
	default:
		return "目标"
	}
}

func netMonDragKindIcon(kind topoDragKind) *ui.SVG {
	switch kind {
	case topoDragNetMonProgram:
		return iconApp
	case topoDragNetMonDomain:
		return iconGlobe
	case topoDragNetMonIP:
		return iconServer
	default:
		return iconRoute
	}
}

func normalizeNetMonDraggableIP(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		s = ap.Addr().String()
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", false
	}
	addr = addr.Unmap()
	if !addr.Is4() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLoopback() {
		return "", false
	}
	return addr.String(), true
}

func cloneNetworkPolicyForUndo(p NetworkPolicy) NetworkPolicy {
	out := p
	out.Programs = append([]ProgramRule(nil), p.Programs...)
	out.DomainRules = append([]DomainRule(nil), p.DomainRules...)
	out.DirectDomains = append([]string(nil), p.DirectDomains...)
	return out
}

func domainOrIPMatchesTarget(candidate, target string, isIP bool) bool {
	c := strings.ToLower(strings.TrimSpace(candidate))
	t := strings.ToLower(strings.TrimSpace(target))
	if c == "" || t == "" {
		return false
	}
	if isIP {
		cIP := strings.TrimSuffix(c, "/32")
		tIP := strings.TrimSuffix(t, "/32")
		return cIP == tIP
	}
	cClean := strings.Trim(strings.TrimPrefix(strings.TrimPrefix(c, "*."), "."), ".")
	tClean := strings.Trim(strings.TrimPrefix(strings.TrimPrefix(t, "*."), "."), ".")
	return cClean != "" && cClean == tClean
}

func (a *App) resolveQuickRouteDirectAdapter(graph FlowGraph) (string, string) {
	if graph.DirectNICID != "" {
		if ad, err := a.snapshot.Adapter(graph.DirectNICID); err == nil {
			return ad.ID, ad.Name
		}
	}
	if ad, err := a.named(a.wired); err == nil {
		return ad.ID, ad.Name
	}
	if ad, ok := defaultPhysicalEgressAdapter(a.snapshot); ok {
		return ad.ID, ad.Name
	}
	return "", ""
}

// applyQuickRouteFromNetMon persists and immediately applies a rule dropped
// from Network Monitor onto a Topology destination card, arming a 10-second
// undo snapshot.
func (a *App) applyQuickRouteFromNetMon(payload topoDragPayload, target quickRouteTarget, graph FlowGraph) bool {
	if a.busy {
		a.status = "正在应用网络配置，请稍后再试"
		return false
	}
	a.cancelQuickRouteInteraction()
	if !payload.FromNetMon() {
		return false
	}
	label := strings.TrimSpace(payload.Label)
	if label == "" {
		return false
	}
	if target.Kind == quickTargetProxy && !graph.ProxyFeatureEnabled {
		a.status = "当前处于纯路由模式，无法指向代理内核"
		return false
	}
	if target.Kind == quickTargetNIC && !target.Online {
		a.status = "该网卡已断开，请拖到在线出口"
		return false
	}
	if payload.Kind == topoDragNetMonProgram && !graph.ProxyFeatureEnabled {
		a.status = "纯路由模式不支持按程序分流，请先开启「透明网关」"
		return false
	}
	if payload.Kind == topoDragNetMonProgram && !isDraggableNetMonProcess(label) {
		a.status = "仅支持对 .exe 程序设置分流规则"
		return false
	}

	policy, loadErr := a.routingPolicyStore.Load()
	if loadErr != nil {
		a.status = "读取分流策略失败：" + loadErr.Error()
		return false
	}
	prevPolicy := cloneNetworkPolicyForUndo(policy)
	// Keep in-memory rules aligned if store was empty in unit tests.
	if len(prevPolicy.Programs) == 0 && len(a.programs) > 0 {
		prevPolicy.Programs = append([]ProgramRule(nil), a.programs...)
		policy.Programs = append([]ProgramRule(nil), a.programs...)
	}
	if len(prevPolicy.DomainRules) == 0 && len(a.domainRules) > 0 {
		prevPolicy.DomainRules = append([]DomainRule(nil), a.domainRules...)
		policy.DomainRules = append([]DomainRule(nil), a.domainRules...)
	}
	prevRoutes := append([]RouteRule(nil), a.routeRules...)

	policyChanged := false
	routesChanged := false
	displayItem := label
	displayTarget := fallbackText(target.DisplayName, target.AdapterName)

	switch payload.Kind {
	case topoDragNetMonProgram:
		mode := "direct"
		group := ""
		targetID, targetName := "", ""
		switch target.Kind {
		case quickTargetProxy:
			mode = "proxy"
			group = fallbackText(a.defaultProxyGroup, "PROXY")
			if displayTarget == "" {
				displayTarget = a.activeProxyNodeTitle()
			}
		case quickTargetDirect:
			mode = "direct"
			if displayTarget == "" {
				displayTarget = "系统直连"
			}
		case quickTargetVPN, quickTargetNIC:
			mode = "direct"
			targetID, targetName = target.AdapterID, target.AdapterName
			if targetID == "" && targetName == "" {
				a.status = "未找到目标出口：" + displayTarget
				return false
			}
		}

		// Short-circuit no-op drops when the program already routes to this exact target.
		for _, existing := range policy.Programs {
			if strings.EqualFold(existing.Process, label) && existing.Enabled &&
				existing.Mode == mode && existing.TargetID == targetID &&
				(targetID != "" || strings.EqualFold(existing.TargetName, targetName)) {
				a.status = fmt.Sprintf("%s 已指向 %s，无需调整", existing.Process, displayTarget)
				return false
			}
		}

		rule := ProgramRule{
			Process:    label,
			Path:       strings.TrimSpace(payload.ProcessPath),
			Mode:       mode,
			ProxyGroup: group,
			TargetID:   targetID,
			TargetName: targetName,
			Enabled:    true,
		}
		// Preserve existing metadata only when updating the same binary path.
		for _, existing := range policy.Programs {
			if strings.EqualFold(existing.Process, label) {
				rule.ID = existing.ID
				rule.CreatedAt = existing.CreatedAt
				if rule.Path == "" {
					rule.Path = existing.Path
				}
				if strings.EqualFold(existing.Path, rule.Path) {
					rule.SHA256 = existing.SHA256
					rule.Publisher = existing.Publisher
				}
				break
			}
		}
		normalized, err := normalizeProgramRules([]ProgramRule{rule})
		if err != nil {
			a.status = "添加程序分流失败：" + err.Error()
			return false
		}
		rule = normalized[0]
		nextPrograms := append([]ProgramRule(nil), policy.Programs...)
		updated := false
		for i := range nextPrograms {
			if strings.EqualFold(nextPrograms[i].Process, rule.Process) {
				rule.ID = nextPrograms[i].ID
				nextPrograms[i] = rule
				updated = true
				break
			}
		}
		if !updated {
			nextPrograms = append(nextPrograms, rule)
		}
		policy.Programs = nextPrograms
		if err := a.routingPolicyStore.Save(policy); err != nil {
			a.status = "保存程序分流失败：" + err.Error()
			return false
		}
		a.programs = nextPrograms
		delete(a.topo.Draft.ProgramModes, rule.ID)
		delete(a.topo.Draft.ProgramTargets, rule.ID)
		policyChanged = true
		displayItem = rule.Process

	case topoDragNetMonDomain, topoDragNetMonIP:
		isIP := payload.Kind == topoDragNetMonIP
		rawTarget := label
		if isIP {
			ip, ok := normalizeNetMonDraggableIP(label)
			if !ok {
				a.status = "不支持对该 IP 地址设置分流：" + label
				return false
			}
			rawTarget = ip
			displayItem = ip
		}

		useDomainPolicy := target.Kind == quickTargetProxy || (target.Kind == quickTargetDirect && graph.ProxyFeatureEnabled)
		if useDomainPolicy {
			mode := "direct"
			group := ""
			if target.Kind == quickTargetProxy {
				mode = "proxy"
				group = fallbackText(a.defaultProxyGroup, "PROXY")
				if displayTarget == "" {
					displayTarget = a.activeProxyNodeTitle()
				}
			} else if displayTarget == "" {
				displayTarget = "系统直连"
			}

			// Check for no-op (already has exact DomainRule with same mode and no conflicting RouteRule).
			hasConflictingRoute := false
			for _, rr := range a.routeRules {
				if !rr.BuiltIn && domainOrIPMatchesTarget(rr.Match, rawTarget, isIP) {
					hasConflictingRoute = true
					break
				}
			}
			if !hasConflictingRoute {
				for _, dom := range policy.DomainRules {
					if dom.Enabled && domainOrIPMatchesTarget(dom.Target, rawTarget, isIP) && dom.Mode == mode {
						a.status = fmt.Sprintf("%s 已指向 %s，无需调整", displayItem, displayTarget)
						return false
					}
				}
			}

			rule := DomainRule{
				Target:     rawTarget,
				Mode:       mode,
				ProxyGroup: group,
				Enabled:    true,
			}
			normalized, err := normalizeDomainRules([]DomainRule{rule})
			if err != nil {
				a.status = "添加分流规则失败：" + err.Error()
				return false
			}
			rule = normalized[0]
			nextDomains := append([]DomainRule(nil), policy.DomainRules...)
			updated := false
			for i := range nextDomains {
				if nextDomains[i].Kind == rule.Kind && strings.EqualFold(nextDomains[i].Target, rule.Target) {
					rule.ID = nextDomains[i].ID
					rule.CreatedAt = nextDomains[i].CreatedAt
					nextDomains[i] = rule
					updated = true
					break
				}
			}
			if !updated {
				nextDomains = append(nextDomains, rule)
			}
			policy.DomainRules = nextDomains
			if !isIP && mode == "proxy" && len(policy.DirectDomains) > 0 {
				filtered := make([]string, 0, len(policy.DirectDomains))
				for _, d := range policy.DirectDomains {
					if !domainOrIPMatchesTarget(d, rule.Target, false) {
						filtered = append(filtered, d)
					}
				}
				policy.DirectDomains = filtered
			}
			if err := a.routingPolicyStore.Save(policy); err != nil {
				a.status = "保存分流规则失败：" + err.Error()
				return false
			}
			a.domainRules = nextDomains
			delete(a.topo.Draft.DomainModes, rule.ID)
			delete(a.topo.Draft.DomainTargets, rule.ID)
			policyChanged = true

			// Remove conflicting custom RouteRule for the same target so the new rule takes effect cleanly.
			nextRoutes := make([]RouteRule, 0, len(a.routeRules))
			removedConflict := false
			for _, rr := range a.routeRules {
				if !rr.BuiltIn && domainOrIPMatchesTarget(rr.Match, rawTarget, isIP) {
					removedConflict = true
					delete(a.topo.Draft.RouteRuleTargets, rr.ID)
					continue
				}
				nextRoutes = append(nextRoutes, rr)
			}
			if removedConflict {
				if err := a.ruleStore.Save(nextRoutes); err == nil {
					a.routeRules = nextRoutes
					routesChanged = true
				}
			}
		} else {
			targetID, targetName := target.AdapterID, target.AdapterName
			if target.Kind == quickTargetDirect {
				targetID, targetName = a.resolveQuickRouteDirectAdapter(graph)
				if displayTarget == "" {
					displayTarget = "系统直连"
				}
			}
			if targetID == "" && targetName == "" {
				a.status = "未找到可用的目标出口"
				return false
			}
			matchVal := rawTarget
			if isIP && !strings.Contains(matchVal, "/") {
				matchVal = rawTarget + "/32"
			}

			// Reuse existing custom RouteRule ID so re-routing an existing domain/IP
			// updates in-place instead of failing validateUniqueRouteRules.
			var existingID, existingCreatedAt, existingDNS, existingOffline string
			existingSameTarget := false
			for _, rr := range a.routeRules {
				if !rr.BuiltIn && domainOrIPMatchesTarget(rr.Match, rawTarget, isIP) {
					existingID = rr.ID
					existingCreatedAt = rr.CreatedAt
					existingDNS = rr.DNS
					existingOffline = rr.OfflinePolicy
					if rr.Enabled && rr.TargetID == targetID {
						existingSameTarget = true
					}
					break
				}
			}
			hasConflictingDomain := false
			for _, dom := range policy.DomainRules {
				if domainOrIPMatchesTarget(dom.Target, rawTarget, isIP) {
					hasConflictingDomain = true
					break
				}
			}
			if existingSameTarget && !hasConflictingDomain {
				a.status = fmt.Sprintf("%s 已指向 %s，无需调整", displayItem, displayTarget)
				return false
			}

			updatedRules, err := a.ruleStore.Upsert(RouteRule{
				ID:            existingID,
				Match:         matchVal,
				TargetID:      targetID,
				TargetName:    targetName,
				DNS:           existingDNS,
				OfflinePolicy: existingOffline,
				Enabled:       true,
				CreatedAt:     existingCreatedAt,
			})
			if err != nil {
				a.status = "添加访问规则失败：" + err.Error()
				return false
			}
			a.routeRules = updatedRules
			if existingID != "" {
				delete(a.topo.Draft.RouteRuleTargets, existingID)
			}
			routesChanged = true

			// Remove conflicting DomainRule / legacy DirectDomains so there is no duplicate rule warning.
			nextDomains := make([]DomainRule, 0, len(policy.DomainRules))
			removedPolicy := false
			for _, dom := range policy.DomainRules {
				if domainOrIPMatchesTarget(dom.Target, rawTarget, isIP) {
					removedPolicy = true
					delete(a.topo.Draft.DomainModes, dom.ID)
					delete(a.topo.Draft.DomainTargets, dom.ID)
					continue
				}
				nextDomains = append(nextDomains, dom)
			}
			nextDirect := policy.DirectDomains
			if !isIP && len(policy.DirectDomains) > 0 {
				filtered := make([]string, 0, len(policy.DirectDomains))
				for _, d := range policy.DirectDomains {
					if domainOrIPMatchesTarget(d, rawTarget, false) {
						removedPolicy = true
						continue
					}
					filtered = append(filtered, d)
				}
				nextDirect = filtered
			}
			if removedPolicy {
				policy.DomainRules = nextDomains
				policy.DirectDomains = nextDirect
				if err := a.routingPolicyStore.Save(policy); err == nil {
					a.domainRules = nextDomains
					policyChanged = true
				}
			}
		}
	default:
		return false
	}

	a.topo.rulesRev++
	a.topo.cachedGraphValid = false

	willApply := a.scheme != nil && a.scheme.Enabled && a.snapshot.Elevated
	now := time.Now()
	snap := &quickRouteUndoSnapshot{
		ItemKind:      payload.Kind,
		ItemLabel:     displayItem,
		TargetLabel:   displayTarget,
		FromMonitor:   true,
		Applying:      willApply,
		CreatedAt:     now,
		ExpiresAt:     now.Add(quickRouteUndoDuration),
		PrevPolicy:    prevPolicy,
		PolicyChanged: policyChanged,
		PrevRoutes:    prevRoutes,
		RoutesChanged: routesChanged,
	}
	a.armQuickRouteUndo(snap)

	if willApply {
		a.status = fmt.Sprintf("正在应用分流：%s → %s", displayItem, displayTarget)
		a.applyMode(a.scheme.Mode)
		// If applyMode returned early without launching operation(), immediately
		// exit Applying state so the toast countdown never stalls forever.
		if !a.busy {
			a.onQuickRouteOperationFinished(errors.New(fallbackText(a.status, "未触发网络应用")))
		}
	} else if a.scheme != nil && a.scheme.Enabled && !a.snapshot.Elevated {
		a.status = fmt.Sprintf("已保存分流：%s → %s（启用管理员权限后生效）", displayItem, displayTarget)
	} else {
		a.status = fmt.Sprintf("已调整分流：%s → %s", displayItem, displayTarget)
	}
	return true
}

// onQuickRouteOperationFinished runs on the UI thread right after operation()
// clears a.busy. It transitions the Undo toast out of Applying (starting a full
// 10s countdown) or immediately triggers a queued Undo.
func (a *App) onQuickRouteOperationFinished(opErr error) {
	a.quickRoute.undoMu.Lock()
	snap := a.quickRoute.undo
	if snap == nil || !snap.Applying {
		a.quickRoute.undoMu.Unlock()
		return
	}
	snap.Applying = false
	queuedUndo := snap.UndoQueued
	now := time.Now()
	snap.CreatedAt = now
	snap.ExpiresAt = now.Add(quickRouteUndoDuration)
	if opErr != nil {
		snap.ApplyErr = opErr.Error()
	} else {
		snap.ApplyErr = ""
	}
	itemLabel := snap.ItemLabel
	targetLabel := snap.TargetLabel
	a.quickRoute.undoMu.Unlock()

	if queuedUndo {
		a.undoQuickRoute()
		return
	}
	if opErr == nil {
		a.status = fmt.Sprintf("已生效：%s → %s", itemLabel, targetLabel)
	}
	// Restart countdown watcher with the fresh 10s deadline.
	a.startQuickRouteUndoTicker(snap.ID, snap.ExpiresAt)
}

func (a *App) armQuickRouteUndo(snap *quickRouteUndoSnapshot) {
	a.quickRoute.undoMu.Lock()
	if a.quickRoute.undoStopCh != nil {
		close(a.quickRoute.undoStopCh)
		a.quickRoute.undoStopCh = nil
	}
	a.quickRoute.undoSeq++
	snap.ID = a.quickRoute.undoSeq
	a.quickRoute.undo = snap
	id := snap.ID
	expiresAt := snap.ExpiresAt
	applying := snap.Applying
	a.quickRoute.undoMu.Unlock()

	// Do not burn the 10s countdown while applyMode is still running.
	if !applying {
		a.startQuickRouteUndoTicker(id, expiresAt)
	}
}

func (a *App) startQuickRouteUndoTicker(id uint64, expiresAt time.Time) {
	win := a.win
	if win == nil {
		return
	}
	a.quickRoute.undoMu.Lock()
	if a.quickRoute.undo == nil || a.quickRoute.undo.ID != id {
		a.quickRoute.undoMu.Unlock()
		return
	}
	if a.quickRoute.undoStopCh != nil {
		close(a.quickRoute.undoStopCh)
	}
	stopCh := make(chan struct{})
	a.quickRoute.undoStopCh = stopCh
	a.quickRoute.undoMu.Unlock()

	// Tick at 1Hz for the integer countdown label + auto-expiry; the progress
	// bar animates smoothly at 30fps inside Draw via p.AnimationFrameRate(30).
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case now := <-ticker.C:
				if !now.Before(expiresAt) {
					a.quickRoute.undoMu.Lock()
					if a.quickRoute.undo != nil && a.quickRoute.undo.ID == id && !a.quickRoute.undo.Applying {
						a.quickRoute.undo = nil
					}
					a.quickRoute.undoMu.Unlock()
					if !a.windowHidden.Load() {
						win.Invalidate()
					}
					return
				}
				if !a.windowHidden.Load() {
					win.Invalidate()
				}
			}
		}
	}()
}

func (a *App) stopQuickRouteUndoTimer() {
	a.resetPortalHoverDwell()
	a.quickRoute.undoMu.Lock()
	if a.quickRoute.undoStopCh != nil {
		close(a.quickRoute.undoStopCh)
		a.quickRoute.undoStopCh = nil
	}
	a.quickRoute.undo = nil
	a.quickRoute.undoMu.Unlock()
}

func (a *App) currentQuickRouteUndo() (*quickRouteUndoSnapshot, time.Duration) {
	a.quickRoute.undoMu.Lock()
	defer a.quickRoute.undoMu.Unlock()
	snap := a.quickRoute.undo
	if snap == nil {
		return nil, 0
	}
	if snap.Applying {
		return snap, quickRouteUndoDuration
	}
	rem := time.Until(snap.ExpiresAt)
	if rem <= 0 {
		a.quickRoute.undo = nil
		if a.quickRoute.undoStopCh != nil {
			close(a.quickRoute.undoStopCh)
			a.quickRoute.undoStopCh = nil
		}
		return nil, 0
	}
	return snap, rem
}

func (a *App) dismissQuickRouteUndo() {
	a.stopQuickRouteUndoTimer()
}

// undoQuickRoute reverts the most recent quick-route change atomically.
// If applyMode is still running (a.busy), clicking Undo queues immediate
// rollback upon completion instead of dropping the click.
func (a *App) undoQuickRoute() bool {
	if a.busy {
		a.quickRoute.undoMu.Lock()
		if a.quickRoute.undo != nil && a.quickRoute.undo.Applying {
			a.quickRoute.undo.UndoQueued = true
			a.quickRoute.undoMu.Unlock()
			a.status = "已排队撤销，应用完成后将自动还原"
			return true
		}
		a.quickRoute.undoMu.Unlock()
		return false
	}
	a.quickRoute.undoMu.Lock()
	snap := a.quickRoute.undo
	if a.quickRoute.undoStopCh != nil {
		close(a.quickRoute.undoStopCh)
		a.quickRoute.undoStopCh = nil
	}
	a.quickRoute.undo = nil
	a.quickRoute.undoMu.Unlock()

	if snap == nil {
		return false
	}
	if snap.PolicyChanged {
		if err := a.routingPolicyStore.Save(snap.PrevPolicy); err != nil {
			a.status = "撤销分流策略失败：" + err.Error()
			return false
		}
		a.programs = append([]ProgramRule(nil), snap.PrevPolicy.Programs...)
		a.domainRules = append([]DomainRule(nil), snap.PrevPolicy.DomainRules...)
	}
	if snap.RoutesChanged {
		if err := a.ruleStore.Save(snap.PrevRoutes); err != nil {
			a.status = "撤销访问规则失败：" + err.Error()
			return false
		}
		a.routeRules = append([]RouteRule(nil), snap.PrevRoutes...)
	}
	a.topo.rulesRev++
	a.topo.cachedGraphValid = false
	a.status = fmt.Sprintf("已撤销：%s 的分流调整", snap.ItemLabel)
	if a.scheme != nil && a.scheme.Enabled && a.snapshot.Elevated {
		a.applyMode(a.scheme.Mode)
	}
	return true
}

// renderNetMonQuickRouteOverlay renders:
// 1. On Network Monitor while dragging: a floating portal card below topBar
//    that switches to Network Topology after a brief 220ms hover dwell (or
//    enters 1-click pick mode immediately if the user drops directly on it).
// 2. On Network Topology while dragging or in 1-click pick mode: a slim top
//    guidance strip below topBar showing the active target card prompt.
func (a *App) renderNetMonQuickRouteOverlay(c *ui.Context) {
	payload, active, isPick := a.activeNetMonQuickRoutePayload()
	if !active || !payload.FromNetMon() {
		return
	}

	winW, _ := c.Size()
	sidebarW, _ := pageLayout(c)
	availW := winW - sidebarW - 32
	if availW < 240 {
		availW = 240
	}
	overlayTop := float32(barHeight + 8)

	if a.page == pageMonitor {
		ui.Row(c).Absolute().Top(overlayTop).Left(16).Right(16).Justify(ui.Center).PassThrough().Children(func() {
			portalBg := deep.Mix(teal, 0.22).Alpha(0.96)
			portalBorder := teal.Alpha(0.78)
			portal := ui.Row(c).Shrink(0).MaxWidth(availW).Padding(9, 16).Gap(10).Radius(14).
				Background(portalBg).Border(1.5, portalBorder).
				InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.24)).
				Shadow(0, 12, 34, -4, teal.Alpha(0.38)).
				AlignItems(ui.Center).Label("调整网络分流入口")

			if p, ok := ui.Drop[topoDragPayload](portal); ok && p.FromNetMon() {
				a.enterTopologyForQuickRoute(p, true)
			} else if p, ok := ui.DragOver[topoDragPayload](portal); ok && p.FromNetMon() {
				a.noteNetMonDragActive(p)
				a.quickRoute.portalHoverSeen = true
				now := c.Now()
				if a.quickRoute.portalHoverSince.IsZero() {
					a.quickRoute.portalHoverSince = now
					win := a.win
					if win != nil {
						a.quickRoute.portalTimerMu.Lock()
						if a.quickRoute.portalDwellTimer != nil {
							a.quickRoute.portalDwellTimer.Stop()
						}
						a.quickRoute.portalDwellTimer = time.AfterFunc(quickRoutePortalDwell+15*time.Millisecond, func() {
							win.Invalidate()
						})
						a.quickRoute.portalTimerMu.Unlock()
					}
				} else if now.Sub(a.quickRoute.portalHoverSince) >= quickRoutePortalDwell {
					a.enterTopologyForQuickRoute(p, false)
				}
			}

			portal.Children(func() {
				glassIconWell(c, iconRoute, teal, 26)
				ui.Text(c, "拖到这里 · 调整网络分流").FontSize(fontBody).Bold().TextColor(ink).SingleLine().Shrink(0)
				ui.Row(c).Shrink(1).MinWidth(0).Padding(2, 8).Gap(5).Radius(7).
					Background(teal.Alpha(0.20)).Border(1, teal.Alpha(0.42)).AlignItems(ui.Center).Children(func() {
					ui.Icon(c, netMonDragKindIcon(payload.Kind)).Size(12, 12).TextColor(teal).Shrink(0)
					ui.Text(c, netMonDragKindLabel(payload.Kind)+" · "+truncateQuickRouteLabel(payload.Label, 24)).
						FontSize(fontCaption).Bold().TextColor(teal).SingleLine()
				})
			})
			if !a.quickRoute.portalHoverSince.IsZero() {
				hoverSince := a.quickRoute.portalHoverSince
				portal.DrawOver(func(p *ui.Painter, r ui.Rect) {
					elapsed := p.Now().Sub(hoverSince)
					frac := float32(elapsed.Seconds() / quickRoutePortalDwell.Seconds())
					if frac < 0 {
						frac = 0
					}
					if frac > 1 {
						frac = 1
					} else {
						p.AnimationFrameRate(30)
					}
					barW := (r.W - 24) * frac
					if barW > 1 {
						p.Fill(ui.Rect{X: r.X + 12, Y: r.Y + r.H - 3.5, W: barW, H: 2.5}, teal, 1.25)
					}
				})
			}
		})
		return
	}

	if a.page == pageTopology {
		ui.Row(c).Absolute().Top(overlayTop).Left(16).Right(16).Justify(ui.Center).PassThrough().Children(func() {
			bannerBg := deep.Mix(ambientMid, 0.94).Alpha(0.97)
			borderCol := teal.Alpha(0.65)
			if a.quickRoute.hoverHint != "" {
				borderCol = teal
			}
			banner := ui.Row(c).Shrink(0).MaxWidth(availW).Padding(7, 14).Gap(9).Radius(12).
				Background(bannerBg).Border(1.5, borderCol).
				InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.18)).
				Shadow(0, 10, 28, -6, ui.RGBA(2, 6, 18, 0.56)).
				AlignItems(ui.Center).Label("快捷分流引导条")
			if !isPick {
				banner.PassThrough()
			}
			banner.Children(func() {
				ui.Icon(c, netMonDragKindIcon(payload.Kind)).Size(15, 15).TextColor(teal).Shrink(0)
				ui.Row(c).Shrink(0).Padding(2, 7).Radius(6).Background(teal.Alpha(0.18)).Children(func() {
					ui.Text(c, netMonDragKindLabel(payload.Kind)+" "+truncateQuickRouteLabel(payload.Label, 24)).
						FontSize(fontCaption).Bold().TextColor(teal).SingleLine()
				})
				prompt := "拖到下方出口卡片松开即可生效"
				promptCol := ink
				if a.quickRoute.hoverHint != "" {
					prompt = a.quickRoute.hoverHint
					promptCol = teal
				} else if isPick {
					prompt = "点击下方出口卡片立即生效"
				}
				ui.Text(c, prompt).FontSize(fontSmall).Bold().TextColor(promptCol).SingleLine().Shrink(1).MinWidth(0)
				if isPick {
					ui.Button(c, "取消").Height(24).Padding(0, 8).Radius(6).FontSize(fontCaption).Shrink(0).
						OnClick(func() { a.cancelQuickRouteInteraction() })
				}
			})
		})
	}
}

// renderQuickRouteUndoToast renders the bottom-right 10-second undo notification
// card with live countdown, quick return to Monitor, and 30fps shrinking bar.
func (a *App) renderQuickRouteUndoToast(c *ui.Context) {
	snap, remaining := a.currentQuickRouteUndo()
	if snap == nil {
		return
	}
	secs := int(math.Ceil(remaining.Seconds()))
	if secs < 1 {
		secs = 1
	}

	width, _ := c.Size()
	sidebarW, padding := pageLayout(c)
	rightOffset := float32(18)
	if a.page == pageTopology && a.topo.DrawerOpen && a.topo.SelectedNodeID != "" {
		drawerW := a.effectiveTopologyDrawerWidth(width, sidebarW, padding)
		if width-sidebarW-drawerW-36 >= 280 {
			rightOffset = drawerW + padding + 14
		}
	}
	availW := width - sidebarW - rightOffset - 18
	toastW := float32(364)
	if availW > 0 && availW < toastW {
		toastW = max(250, availW)
	}

	badgeText := "已生效"
	badgeCol := teal
	borderCol := teal.Alpha(0.48)
	if snap.Applying {
		badgeText = "应用中…"
		badgeCol = blue
		borderCol = blue.Alpha(0.48)
	} else if snap.ApplyErr != "" {
		badgeText = "应用异常"
		badgeCol = warning
		borderCol = warning.Alpha(0.55)
	}

	toastBg := deep.Mix(ambientMid, 0.94).Alpha(0.98)
	card := ui.Column(c).Absolute().Right(rightOffset).Bottom(44).Width(toastW).
		Radius(13).Background(toastBg).Border(1, borderCol).
		InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.16)).
		Shadow(0, 14, 34, -6, ui.RGBA(2, 6, 18, 0.68)).
		Label("分流撤销提示")

	applying := snap.Applying
	undoQueued := snap.UndoQueued
	expiresAt := snap.ExpiresAt

	card.Children(func() {
		ui.Column(c).FillWidth().Padding(11, 13, 10, 13).Gap(8).Children(func() {
			summary := snap.ItemLabel + " → " + snap.TargetLabel
			ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
				statusLed(c, badgeCol, 7)
				ui.Text(c, badgeText).FontSize(fontCaption).Bold().TextColor(badgeCol).Shrink(0).SingleLine()
				ui.Text(c, summary).FontSize(fontSmall).Bold().TextColor(ink).Grow(1).MinWidth(0).SingleLine().Tooltip(summary)
				iconButton(c, iconClose, "关闭提示").Width(22).Height(22).OnClick(func() {
					a.dismissQuickRouteUndo()
				})
			})
			ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
				undoLabel := "撤销 (" + strconv.Itoa(secs) + "s)"
				if undoQueued {
					undoLabel = "已排队撤销…"
				} else if applying {
					undoLabel = "撤销"
				}
				undoBtn := ui.Row(c).Shrink(0).Height(28).Padding(0, 11).Gap(5).Radius(7).
					Background(teal.Alpha(0.20)).Border(1, teal.Alpha(0.50)).
					AlignItems(ui.Center).Cursor(ui.CursorPointer).Disabled(undoQueued).
					Label("撤销分流").OnClick(func() {
					a.undoQuickRoute()
				})
				undoBtn.Children(func() {
					ui.Icon(c, iconUndo).Size(13, 13).TextColor(teal).Shrink(0)
					ui.Text(c, undoLabel).FontSize(fontCaption).Bold().TextColor(teal).SingleLine()
				})
				if snap.FromMonitor && a.page != pageMonitor {
					ui.Button(c, "返回监控").Height(28).Padding(0, 10).Radius(7).FontSize(fontCaption).Shrink(0).
						Background(glassPillBg).Border(1, glassPillBorder).TextColor(ink.Alpha(0.88)).
						OnClick(func() {
							a.switchPage(pageMonitor)
						})
				}
				ui.Box(c).Grow(1)
				ui.Text(c, netMonDragKindLabel(snap.ItemKind)).FontSize(fontCaption).TextColor(muted).SingleLine()
			})
		})
		// Smooth 30fps shrinking countdown bar rendered directly inside Draw without rebuilding App.view.
		ui.Box(c).FillWidth().Height(3).Draw(func(p *ui.Painter, r ui.Rect) {
			p.Fill(r, line.Alpha(0.45), 1.5)
			if applying {
				p.Fill(ui.Rect{X: r.X, Y: r.Y, W: r.W, H: r.H}, blue.Alpha(0.75), 1.5)
				return
			}
			rem := expiresAt.Sub(p.Now())
			if rem <= 0 {
				return
			}
			p.AnimationFrameRate(30)
			frac := float32(rem.Seconds() / quickRouteUndoDuration.Seconds())
			if frac > 1 {
				frac = 1
			}
			fillW := r.W * frac
			if fillW > 1 {
				p.Fill(ui.Rect{X: r.X, Y: r.Y, W: fillW, H: r.H}, badgeCol, 1.5)
			}
		})
	})
}

func truncateQuickRouteLabel(s string, maxRunes int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= maxRunes || maxRunes < 4 {
		return string(r)
	}
	return string(r[:maxRunes-1]) + "…"
}
