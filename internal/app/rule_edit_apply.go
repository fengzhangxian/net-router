package app

import (
	"errors"
	"fmt"
	"time"
)

// errRuleDraftBaseStale means the live configuration changed after the draft
// base was captured. Applying would overwrite another operation's changes, so
// the user must refresh and confirm the preview again.
var errRuleDraftBaseStale = errors.New("配置已在其他操作中变化，请刷新后重新预览")

type operationKind string

const (
	operationRule         operationKind = "rule"
	operationScheme       operationKind = "scheme"
	operationDNS          operationKind = "dns"
	operationSubscription operationKind = "subscription"
	operationConfig       operationKind = "config"
	operationSettings     operationKind = "settings"
)

// ApplyStatusState reports the current or most recent apply operation. The
// operation kind is passed explicitly by the caller; Label is display-only.
type ApplyStatusState struct {
	Kind           operationKind
	Label          string
	Running        bool
	Stage          string
	Message        string
	StartedAt      string
	FinishedAt     string
	Error          string
	RetryAvailable bool
	Pending        int
	LastSuccessAt  string
}

type applyStatusScope struct {
	app       *App
	kind      operationKind
	label     string
	startedAt string
}

// BeginApplyStatus is the extension entry for any apply/save path. Call it on
// the UI thread and call Done from the final win.Update callback.
func (a *App) BeginApplyStatus(kind operationKind, label string) *applyStatusScope {
	now := time.Now().Format(time.RFC3339)
	lastSuccess := a.applyStatus.LastSuccessAt
	a.applyStatus = ApplyStatusState{
		Kind: kind, Label: label, Running: true, Stage: "准备", Message: label + "…",
		StartedAt: now, LastSuccessAt: lastSuccess,
	}
	return &applyStatusScope{app: a, kind: kind, label: label, startedAt: now}
}

func (s *applyStatusScope) Stage(stage string) {
	if s == nil || s.app == nil {
		return
	}
	s.app.applyStatus.Stage = stage
	s.app.applyStatus.Message = stage
}

func (s *applyStatusScope) SetPending(pending int) {
	if s == nil || s.app == nil {
		return
	}
	s.app.applyStatus.Pending = pending
}

// Done records the final result. It must be called on the UI thread.
func (s *applyStatusScope) Done(err error) {
	if s == nil || s.app == nil {
		return
	}
	status := &s.app.applyStatus
	status.Kind = s.kind
	status.Label = s.label
	status.Running = false
	status.FinishedAt = time.Now().Format(time.RFC3339)
	status.Stage = "完成"
	if err != nil {
		status.Error = err.Error()
		status.Message = s.label + "失败：" + err.Error()
		status.RetryAvailable = false
		s.app.recordConfigurationEvent(s.label, err)
		return
	}
	status.Error = ""
	status.Message = s.label + "完成"
	status.LastSuccessAt = status.FinishedAt
	status.RetryAvailable = false
	s.app.recordConfigurationEvent(s.label, nil)
}

// DoneSaved records a successful configuration write that was not applied to
// the network (for example before any network scheme exists). It deliberately
// leaves LastSuccessAt and the rule LastAppliedAt untouched so the UI does not
// report the configuration as effective.
func (s *applyStatusScope) DoneSaved(message string) {
	if s == nil || s.app == nil {
		return
	}
	status := &s.app.applyStatus
	status.Kind = s.kind
	status.Label = s.label
	status.Running = false
	status.FinishedAt = time.Now().Format(time.RFC3339)
	status.Stage = "已保存"
	status.Error = ""
	status.Message = message
	status.RetryAvailable = false
	s.app.recordConfigurationEvent("保存规则配置", nil)
}

func (a *App) ApplyStatusSnapshot() ApplyStatusState {
	return a.applyStatus
}

// saveConfigurationHistoryBeforeApplyLocked is the single integration point
// with the configuration-history component. It MUST already be inside a
// networkRunner.Do call and immediately precede the write being snapshotted.
//
// The history is optional for lightweight tests and first-run paths; a nil
// history is a no-op. SaveBeforeApplyLocked intentionally allows an empty
// first-run configuration.
func (a *App) saveConfigurationHistoryBeforeApplyLocked(reason string) error {
	if a.configurationHistory == nil {
		return nil
	}
	if _, err := a.configurationHistory.SaveBeforeApplyLocked(); err != nil {
		return fmt.Errorf("保存%s前配置历史失败：%w", reason, err)
	}
	return nil
}

// ApplyRuleDraft applies the current draft as one serialized transaction. A
// failed apply keeps the draft and marks RetryAvailable.
func (a *App) ApplyRuleDraft() {
	if a.RuleEditorSnapshot().Status.Applying {
		a.status = "规则变更正在应用，请稍候"
		return
	}
	if a.busy {
		a.status = "正在执行其他操作，请稍后应用规则"
		return
	}
	if err := a.ensureRuleEditor(); err != nil {
		a.status = "读取规则草稿失败：" + err.Error()
		return
	}
	a.ruleEditMu.Lock()
	if a.ruleEditStatus.Applying {
		a.ruleEditMu.Unlock()
		a.status = "规则变更正在应用，请稍候"
		return
	}
	if a.ruleEditSession.BaseStale {
		a.ruleEditMu.Unlock()
		a.status = errRuleDraftBaseStale.Error()
		return
	}
	preview := buildRuleEditPreview(a.ruleEditSession, a.snapshot)
	if preview.Pending == 0 {
		a.ruleEditMu.Unlock()
		a.status = "没有待应用的规则变更"
		return
	}
	if !preview.CanApply {
		detail := "存在必须先解决的规则冲突"
		for _, conflict := range preview.Conflicts {
			if conflict.Severity == "error" {
				detail = conflict.Target + "：" + conflict.Detail
				break
			}
		}
		a.ruleEditMu.Unlock()
		a.status = "无法应用规则变更：" + detail
		return
	}
	snapshot := a.ruleEditSession.Working.clone()
	base := a.ruleEditSession.Base.clone()
	forceFetch := len(diffSubscriptions(a.ruleEditSession.Base.Subscriptions, a.ruleEditSession.Working.Subscriptions)) > 0
	pending := preview.Pending
	attemptAt := time.Now().Format(time.RFC3339)
	a.ruleEditStatus.Applying = true
	a.ruleEditStatus.LastAttemptAt = attemptAt
	a.ruleEditStatus.LastError = ""
	a.ruleEditStatus.LastResult = ""
	a.ruleEditMu.Unlock()

	a.busy = true
	a.status = "正在应用规则变更…"
	scope := a.BeginApplyStatus("rule", "应用规则变更")
	scope.SetPending(pending)
	go a.runRuleDraftApply(snapshot, base, forceFetch, pending, attemptAt, scope)
}

func (a *App) RetryApplyRuleDraft() {
	a.ApplyRuleDraft()
}

func (a *App) runRuleDraftApply(snapshot, base RuleEditSnapshot, forceFetch bool, pending int, attemptAt string, scope *applyStatusScope) {
	var result ConfigurationSyncResult
	var applied bool
	var applyErr error
	if a.networkRunner != nil {
		applyErr = a.networkRunner.Do("应用规则变更", func() error {
			var innerErr error
			result, applied, _, innerErr = a.applyRuleDraftLocked(snapshot, base, forceFetch)
			return innerErr
		})
	} else {
		result, applied, _, applyErr = a.applyRuleDraftLocked(snapshot, base, forceFetch)
	}
	var canonical RuleEditSnapshot
	var canonicalErr error
	cleanupWarning := ""
	var loadedScheme *DesktopScheme
	var loadedSchemeErr error
	if applyErr == nil {
		loadedScheme, loadedSchemeErr = a.schemeStore.Load()
		canonical, canonicalErr = loadPersistedRuleEditSnapshot(a.ruleEditRoot())
		if deleteErr := (RuleDraftStore{Root: a.ruleEditRoot()}).Delete(); deleteErr != nil {
			// Do not silently leave a stale draft that a restart could apply
			// again. Rewriting it as an empty draft makes the next load drop it.
			cleanSnapshot := canonical
			if canonicalErr != nil {
				cleanSnapshot = snapshot
			}
			clean := ruleDraftFile{
				Version: ruleDraftVersion, UpdatedAt: time.Now().Format(time.RFC3339),
				Base: cleanSnapshot.clone(), Working: cleanSnapshot.clone(),
			}
			if saveErr := (RuleDraftStore{Root: a.ruleEditRoot()}).Save(clean); saveErr != nil {
				applyErr = fmt.Errorf("规则已应用，但草稿清理失败且无法标记完成：%v / %w", deleteErr, saveErr)
			} else {
				cleanupWarning = "草稿文件未能删除，已标记为已应用状态：" + deleteErr.Error()
			}
		}
	}

	finish := func() {
		a.busy = false
		var runnerStatus serialStatus
		if a.networkRunner != nil {
			runnerStatus = a.networkRunner.status()
		}
		if applyErr != nil {
			stale := errors.Is(applyErr, errRuleDraftBaseStale)
			// A cleanup failure happens after the network already accepted the
			// rules; retrying would see a stale base, so ask for a refresh
			// instead of offering a misleading retry.
			cleanupAfterApply := applied
			retryable := !stale && !cleanupAfterApply
			a.ruleEditMu.Lock()
			a.ruleEditStatus.Applying = false
			a.ruleEditStatus.LastAttemptAt = attemptAt
			if a.networkRunner != nil {
				a.ruleEditStatus.Runner = runnerStatus
			}
			a.ruleEditStatus.RetryAvailable = retryable
			a.ruleEditStatus.LastError = applyErr.Error()
			a.ruleEditStatus.LastResult = "failed"
			if stale || cleanupAfterApply {
				a.ruleEditSession.BaseStale = true
			}
			a.publishRuleEditorLocked()
			a.ruleEditMu.Unlock()
			scope.Done(applyErr)
			a.applyStatus.RetryAvailable = retryable
			a.applyStatus.Pending = pending
			switch {
			case stale:
				a.status = applyErr.Error()
			case cleanupAfterApply:
				a.status = "规则已生效，但草稿清理失败：" + applyErr.Error() + "；请刷新后确认"
			default:
				a.status = "应用规则变更失败：" + applyErr.Error() + "；草稿已保留，可重试"
			}
			return
		}
		canonicalSnapshot := snapshot.clone()
		if canonicalErr == nil {
			canonicalSnapshot = canonical.clone()
		}
		a.ruleEditMu.Lock()
		session := a.ruleEditSession
		session.Base = canonicalSnapshot.clone()
		session.Working = canonicalSnapshot.clone()
		session.Undo = nil
		session.BaseStale = false
		session.UpdatedAt = ""
		a.ruleEditSession = session
		a.ruleEditStatus.Applying = false
		a.ruleEditStatus.LastAttemptAt = attemptAt
		if a.networkRunner != nil {
			a.ruleEditStatus.Runner = runnerStatus
		}
		a.ruleEditStatus.RetryAvailable = false
		a.ruleEditStatus.LastError = ""
		if applied {
			a.ruleEditStatus.LastResult = "success"
			a.ruleEditStatus.LastAppliedAt = time.Now().Format(time.RFC3339)
		} else {
			// Saved to disk but not effective on the network. Clear stale
			// applied timestamps so the UI cannot call this "已生效".
			a.ruleEditStatus.LastResult = "saved"
			a.ruleEditStatus.LastAppliedAt = ""
		}
		a.publishRuleEditorLocked()
		a.ruleEditMu.Unlock()
		// 应用成功后草稿已清空，预览面板没有内容可展示。必须一并收起，
		// 否则"预览变更"按钮会因没有待应用变更而禁用，面板无法关闭。
		a.rulePreviewOpen = false
		a.cancelSubscriptionEdit()
		if primary := primarySubscriptionSource(a.subscriptions); primary != nil {
			a.subscriptionURL = primary.URL
			a.source = primary.ProfileSource
		} else {
			a.subscriptionURL = ""
			a.source = ""
		}
		if loadedSchemeErr == nil && loadedScheme != nil {
			a.scheme = loadedScheme
		}
		if applied {
			scope.Done(nil)
			a.applyStatus.Pending = 0
			if a.networkApplyPaused() {
				a.networkAppliedExplicitly()
			}
			a.status = "规则变更已应用"
		} else {
			scope.DoneSaved("规则已保存，尚未应用网络方案")
			a.applyStatus.Pending = 0
			a.applyStatus.LastSuccessAt = ""
			a.status = "规则已保存，尚未应用网络方案"
		}
		if cleanupWarning != "" {
			a.status += "；" + cleanupWarning
			a.applyStatus.Message += "；" + cleanupWarning
		}
		if applied && result.GatewayRunning {
			a.profileInfo = "规则已同步至透明网关并实时生效。"
		} else if applied && result.Generated {
			if result.FlClashApplied {
				a.profileInfo = "路由与 FlClash 运行配置已同步。"
			} else {
				a.profileInfo = "路由已同步；FlClash 运行配置已生成但尚未加载。"
			}
		}
	}
	a.postUI(finish)
}

// applyRuleDraftLocked commits the draft and runs one configuration sync. It
// must be called inside networkRunner.Do (or by a test without a runner).
// applied is false when the rules were saved before any network scheme exists.
// committed reports whether the live rule files were written; on a sync failure
// they are restored to the base so a retry starts from a consistent state.
func (a *App) applyRuleDraftLocked(snapshot, base RuleEditSnapshot, forceFetch bool) (ConfigurationSyncResult, bool, bool, error) {
	persisted, err := loadPersistedRuleEditSnapshot(a.ruleEditRoot())
	if err != nil {
		return ConfigurationSyncResult{}, false, false, err
	}
	if !snapshotsEqual(base, persisted) {
		return ConfigurationSyncResult{}, false, false, errRuleDraftBaseStale
	}
	if err := a.saveConfigurationHistoryBeforeApplyLocked("规则变更"); err != nil {
		return ConfigurationSyncResult{}, false, false, err
	}
	if err := writeRuleEditSnapshot(a.ruleEditRoot(), snapshot, true); err != nil {
		// Best-effort restore in case a later file failed after an earlier one
		// was already written.
		_ = writeRuleEditSnapshot(a.ruleEditRoot(), persisted, false)
		return ConfigurationSyncResult{}, false, false, err
	}
	scheme, err := a.schemeStore.Load()
	if err != nil {
		_ = writeRuleEditSnapshot(a.ruleEditRoot(), persisted, false)
		return ConfigurationSyncResult{}, false, true, err
	}
	if scheme == nil {
		// No applied network scheme yet: the rule files are valid and will be
		// used by the next apply, but there is nothing to synchronize now.
		return ConfigurationSyncResult{}, false, true, nil
	}
	var result ConfigurationSyncResult
	if a.ruleEditSync != nil {
		result, err = a.ruleEditSync(forceFetch, true)
	} else {
		result, err = a.synchronizeSavedSchemeLocked(forceFetch, true)
	}
	settings, _ := a.appSettingsStore.Load()
	applyErr := configurationApplyError(result, err, proxyCoreActive(settings, *scheme))
	if applyErr != nil {
		// The network did not take the new rules. Restore the previous rule
		// files while the runner is still held, then keep the draft for retry.
		if restoreErr := writeRuleEditSnapshot(a.ruleEditRoot(), persisted, false); restoreErr != nil {
			return result, false, true, errors.Join(applyErr, fmt.Errorf("恢复应用前规则失败：%w", restoreErr))
		}
		return result, false, true, applyErr
	}
	return result, true, true, nil
}

// commitRuleEditSnapshot writes the working draft to the live rule files. It is
// intentionally separate from ApplyRuleDraft so tests can verify persistence
// without touching the network.
func commitRuleEditSnapshot(root string, snapshot RuleEditSnapshot) error {
	return writeRuleEditSnapshot(root, snapshot, true)
}

func writeRuleEditSnapshot(root string, snapshot RuleEditSnapshot, verifyPrograms bool) error {
	if verifyPrograms {
		for _, program := range snapshot.ProgramRules {
			if err := verifyProgramRule(program); err != nil {
				return err
			}
		}
	}
	schemeStore := SchemeStore{Root: root}
	scheme, err := schemeStore.Load()
	if err != nil {
		return err
	}
	subscriptions := normalizeSubscriptionSources(snapshot.Subscriptions)
	if scheme == nil && len(subscriptions) > 0 {
		return errors.New("尚未应用网络方案，无法保存订阅源")
	}
	if err := (RouteRuleStore{Root: root}).Save(snapshot.RouteRules); err != nil {
		return fmt.Errorf("保存访问规则失败：%w", err)
	}
	policy := NetworkPolicy{
		DomainRules:   snapshot.DomainRules,
		Programs:      snapshot.ProgramRules,
		DirectDomains: directDomainTargets(snapshot.DomainRules),
	}
	if err := (RoutingPolicyStore{Root: root}).Save(policy); err != nil {
		return fmt.Errorf("保存域名/程序分流规则失败：%w", err)
	}
	if scheme == nil {
		return nil
	}
	scheme.Subscriptions = subscriptions
	// Clear the legacy single-source fields first; SchemeStore.Save would
	// otherwise resurrect a deleted legacy subscription when the list is empty.
	scheme.SubscriptionURL, scheme.ProfileSource = "", ""
	if err := schemeStore.Save(*scheme); err != nil {
		return fmt.Errorf("保存订阅源失败：%w", err)
	}
	return nil
}

// applyRuleChanges keeps the old entry point working: it applies a pending
// draft, or falls back to one ordinary synchronization when there is none.
func (a *App) applyRuleChanges() {
	if err := a.ensureRuleEditor(); err != nil {
		a.status = "读取规则草稿失败：" + err.Error()
		return
	}
	if a.RulePendingChanges() > 0 {
		a.ApplyRuleDraft()
		return
	}
	a.operation(operationRule, "同步规则", func() error {
		_, err := a.synchronizeSavedScheme(false, true)
		return err
	})
}
