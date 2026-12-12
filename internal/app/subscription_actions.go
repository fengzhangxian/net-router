package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"net-router/internal/storage"
)

// prepareSubscriptionsForAction serves checks and exports. It downloads the
// latest sources but leaves the applied cache, the rollback slot and the
// rollback pin untouched, so a check cannot use up the rollback version.
func (a *App) prepareSubscriptionsForAction(scheme DesktopScheme) (SubscriptionResult, error) {
	var result SubscriptionResult
	err := a.networkRunner.Do("准备订阅", func() error {
		var prepareErr error
		result, prepareErr = inspectSubscriptions(a.engine.Store.Root, scheme)
		return prepareErr
	})
	return result, err
}

func subscriptionDiffSummary(diff SubscriptionDiff) string {
	parts := []string{}
	if len(diff.ChangedProxies) > 0 {
		parts = append(parts, fmt.Sprintf("修改节点 %d", len(diff.ChangedProxies)))
	}
	if len(diff.ChangedGroups) > 0 {
		parts = append(parts, fmt.Sprintf("修改代理组 %d", len(diff.ChangedGroups)))
	}
	if len(diff.AddedProxies) > 0 {
		parts = append(parts, fmt.Sprintf("新增节点 %d", len(diff.AddedProxies)))
	}
	if len(diff.RemovedProxies) > 0 {
		parts = append(parts, fmt.Sprintf("移除节点 %d", len(diff.RemovedProxies)))
	}
	if len(diff.AddedGroups) > 0 {
		parts = append(parts, fmt.Sprintf("新增代理组 %d", len(diff.AddedGroups)))
	}
	if len(diff.RemovedGroups) > 0 {
		parts = append(parts, fmt.Sprintf("移除代理组 %d", len(diff.RemovedGroups)))
	}
	if diff.AddedRules > 0 {
		parts = append(parts, fmt.Sprintf("新增规则 %d", diff.AddedRules))
	}
	if diff.RemovedRules > 0 {
		parts = append(parts, fmt.Sprintf("移除规则 %d", diff.RemovedRules))
	}
	if len(parts) == 0 {
		return "订阅内容无变化"
	}
	return strings.Join(parts, " · ")
}

func (a *App) subscriptionIndexByID(id string) int {
	if id == "" {
		return -1
	}
	for i := range a.subscriptions {
		if a.subscriptions[i].ID == id {
			return i
		}
	}
	return -1
}

func (a *App) addSubscriptionSource() {
	name := strings.TrimSpace(a.subscriptionFormName)
	url := strings.TrimSpace(a.subscriptionFormURL)
	local := strings.TrimSpace(a.subscriptionFormSource)
	if url != "" && local != "" {
		if a.subscriptionFormIsLocal {
			url = ""
		} else {
			local = ""
		}
	}
	if url == "" && local == "" {
		a.ruleFormError = "请填写订阅地址或本地 YAML 路径"
		a.status = a.ruleFormError
		return
	}
	if editing := a.subscriptionIndexByID(a.subscriptionEditingID); editing >= 0 {
		entry := a.subscriptions[editing]
		entry.Name, entry.URL, entry.ProfileSource = name, url, local
		if _, err := a.UpdateSubscriptionDraft(entry.ID, entry); err != nil {
			a.ruleFormError = err.Error()
			a.status = a.ruleFormError
			return
		}
		a.cancelSubscriptionEdit()
		a.ruleFormError = ""
		a.status = "订阅源修改已加入草稿，待预览后统一应用"
		return
	}
	if a.subscriptionEditingID != "" {
		a.cancelSubscriptionEdit()
		a.ruleFormError = "正在编辑的订阅源已不存在，请重新选择"
		a.status = a.ruleFormError
		return
	}
	if _, err := a.AddSubscriptionDraft(SubscriptionSource{
		Name: name, URL: url, ProfileSource: local, Enabled: true,
	}); err != nil {
		a.ruleFormError = err.Error()
		a.status = a.ruleFormError
		return
	}
	a.subscriptionFormName, a.subscriptionFormURL, a.subscriptionFormSource = "", "", ""
	a.subscriptionFormOpen = false
	a.subscriptionFormIsLocal = false
	a.ruleFormError = ""
	a.status = "订阅源已加入草稿，待预览后统一应用"
}

func (a *App) editSubscriptionSource(index int) {
	if index < 0 || index >= len(a.subscriptions) {
		return
	}
	source := a.subscriptions[index]
	a.subscriptionEditingID = source.ID
	a.subscriptionFormOpen = true
	a.subscriptionFormIsLocal = source.URL == "" && source.ProfileSource != ""
	a.subscriptionFormName = source.Name
	a.subscriptionFormURL = source.URL
	a.subscriptionFormSource = source.ProfileSource
	a.ruleFormError = ""
	a.status = "正在编辑订阅源：" + source.Name
}

func (a *App) cancelSubscriptionEdit() {
	a.subscriptionEditingID = ""
	a.subscriptionFormOpen = false
	a.subscriptionFormIsLocal = false
	a.subscriptionFormName, a.subscriptionFormURL, a.subscriptionFormSource = "", "", ""
	a.ruleFormError = ""
}

func (a *App) removeSubscriptionSource(index int) {
	if index < 0 || index >= len(a.subscriptions) {
		return
	}
	source := a.subscriptions[index]
	if _, err := a.BatchDeleteRules(RuleKindSubscription, []string{source.ID}); err != nil {
		a.ruleFormError = err.Error()
		a.status = a.ruleFormError
		return
	}
	if a.subscriptionEditingID == source.ID {
		a.cancelSubscriptionEdit()
	}
	if len(a.subscriptions) == 0 {
		a.subscriptionURL, a.source = "", ""
	}
	a.ruleFormError = ""
	a.status = "订阅源删除已加入草稿，待预览后统一应用"
}

func (a *App) moveSubscriptionSource(index, delta int) {
	if index < 0 || index >= len(a.subscriptions) {
		return
	}
	if err := a.MoveSubscriptionDraft(a.subscriptions[index].ID, delta); err != nil {
		a.ruleFormError = err.Error()
		a.status = a.ruleFormError
		return
	}
	a.ruleFormError = ""
	a.status = "订阅源优先级修改已加入草稿，待预览后统一应用"
}

// persistSubscriptionSources is kept for callers that only need a status
// message. Subscription edits now persist to the rule draft, never to the live
// scheme, until ApplyRuleDraft succeeds.
func (a *App) persistSubscriptionSources(message string) {
	a.status = message + "（草稿，待统一应用）"
}

func (a *App) rollbackSubscription() {
	if a.busy {
		return
	}
	if a.proxyCoreDisabled {
		a.status = "未启用代理内核联动，无需回滚订阅"
		return
	}
	scheme, err := a.currentSchemeFromForm()
	if err != nil {
		a.status = err.Error()
		return
	}
	a.operation(operationSubscription, "回滚订阅并重新应用", func() error {
		return a.networkRunner.Do("回滚订阅", func() (returnErr error) {
			if saveErr := a.schemeStore.Save(scheme); saveErr != nil {
				return fmt.Errorf("保存网络方案失败：%w", saveErr)
			}
			saved := scheme
			a.postUI(func() { a.scheme = &saved })
			root := a.engine.Store.Root
			before, readErr := os.ReadFile(filepath.Join(root, subscriptionCacheFileName))
			if readErr != nil {
				return readErr
			}
			pinPath := filepath.Join(root, subscriptionPinFileName)
			pinBefore, pinErr := os.ReadFile(pinPath)
			pinExisted := pinErr == nil
			applied := false
			defer func() {
				if applied {
					return
				}
				restoreErr := storage.WritePrivateFileAtomic(filepath.Join(root, subscriptionCacheFileName), before)
				// Restore the pin too, or a failed rollback would freeze
				// scheduled updates on the restored cache.
				if pinExisted {
					restoreErr = errors.Join(restoreErr, storage.WritePrivateFileAtomic(pinPath, pinBefore))
				} else if removeErr := os.Remove(pinPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
					restoreErr = errors.Join(restoreErr, removeErr)
				}
				returnErr = errors.Join(returnErr, restoreErr)
			}()
			diff, rollbackErr := rollbackMergedSubscription(a.engine.Store.Root, subscriptionIdentityForScheme(scheme))
			if rollbackErr != nil {
				return rollbackErr
			}
			snapshot, snapshotErr := a.engine.Net.Snapshot()
			if snapshotErr != nil {
				return snapshotErr
			}
			settings, settingsErr := a.appSettingsStore.Load()
			if settingsErr != nil {
				return settingsErr
			}
			preferredMode := scheme.Mode
			scheme.Mode, _ = a.resolveEffectiveMode(scheme, snapshot, settings)
			scheme = a.applyGatewayHealthToScheme(scheme, snapshot)
			result, syncErr := a.syncConfigurationLocked(scheme, snapshot, false, preferredMode, true)
			if syncErr != nil {
				return syncErr
			}
			if !result.Generated {
				return fmt.Errorf("订阅已回滚，但未生成代理内核运行配置")
			}
			applied = true
			a.postUI(func() { a.subscriptionDiff = "已回滚：" + subscriptionDiffSummary(diff) })
			return nil
		})
	})
}
