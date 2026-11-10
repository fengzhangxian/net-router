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

func (a *App) addSubscriptionSource() {
	name := strings.TrimSpace(a.subscriptionFormName)
	url := strings.TrimSpace(a.subscriptionFormURL)
	local := strings.TrimSpace(a.subscriptionFormSource)
	if url == "" && local == "" {
		a.status = "请填写订阅地址或本地 YAML 路径"
		return
	}
	if url != "" && local != "" {
		a.status = "订阅地址和本地 YAML 只能填写一项"
		return
	}
	editing := a.subscriptionEditing
	if editing >= 0 && editing < len(a.subscriptions) {
		updated := append([]SubscriptionSource(nil), a.subscriptions...)
		entry := updated[editing]
		entry.Name, entry.URL, entry.ProfileSource = name, url, local
		entry.ID = ""
		updated[editing] = entry
		normalized := normalizeSubscriptionSources(updated)
		if len(normalized) != len(updated) {
			a.status = "修改后的订阅源与其他订阅源重复"
			return
		}
		a.subscriptions = normalized
		a.cancelSubscriptionEdit()
		a.persistSubscriptionSources("订阅源已更新")
		return
	}
	// A new source always goes last: give it a priority above every existing
	// one so a tie cannot reorder sources by name and change the primary.
	maxPriority := 0
	for _, source := range a.subscriptions {
		if source.Priority > maxPriority {
			maxPriority = source.Priority
		}
	}
	next := append(append([]SubscriptionSource(nil), a.subscriptions...), SubscriptionSource{Name: name, URL: url, ProfileSource: local, Enabled: true, Priority: maxPriority + 1})
	normalized := normalizeSubscriptionSources(next)
	if len(normalized) == len(a.subscriptions) {
		a.status = "该订阅源已存在"
		return
	}
	a.subscriptions = normalized
	a.subscriptionFormName, a.subscriptionFormURL, a.subscriptionFormSource = "", "", ""
	a.persistSubscriptionSources("订阅源已添加")
}

func (a *App) editSubscriptionSource(index int) {
	if index < 0 || index >= len(a.subscriptions) {
		return
	}
	source := a.subscriptions[index]
	a.subscriptionEditing = index
	a.subscriptionFormName = source.Name
	a.subscriptionFormURL = source.URL
	a.subscriptionFormSource = source.ProfileSource
	a.status = "正在编辑订阅源：" + source.Name
}

func (a *App) cancelSubscriptionEdit() {
	a.subscriptionEditing = -1
	a.subscriptionFormName, a.subscriptionFormURL, a.subscriptionFormSource = "", "", ""
}

func (a *App) removeSubscriptionSource(index int) {
	if index < 0 || index >= len(a.subscriptions) {
		return
	}
	a.subscriptions = append(append([]SubscriptionSource(nil), a.subscriptions[:index]...), a.subscriptions[index+1:]...)
	if a.subscriptionEditing == index {
		a.cancelSubscriptionEdit()
	} else if a.subscriptionEditing > index {
		a.subscriptionEditing--
	}
	for i := range a.subscriptions {
		a.subscriptions[i].Priority = i + 1
	}
	if len(a.subscriptions) == 0 {
		a.subscriptionURL, a.source = "", ""
	}
	a.persistSubscriptionSources("订阅源已删除")
}

func (a *App) moveSubscriptionSource(index, delta int) {
	other := index + delta
	if index < 0 || index >= len(a.subscriptions) || other < 0 || other >= len(a.subscriptions) {
		return
	}
	a.subscriptions[index], a.subscriptions[other] = a.subscriptions[other], a.subscriptions[index]
	for i := range a.subscriptions {
		a.subscriptions[i].Priority = i + 1
	}
	a.persistSubscriptionSources("订阅源优先级已保存")
}

func (a *App) persistSubscriptionSources(message string) {
	if _, err := a.saveCurrentSchemeSettings(); err != nil {
		a.status = "保存订阅源失败：" + err.Error()
		return
	}
	a.status = message
}

func (a *App) rollbackSubscription() {
	if a.busy {
		return
	}
	scheme, err := a.saveCurrentSchemeSettings()
	if err != nil {
		a.status = err.Error()
		return
	}
	a.operation("回滚订阅并重新应用", func() error {
		return a.networkRunner.Do("回滚订阅", func() (returnErr error) {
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
			scheme.Mode, _ = resolveEffectiveMode(a.engine.Store.Root, scheme, snapshot, settings)
			result, syncErr := a.syncConfigurationLocked(scheme, snapshot, false, preferredMode, true)
			if syncErr != nil {
				return syncErr
			}
			if !result.Generated {
				return fmt.Errorf("订阅已回滚，但未生成 FlClash 运行配置")
			}
			applied = true
			a.win.Update(func() { a.subscriptionDiff = "已回滚：" + subscriptionDiffSummary(diff) })
			return nil
		})
	})
}
