package app

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// mutateRuleEditor runs a single draft mutation. The previous working copy is
// kept as an undo entry and as the rollback target if persisting the draft
// fails, so a failed disk write never leaves the UI and draft file diverged.
func (a *App) mutateRuleEditor(fn func(*RuleEditSnapshot) (int, error)) (int, error) {
	if err := a.ensureRuleEditor(); err != nil {
		return 0, err
	}
	a.ruleEditMu.Lock()
	defer a.ruleEditMu.Unlock()

	beforeWorking := a.ruleEditSession.Working.clone()
	beforeUndo := cloneSnapshots(a.ruleEditSession.Undo)
	beforeUpdated := a.ruleEditSession.UpdatedAt

	a.pushRuleEditUndoLocked()
	working := beforeWorking.clone()
	count, err := fn(&working)
	if err != nil {
		a.ruleEditSession.Working = beforeWorking
		a.ruleEditSession.Undo = beforeUndo
		a.ruleEditSession.UpdatedAt = beforeUpdated
		a.publishRuleEditorLocked()
		return 0, err
	}
	if count == 0 || snapshotsEqual(beforeWorking, working) {
		a.ruleEditSession.Working = beforeWorking
		a.ruleEditSession.Undo = beforeUndo
		a.ruleEditSession.UpdatedAt = beforeUpdated
		a.publishRuleEditorLocked()
		return 0, nil
	}
	a.ruleEditSession.Working = working
	if err = a.saveRuleEditDraftLocked(); err != nil {
		a.ruleEditSession.Working = beforeWorking
		a.ruleEditSession.Undo = beforeUndo
		a.ruleEditSession.UpdatedAt = beforeUpdated
		a.publishRuleEditorLocked()
		return 0, err
	}
	a.publishRuleEditorLocked()
	return count, nil
}

func (a *App) AddAccessRuleDraft(rule RouteRule) (string, error) {
	var id string
	_, err := a.mutateRuleEditor(func(working *RuleEditSnapshot) (int, error) {
		candidate := rule
		if candidate.ID == "" {
			candidate.ID = newRouteRuleID()
		}
		if candidate.CreatedAt == "" {
			candidate.CreatedAt = time.Now().Format(time.RFC3339)
		}
		normalized, err := normalizeRouteRule(candidate)
		if err != nil {
			return 0, err
		}
		if err = validateUniqueRouteRules(append(working.RouteRules, normalized)); err != nil {
			return 0, err
		}
		working.RouteRules = append(working.RouteRules, normalized)
		id = normalized.ID
		return 1, nil
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

func (a *App) AddDomainRuleDraft(rule DomainRule) (string, error) {
	var id string
	_, err := a.mutateRuleEditor(func(working *RuleEditSnapshot) (int, error) {
		candidate := rule
		if candidate.ID == "" {
			candidate.ID = newRouteRuleID()
		}
		if candidate.CreatedAt == "" {
			candidate.CreatedAt = time.Now().Format(time.RFC3339)
		}
		normalized, err := normalizeDomainRules([]DomainRule{candidate})
		if err != nil {
			return 0, err
		}
		if len(normalized) != 1 {
			return 0, errors.New("请输入有效的域名或 IP 目标")
		}
		candidate = normalized[0]
		index := -1
		for i, existing := range working.DomainRules {
			if existing.ID == candidate.ID || (existing.Kind == candidate.Kind && strings.EqualFold(existing.Target, candidate.Target)) {
				index = i
				break
			}
		}
		if index >= 0 {
			candidate.ID = working.DomainRules[index].ID
			candidate.CreatedAt = working.DomainRules[index].CreatedAt
			working.DomainRules[index] = candidate
		} else {
			working.DomainRules = append(working.DomainRules, candidate)
		}
		working.DomainRules, err = normalizeDomainRules(working.DomainRules)
		if err != nil {
			return 0, err
		}
		id = candidate.ID
		return 1, nil
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

func (a *App) AddProgramRuleDraft(rule ProgramRule) (string, error) {
	var id string
	_, err := a.mutateRuleEditor(func(working *RuleEditSnapshot) (int, error) {
		candidate := rule
		if candidate.ID == "" {
			candidate.ID = newRouteRuleID()
		}
		if candidate.CreatedAt == "" {
			candidate.CreatedAt = time.Now().Format(time.RFC3339)
		}
		normalized, err := normalizeProgramRules([]ProgramRule{candidate})
		if err != nil {
			return 0, err
		}
		if len(normalized) != 1 {
			return 0, errors.New("请输入程序名称或完整路径")
		}
		candidate = normalized[0]
		if err = verifyProgramRule(candidate); err != nil {
			return 0, err
		}
		index := -1
		for i, existing := range working.ProgramRules {
			if existing.ID == candidate.ID || programRuleKey(existing) == programRuleKey(candidate) {
				index = i
				break
			}
		}
		if index >= 0 {
			candidate.ID = working.ProgramRules[index].ID
			candidate.CreatedAt = working.ProgramRules[index].CreatedAt
			working.ProgramRules[index] = candidate
		} else {
			working.ProgramRules = append(working.ProgramRules, candidate)
		}
		working.ProgramRules, err = normalizeProgramRules(working.ProgramRules)
		if err != nil {
			return 0, err
		}
		id = candidate.ID
		return 1, nil
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

func (a *App) UpdateAccessRuleDraft(id string, rule RouteRule) error {
	_, err := a.mutateRuleEditor(func(working *RuleEditSnapshot) (int, error) {
		index := routeRuleIndex(working.RouteRules, id)
		if index < 0 {
			return 0, errors.New("未找到所选访问规则")
		}
		candidate := rule
		candidate.ID = working.RouteRules[index].ID
		candidate.CreatedAt = working.RouteRules[index].CreatedAt
		candidate.BuiltIn = working.RouteRules[index].BuiltIn
		normalized, err := normalizeRouteRule(candidate)
		if err != nil {
			return 0, err
		}
		next := append([]RouteRule(nil), working.RouteRules...)
		next[index] = normalized
		if err = validateUniqueRouteRules(next); err != nil {
			return 0, err
		}
		working.RouteRules = next
		return 1, nil
	})
	return err
}

func (a *App) UpdateDomainRuleDraft(id string, rule DomainRule) error {
	_, err := a.mutateRuleEditor(func(working *RuleEditSnapshot) (int, error) {
		index := domainRuleIndex(working.DomainRules, id)
		if index < 0 {
			return 0, errors.New("未找到所选域名分流规则")
		}
		candidate := rule
		candidate.ID = working.DomainRules[index].ID
		candidate.CreatedAt = working.DomainRules[index].CreatedAt
		next := append([]DomainRule(nil), working.DomainRules...)
		next[index] = candidate
		normalized, err := normalizeDomainRules(next)
		if err != nil {
			return 0, err
		}
		if len(normalized) != len(next) {
			return 0, errors.New("请输入有效的域名或 IP 目标")
		}
		working.DomainRules = normalized
		return 1, nil
	})
	return err
}

func (a *App) UpdateProgramRuleDraft(id string, rule ProgramRule) error {
	_, err := a.mutateRuleEditor(func(working *RuleEditSnapshot) (int, error) {
		index := programRuleIndex(working.ProgramRules, id)
		if index < 0 {
			return 0, errors.New("未找到所选程序分流规则")
		}
		candidate := rule
		candidate.ID = working.ProgramRules[index].ID
		candidate.CreatedAt = working.ProgramRules[index].CreatedAt
		normalized, err := normalizeProgramRules([]ProgramRule{candidate})
		if err != nil {
			return 0, err
		}
		if len(normalized) != 1 {
			return 0, errors.New("请输入程序名称或完整路径")
		}
		candidate = normalized[0]
		if err = verifyProgramRule(candidate); err != nil {
			return 0, err
		}
		next := append([]ProgramRule(nil), working.ProgramRules...)
		next[index] = candidate
		next, err = normalizeProgramRules(next)
		if err != nil {
			return 0, err
		}
		if len(next) != len(working.ProgramRules) {
			return 0, errors.New("请输入程序名称或完整路径")
		}
		working.ProgramRules = next
		return 1, nil
	})
	return err
}

func (a *App) BatchSetRulesEnabled(kind RuleKind, ids []string, enabled bool) (int, error) {
	if len(ids) == 0 {
		return 0, errors.New("请先选择规则")
	}
	wanted := ruleIDSet(ids)
	count := 0
	now := time.Now().Format(time.RFC3339)
	_, err := a.mutateRuleEditor(func(working *RuleEditSnapshot) (int, error) {
		switch kind {
		case RuleKindAccess:
			for i := range working.RouteRules {
				if wanted[working.RouteRules[i].ID] && working.RouteRules[i].Enabled != enabled {
					working.RouteRules[i].Enabled = enabled
					working.RouteRules[i].UpdatedAt = now
					count++
				}
			}
		case RuleKindDomain:
			for i := range working.DomainRules {
				if wanted[working.DomainRules[i].ID] && working.DomainRules[i].Enabled != enabled {
					working.DomainRules[i].Enabled = enabled
					working.DomainRules[i].UpdatedAt = now
					count++
				}
			}
		case RuleKindProgram:
			for i := range working.ProgramRules {
				if wanted[working.ProgramRules[i].ID] && working.ProgramRules[i].Enabled != enabled {
					working.ProgramRules[i].Enabled = enabled
					working.ProgramRules[i].UpdatedAt = now
					count++
				}
			}
		case RuleKindSubscription:
			working.Subscriptions = normalizeSubscriptionSources(working.Subscriptions)
			for i := range working.Subscriptions {
				if wanted[working.Subscriptions[i].ID] && working.Subscriptions[i].Enabled != enabled {
					working.Subscriptions[i].Enabled = enabled
					count++
				}
			}
		default:
			return 0, fmt.Errorf("不支持的规则类型：%s", kind)
		}
		if count == 0 {
			return 0, errors.New("所选规则状态未变化或已不存在")
		}
		return count, nil
	})
	return count, err
}

func (a *App) BatchDeleteRules(kind RuleKind, ids []string) (int, error) {
	if len(ids) == 0 {
		return 0, errors.New("请先选择规则")
	}
	wanted := ruleIDSet(ids)
	count := 0
	_, err := a.mutateRuleEditor(func(working *RuleEditSnapshot) (int, error) {
		switch kind {
		case RuleKindAccess:
			for _, rule := range working.RouteRules {
				if wanted[rule.ID] && rule.BuiltIn {
					return 0, errors.New("预置网段不能删除，可以停用")
				}
			}
			next := make([]RouteRule, 0, len(working.RouteRules))
			for _, rule := range working.RouteRules {
				if wanted[rule.ID] {
					count++
					continue
				}
				next = append(next, rule)
			}
			working.RouteRules = next
		case RuleKindDomain:
			next := make([]DomainRule, 0, len(working.DomainRules))
			for _, rule := range working.DomainRules {
				if wanted[rule.ID] {
					count++
					continue
				}
				next = append(next, rule)
			}
			working.DomainRules = next
		case RuleKindProgram:
			next := make([]ProgramRule, 0, len(working.ProgramRules))
			for _, rule := range working.ProgramRules {
				if wanted[rule.ID] {
					count++
					continue
				}
				next = append(next, rule)
			}
			working.ProgramRules = next
		case RuleKindSubscription:
			next := make([]SubscriptionSource, 0, len(working.Subscriptions))
			for _, source := range working.Subscriptions {
				if wanted[source.ID] {
					count++
					continue
				}
				next = append(next, source)
			}
			next = normalizeSubscriptionSources(next)
			for i := range next {
				next[i].Priority = i + 1
			}
			working.Subscriptions = next
		default:
			return 0, fmt.Errorf("不支持的规则类型：%s", kind)
		}
		if count == 0 {
			return 0, errors.New("未找到所选规则")
		}
		return count, nil
	})
	return count, err
}

func (a *App) BatchSetRuleMode(kind RuleKind, ids []string, mode, proxyGroup string) (int, error) {
	if kind != RuleKindDomain && kind != RuleKindProgram {
		return 0, errors.New("只有域名和程序规则支持修改线路")
	}
	if len(ids) == 0 {
		return 0, errors.New("请先选择规则")
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "direct"
	}
	if mode != "direct" && mode != "proxy" {
		return 0, fmt.Errorf("分流线路无效：%s", mode)
	}
	proxyGroup = strings.TrimSpace(proxyGroup)
	if mode == "proxy" && proxyGroup == "" {
		return 0, errors.New("使用代理时必须选择代理组")
	}
	if mode == "direct" {
		proxyGroup = ""
	}
	wanted := ruleIDSet(ids)
	count := 0
	now := time.Now().Format(time.RFC3339)
	_, err := a.mutateRuleEditor(func(working *RuleEditSnapshot) (int, error) {
		switch kind {
		case RuleKindDomain:
			for i := range working.DomainRules {
				rule := &working.DomainRules[i]
				if !wanted[rule.ID] {
					continue
				}
				if rule.Mode != mode || rule.ProxyGroup != proxyGroup {
					rule.Mode, rule.ProxyGroup = mode, proxyGroup
					rule.UpdatedAt = now
					count++
				}
			}
		case RuleKindProgram:
			for i := range working.ProgramRules {
				rule := &working.ProgramRules[i]
				if !wanted[rule.ID] {
					continue
				}
				if rule.Mode != mode || rule.ProxyGroup != proxyGroup {
					rule.Mode, rule.ProxyGroup = mode, proxyGroup
					rule.UpdatedAt = now
					count++
				}
			}
		}
		if count == 0 {
			return 0, errors.New("所选规则线路未变化或已不存在")
		}
		return count, nil
	})
	return count, err
}

func (a *App) BatchSetAccessTarget(ids []string, targetName string) (int, error) {
	if len(ids) == 0 {
		return 0, errors.New("请先选择访问规则")
	}
	adapter, err := a.named(strings.TrimSpace(targetName))
	if err != nil {
		return 0, errors.New("请选择有效的目标网卡")
	}
	wanted := ruleIDSet(ids)
	count := 0
	now := time.Now().Format(time.RFC3339)
	_, err = a.mutateRuleEditor(func(working *RuleEditSnapshot) (int, error) {
		for i := range working.RouteRules {
			rule := &working.RouteRules[i]
			if !wanted[rule.ID] {
				continue
			}
			if effectiveOfflinePolicy(*rule) == OfflineBackup && adapter.ID != "" && rule.FallbackID == adapter.ID {
				return 0, errors.New("目标网卡与备用网卡相同，请先修改断线策略")
			}
			if rule.TargetID != adapter.ID || rule.TargetName != adapter.Name {
				rule.TargetID, rule.TargetName = adapter.ID, adapter.Name
				rule.UpdatedAt = now
				count++
			}
		}
		if count == 0 {
			return 0, errors.New("所选规则出口未变化或已不存在")
		}
		return count, nil
	})
	return count, err
}

func (a *App) BatchSetSubscriptionEnabled(ids []string, enabled bool) (int, error) {
	return a.BatchSetRulesEnabled(RuleKindSubscription, ids, enabled)
}

func (a *App) AddSubscriptionDraft(source SubscriptionSource) (string, error) {
	url := strings.TrimSpace(source.URL)
	local := strings.TrimSpace(source.ProfileSource)
	if url == "" && local == "" {
		return "", errors.New("请填写订阅地址或本地 YAML 路径")
	}
	if url != "" && local != "" {
		return "", errors.New("订阅地址和本地 YAML 只能填写一项")
	}
	var id string
	_, err := a.mutateRuleEditor(func(working *RuleEditSnapshot) (int, error) {
		current := normalizeSubscriptionSources(working.Subscriptions)
		maxPriority := 0
		for _, existing := range current {
			if existing.Priority > maxPriority {
				maxPriority = existing.Priority
			}
		}
		candidate := source
		if candidate.Priority == 0 {
			candidate.Priority = maxPriority + 1
		}
		next := append(append([]SubscriptionSource(nil), current...), candidate)
		normalized := normalizeSubscriptionSources(next)
		if len(normalized) == len(current) {
			return 0, errors.New("该订阅源已存在")
		}
		identity := subscriptionSourceIdentity(candidate)
		for _, entry := range normalized {
			if subscriptionSourceIdentity(entry) == identity {
				id = entry.ID
				break
			}
		}
		working.Subscriptions = normalized
		return 1, nil
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

func (a *App) UpdateSubscriptionDraft(id string, source SubscriptionSource) (string, error) {
	url := strings.TrimSpace(source.URL)
	local := strings.TrimSpace(source.ProfileSource)
	if url == "" && local == "" {
		return "", errors.New("请填写订阅地址或本地 YAML 路径")
	}
	if url != "" && local != "" {
		return "", errors.New("订阅地址和本地 YAML 只能填写一项")
	}
	var newID string
	_, err := a.mutateRuleEditor(func(working *RuleEditSnapshot) (int, error) {
		current := normalizeSubscriptionSources(working.Subscriptions)
		index := -1
		for i, existing := range current {
			if existing.ID == id {
				index = i
				break
			}
		}
		if index < 0 {
			return 0, errors.New("未找到所选订阅源")
		}
		candidate := source
		candidate.ID = ""
		if candidate.Priority == 0 {
			candidate.Priority = current[index].Priority
		}
		next := append([]SubscriptionSource(nil), current...)
		next[index] = candidate
		normalized := normalizeSubscriptionSources(next)
		if len(normalized) != len(current) {
			return 0, errors.New("修改后的订阅源与其他订阅源重复")
		}
		identity := subscriptionSourceIdentity(candidate)
		for _, entry := range normalized {
			if subscriptionSourceIdentity(entry) == identity {
				newID = entry.ID
				break
			}
		}
		working.Subscriptions = normalized
		return 1, nil
	})
	if err != nil {
		return "", err
	}
	return newID, nil
}

func (a *App) MoveSubscriptionDraft(id string, delta int) error {
	if delta == 0 {
		return nil
	}
	_, err := a.mutateRuleEditor(func(working *RuleEditSnapshot) (int, error) {
		sources := normalizeSubscriptionSources(working.Subscriptions)
		index := -1
		for i, source := range sources {
			if source.ID == id {
				index = i
				break
			}
		}
		if index < 0 {
			return 0, errors.New("未找到所选订阅源")
		}
		target := index + delta
		if target < 0 || target >= len(sources) {
			return 0, errors.New("订阅源已到达列表边界")
		}
		sources[index], sources[target] = sources[target], sources[index]
		for i := range sources {
			sources[i].Priority = i + 1
		}
		working.Subscriptions = sources
		return 1, nil
	})
	return err
}

func (a *App) UndoRuleEdit() error {
	if err := a.ensureRuleEditor(); err != nil {
		return err
	}
	a.ruleEditMu.Lock()
	defer a.ruleEditMu.Unlock()
	if len(a.ruleEditSession.Undo) == 0 {
		return errors.New("没有可撤销的规则修改")
	}
	beforeWorking := a.ruleEditSession.Working.clone()
	beforeUndo := cloneSnapshots(a.ruleEditSession.Undo)
	beforeUpdated := a.ruleEditSession.UpdatedAt
	last := len(a.ruleEditSession.Undo) - 1
	a.ruleEditSession.Working = a.ruleEditSession.Undo[last].clone()
	a.ruleEditSession.Undo = a.ruleEditSession.Undo[:last]
	if err := a.saveRuleEditDraftLocked(); err != nil {
		a.ruleEditSession.Working = beforeWorking
		a.ruleEditSession.Undo = beforeUndo
		a.ruleEditSession.UpdatedAt = beforeUpdated
		a.publishRuleEditorLocked()
		return err
	}
	a.publishRuleEditorLocked()
	if a.subscriptionEditingID != "" && a.subscriptionIndexByID(a.subscriptionEditingID) < 0 {
		a.cancelSubscriptionEdit()
	}
	return nil
}

func (a *App) DiscardRuleDraft() error {
	if err := a.ensureRuleEditor(); err != nil {
		return err
	}
	a.ruleEditMu.Lock()
	defer a.ruleEditMu.Unlock()
	beforeWorking := a.ruleEditSession.Working.clone()
	beforeUndo := cloneSnapshots(a.ruleEditSession.Undo)
	beforeUpdated := a.ruleEditSession.UpdatedAt
	a.ruleEditSession.Working = a.ruleEditSession.Base.clone()
	a.ruleEditSession.Undo = nil
	a.ruleEditSession.UpdatedAt = ""
	if err := (RuleDraftStore{Root: a.ruleEditRoot()}).Delete(); err != nil {
		a.ruleEditSession.Working = beforeWorking
		a.ruleEditSession.Undo = beforeUndo
		a.ruleEditSession.UpdatedAt = beforeUpdated
		a.publishRuleEditorLocked()
		return fmt.Errorf("删除规则草稿失败：%w", err)
	}
	a.publishRuleEditorLocked()
	a.cancelSubscriptionEdit()
	a.status = "规则草稿已放弃，当前配置未修改"
	return nil
}

func routeRuleIndex(rules []RouteRule, id string) int {
	for i := range rules {
		if rules[i].ID == id {
			return i
		}
	}
	return -1
}

func domainRuleIndex(rules []DomainRule, id string) int {
	for i := range rules {
		if rules[i].ID == id {
			return i
		}
	}
	return -1
}

func programRuleIndex(rules []ProgramRule, id string) int {
	for i := range rules {
		if rules[i].ID == id {
			return i
		}
	}
	return -1
}

func ruleIDSet(ids []string) map[string]bool {
	set := make(map[string]bool, len(ids))
	for _, id := range ids {
		if id = strings.TrimSpace(id); id != "" {
			set[id] = true
		}
	}
	return set
}
