package app

import (
	"errors"
	"time"

	"github.com/egoist/mygo/ui"
	"net-router/internal/network"
)

func adapterBoardOfflineLabel(r RouteRule) string {
	switch r.OfflinePolicy {
	case "default":
		return "回退默认出口"
	case "backup":
		return "使用备用网卡 · " + r.FallbackName
	default:
		return "暂停访问"
	}
}

func (a *App) adapterBoardOfflineTools(c *ui.Context) {
	b := &a.adapterBoard
	if b.OfflineChoice == "" {
		b.OfflineChoice = "暂停访问"
	}
	options := make([]string, 0, len(a.snapshot.Adapters))
	adapters := make(map[string]network.Adapter, len(a.snapshot.Adapters))
	for _, adapter := range a.snapshot.Adapters {
		if adapter.ID == "" || !a.adapterBoard.isTarget(adapter) {
			continue
		}
		label := adapter.Name + " · " + adapter.ID
		options = append(options, label)
		adapters[label] = adapter
	}
	ui.Row(c).FillWidth().Wrap().Gap(8).AlignItems(ui.End).Children(func() {
		formSelect(c, &b.OfflineChoice, "所选目标断线时", []string{"暂停访问", "回退默认出口", "使用备用网卡"}, 180)
		if b.OfflineChoice == "使用备用网卡" {
			formSelect(c, &b.BackupChoice, "备用网卡", options, 240)
		}
		ids := a.selectedRuleIDs(RuleKindAccess)
		ui.Button(c, "保存所选断线策略").Disabled(a.busy || len(ids) == 0).OnClick(func() {
			policy := "block"
			if b.OfflineChoice == "回退默认出口" {
				policy = "default"
			}
			if b.OfflineChoice == "使用备用网卡" {
				policy = "backup"
			}
			a.ruleActionResult(a.setAdapterBoardOffline(ids, policy, adapters[b.BackupChoice]))
		})
	})
}

func (a *App) setAdapterBoardOffline(ids []string, policy string, backup network.Adapter) (int, error) {
	if a.busy {
		return 0, errors.New("正在处理，请稍候")
	}
	if len(ids) == 0 {
		return 0, errors.New("请先选择访问规则")
	}
	if policy != "block" && policy != "default" && policy != "backup" {
		return 0, errors.New("请选择有效断线策略")
	}
	if policy == "backup" && (!a.adapterBoard.isTarget(backup) || backup.ID == "") {
		return 0, errors.New("请选择带稳定标识且可作为出口的备用网卡")
	}
	if policy != "backup" {
		backup = network.Adapter{}
	}
	wanted := ruleIDSet(ids)
	return a.mutateRuleEditor(func(working *RuleEditSnapshot) (int, error) {
		count := 0
		for i := range working.RouteRules {
			r := &working.RouteRules[i]
			if !wanted[r.ID] {
				continue
			}
			delete(wanted, r.ID)
			if policy == "backup" && (r.TargetID == backup.ID || (r.TargetID == "" && r.TargetName == backup.Name)) {
				return 0, errors.New("备用网卡必须与目标网卡不同")
			}
			if r.OfflinePolicy == policy && r.FallbackID == backup.ID && r.FallbackName == backup.Name {
				continue
			}
			r.OfflinePolicy, r.FallbackID, r.FallbackName = policy, backup.ID, backup.Name
			r.UpdatedAt = time.Now().Format(time.RFC3339)
			count++
		}
		if len(wanted) > 0 {
			return 0, errors.New("部分所选规则已不存在，请重新选择")
		}
		return count, nil
	})
}
