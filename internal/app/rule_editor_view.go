package app

import (
	"fmt"
	"sort"
	"strings"

	"github.com/egoist/mygo/ui"
)

// formInput 的标题始终可见，输入提示不会替代字段名称。
func formInput(c *ui.Context, value *string, label, example string, width float32) ui.Element {
	var input ui.Element
	box := ui.Column(c).Gap(4)
	if width > 0 {
		box.Width(width)
	} else {
		box.Grow(1).MinWidth(100)
	}
	box.Children(func() {
		ui.Text(c, label).FontSize(11).TextColor(muted)
		input = ui.TextInput(c, value).Label(label).Placeholder(example).FillWidth()
	})
	return input
}

func formSelect(c *ui.Context, value *string, label string, options []string, width float32) {
	box := ui.Column(c).Gap(4)
	if width > 0 {
		box.Width(width)
	} else {
		box.Grow(1).MinWidth(100)
	}
	box.Children(func() {
		ui.Text(c, label).FontSize(11).TextColor(muted)
		ui.Select(c, value, options).Label(label).FillWidth()
	})
}

func (a *App) selectedRuleIDs(kind RuleKind) []string {
	var ids []string
	for id, selected := range a.ruleSelection[kind] {
		if selected {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

func (a *App) ruleCheck(c *ui.Context, kind RuleKind, id string) {
	if a.ruleSelection == nil {
		a.ruleSelection = map[RuleKind]map[string]bool{}
	}
	if a.ruleSelection[kind] == nil {
		a.ruleSelection[kind] = map[string]bool{}
	}
	selected := a.ruleSelection[kind][id]
	if ui.Checkbox(c, &selected, "").Changed() {
		a.ruleSelection[kind][id] = selected
	}
}

func (a *App) ruleActionResult(n int, err error) {
	if err != nil {
		a.ruleFormError = err.Error()
		a.status = err.Error()
		return
	}
	a.ruleFormError = ""
	a.status = fmt.Sprintf("已更新 %d 项草稿，预览后统一应用", n)
	a.rulePreviewOpen = false
}

func (a *App) ruleBatchBar(c *ui.Context, kind RuleKind, visible []string) {
	ids := a.selectedRuleIDs(kind)
	ui.Row(c).FillWidth().Gap(6).AlignItems(ui.Center).Children(func() {
		ui.Button(c, "全选筛选结果").Disabled(a.busy || len(visible) == 0).OnClick(func() {
			if a.ruleSelection == nil {
				a.ruleSelection = map[RuleKind]map[string]bool{}
			}
			if a.ruleSelection[kind] == nil {
				a.ruleSelection[kind] = map[string]bool{}
			}
			for _, id := range visible {
				a.ruleSelection[kind][id] = true
			}
		})
		ui.Button(c, "清空选择").Disabled(len(ids) == 0).OnClick(func() { delete(a.ruleSelection, kind) })
		ui.Text(c, fmt.Sprintf("选中 %d 项（含筛选外）", len(ids))).FontSize(11).TextColor(muted)
		ui.Button(c, "启用").Disabled(a.busy || len(ids) == 0).OnClick(func() { a.ruleActionResult(a.BatchSetRulesEnabled(kind, ids, true)) })
		ui.Button(c, "停用").Disabled(a.busy || len(ids) == 0).OnClick(func() { a.ruleActionResult(a.BatchSetRulesEnabled(kind, ids, false)) })
		ui.Button(c, "删除").Disabled(a.busy || len(ids) == 0).OnClick(func() {
			n, err := a.BatchDeleteRules(kind, ids)
			a.ruleActionResult(n, err)
			if err == nil {
				delete(a.ruleSelection, kind)
			}
		})
		if kind != RuleKindSubscription {
			ui.Button(c, "编辑").Disabled(a.busy || len(ids) != 1).OnClick(func() { a.editRuleForm(kind, ids[0]) })
		}
	})
	if kind == RuleKindDomain || kind == RuleKindProgram {
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Text(c, "批量线路取上方表单所选线路及代理组").FontSize(11).TextColor(muted)
			ui.Button(c, "应用线路到所选草稿").Disabled(a.busy || len(ids) == 0).OnClick(func() {
				mode, group := a.domainMode, a.domainProxyGroup
				if kind == RuleKindProgram {
					mode, group = a.programMode, a.programProxyGroup
				}
				a.ruleActionResult(a.BatchSetRuleMode(kind, ids, mode, group))
			})
		})
	}
	if kind == RuleKindAccess {
		ui.Button(c, "将上方出口网卡用于所选草稿").Disabled(a.busy || len(ids) == 0).OnClick(func() { a.ruleActionResult(a.BatchSetAccessTarget(ids, a.ruleTarget)) })
	}
}

func ruleChangeActionLabel(action string) string {
	switch action {
	case "add":
		return "新增"
	case "update":
		return "修改"
	case "delete":
		return "删除"
	default:
		return action
	}
}

func (a *App) ruleDraftBar(c *ui.Context) {
	state := a.RuleEditorSnapshot()
	ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
		text := fmt.Sprintf("待应用 %d 项", state.Draft.PendingCount)
		if state.Status.Applying {
			text = "正在应用配置…"
		} else if state.Status.LastError != "" {
			text = "应用失败：" + state.Status.LastError
		} else if state.Draft.PendingCount == 0 && state.Status.LastResult == "saved" {
			text = "已保存，尚未应用网络方案"
		} else if state.Draft.PendingCount == 0 && state.Status.LastAppliedAt != "" {
			text = "已生效 · " + state.Status.LastAppliedAt
		}
		ui.Text(c, text).Grow(1).FontSize(12).Tooltip(text)
		ui.Button(c, "撤销").Disabled(a.busy || !state.UndoAvailable).OnClick(func() { a.ruleActionResult(1, a.UndoRuleEdit()) })
		ui.Button(c, "放弃草稿").Disabled(a.busy || !state.Draft.Dirty).OnClick(func() { a.ruleActionResult(0, a.DiscardRuleDraft()); a.ruleEditingID = ""; a.rulePreviewOpen = false })
		primaryButton(c, "预览变更").Disabled(a.busy || state.Draft.PendingCount == 0).OnClick(func() { a.RefreshRuleEditPreview(); a.rulePreviewOpen = !a.rulePreviewOpen })
	})
	if a.ruleFormError != "" {
		ui.Text(c, a.ruleFormError).TextColor(danger).Selectable()
	}
	if !a.rulePreviewOpen {
		return
	}
	card(c, "应用前预览", "变更会同步 Windows 路由与代理配置；配置重载可能影响现有连接。草稿保存不会改变当前网络。", func() {
		preview := a.ruleEditPreview
		ui.Text(c, fmt.Sprintf("新增 %d · 修改 %d · 删除 %d", preview.Adds, preview.Updates, preview.Deletes)).Bold()
		listHeight := float32(62)
		if len(preview.Changes) > 3 {
			listHeight = min(130, 26+float32(len(preview.Changes))*22)
		}
		ui.Scroll(c).Height(listHeight).FillWidth().Children(func() {
			ui.Column(c).FillWidth().Gap(4).Children(func() {
				for _, change := range preview.Changes {
					ui.Text(c, fmt.Sprintf("%s · %s · %s", ruleChangeActionLabel(change.Action), change.Name, change.Detail)).FontSize(11).Selectable()
				}
			})
		})
		for i, conflict := range preview.Conflicts {
			if i >= 8 {
				ui.Text(c, fmt.Sprintf("另有 %d 条提示", len(preview.Conflicts)-i))
				break
			}
			color := warning
			if conflict.Severity == "error" {
				color = danger
			}
			ui.Text(c, conflict.Target+"："+conflict.Detail).FontSize(11).TextColor(color).Selectable()
		}
		primaryButton(c, "确认并统一应用").Disabled(a.busy || state.Status.Applying || !preview.CanApply || preview.Pending == 0).OnClick(a.ApplyRuleDraft)
	})
}

func (a *App) editRuleForm(kind RuleKind, id string) {
	a.ruleEditingKind, a.ruleEditingID = kind, id
	a.ruleFormError = ""
	switch kind {
	case RuleKindDomain:
		for _, r := range a.domainRules {
			if r.ID == id {
				a.domainTarget, a.domainMode, a.domainProxyGroup = r.Target, r.Mode, r.ProxyGroup
				return
			}
		}
	case RuleKindProgram:
		for _, r := range a.programs {
			if r.ID == id {
				a.programProcess, a.programPath, a.programMode, a.programProxyGroup = r.Process, r.Path, r.Mode, r.ProxyGroup
				a.programSHA256, a.programPublisher = r.SHA256, r.Publisher
				return
			}
		}
	case RuleKindAccess:
		for _, r := range a.routeRules {
			if r.ID == id {
				a.ruleMatch, a.ruleTarget, a.ruleDNS = r.Match, a.displayAdapterName(r.TargetName), r.DNS
				return
			}
		}
	}
	a.ruleEditingID = ""
	a.ruleFormError = "所选规则已不存在，请重新选择"
}

func (a *App) saveRuleForm(kind RuleKind) {
	a.ruleFormError = ""
	if a.ruleEditingID == "" || a.ruleEditingKind != kind {
		switch kind {
		case RuleKindDomain:
			a.addDomainRule()
		case RuleKindProgram:
			a.addProgramRule()
		case RuleKindAccess:
			a.addAccessRule()
		}
		// 核心操作失败会保留输入，同时在状态栏展示具体原因。
		if strings.Contains(a.status, "失败") {
			a.ruleFormError = a.status
		}
		return
	}
	id := a.ruleEditingID
	var err error
	switch kind {
	case RuleKindDomain:
		for _, r := range a.domainRules {
			if r.ID == id {
				r.Target, r.Kind, r.Mode, r.ProxyGroup = a.domainTarget, "", a.domainMode, a.domainProxyGroup
				err = a.UpdateDomainRuleDraft(id, r)
				break
			}
		}
	case RuleKindProgram:
		for _, r := range a.programs {
			if r.ID == id {
				r.Process, r.Path, r.SHA256, r.Publisher = a.programProcess, a.programPath, a.programSHA256, a.programPublisher
				r.Mode, r.ProxyGroup = a.programMode, a.programProxyGroup
				err = a.UpdateProgramRuleDraft(id, r)
				break
			}
		}
	case RuleKindAccess:
		target, targetErr := a.named(a.ruleTarget)
		if targetErr != nil {
			err = targetErr
			break
		}
		for _, r := range a.routeRules {
			if r.ID == id {
				r.Match, r.Kind, r.DNS = a.ruleMatch, "", a.ruleDNS
				r.TargetID, r.TargetName = target.ID, target.Name
				err = a.UpdateAccessRuleDraft(id, r)
				break
			}
		}
	}
	if err != nil {
		a.ruleFormError = err.Error()
		return
	}
	a.ruleEditingID = ""
	a.status = "编辑已保存为草稿，预览后统一应用"
}

func (a *App) ruleSaveButtons(c *ui.Context, kind RuleKind, disabled bool) {
	title := "添加到草稿"
	editing := a.ruleEditingID != "" && a.ruleEditingKind == kind
	if editing {
		title = "保存编辑"
	}
	primaryButton(c, title).Disabled(a.busy || disabled).OnClick(func() { a.saveRuleForm(kind) })
	if editing {
		ui.Button(c, "取消编辑").OnClick(func() { a.ruleEditingID = ""; a.ruleFormError = "" })
	}
}

func ruleEmpty(c *ui.Context, kind, filter string) {
	if strings.TrimSpace(filter) != "" {
		emptyState(c, "没有匹配的"+kind, "调整或清空筛选条件后重试。")
	} else {
		emptyState(c, "还没有"+kind, "填写上方表单后添加到草稿，预览并统一应用。")
	}
}

func ruleCell(c *ui.Context, text string) { ui.Text(c, text).SingleLine().Tooltip(text).Selectable() }

func (a *App) programsPage(c *ui.Context) {
	ui.Column(c).Fill().Gap(10).Children(func() {
		card(c, "添加或编辑程序分流", "填写完整路径时仅匹配该路径；路径留空时匹配所有同名进程。", func() {
			ui.Row(c).FillWidth().Wrap().Gap(8).AlignItems(ui.End).Children(func() {
				formInput(c, &a.programProcess, "程序名称", "例如 app.exe", 200)
				formSelect(c, &a.programMode, "线路", []string{"direct", "proxy"}, 110)
				if a.programMode == "proxy" {
					formSelect(c, &a.programProxyGroup, "代理组", a.proxyGroups, 190)
				}
				a.ruleSaveButtons(c, RuleKindProgram, a.programProcess == "")
			})
			ui.Row(c).FillWidth().Wrap().Gap(8).AlignItems(ui.End).Children(func() {
				formInput(c, &a.programPath, "完整路径（可选）", `C:\Program Files\App\app.exe`, 0)
				ui.Button(c, "浏览程序…").Disabled(a.busy).OnClick(a.selectProgramFile)
			})
			ui.Row(c).FillWidth().Gap(8).Children(func() {
				formInput(c, &a.programSHA256, "SHA-256（可选）", "留空不校验哈希", 0)
				formInput(c, &a.programPublisher, "签名发布者（可选）", "证书 CN 或组织全名", 0)
			})
			ui.Row(c).FillWidth().Wrap().Gap(8).AlignItems(ui.End).Children(func() {
				formSelect(c, &a.windowChoice, "运行中的程序", a.windowChoices, 0)
				ui.Button(c, "使用所选").Disabled(a.busy || a.windowChoice == "").OnClick(a.useSelectedWindowProgram)
				ui.Button(c, "刷新程序").Disabled(a.busy).OnClick(a.refreshWindowPrograms)
				ui.Button(c, "3 秒后捕获").Disabled(a.busy || a.capturingWindow).OnClick(a.captureForegroundProgram)
			})
		})
		ui.TextInput(c, &a.programFilter).Placeholder("筛选程序、路径、线路或代理组…").FillWidth()
		rules := a.filteredPrograms()
		ids := make([]string, len(rules))
		for i, r := range rules {
			ids[i] = r.ID
		}
		a.ruleBatchBar(c, RuleKindProgram, ids)
		a.ruleDraftBar(c)
		columns := []ui.TableColumn{{Title: "选择", Width: 52}, {Title: "程序", Width: 160}, {Title: "完整路径", Width: 270}, {Title: "线路", Width: 90}, {Title: "代理组", Width: 160}, {Title: "状态", Width: 65}}
		a.programState.Key = func(i int) any {
			if i >= 0 && i < len(rules) {
				return rules[i].ID
			}
			return i
		}
		table := ui.Table(c, &a.programState, columns, len(rules), func(row, col int) {
			r := rules[row]
			if col == 0 {
				a.ruleCheck(c, RuleKindProgram, r.ID)
				return
			}
			ruleCell(c, []string{r.Process, fallbackText(r.Path, "按名称匹配"), r.Mode, r.ProxyGroup, enabledText(r.Enabled)}[col-1])
		}).FillWidth().MinHeight(180).Grow(1)
		if len(rules) == 0 {
			table.Height(100)
			ruleEmpty(c, "程序规则", a.programFilter)
		}
	})
}

func (a *App) domainRulesPage(c *ui.Context) {
	ui.Column(c).Fill().Gap(10).Children(func() {
		card(c, "添加或编辑域名分流", "域名包含其子域名；支持粘贴完整网址、单个 IPv4 或 CIDR。", func() {
			ui.Row(c).FillWidth().Wrap().Gap(8).AlignItems(ui.End).Children(func() {
				formInput(c, &a.domainTarget, "域名、网址或 IP", "api.example.com / https://example.com/path", 280)
				formSelect(c, &a.domainMode, "线路", []string{"direct", "proxy"}, 110)
				if a.domainMode == "proxy" {
					formSelect(c, &a.domainProxyGroup, "代理组", a.proxyGroups, 180)
				}
				a.ruleSaveButtons(c, RuleKindDomain, a.domainTarget == "")
			})
		})
		ui.TextInput(c, &a.domainFilter).Placeholder("筛选域名、IP、线路或代理组…").FillWidth()
		rules := a.filteredDomainRules()
		ids := make([]string, len(rules))
		for i, r := range rules {
			ids[i] = r.ID
		}
		a.ruleBatchBar(c, RuleKindDomain, ids)
		a.ruleDraftBar(c)
		columns := []ui.TableColumn{{Title: "选择", Width: 52}, {Title: "目标（含子域名）", Width: 280}, {Title: "类型", Width: 95}, {Title: "线路", Width: 90}, {Title: "代理组", Width: 180}, {Title: "状态", Width: 65}}
		a.domainState.Key = func(i int) any {
			if i >= 0 && i < len(rules) {
				return rules[i].ID
			}
			return i
		}
		table := ui.Table(c, &a.domainState, columns, len(rules), func(row, col int) {
			r := rules[row]
			if col == 0 {
				a.ruleCheck(c, RuleKindDomain, r.ID)
				return
			}
			ruleCell(c, []string{r.Target, r.Kind, r.Mode, r.ProxyGroup, enabledText(r.Enabled)}[col-1])
		}).FillWidth().MinHeight(180).Grow(1)
		if len(rules) == 0 {
			table.Height(100)
			ruleEmpty(c, "域名规则", a.domainFilter)
		}
	})
}

func (a *App) rulesPage(c *ui.Context) {
	ui.Column(c).Fill().Gap(10).Children(func() {
		card(c, "添加或编辑访问规则", "指定目标流量的出口网卡。预置网段可停用，不能删除。", func() {
			ui.Row(c).FillWidth().Wrap().Gap(8).AlignItems(ui.End).Children(func() {
				formInput(c, &a.ruleMatch, "域名或 IP", "域名、单个 IPv4 或 CIDR", 240)
				formSelect(c, &a.ruleTarget, "出口网卡", a.routeTargetNames(), 180)
				formInput(c, &a.ruleDNS, "解析 DNS（可选）", "留空自动选择", 160)
				a.ruleSaveButtons(c, RuleKindAccess, a.ruleMatch == "")
			})
			ui.Checkbox(c, &a.ruleAutoNetwork, "添加单个 IPv4 时自动补全网络位")
		})
		ui.TextInput(c, &a.ruleFilter).Placeholder("筛选目标或出口网卡…").FillWidth()
		rules := a.filteredRules()
		ids := make([]string, len(rules))
		for i, r := range rules {
			ids[i] = r.ID
		}
		a.ruleBatchBar(c, RuleKindAccess, ids)
		a.ruleDraftBar(c)
		columns := []ui.TableColumn{{Title: "选择", Width: 52}, {Title: "目标", Width: 250}, {Title: "类型", Width: 95}, {Title: "出口网卡", Width: 160}, {Title: "线路", Width: 160}, {Title: "状态", Width: 65}}
		a.ruleState.Key = func(i int) any {
			if i >= 0 && i < len(rules) {
				return rules[i].ID
			}
			return i
		}
		table := ui.Table(c, &a.ruleState, columns, len(rules), func(row, col int) {
			r := rules[row]
			if col == 0 {
				a.ruleCheck(c, RuleKindAccess, r.ID)
				return
			}
			ruleCell(c, []string{r.Match, r.Kind, a.displayAdapterName(r.TargetName), ruleLine(r), enabledText(r.Enabled)}[col-1])
		}).FillWidth().MinHeight(180).Grow(1)
		if len(rules) == 0 {
			table.Height(100)
			ruleEmpty(c, "访问规则", a.ruleFilter)
		}
	})
}
