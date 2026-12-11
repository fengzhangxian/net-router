package app

import (
	"fmt"
	"sort"
	"strings"

	"github.com/egoist/mygo/ui"
)

// sizeFormField 给字段主体设置宽度：固定宽度用显式值，避免百分比宽度按整行剩余空间解析而溢出到相邻控件。
func sizeFormField(field ui.Element, width float32) ui.Element {
	if width > 0 {
		return field.Width(width)
	}
	return field.FillWidth()
}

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
		ui.Text(c, label).FontSize(fontCaption).TextColor(muted)
		input = sizeFormField(ui.TextInput(c, value).Label(label).Placeholder(example), width)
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
		ui.Text(c, label).FontSize(fontCaption).TextColor(muted)
		sizeFormField(ui.Select(c, value, options).Label(label), width)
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
	ui.Row(c).FillWidth().Wrap().Gap(6).AlignItems(ui.Center).Children(func() {
		iconButton(c, iconCheck, "全选筛选结果").Disabled(a.busy || len(visible) == 0).OnClick(func() {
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
		iconButton(c, iconUndo, "清空选择").Disabled(len(ids) == 0).OnClick(func() { delete(a.ruleSelection, kind) })
		ui.Text(c, fmt.Sprintf("已选 %d 项", len(ids))).FontSize(fontCaption).TextColor(muted)
		iconButton(c, iconPlay, "启用").Disabled(a.busy || len(ids) == 0).OnClick(func() { a.ruleActionResult(a.BatchSetRulesEnabled(kind, ids, true)) })
		iconButton(c, iconPower, "停用").Disabled(a.busy || len(ids) == 0).OnClick(func() { a.ruleActionResult(a.BatchSetRulesEnabled(kind, ids, false)) })
		iconButton(c, iconClose, "删除").TextColor(danger).Disabled(a.busy || len(ids) == 0).OnClick(func() {
			n, err := a.BatchDeleteRules(kind, ids)
			a.ruleActionResult(n, err)
			if err == nil {
				delete(a.ruleSelection, kind)
			}
		})
		if kind != RuleKindSubscription {
			iconButton(c, iconEdit, "编辑").Disabled(a.busy || len(ids) != 1).OnClick(func() { a.editRuleForm(kind, ids[0]) })
		}
		if kind == RuleKindDomain || kind == RuleKindProgram {
			iconButton(c, iconRoute, "应用线路到所选草稿").Tooltip("使用编辑表单所选的线路及代理组").Disabled(a.busy || len(ids) == 0).OnClick(func() {
				mode, group := a.domainMode, a.domainProxyGroup
				if kind == RuleKindProgram {
					mode, group = a.programMode, a.programProxyGroup
				}
				a.ruleActionResult(a.BatchSetRuleMode(kind, ids, mode, group))
			})
		}
		if kind == RuleKindAccess {
			iconButton(c, iconPlug, "使用上方网卡").Tooltip("将所选规则的出口网卡改为编辑表单所选网卡").Disabled(a.busy || len(ids) == 0).OnClick(func() { a.ruleActionResult(a.BatchSetAccessTarget(ids, a.ruleTarget)) })
		}
	})
}

// 宽窗口把筛选与批量操作并排，窄窗口让批量按钮自然换行。
func (a *App) ruleListTools(c *ui.Context, kind RuleKind, filter *string, placeholder string, ids []string) {
	if wideRuleTools(c) {
		ui.Row(c).FillWidth().Gap(12).AlignItems(ui.Center).Children(func() {
			ui.TextInput(c, filter).Placeholder(placeholder).Width(260)
			ui.Column(c).Grow(1).MinWidth(0).Children(func() { a.ruleBatchBar(c, kind, ids) })
		})
		return
	}
	ui.TextInput(c, filter).Placeholder(placeholder).FillWidth()
	a.ruleBatchBar(c, kind, ids)
}

// 并排需要容纳筛选框和整行批量按钮，窄窗口改为上下两行避免半截换行。
func wideRuleTools(c *ui.Context) bool {
	width, _ := c.Size()
	return width >= 1320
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

// 宽窗口把字段和操作压成两行，给下方列表留出更多高度。
func wideRuleForm(c *ui.Context) bool {
	width, _ := c.Size()
	return width >= 1180
}

func (a *App) ruleFormVisible(c *ui.Context) bool {
	if a.ruleFormTouched {
		return a.ruleFormOpen
	}
	_, height := c.Size()
	return height >= 700
}

func (a *App) toggleRuleForm(c *ui.Context) {
	a.ruleFormOpen = !a.ruleFormVisible(c)
	a.ruleFormTouched = true
}

// 短窗口展开编辑表单时，列表让位给表单；收起表单后恢复列表。
func (a *App) ruleEditorTakesPriority(c *ui.Context) bool {
	_, height := c.Size()
	return height < 700 && a.ruleFormVisible(c)
}

// ruleFormSection 让列表页保持固定高度：高窗口默认展开编辑表单，
// 小窗口默认收起，把空间留给可内部滚动的规则表格。
func (a *App) ruleFormSection(c *ui.Context, title, subtitle string, body func()) {
	open := a.ruleFormVisible(c)
	render := func() {
		cardPanel(c, 10, 8).Shrink(0).Children(func() {
			ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
				label := "添加或编辑规则"
				if open {
					label = "收起编辑表单"
				}
				ui.Text(c, title).Bold().FontSize(fontBody).SingleLine()
				detail := subtitle
				if a.ruleEditingID != "" {
					detail = "正在编辑：" + a.ruleEditingLabel
				}
				ui.Text(c, detail).Grow(1).MinWidth(0).FontSize(fontCaption).TextColor(muted).SingleLine().Tooltip(detail)
				toggle := iconPlus
				if open {
					toggle = iconUp
				}
				iconButton(c, toggle, label).OnClick(func() { a.toggleRuleForm(c) })
			})
			if open {
				body()
			}
		})
	}
	if a.ruleEditorTakesPriority(c) {
		ui.Scroll(c).Fill().Padding(0, 12, 0, 0).Children(render)
		return
	}
	render()
}

func (a *App) ruleDraftBar(c *ui.Context) {
	state := a.RuleEditorSnapshot()
	ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
		text := fmt.Sprintf("待应用 %d 项", state.Draft.PendingCount)
		if state.Draft.PendingCount == 0 {
			text = "无待应用变更"
		}
		if state.Status.Applying {
			text = "正在应用…"
		} else if state.Status.LastError != "" {
			text = "应用失败：" + state.Status.LastError
		} else if state.Draft.PendingCount == 0 && state.Status.LastResult == "saved" {
			text = "已保存"
		} else if state.Draft.PendingCount == 0 && state.Status.LastAppliedAt != "" {
			text = "已生效 · " + state.Status.LastAppliedAt
		}
		ui.Text(c, text).Grow(1).FontSize(fontSmall).SingleLine().Tooltip(text)
		if state.Status.LastError != "" && !state.Status.Applying {
			iconButton(c, iconClose, "关闭应用错误").OnClick(func() {
				a.ruleEditMu.Lock()
				a.ruleEditStatus.LastError = ""
				a.publishRuleEditorLocked()
				a.ruleEditMu.Unlock()
			})
		}
		iconButton(c, iconUndo, "撤销").Disabled(a.busy || !state.UndoAvailable).OnClick(func() { a.ruleActionResult(1, a.UndoRuleEdit()) })
		iconButton(c, iconRestore, "放弃草稿").Disabled(a.busy || !state.Draft.Dirty).OnClick(func() {
			a.ruleActionResult(0, a.DiscardRuleDraft())
			a.ruleEditingID = ""
			a.ruleEditingLabel = ""
			a.ruleFormNotice = ""
			a.rulePreviewOpen = false
		})
		if state.Draft.PendingCount == 0 {
			iconButton(c, iconEye, "预览变更").Disabled(true).Tooltip("没有待应用的草稿变更")
		} else {
			iconButton(c, iconEye, "预览变更").TextColor(teal).Disabled(a.busy).OnClick(func() {
				a.RefreshRuleEditPreview()
				a.rulePreviewOpen = !a.rulePreviewOpen
				if a.rulePreviewOpen {
					a.ruleFormTouched, a.ruleFormOpen = true, false
				}
			})
		}
	})
	if a.ruleFormError != "" {
		ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Text(c, a.ruleFormError).Grow(1).FontSize(fontCaption).TextColor(danger).SingleLine().Tooltip(a.ruleFormError).Selectable()
			iconButton(c, iconClose, "关闭错误提示").OnClick(func() {
				if a.status == a.ruleFormError {
					a.status = ""
				}
				a.ruleFormError = ""
			})
		})
	}
	if a.ruleFormNotice != "" {
		ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Text(c, a.ruleFormNotice).Grow(1).FontSize(fontCaption).TextColor(warning).SingleLine().Tooltip(a.ruleFormNotice)
			iconButton(c, iconClose, "关闭提示").OnClick(func() { a.ruleFormNotice = "" })
		})
	}
	// 草稿被清空（应用成功、撤销到初始状态等）后预览没有内容可展示，
	// 此时"预览变更"按钮是禁用的，必须在这里自动收起，避免面板卡住。
	if a.rulePreviewOpen && state.Draft.PendingCount == 0 && !state.Status.Applying {
		a.rulePreviewOpen = false
	}
	if !a.rulePreviewOpen {
		return
	}
	card(c, "应用前预览", "", func() {
		preview := a.RuleEditorSnapshot().Preview
		ui.Text(c, fmt.Sprintf("新增 %d · 修改 %d · 删除 %d", preview.Adds, preview.Updates, preview.Deletes)).Bold()
		listHeight := float32(62)
		if len(preview.Changes) > 3 {
			listHeight = min(130, 26+float32(len(preview.Changes))*22)
		}
		ui.Scroll(c).Height(listHeight).FillWidth().Children(func() {
			ui.Column(c).FillWidth().Gap(4).Children(func() {
				for _, change := range preview.Changes {
					ui.Text(c, fmt.Sprintf("%s · %s · %s", ruleChangeActionLabel(change.Action), change.Name, change.Detail)).FontSize(fontCaption).Selectable()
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
			ui.Text(c, conflict.Target+"："+conflict.Detail).FontSize(fontCaption).TextColor(color).Selectable()
		}
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			if !preview.CanApply || preview.Pending == 0 {
				ui.Button(c, "确认并统一应用").Disabled(true).Tooltip("请先解决阻断应用的冲突，或没有待应用变更")
			} else {
				primaryButton(c, "确认并统一应用").Disabled(a.busy || state.Status.Applying).OnClick(a.ApplyRuleDraft)
			}
			iconButton(c, iconCollapse, "收起预览").OnClick(func() { a.rulePreviewOpen = false })
		})
	})
}

func (a *App) editRuleForm(kind RuleKind, id string) {
	a.ruleEditingKind, a.ruleEditingID = kind, id
	a.ruleFormError = ""
	a.ruleFormNotice = ""
	a.ruleFormTouched, a.ruleFormOpen = true, true
	switch kind {
	case RuleKindDomain:
		for _, r := range a.domainRules {
			if r.ID == id {
				a.domainTarget, a.domainMode, a.domainProxyGroup = r.Target, r.Mode, r.ProxyGroup
				a.ruleEditingLabel = r.Target
				return
			}
		}
	case RuleKindProgram:
		for _, r := range a.programs {
			if r.ID == id {
				a.programProcess, a.programPath, a.programMode, a.programProxyGroup = r.Process, r.Path, r.Mode, r.ProxyGroup
				a.programSHA256, a.programPublisher = r.SHA256, r.Publisher
				if r.SHA256 != "" || r.Publisher != "" {
					a.ruleFormNotice = "该规则包含旧版哈希或签名校验；保存修改后会移除这两项条件。"
				}
				a.ruleEditingLabel = r.Process
				return
			}
		}
	case RuleKindAccess:
		for _, r := range a.routeRules {
			if r.ID == id {
				a.ruleMatch, a.ruleTarget, a.ruleDNS = r.Match, a.displayAdapterName(r.TargetName), r.DNS
				a.ruleEditingLabel = r.Match
				return
			}
		}
	}
	a.ruleEditingID = ""
	a.ruleEditingLabel = ""
	a.ruleFormError = "所选规则已不存在，请重新选择"
}

func (a *App) saveRuleForm(kind RuleKind) {
	a.ruleFormError = ""
	a.ruleFormNotice = ""
	if a.ruleEditingID == "" || a.ruleEditingKind != kind {
		switch kind {
		case RuleKindDomain:
			if strings.TrimSpace(a.domainTarget) == "" {
				a.ruleFormError = "请先填写域名、网址或 IP"
				return
			}
			a.addDomainRule()
		case RuleKindProgram:
			if strings.TrimSpace(a.programProcess) == "" {
				a.ruleFormError = "请先填写程序名称，或从运行中的程序选择"
				return
			}
			a.programSHA256, a.programPublisher = "", ""
			a.addProgramRule()
		case RuleKindAccess:
			if strings.TrimSpace(a.ruleMatch) == "" {
				a.ruleFormError = "请先填写域名或 IP"
				return
			}
			a.addAccessRule()
		}
		// Core operations set ruleFormError directly; status is display-only.
		return
	}
	id := a.ruleEditingID
	found := false
	var err error
	switch kind {
	case RuleKindDomain:
		for _, r := range a.domainRules {
			if r.ID == id {
				found = true
				r.Target, r.Kind, r.Mode, r.ProxyGroup = a.domainTarget, "", a.domainMode, a.domainProxyGroup
				err = a.UpdateDomainRuleDraft(id, r)
				break
			}
		}
	case RuleKindProgram:
		for _, r := range a.programs {
			if r.ID == id {
				found = true
				r.Process, r.Path = a.programProcess, a.programPath
				r.SHA256, r.Publisher = "", ""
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
				found = true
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
	if !found {
		a.ruleEditingID = ""
		a.ruleEditingLabel = ""
		a.ruleFormError = "所选规则已不存在，请重新选择"
		return
	}
	a.ruleEditingID = ""
	a.ruleEditingLabel = ""
	a.ruleFormNotice = ""
	a.status = "编辑已保存为草稿，预览后统一应用"
}

func (a *App) ruleSaveButtons(c *ui.Context, kind RuleKind) {
	title := "添加到草稿"
	editing := a.ruleEditingID != "" && a.ruleEditingKind == kind
	if editing {
		title = "保存编辑"
	}
	primaryButton(c, title).MinWidth(120).Disabled(a.busy).OnClick(func() { a.saveRuleForm(kind) })
	if editing {
		ui.Button(c, "取消编辑").OnClick(func() {
			a.ruleEditingID = ""
			a.ruleEditingLabel = ""
			a.ruleFormError = ""
			a.ruleFormNotice = ""
		})
	}
}

func ruleEmpty(c *ui.Context, kind, filter string) {
	if strings.TrimSpace(filter) != "" {
		emptyState(c, "无匹配的"+kind, "")
	} else {
		emptyState(c, "暂无"+kind, "")
	}
}

func (a *App) ruleCell(c *ui.Context, text string) { a.tableCell(c, text) }

func (a *App) programsPage(c *ui.Context) {
	a.ensureRunningPrograms()
	wide := wideRuleForm(c)
	ui.Column(c).Fill().Gap(10).Children(func() {
		a.ruleFormSection(c, "添加或编辑程序分流", "", func() {
			if wide {
				ui.Row(c).FillWidth().Gap(8).AlignItems(ui.End).Children(func() {
					formInput(c, &a.programProcess, "程序名称", "例如 app.exe", 170)
					formSelect(c, &a.programMode, "线路", []string{"direct", "proxy"}, 100)
					if a.programMode == "proxy" {
						formSelect(c, &a.programProxyGroup, "代理组", a.proxyGroups, 170)
					}
					formSelect(c, &a.windowChoice, "运行中的程序", a.windowChoices, 0)
					ui.Button(c, "使用所选").Disabled(a.windowChoice == "").OnClick(a.useSelectedWindowProgram)
				})
				ui.Row(c).FillWidth().Gap(8).AlignItems(ui.End).Children(func() {
					formInput(c, &a.programPath, "完整路径（可选）", `C:\Program Files\App\app.exe`, 0)
					ui.Button(c, "浏览程序…").Disabled(a.busy).OnClick(a.selectProgramFile)
					ui.Button(c, "刷新程序").Disabled(a.programsLoading).OnClick(a.refreshWindowPrograms)
					ui.Button(c, "3 秒后捕获").Disabled(a.busy || a.capturingWindow).OnClick(a.captureForegroundProgram)
					a.ruleSaveButtons(c, RuleKindProgram)
				})
			} else {
				ui.Row(c).FillWidth().Wrap().Gap(8).AlignItems(ui.End).Children(func() {
					formInput(c, &a.programProcess, "程序名称", "例如 app.exe", 200)
					formSelect(c, &a.programMode, "线路", []string{"direct", "proxy"}, 110)
					if a.programMode == "proxy" {
						formSelect(c, &a.programProxyGroup, "代理组", a.proxyGroups, 190)
					}
				})
				ui.Row(c).FillWidth().Wrap().Gap(8).AlignItems(ui.End).Children(func() {
					formInput(c, &a.programPath, "完整路径（可选）", `C:\Program Files\App\app.exe`, 0)
					ui.Button(c, "浏览程序…").Disabled(a.busy).OnClick(a.selectProgramFile)
				})
				ui.Row(c).FillWidth().Wrap().Gap(8).AlignItems(ui.End).Children(func() {
					formSelect(c, &a.windowChoice, "运行中的程序", a.windowChoices, 0)
					ui.Button(c, "使用所选").Disabled(a.windowChoice == "").OnClick(a.useSelectedWindowProgram)
					ui.Button(c, "刷新程序").Disabled(a.programsLoading).OnClick(a.refreshWindowPrograms)
					ui.Button(c, "3 秒后捕获").Disabled(a.busy || a.capturingWindow).OnClick(a.captureForegroundProgram)
				})
				ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
					ui.Column(c).Grow(1)
					a.ruleSaveButtons(c, RuleKindProgram)
				})
			}
			switch {
			case a.programsLoading:
				ui.Text(c, "正在读取运行中的程序…").FontSize(fontCaption).TextColor(muted)
			case len(a.windowChoices) == 0:
				ui.Text(c, "未检测到运行程序").FontSize(fontCaption).TextColor(muted)
			}
		})
		if a.ruleEditorTakesPriority(c) {
			ui.Text(c, "收起表单查看列表").FontSize(fontCaption).TextColor(muted)
			return
		}
		rules := a.filteredPrograms()
		ids := make([]string, len(rules))
		for i, r := range rules {
			ids[i] = r.ID
		}
		a.ruleListTools(c, RuleKindProgram, &a.programFilter, "筛选程序、路径、线路或代理组…", ids)
		a.ruleDraftBar(c)
		if len(rules) == 0 && a.ruleFormVisible(c) {
			ui.Text(c, "暂无程序规则").FontSize(fontCaption).TextColor(muted)
			return
		}
		compact := compactChrome(c)
		var columns []ui.TableColumn
		if compact {
			columns = []ui.TableColumn{{Title: "选择", Width: 52, Align: ui.Center}, {Title: "程序", Width: 130}, {Title: "完整路径", Width: 180}, {Title: "线路", Width: 100}, {Title: "状态", Width: 54, Align: ui.Center}}
		} else {
			columns = []ui.TableColumn{{Title: "选择", Width: 52, Align: ui.Center}, {Title: "程序", Width: 160}, {Title: "完整路径", Width: 270}, {Title: "线路", Width: 90}, {Title: "代理组", Width: 160}, {Title: "状态", Width: 65, Align: ui.Center}}
		}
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
			if compact {
				switch col {
				case 1:
					a.ruleCell(c, r.Process)
				case 2:
					a.ruleCell(c, fallbackText(r.Path, "按名称匹配"))
				case 3:
					line := r.Mode
					if r.Mode == "proxy" && r.ProxyGroup != "" {
						line += " · " + r.ProxyGroup
					}
					a.ruleCell(c, line)
				case 4:
					a.ruleCell(c, enabledText(r.Enabled))
				}
				return
			}
			switch col {
			case 1:
				a.ruleCell(c, r.Process)
			case 2:
				a.ruleCell(c, fallbackText(r.Path, "按名称匹配"))
			case 3:
				a.ruleCell(c, r.Mode)
			case 4:
				a.ruleCell(c, r.ProxyGroup)
			case 5:
				a.ruleCell(c, enabledText(r.Enabled))
			}
		}).FillWidth().MinHeight(100).Grow(1)
		if len(rules) == 0 {
			table.Height(100)
			ruleEmpty(c, "程序规则", a.programFilter)
		}
	})
}

func (a *App) domainRulesPage(c *ui.Context) {
	wide := wideRuleForm(c)
	ui.Column(c).Fill().Gap(10).Children(func() {
		a.ruleFormSection(c, "添加或编辑域名分流", "", func() {
			ui.Row(c).FillWidth().Wrap().Gap(8).AlignItems(ui.End).Children(func() {
				formInput(c, &a.domainTarget, "域名、网址或 IP", "api.example.com 或粘贴完整网址", 280)
				formSelect(c, &a.domainMode, "线路", []string{"direct", "proxy"}, 110)
				if a.domainMode == "proxy" {
					formSelect(c, &a.domainProxyGroup, "代理组", a.proxyGroups, 180)
				}
				if wide {
					ui.Column(c).Grow(1)
					a.ruleSaveButtons(c, RuleKindDomain)
				}
			})
			if !wide {
				ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
					ui.Column(c).Grow(1)
					a.ruleSaveButtons(c, RuleKindDomain)
				})
			}
		})
		if a.ruleEditorTakesPriority(c) {
			ui.Text(c, "收起表单查看列表").FontSize(fontCaption).TextColor(muted)
			return
		}
		rules := a.filteredDomainRules()
		ids := make([]string, len(rules))
		for i, r := range rules {
			ids[i] = r.ID
		}
		a.ruleListTools(c, RuleKindDomain, &a.domainFilter, "筛选域名、IP、线路或代理组…", ids)
		a.ruleDraftBar(c)
		if len(rules) == 0 && a.ruleFormVisible(c) {
			ui.Text(c, "暂无域名规则").FontSize(fontCaption).TextColor(muted)
			return
		}
		compact := compactChrome(c)
		var columns []ui.TableColumn
		if compact {
			columns = []ui.TableColumn{{Title: "选择", Width: 52, Align: ui.Center}, {Title: "目标（含子域名）", Width: 190}, {Title: "类型", Width: 60}, {Title: "线路", Width: 110}, {Title: "状态", Width: 54, Align: ui.Center}}
		} else {
			columns = []ui.TableColumn{{Title: "选择", Width: 52, Align: ui.Center}, {Title: "目标（含子域名）", Width: 280}, {Title: "类型", Width: 95}, {Title: "线路", Width: 90}, {Title: "代理组", Width: 180}, {Title: "状态", Width: 65, Align: ui.Center}}
		}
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
			if compact {
				switch col {
				case 1:
					a.ruleCell(c, r.Target)
				case 2:
					a.ruleCell(c, r.Kind)
				case 3:
					line := r.Mode
					if r.Mode == "proxy" && r.ProxyGroup != "" {
						line += " · " + r.ProxyGroup
					}
					a.ruleCell(c, line)
				case 4:
					a.ruleCell(c, enabledText(r.Enabled))
				}
				return
			}
			switch col {
			case 1:
				a.ruleCell(c, r.Target)
			case 2:
				a.ruleCell(c, r.Kind)
			case 3:
				a.ruleCell(c, r.Mode)
			case 4:
				a.ruleCell(c, r.ProxyGroup)
			case 5:
				a.ruleCell(c, enabledText(r.Enabled))
			}
		}).FillWidth().MinHeight(100).Grow(1)
		if len(rules) == 0 {
			table.Height(100)
			ruleEmpty(c, "域名规则", a.domainFilter)
		}
	})
}

func (a *App) rulesPage(c *ui.Context) {
	wide := wideRuleForm(c)
	ui.Column(c).Fill().Gap(10).Children(func() {
		a.ruleFormSection(c, "添加或编辑访问规则", "", func() {
			ui.Row(c).FillWidth().Wrap().Gap(8).AlignItems(ui.End).Children(func() {
				formInput(c, &a.ruleMatch, "域名或 IP", "域名、单个 IPv4 或 CIDR", 240)
				formSelect(c, &a.ruleTarget, "出口网卡", a.routeTargetNames(), 180)
				formInput(c, &a.ruleDNS, "解析 DNS（可选）", "留空自动选择", 160)
				if wide {
					ui.Column(c).Grow(1)
					a.ruleSaveButtons(c, RuleKindAccess)
				}
			})
			if !wide {
				ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
					ui.Column(c).Grow(1)
					a.ruleSaveButtons(c, RuleKindAccess)
				})
			}
			ui.Checkbox(c, &a.ruleAutoNetwork, "添加单个 IPv4 时自动补全网络位")
		})
		if a.ruleEditorTakesPriority(c) {
			ui.Text(c, "收起表单查看列表").FontSize(fontCaption).TextColor(muted)
			return
		}
		rules := a.filteredRules()
		ids := make([]string, len(rules))
		for i, r := range rules {
			ids[i] = r.ID
		}
		a.ruleListTools(c, RuleKindAccess, &a.ruleFilter, "筛选目标或出口网卡…", ids)
		a.ruleDraftBar(c)
		if len(rules) == 0 && a.ruleFormVisible(c) {
			ui.Text(c, "暂无访问规则").FontSize(fontCaption).TextColor(muted)
			return
		}
		compact := compactChrome(c)
		var columns []ui.TableColumn
		if compact {
			columns = []ui.TableColumn{{Title: "选择", Width: 52, Align: ui.Center}, {Title: "目标", Width: 160}, {Title: "类型", Width: 56}, {Title: "出口网卡", Width: 105}, {Title: "线路", Width: 100}, {Title: "状态", Width: 50, Align: ui.Center}}
		} else {
			columns = []ui.TableColumn{{Title: "选择", Width: 52, Align: ui.Center}, {Title: "目标", Width: 250}, {Title: "类型", Width: 95}, {Title: "出口网卡", Width: 160}, {Title: "线路", Width: 160}, {Title: "状态", Width: 65, Align: ui.Center}}
		}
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
			switch col {
			case 1:
				a.ruleCell(c, r.Match)
			case 2:
				a.ruleCell(c, r.Kind)
			case 3:
				a.ruleCell(c, a.displayAdapterName(r.TargetName))
			case 4:
				a.ruleCell(c, ruleLine(r))
			case 5:
				a.ruleCell(c, enabledText(r.Enabled))
			}
		}).FillWidth().MinHeight(100).Grow(1)
		if len(rules) == 0 {
			table.Height(100)
			ruleEmpty(c, "访问规则", a.ruleFilter)
		}
	})
}
