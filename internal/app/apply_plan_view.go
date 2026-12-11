package app

import (
	"fmt"
	"strings"

	"github.com/egoist/mygo/ui"
)

type applyPreviewState struct {
	plan            ApplyPlan
	err             string
	running         bool
	ready           bool
	dismissed       bool
	errorOpen       bool
	statusError     string
	statusErrorOpen bool
}

func (a *App) previewApplyPlan() {
	if a.applyPreview.running {
		return
	}
	// Preview only: build the scheme from the form without saving it, so the
	// background inspection never applies a selection the user did not confirm.
	scheme, err := a.currentSchemeFromForm()
	if err != nil {
		a.applyPreview = applyPreviewState{
			err:             err.Error(),
			ready:           true,
			statusError:     a.applyPreview.statusError,
			statusErrorOpen: a.applyPreview.statusErrorOpen,
		}
		return
	}
	a.applyPreview = applyPreviewState{
		running:         true,
		statusError:     a.applyPreview.statusError,
		statusErrorOpen: a.applyPreview.statusErrorOpen,
	}
	go func() {
		snapshot, err := a.engine.Net.Snapshot()
		var plan ApplyPlan
		if err == nil {
			mode := scheme.Mode
			if settings, settingsErr := a.appSettingsStore.Load(); settingsErr == nil {
				// 预览与真正应用使用同一套生效模式判断：有线不可用时会切到仅无线临时模式。
				if resolved, _ := a.resolveEffectiveMode(scheme, snapshot, settings); resolved != "" {
					mode = resolved
				}
			}
			plan, err = BuildApplyPlan(a.engine.Store.Root, scheme, snapshot, mode)
			if err == nil && mode == "wifi" {
				_, plan.DesiredMetric, err = a.plannedWifiGatewayMetric(scheme, snapshot)
				plan.MetricChanged = plan.DesiredMetric != 0
			}
		}
		finish := func() {
			a.applyPreview = applyPreviewState{
				plan:            plan,
				ready:           true,
				dismissed:       a.applyPreview.dismissed,
				statusError:     a.applyPreview.statusError,
				statusErrorOpen: a.applyPreview.statusErrorOpen,
			}
			if err != nil {
				a.applyPreview.err = err.Error()
			}
		}
		a.postUI(finish)
	}()
}

func planRouteActionLabel(action string) string {
	switch action {
	case "add":
		return "添加"
	case "delete":
		return "删除"
	default:
		return action
	}
}

func (a *App) renderApplyPlan(c *ui.Context) {
	state := a.applyPreview
	cardPanel(c, 16, 10).Children(func() {
		ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Box(c).Width(3).Height(14).Radius(2).Background(teal)
			ui.Text(c, "应用前预览").Bold().FontSize(fontHeading).SingleLine().Grow(1)
			iconButton(c, iconRefresh, "生成 / 刷新预览").Disabled(state.running).OnClick(a.previewApplyPlan)
			if !state.dismissed && (state.running || state.ready) {
				iconButton(c, iconCollapse, "收起预览").OnClick(func() { a.applyPreview.dismissed = true })
			}
		})
		if state.dismissed {
			return
		}
		if state.running {
			secondaryPoint(c, iconRefresh, "正在生成预览…", blue)
			return
		}
		if state.err != "" {
			secondaryPoint(c, iconWarning, "预览失败", danger)
			ui.Collapsible(c, "错误原文", &a.applyPreview.errorOpen, func() {
				ui.Text(c, state.err).FillWidth().TextColor(danger).Selectable()
			})
			return
		}
		if !state.ready {
			ui.Text(c, "点击生成预览").TextColor(muted)
			return
		}
		plan := state.plan
		modeLabel := plan.ModeLabel
		if modeLabel == "" {
			modeLabel = applyPlanModeLabel(plan.EffectiveMode)
		}
		if plan.CanApply {
			secondaryPoint(c, iconCheck, "可应用 · "+modeLabel, teal)
		} else {
			secondaryPoint(c, iconWarning, "暂不可应用 · "+modeLabel, warning)
		}
		lineLabel := plan.Wired
		if strings.TrimSpace(plan.Wifi) != "" {
			if lineLabel != "" {
				lineLabel += " / " + plan.Wifi
			} else {
				lineLabel = plan.Wifi
			}
		}
		ui.Text(c, lineLabel).FontSize(fontSmall).TextColor(muted).Tooltip("生成时间：" + plan.GeneratedAt)
		if plan.EffectiveMode == "wifi" {
			ui.Text(c, "仅无线 · 出口 "+fallbackText(plan.Wifi, "无线网卡")).FontSize(fontSmall).TextColor(blue).Tooltip("主线路不可用，直连与代理流量全部通过无线；应用会清除旧专用路由并继续保护 IPv6 出口。")
		}
		if (plan.EffectiveMode != "wifi" || plan.MetricChanged) && plan.DesiredMetric > 0 {
			metricStatus := "保持现状"
			if plan.MetricChanged {
				metricStatus = "将调整"
			}
			ui.Text(c, fmt.Sprintf("主线路目标跃点 %d · %s", plan.DesiredMetric, metricStatus)).TextColor(teal)
		}
		deletedRoutes := 0
		for _, route := range plan.Routes {
			if route.Action == "delete" {
				deletedRoutes++
			}
			ui.Text(c, fmt.Sprintf("路由 %s [%s] %s → %s（%s）", planRouteActionLabel(route.Action), route.Scope, route.Prefix, route.NextHop, route.InterfaceName)).FontSize(fontSmall)
		}
		if plan.EffectiveMode == "wifi" && deletedRoutes > 0 {
			ui.Text(c, fmt.Sprintf("仅无线：清除旧专用路由 %d 条", deletedRoutes)).FontSize(fontSmall).TextColor(blue)
		}
		if len(plan.Routes) == 0 {
			ui.Text(c, "路由：无变化").FontSize(fontSmall).TextColor(muted)
		}
		if !a.proxyCoreDisabled {
			dnsStatus := "关闭"
			if plan.DNS.Enabled {
				dnsStatus = "启用"
			}
			ui.Text(c, fmt.Sprintf("DNS %s · 直连 %s · 节点 %s", dnsStatus, strings.Join(plan.DNS.Direct, ", "), strings.Join(plan.DNS.Node, ", "))).FontSize(fontSmall)
		}
		for _, guard := range plan.Guards {
			ui.Text(c, fmt.Sprintf("保护 %s：%s %s", guard.Name, guard.Action, guard.Detail)).FontSize(fontSmall)
		}
		if !a.proxyCoreDisabled {
			profileStatus := "未变化"
			if plan.Profile.Changed {
				profileStatus = "有更新"
			}
			if !plan.Profile.Available {
				profileStatus = "本地无缓存"
			}
			profileTitle := "配置"
			if plan.EffectiveMode == "wifi" {
				profileTitle = "仅无线配置"
			}
			ui.Text(c, fmt.Sprintf("%s %s · 节点 %d · %s", profileTitle, plan.Profile.Runtime, plan.Profile.Nodes, profileStatus)).
				FontSize(fontSmall).Tooltip("SHA-256：" + fallbackText(plan.Profile.SHA256, "无"))
		}
		for _, conflict := range plan.Conflicts {
			secondaryPoint(c, iconWarning, "冲突 ["+conflict.Severity+"] "+conflict.Adapter+"："+conflict.Detail, warning)
		}
		for _, warningText := range plan.Warnings {
			secondaryPoint(c, iconWarning, warningText, warning)
		}
	})
}
