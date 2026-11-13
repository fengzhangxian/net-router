package app

import (
	"fmt"
	"net-router/internal/network"
	"strings"

	"github.com/egoist/mygo/ui"
)

// defaultEgressDrag is the drag payload for reordering one default-egress
// slot. Only draft state changes; no metric is written until the network
// scheme is applied.
type defaultEgressDrag struct {
	ID string
}

// defaultEgressCard renders the draft default-egress priority. Call it from
// the dual-network page with the App-owned editor. The caller wires the apply
// through the existing scheme save, which persists DefaultEgress and lets the
// startup apply path restore the same order.
func defaultEgressCard(c *ui.Context, editor *DefaultEgressEditor, snapshot network.Snapshot, busy bool, report func(string)) {
	if editor == nil {
		return
	}
	rows := DefaultEgressRows(snapshot, editor.Working)
	// Adapters that cannot join the order (offline, no default route, proxy
	// tunnels) would otherwise bury the orderable rows under a long list.
	active := make([]EgressRow, 0, len(rows))
	var inactiveNames, inactiveReasons []string
	for _, item := range rows {
		if item.Selected || CheckDefaultEgressAdd(snapshot, item.Preference.ID) == nil {
			active = append(active, item)
			continue
		}
		name := item.Preference.Name
		if name == "" {
			name = item.Preference.ID
		}
		inactiveNames = append(inactiveNames, name)
		reason := "不可加入"
		if err := CheckDefaultEgressAdd(snapshot, item.Preference.ID); err != nil {
			reason = err.Error()
		}
		inactiveReasons = append(inactiveReasons, name+"："+reason)
	}
	card(c, "默认上网出口优先级", "只调整跃点顺序，不改变目标规则绑定", func() {
		ui.Column(c).FillWidth().Gap(6).Children(func() {
			if len(active) == 0 {
				ui.Text(c, "未发现可排序的物理网卡或 VPN。").TextColor(muted)
				return
			}
			for _, item := range active {
				row := item
				rowBox := ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Padding(4).Radius(8)
				if !busy && row.Selected {
					if payload, ok := ui.Drop[defaultEgressDrag](rowBox); ok && payload.ID != row.Preference.ID {
						if err := editor.MoveTo(payload.ID, row.Order-1); err != nil {
							defaultEgressReport(report, "排序失败："+err.Error())
						}
					}
					if _, over := ui.DragOver[defaultEgressDrag](rowBox); over {
						rowBox.Border(1, teal)
					}
				}
				rowBox.Children(func() {
					position := "—"
					if row.Selected {
						position = fmt.Sprintf("%d", row.Order)
					}
					ui.Text(c, position).FontSize(11).TextColor(muted)
					handle := iconButton(c, iconDrag, "拖动排序").Disabled(busy || !row.Selected)
					if !busy && row.Selected {
						handle.Drag(defaultEgressDrag{ID: row.Preference.ID})
					}
					name := row.Preference.Name
					if name == "" {
						name = row.Preference.ID
					}
					ui.Text(c, name).Grow(1).MinWidth(0).Bold().SingleLine().Tooltip(name + "\n" + row.Preference.ID)
					role := "物理网卡"
					switch {
					case row.Role == egressRoleVPN:
						role = "VPN"
					case !row.Found:
						role = "已移除"
					}
					ui.Text(c, role).FontSize(11).TextColor(muted)
					state, color := "离线", warning
					if row.Found && row.Online && row.HasDefault {
						state, color = "在线", teal
					} else if row.Found && row.Online {
						state = "无默认路由"
					}
					ui.Text(c, state).FontSize(11).TextColor(color)
					if row.Note != "" {
						ui.Text(c, row.Note).FontSize(10).TextColor(warning).SingleLine().Tooltip(row.Note)
					}
					if row.Selected {
						iconButton(c, iconUp, "上移").Disabled(busy || row.Order <= 1).OnClick(func() {
							defaultEgressReport(report, defaultEgressMove(editor, row.Preference.ID, -1))
						})
						iconButton(c, iconDown, "下移").Disabled(busy || row.Order >= len(editor.Working)).OnClick(func() {
							defaultEgressReport(report, defaultEgressMove(editor, row.Preference.ID, 1))
						})
						if row.Removable {
							iconButton(c, iconClose, "移出排序").Disabled(busy).OnClick(func() {
								if err := editor.Remove(row.Preference.ID); err != nil {
									defaultEgressReport(report, "移出失败："+err.Error())
									return
								}
								defaultEgressReport(report, "已从默认出口排序移出（草稿）")
							})
						}
						return
					}
					if row.Role == egressRolePhysical {
						ui.Text(c, "未列出时默认排在物理网卡末尾").FontSize(10).TextColor(muted)
					}
					addErr := CheckDefaultEgressAdd(snapshot, row.Preference.ID)
					add := ui.Button(c, "加入").Tooltip("加入默认出口排序").Disabled(busy || addErr != nil)
					if addErr != nil {
						add.Tooltip(addErr.Error())
					}
					add.OnClick(func() {
						if err := CheckDefaultEgressAdd(snapshot, row.Preference.ID); err != nil {
							defaultEgressReport(report, err.Error())
							return
						}
						if err := editor.Include(row.Preference.ID, row.Preference.Name); err != nil {
							defaultEgressReport(report, "加入失败："+err.Error())
							return
						}
						defaultEgressReport(report, "已加入默认出口排序（草稿）")
					})
				})
			}
		})
		if len(inactiveNames) > 0 {
			line := "不可参与排序：" + strings.Join(inactiveNames, "、")
			ui.Text(c, line).FontSize(10).TextColor(muted).SingleLine().Tooltip(strings.Join(inactiveReasons, "\n"))
		}
		ui.Text(c, "离线或缺少默认路由的条目保留位置，应用时自动跳过").FontSize(10).TextColor(muted).SingleLine()
		if editor.Dirty {
			ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "排序草稿未应用").FontSize(11).TextColor(warning).Tooltip("点击“应用智能分流”后保存，并在每次启动时按此顺序恢复")
				ui.Button(c, "恢复").Tooltip("恢复已应用顺序").Disabled(busy).OnClick(func() {
					if err := editor.Reset(); err != nil {
						defaultEgressReport(report, "恢复失败："+err.Error())
						return
					}
					defaultEgressReport(report, "已恢复为已应用的默认出口顺序")
				})
			})
		}
	})
}

func defaultEgressMove(editor *DefaultEgressEditor, id string, delta int) string {
	if err := editor.Move(id, delta); err != nil {
		return "排序失败：" + err.Error()
	}
	return "已调整默认出口顺序（草稿）"
}

func defaultEgressReport(report func(string), message string) {
	if report != nil && message != "" {
		report(message)
	}
}
