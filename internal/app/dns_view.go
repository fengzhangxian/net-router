package app

import "github.com/egoist/mygo/ui"

func (a *App) dnsPage(c *ui.Context) {
	ui.Scroll(c).Fill().Children(func() {
		ui.Column(c).FillWidth().Gap(secondarySectionGap).Children(func() {
			secondaryCard(c, iconGlobe, "DNS 解析方案", "保存后自动同步到 FlClash；线路名称随网卡自定义名称同步更新。", func() {
				iconButton(c, iconSave, "保存并应用 DNS").Disabled(a.busy).OnClick(a.saveDNSSettings)
			}, func() {
				ui.Checkbox(c, &a.dnsSettings.Enabled, "由 Net Router 管理 DNS").Disabled(a.busy)
				if !a.dnsSettings.Enabled {
					ui.Text(c, "使用订阅 DNS").FontSize(12).TextColor(muted).Tooltip("开启后可在这里配置解析线路和服务器。")
				}
			})
			if a.dnsSettings.Enabled {
				secondaryCard(c, iconRoute, "直连流量", "不经过代理节点的网站使用此 DNS", nil, func() {
					a.dnsLineSelector(c, &a.dnsSettings.DirectViaWifi, "解析线路")
					ui.Checkbox(c, &a.dnsSettings.DirectAuto, "自动使用该线路的 DNS").Disabled(a.busy).Tooltip("手动地址在更换网络后可能不可达，建议使用自动 DNS。")
					if !a.dnsSettings.DirectAuto {
						ui.TextArea(c, &a.dnsSettings.DirectServers).Placeholder("填写 DNS IPv4 地址，每行一个").Height(80).FillWidth().Disabled(a.busy)
					}
					ui.Checkbox(c, &a.dnsSettings.DomesticDirect, "国内域名也使用这组 DNS").Disabled(a.busy)
					ui.Checkbox(c, &a.dnsSettings.FollowPolicy, "直连解析遵循订阅中的域名 DNS 策略").Disabled(a.busy)
				})
				secondaryCard(c, iconServer, "代理节点", "仅解析节点服务器域名；网站 DNS 仍用订阅设置。主线路优先或临时回退时，解析自动跟随主线路。", nil, func() {
					viaWifi := !a.dnsSettings.NodeViaWired
					a.dnsLineSelector(c, &viaWifi, "解析线路")
					a.dnsSettings.NodeViaWired = !viaWifi
					ui.Checkbox(c, &a.dnsSettings.NodeAuto, "自动使用该线路的 DNS").Disabled(a.busy).Tooltip("手动地址在更换网络后可能不可达，建议使用自动 DNS。")
					if !a.dnsSettings.NodeAuto {
						ui.TextArea(c, &a.dnsSettings.NodeServers).Placeholder("填写 DNS IPv4 地址，每行一个").Height(80).FillWidth().Disabled(a.busy)
					}
				})
			}
		})
	})
}

func (a *App) dnsLineSelector(c *ui.Context, viaWifi *bool, label string) {
	wired, wifi := a.displayWiredName(), a.displayWifiName()
	if a.wired != "" && a.wired != wired {
		wired += "（" + a.wired + "）"
	}
	if a.wifi != "" && a.wifi != wifi {
		wifi += "（" + a.wifi + "）"
	}
	selected := wired
	if *viaWifi {
		selected = wifi
	}
	if ui.Select(c, &selected, []string{wired, wifi}).Label(label).FillWidth().Disabled(a.busy).Changed() {
		*viaWifi = selected == wifi
	}
}
