package app

import "github.com/egoist/mygo/ui"

func (a *App) dnsPage(c *ui.Context) {
	ui.Scroll(c).Fill().Children(func() {
		ui.Column(c).FillWidth().Gap(14).Children(func() {
			card(c, "DNS 解析方案", "分别为直连流量和代理节点选择解析线路。无需编写配置，保存后自动同步到 FlClash。", func() {
				ui.Checkbox(c, &a.dnsSettings.Enabled, "由 Net Router 管理 DNS").Disabled(a.busy)
				if !a.dnsSettings.Enabled {
					ui.Text(c, "当前使用订阅中的 DNS 设置。开启后可在这里配置解析线路和服务器。").FontSize(12).TextColor(muted)
				}
			})
			if a.dnsSettings.Enabled {
				card(c, "直连流量", "访问不经过代理节点的网站时，使用这里选择的 DNS。", func() {
					a.dnsLineSelector(c, &a.dnsSettings.DirectViaWifi, "解析线路")
					ui.Checkbox(c, &a.dnsSettings.DirectAuto, "自动使用该线路的 DNS").Disabled(a.busy)
					if !a.dnsSettings.DirectAuto {
						ui.TextArea(c, &a.dnsSettings.DirectServers).Placeholder("填写 DNS IPv4 地址，每行一个").Height(80).FillWidth().Disabled(a.busy)
						ui.Text(c, "手动填写的地址在外出或更换网络后可能不可达；建议保持自动使用线路 DNS。").FontSize(11).TextColor(warning)
					}
					ui.Checkbox(c, &a.dnsSettings.DomesticDirect, "国内域名也使用这组 DNS").Disabled(a.busy)
					ui.Checkbox(c, &a.dnsSettings.FollowPolicy, "直连解析遵循订阅中的域名 DNS 策略").Disabled(a.busy)
				})
				card(c, "代理节点", "只用于解析代理节点自身的服务器域名，海外网站的 DNS 策略继续使用订阅设置。", func() {
					viaWifi := !a.dnsSettings.NodeViaWired
					a.dnsLineSelector(c, &viaWifi, "解析线路")
					a.dnsSettings.NodeViaWired = !viaWifi
					ui.Checkbox(c, &a.dnsSettings.NodeAuto, "自动使用该线路的 DNS").Disabled(a.busy)
					if !a.dnsSettings.NodeAuto {
						ui.TextArea(c, &a.dnsSettings.NodeServers).Placeholder("填写 DNS IPv4 地址，每行一个").Height(80).FillWidth().Disabled(a.busy)
						ui.Text(c, "手动填写的地址在外出或更换网络后可能不可达；建议保持自动使用线路 DNS。").FontSize(11).TextColor(warning)
					}
					ui.Text(c, "切换到主线路优先或临时回退时，解析请求自动跟随主线路。").FontSize(11).TextColor(muted)
				})
			}
			ui.Row(c).FillWidth().Gap(10).Children(func() {
				buttonLabel := "保存并应用 DNS"
				if a.busy {
					buttonLabel = "正在处理，请稍候…"
				}
				ui.PrimaryButton(c, buttonLabel).Disabled(a.busy).OnClick(a.saveDNSSettings)
				ui.Text(c, "线路名称随网卡自定义名称同步更新。").FontSize(11).TextColor(muted)
			})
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
	if ui.Select(c, &selected, []string{wired, wifi}).Label(label).Width(360).Disabled(a.busy).Changed() {
		*viaWifi = selected == wifi
	}
}
