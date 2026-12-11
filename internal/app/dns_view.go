package app

import "github.com/egoist/mygo/ui"

// Manual servers accept endpoint URLs, but automatic mode reads the adapter's
// DNS list, where only IPv4 addresses are usable as resolvers.
const (
	dnsServersPlaceholder = "IPv4 或 https:// tls:// tcp://，每行一个"
	dnsServersHelp        = "支持 IPv4、https:// DoH、tls:// DoT、tcp:// TCP DNS；自动 DNS 只使用线路网卡下发的 IPv4 地址。"
	dnsAutoTooltip        = "自动 DNS 只使用该线路网卡下发的 IPv4 地址；手动地址在更换网络后可能不可达。"
	dnsHostsPlaceholder   = "域名 地址，每行一个"
	dnsHostsHelp          = "每行“域名 地址”，例如 app.example.com 203.0.113.10；支持 *.example.com。地址变更后需同步修改。"
)

func (a *App) dnsPage(c *ui.Context) {
	ui.Column(c).FillWidth().Gap(14).Children(func() {
		cardIcon(c, iconGlobe, "DNS 接管", "", func() {
			if a.proxyCoreDisabled {
				ui.Text(c, "纯路由模式未联动本地代理内核，此页配置仅在启用代理内核联动后生效").FontSize(fontSmall).TextColor(muted)
				return
			}
			ui.Checkbox(c, &a.dnsSettings.Enabled, "由 Net Router 管理 DNS").Disabled(a.busy)
			if !a.dnsSettings.Enabled {
				ui.Text(c, "当前使用订阅自带 DNS").FontSize(fontSmall).TextColor(muted)
			} else if !a.detectedEnvironment().UseProxyCore {
				ui.Text(c, "当前未检测到在线代理隧道，配置将在代理隧道启用后自动生效").FontSize(fontSmall).TextColor(muted)
			}
		})
		if !a.proxyCoreDisabled && a.dnsSettings.Enabled {
			cardIcon(c, iconRoute, "直连流量", "", func() {
				a.dnsLineSelector(c, &a.dnsSettings.DirectViaWifi, "解析线路")
				ui.Checkbox(c, &a.dnsSettings.DirectAuto, "自动使用该线路的 DNS").Disabled(a.busy).Tooltip(dnsAutoTooltip)
				if !a.dnsSettings.DirectAuto {
					ui.TextArea(c, &a.dnsSettings.DirectServers).Placeholder(dnsServersPlaceholder).Tooltip(dnsServersHelp).Height(80).FillWidth().Disabled(a.busy)
				}
				ui.Checkbox(c, &a.dnsSettings.DomesticDirect, "国内域名也使用这组 DNS").Disabled(a.busy)
				ui.Checkbox(c, &a.dnsSettings.FollowPolicy, "直连解析遵循订阅中的域名 DNS 策略").Disabled(a.busy)
			})
			cardIcon(c, iconServer, "代理节点", "", func() {
				viaWifi := !a.dnsSettings.NodeViaWired
				a.dnsLineSelector(c, &viaWifi, "解析线路")
				a.dnsSettings.NodeViaWired = !viaWifi
				ui.Checkbox(c, &a.dnsSettings.NodeAuto, "自动使用该线路的 DNS").Disabled(a.busy).Tooltip(dnsAutoTooltip)
				if !a.dnsSettings.NodeAuto {
					ui.TextArea(c, &a.dnsSettings.NodeServers).Placeholder(dnsServersPlaceholder).Tooltip(dnsServersHelp).Height(80).FillWidth().Disabled(a.busy)
				}
			})
			cardIcon(c, iconBolt, "域名地址覆盖", "", func() {
				ui.TextArea(c, &a.dnsSettings.HostOverrides).Placeholder(dnsHostsPlaceholder).Tooltip(dnsHostsHelp).Height(64).FillWidth().Disabled(a.busy)
			})
		}
	})
}

func (a *App) dnsLineSelector(c *ui.Context, viaWifi *bool, label string) {
	wired := a.displayWiredName()
	if a.wired != "" && a.wired != wired {
		wired += "（" + a.wired + "）"
	}
	if !a.hasSecondaryWifi() {
		selected := wired
		ui.Select(c, &selected, []string{wired}).Label(label).FillWidth().Disabled(true)
		return
	}
	wifi := a.displayWifiName()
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
