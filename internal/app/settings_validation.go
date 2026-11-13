package app

import (
	"fmt"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/egoist/mygo/ui"
)

// settingsIssue is one inline validation problem on the settings page.
type settingsIssue struct {
	Key     string
	Label   string
	Message string
}

func (a *App) effectiveTableDensity() string {
	if a.tableDensity == tableDensityCompact {
		return tableDensityCompact
	}
	return tableDensityComfortable
}

func (a *App) setTableDensity(density string) {
	if density != tableDensityCompact && density != tableDensityComfortable {
		density = tableDensityComfortable
	}
	if a.tableDensity == density {
		return
	}
	a.tableDensity = density
	a.scheduleAppearanceSave()
}

// settingsDraft collects the editable fields without side effects. It is
// used both for the dirty comparison and for saving.
func (a *App) settingsDraft() AppSettings {
	draft := a.appSettings
	draft.Version = appSettingsVersion
	draft.WiredDisplayName = strings.TrimSpace(a.wiredDisplayName)
	draft.WifiDisplayName = strings.TrimSpace(a.wifiDisplayName)
	draft.ControllerURL = strings.TrimSpace(a.controllerURL)
	if normalized, err := validateControllerURL(draft.ControllerURL); err == nil {
		draft.ControllerURL = normalized
	}
	draft.ControllerSecret = strings.TrimSpace(a.controllerSecret)
	draft.DefaultProxyGroup = strings.TrimSpace(a.defaultProxyGroup)
	draft.AutoFallback = a.autoFallback
	draft.AutoUpdateSubscription = a.autoUpdateSubscription
	draft.ForceReloadUnchanged = a.forceReloadUnchanged
	draft.ProtectProxyEgress = a.protectProxyEgress
	draft.BlockIPv6Egress = a.blockIPv6Egress
	draft.TargetGuardEnabled = a.targetGuard
	draft.AutoStartFlClash = a.autoStartFlClash
	draft.FlClashExePath = strings.TrimSpace(a.flClashExePath)
	draft.AutoConnectWifi = a.autoConnectWifi
	draft.WifiAutoConnectSSID = strings.TrimSpace(a.wifiAutoConnectSSID)
	if minutes, err := strconv.Atoi(strings.TrimSpace(a.subscriptionInterval)); err == nil {
		draft.SubscriptionIntervalMinutes = minutes
	}
	if limit, err := strconv.Atoi(strings.TrimSpace(a.configurationHistoryLimit)); err == nil {
		draft.ConfigurationHistoryLimit = limit
	} else if strings.TrimSpace(a.configurationHistoryLimit) != "" {
		draft.ConfigurationHistoryLimit = -1
	}
	draft.ProfileOverrides = strings.TrimSpace(a.profileOverrides)
	draft.TunMTU = 0
	if raw := strings.TrimSpace(a.tunMTU); raw != "" {
		if mtu, err := strconv.Atoi(raw); err == nil {
			draft.TunMTU = mtu
		} else {
			draft.TunMTU = -1
		}
	}
	draft.TunStack = strings.ToLower(strings.TrimSpace(a.tunStack))
	draft.UIOverlayOpacity = a.uiOpacity
	draft.UITheme = a.uiTheme
	draft.HighContrastBackground = a.highContrastBackground()
	draft.TableDensity = a.effectiveTableDensity()
	return draft
}

// settingsValidation returns field-level problems in display order. A nil
// result means the settings have not been loaded yet or are valid.
func (a *App) settingsValidation() []settingsIssue {
	if !a.settingsBaselineSet {
		return nil
	}
	issues := []settingsIssue{}
	add := func(key, label, message string) {
		issues = append(issues, settingsIssue{Key: key, Label: label, Message: message})
	}
	checkName := func(key, label, value string) {
		value = strings.TrimSpace(value)
		if strings.ContainsAny(value, "\r\n") {
			add(key, label, "不能包含换行")
		} else if utf8.RuneCountInString(value) > 80 {
			add(key, label, "不能超过 80 个字符")
		}
	}
	checkName("wiredName", "主有线显示名称", a.wiredDisplayName)
	checkName("wifiName", "无线显示名称", a.wifiDisplayName)
	checkName("wifiSSID", "自动连接 SSID", a.wifiAutoConnectSSID)
	if _, err := validateControllerURL(a.controllerURL); err != nil {
		add("controllerURL", "FlClash 控制地址", err.Error())
	}
	if utf8.RuneCountInString(strings.TrimSpace(a.defaultProxyGroup)) > 200 {
		add("proxyGroup", "默认代理组", "不能超过 200 个字符")
	}
	if utf8.RuneCountInString(a.flClashExePath) > 1024 {
		add("flclashPath", "FlClash 程序路径", "不能超过 1024 个字符")
	}
	interval, err := strconv.Atoi(strings.TrimSpace(a.subscriptionInterval))
	if err != nil {
		add("subscriptionInterval", "订阅更新间隔", "请填写整数分钟")
	} else if interval < 5 || interval > 1440 {
		add("subscriptionInterval", "订阅更新间隔", "需在 5 到 1440 分钟之间")
	}
	if limitRaw := strings.TrimSpace(a.configurationHistoryLimit); limitRaw != "" {
		limit, err := strconv.Atoi(limitRaw)
		if err != nil || limit < 1 || limit > 1000 {
			add("historyLimit", "配置历史保留数量", "需为 1 到 1000 的整数")
		}
	}
	if len(a.profileOverrides) > 1<<20 {
		add("profileOverrides", "配置覆盖 YAML", "不能超过 1 MiB")
	}
	if a.companyDNSManual {
		if value := strings.TrimSpace(a.companyDNS); value != "" {
			addr, err := netip.ParseAddr(value)
			if err != nil || !addr.Is4() {
				add("companyDNS", "公司内网 DNS", "请填写有效的 IPv4 地址")
			}
		}
	}
	if raw := strings.TrimSpace(a.tunMTU); raw != "" {
		mtu, err := strconv.Atoi(raw)
		if err != nil {
			add("tunMTU", "TUN MTU", "请填写整数")
		} else if mtu < 576 || mtu > 9000 {
			add("tunMTU", "TUN MTU", "需在 576 到 9000 之间")
		}
	}
	switch strings.ToLower(strings.TrimSpace(a.tunStack)) {
	case "", "system", "gvisor", "mixed":
	default:
		add("tunStack", "TUN 协议栈", "可选 system、gvisor、mixed 或留空")
	}
	return issues
}

func (a *App) settingsDirtyGiven(issues []settingsIssue) bool {
	if !a.settingsBaselineSet {
		return false
	}
	if len(issues) > 0 {
		return true
	}
	draft, baseline := a.settingsDraft(), a.settingsBaseline
	draft.WindowX, draft.WindowY, draft.WindowWidth, draft.WindowHeight = 0, 0, 0, 0
	baseline.WindowX, baseline.WindowY, baseline.WindowWidth, baseline.WindowHeight = 0, 0, 0, 0
	if !reflect.DeepEqual(draft, baseline) {
		return true
	}
	if a.scheme != nil {
		if strings.TrimSpace(a.exclusions) != strings.TrimSpace(a.scheme.ProfileExclusions) {
			return true
		}
		if a.companyDNSManual != a.scheme.CompanyDNSManual {
			return true
		}
		if a.companyDNSManual && strings.TrimSpace(a.companyDNS) != strings.TrimSpace(a.scheme.CompanyDNS) {
			return true
		}
	}
	return false
}

func (a *App) settingsDirty() bool {
	return a.settingsDirtyGiven(a.settingsValidation())
}

// settingsFieldHint returns the inline message for a field key.
func settingsIssueFor(issues []settingsIssue, key string) string {
	for _, issue := range issues {
		if issue.Key == key {
			return issue.Message
		}
	}
	return ""
}

// settingsInput keeps the existing compact label style while adding an
// inline validation message below the control.
func settingsInput(c *ui.Context, value *string, label, example string, width float32, message string) ui.Element {
	column := ui.Column(c).Gap(4)
	if width > 0 {
		column.Width(width)
	} else {
		column.Grow(1).MinWidth(100)
	}
	var input ui.Element
	column.Children(func() {
		ui.Text(c, label).FontSize(11).TextColor(muted)
		input = ui.TextInput(c, value).Label(label).Placeholder(example)
		if width > 0 {
			input.Width(width)
		} else {
			input.FillWidth()
		}
		if message != "" {
			ui.Text(c, message).FontSize(10).TextColor(danger).Tooltip(label + "：" + message)
		}
	})
	if message != "" {
		input.Tooltip(label + "：" + message)
	}
	return input
}

func settingsSelect(c *ui.Context, value *string, label string, options []string, width float32, message string) ui.Element {
	column := ui.Column(c).Gap(4)
	if width > 0 {
		column.Width(width)
	} else {
		column.Grow(1).MinWidth(100)
	}
	var selectElement ui.Element
	column.Children(func() {
		ui.Text(c, label).FontSize(11).TextColor(muted)
		selectElement = ui.Select(c, value, options).Label(label)
		if width > 0 {
			selectElement.Width(width)
		} else {
			selectElement.FillWidth()
		}
		if message != "" {
			ui.Text(c, message).FontSize(10).TextColor(danger).Tooltip(label + "：" + message)
		}
	})
	return selectElement
}

func (a *App) settingsSummary(c *ui.Context, issues []settingsIssue) {
	if len(issues) == 0 {
		return
	}
	ui.Column(c).FillWidth().Padding(10, 12).Gap(5).Radius(10).
		Background(danger.Alpha(0.08)).Border(1, danger.Alpha(0.35)).Children(func() {
		ui.Row(c).Gap(7).AlignItems(ui.Center).Children(func() {
			ui.Icon(c, iconWarning).Size(15, 15).TextColor(danger)
			ui.Text(c, fmt.Sprintf("%d 项设置需要修正，保存已被阻止", len(issues))).FontSize(12).Bold().TextColor(danger)
		})
		for _, issue := range issues {
			ui.Text(c, "· "+issue.Label+"："+issue.Message).FontSize(11).TextColor(danger)
		}
	})
}

// tableCell renders one consistent data-table cell. Compact mode keeps the
// framework's minimum row height; comfortable mode adds vertical breathing
// room so both densities are visibly distinct.
func (a *App) tableCell(c *ui.Context, text string) {
	size, padding := float32(13), float32(9)
	if a.effectiveTableDensity() == tableDensityCompact {
		size, padding = 12, 0
	}
	ui.Text(c, text).FontSize(size).Padding(padding, 0).SingleLine().Tooltip(text).Selectable()
}

func (a *App) tableCellColored(c *ui.Context, text string, color ui.Color) {
	size, padding := float32(13), float32(9)
	if a.effectiveTableDensity() == tableDensityCompact {
		size, padding = 12, 0
	}
	ui.Text(c, text).FontSize(size).Padding(padding, 0).TextColor(color).SingleLine().Tooltip(text).Selectable()
}
