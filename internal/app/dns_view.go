package app

import (
	"strings"

	"github.com/egoist/mygo/ui"
)

const (
	dnsServersPlaceholder = "如 https://223.5.5.5/dns-query、tls://223.5.5.5:853 或 IPv4，每行一个"
	proxyDNSPlaceholder   = "如 1.1.1.1、8.8.8.8（每行一个）"
)

var directDNSPresets = []settingsPresetOption{
	{label: "默认（阿里 + 腾讯 DoH）", value: ""},
	{label: "阿里公共 DNS（223.5.5.5 DoH）", value: "https://223.5.5.5/dns-query"},
	{label: "腾讯 DNSPod（1.12.12.12 DoH）", value: "https://1.12.12.12/dns-query"},
	{label: "阿里 + 腾讯 DoH", value: "https://223.5.5.5/dns-query\nhttps://1.12.12.12/dns-query"},
}

var proxyDNSPresets = []settingsPresetOption{
	{label: "默认（Cloudflare + Google）", value: ""},
	{label: "Cloudflare（1.1.1.1）", value: "https://1.1.1.1/dns-query\n1.1.1.1"},
	{label: "Google（8.8.8.8）", value: "https://8.8.8.8/dns-query\n8.8.8.8"},
}

func normalizePresetLines(raw string) string {
	lines := strings.Split(strings.ReplaceAll(strings.TrimSpace(raw), "\r\n", "\n"), "\n")
	out := make([]string, 0, len(lines))
	for _, ln := range lines {
		if t := strings.TrimSpace(ln); t != "" {
			out = append(out, t)
		}
	}
	return strings.Join(out, "\n")
}

func renderDNSPresetOrArea(c *ui.Context, value *string, customFlag *bool, label, placeholder string, presets []settingsPresetOption, disabled bool) {
	opts := make([]string, 0, len(presets)+1)
	byLabel := make(map[string]string, len(presets))
	cur := normalizePresetLines(*value)
	matchedLabel := ""
	for _, p := range presets {
		opts = append(opts, p.label)
		byLabel[p.label] = p.value
		if strings.EqualFold(cur, normalizePresetLines(p.value)) {
			matchedLabel = p.label
		}
	}
	opts = append(opts, settingsCustomChoiceLabel)

	showCustom := *customFlag || (cur != "" && matchedLabel == "")
	sel := presets[0].label
	switch {
	case showCustom:
		sel = settingsCustomChoiceLabel
	case matchedLabel != "":
		sel = matchedLabel
	}
	errMsg := ""
	if strings.TrimSpace(*value) != "" {
		if _, err := parseDNSServers(*value); err != nil {
			errMsg = err.Error()
		}
	}
	selectErr := errMsg
	if showCustom {
		selectErr = ""
	}
	if settingsSelect(c, &sel, label, opts, 0, selectErr).Disabled(disabled).Changed() {
		if sel == settingsCustomChoiceLabel {
			*customFlag = true
		} else {
			*customFlag = false
			*value = byLabel[sel]
		}
	}
	if *customFlag || (cur != "" && matchedLabel == "") {
		ta := ui.TextArea(c, value).
			Placeholder(placeholder).
			Height(68).FillWidth().Disabled(disabled)
		if ta.Changed() || ta.Focused() {
			*customFlag = true
		}
		if errMsg != "" {
			ui.Text(c, errMsg).FontSize(fontCaption).TextColor(danger).FillWidth()
		}
	}
}

func (a *App) dnsPage(c *ui.Context) {
	ui.Column(c).FillWidth().Gap(12).Children(func() {
		if a.proxyCoreDisabled {
			return
		}
		renderDNSPresetOrArea(c, &a.dnsSettings.DirectServers, &a.customDirectDNSInput, "直连与 VPN 上游 DNS", dnsServersPlaceholder, directDNSPresets, a.busy)
		renderDNSPresetOrArea(c, &a.dnsSettings.NodeServers, &a.customProxyDNSInput, "代理域名上游 DNS", proxyDNSPlaceholder, proxyDNSPresets, a.busy)
	})
}
