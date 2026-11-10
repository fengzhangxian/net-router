package app

import (
	"fmt"
	"time"

	"github.com/egoist/mygo/ui"
)

// 界面尺寸与外观常量：壳层与页面共用，避免各处硬编码。
const (
	barHeight   = 46
	sideWidth   = 238
	pagePadding = 26
)

// 调色板：深色玻璃底 + 青绿霓虹强调色，保持整套界面的科技感一致。
var (
	ink     = ui.Hex("#e8f4fa")
	muted   = ui.Hex("#8aa2b3")
	teal    = ui.Hex("#3fe8b4")
	cyan    = ui.Hex("#38d9e8")
	blue    = ui.Hex("#4cb0ff")
	warning = ui.Hex("#f7c862")
	danger  = ui.Hex("#ff7d8d")
	deep    = ui.Hex("#070d13")

	line   = ui.RGBA(120, 190, 214, 0.14)
	panel  = ui.RGBA(13, 24, 32, 0.66)
	raised = ui.RGBA(23, 39, 50, 0.78)

	glassHover = ui.RGBA(120, 220, 210, 0.07)
	glassTint  = ui.RGBA(63, 232, 180, 0.13)
	gridTint   = ui.RGBA(120, 200, 220, 0.035)
)

// appTheme 返回 Windows 暗色主题的青绿定制版本。
func appTheme() *ui.Theme {
	theme := *ui.DarkTheme()
	theme.Accent = teal
	theme.AccentHover = ui.Hex("#6cf2cb")
	theme.AccentPressed = ui.Hex("#28c99a")
	theme.AccentText = ui.Hex("#04211a")
	theme.Focus = cyan
	theme.Surface = raised
	theme.SurfaceHover = ui.RGBA(38, 60, 74, 0.86)
	theme.SurfacePressed = ui.RGBA(48, 75, 92, 0.92)
	theme.Border = line
	theme.TextMuted = muted
	theme.Text = ink
	theme.Background = deep
	theme.Danger = danger
	theme.Warning = warning
	theme.Success = teal
	theme.Selection = ui.RGBA(63, 232, 180, 0.28)
	theme.Inverse = ui.Hex("#0b141b")
	theme.InverseText = ink
	theme.Scrollbar = ui.RGBA(140, 200, 220, 0.35)
	theme.ScrollbarWidth = 8
	theme.Radius = 10
	theme.FontSize = 14
	return &theme
}

// 线性图标：统一 20×20 描边风格，颜色跟随 TextColor。
func lineIcon(shapes string) *ui.SVG {
	return ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">` + shapes + `</svg>`))
}

var (
	iconOverview = lineIcon(`<rect x="3" y="3" width="6" height="6" rx="1.6"/><rect x="11" y="3" width="6" height="6" rx="1.6"/><rect x="3" y="11" width="6" height="6" rx="1.6"/><rect x="11" y="11" width="6" height="6" rx="1.6"/>`)
	iconLines    = lineIcon(`<circle cx="4" cy="5" r="1.8"/><circle cx="16" cy="15" r="1.8"/><path d="M5.8 5H9a2 2 0 0 1 2 2v6a2 2 0 0 0 2 2h1.2"/><path d="M5.8 15H9a2 2 0 0 0 2-2V7a2 2 0 0 1 2-2h1.2" opacity=".5"/>`)
	iconApp      = lineIcon(`<rect x="3" y="4" width="14" height="12" rx="2"/><path d="M3 8h14"/><path d="M6 6h.01"/>`)
	iconGlobe    = lineIcon(`<circle cx="10" cy="10" r="7"/><path d="M3 10h14"/><path d="M10 3c2.2 2 3.2 4.4 3.2 7S12.2 15 10 17c-2.2-2-3.2-4.4-3.2-7S7.8 5 10 3z"/>`)
	iconShield   = lineIcon(`<path d="M10 3l6 2v5c0 3.6-2.6 6.2-6 7-3.4-.8-6-3.4-6-7V5z"/><path d="M7.4 10l1.8 1.8 3.4-3.4"/>`)
	iconPulse    = lineIcon(`<path d="M3 12h3l2-6 3 10 2-4h4"/>`)
	iconMonitor  = lineIcon(`<rect x="3" y="4" width="14" height="10" rx="2"/><path d="M7 17h6M10 14v3"/><path d="M6.5 9.5l1.6 1.6 2-3 2 2.4 1.6-1.6"/>`)
	iconServer   = lineIcon(`<rect x="3" y="3" width="14" height="5.4" rx="1.6"/><rect x="3" y="11.6" width="14" height="5.4" rx="1.6"/><path d="M6.2 5.7h.01M6.2 14.3h.01"/>`)
	iconGear     = lineIcon(`<circle cx="10" cy="10" r="2.6"/><path d="M10 3v2M10 15v2M3 10h2M15 10h2M5.2 5.2l1.4 1.4M13.4 13.4l1.4 1.4M14.8 5.2l-1.4 1.4M6.6 13.4l-1.4 1.4"/>`)
)

var navIcons = []*ui.SVG{
	iconOverview, iconLines, iconApp, iconGlobe, iconShield,
	iconPulse, iconMonitor, iconServer, iconGear,
}

// defaultOverlayOpacity 是内容区覆盖层的默认不透明度：略低于 1，
// 让 Windows 11 的 Acrylic 材质在内容后仍然可见。
const defaultOverlayOpacity = 0.78

// overlayAlpha 返回当前内容覆盖层的透明度，范围 0.4 到 1。
func (a *App) overlayAlpha() float32 {
	alpha := float32(a.uiOpacity)
	if alpha <= 0 {
		alpha = defaultOverlayOpacity
	}
	if alpha < 0.4 {
		alpha = 0.4
	}
	if alpha > 1 {
		alpha = 1
	}
	return alpha
}

// scheduleAppearanceSave 在拖动结束后保存一次外观设置，避免每一步都写文件。
func (a *App) scheduleAppearanceSave() {
	if a.appearanceSaving {
		return
	}
	a.appearanceSaving = true
	time.AfterFunc(350*time.Millisecond, func() {
		if a.win == nil {
			a.appearanceSaving = false
			return
		}
		a.win.Update(func() {
			a.appearanceSaving = false
			a.persistAppearance()
		})
	})
}

// appearanceCard 提供毛玻璃透明度调节。
func (a *App) appearanceCard(c *ui.Context) {
	vibrant := c.Vibrancy()
	card(c, "外观", "拖动滑块调整内容区覆盖层的透明度：数值越低，窗口背后的桌面与程序透出越多。", func() {
		ui.Row(c).FillWidth().Gap(14).AlignItems(ui.Center).Children(func() {
			slider := ui.Slider(c, &a.uiOpacity, 0.4, 1).Width(360)
			if slider.Changed() {
				a.scheduleAppearanceSave()
			}
			ui.Text(c, fmt.Sprintf("%d%%", int(a.uiOpacity*100+0.5))).Width(54).Bold().TextColor(teal)
			ui.Button(c, "恢复默认").OnClick(func() {
				a.uiOpacity = defaultOverlayOpacity
				a.persistAppearance()
			})
		})
		note := "当前系统已启用毛玻璃材质，透明度同时决定玻璃的透出程度。"
		if !vibrant {
			note = "当前系统未启用毛玻璃材质，透明度只调整背景的深浅层次。"
		}
		ui.Text(c, note).FontSize(11).TextColor(muted)
	})
}

var navKeys = []ui.Key{ui.Key1, ui.Key2, ui.Key3, ui.Key4, ui.Key5, ui.Key6, ui.Key7, ui.Key8, ui.Key9}

// pageTitles 是左侧导航与页面标题的唯一来源。
var pageTitles = []string{"概览", "双线路", "程序分流", "域名分流", "访问规则", "路由分析", "网络诊断", "DNS 设置", "设置"}

// pageSubtitle 给每个页面一句操作提示，替换原来固定的通用描述。
func pageSubtitle(page int) string {
	switch page {
	case pageOverview:
		return "两条线路的运行状态、一键切换与快速上手。"
	case pageDualNetwork:
		return "选择主有线和备用无线，管理订阅源并应用方案。"
	case pagePrograms:
		return "按进程决定直连或走代理，支持完整路径与签名校验。"
	case pageDomainRouting:
		return "域名、IP 与网段按规则进入直连或指定代理组。"
	case pageRules:
		return "为访问目标指定出口网卡，保存后自动同步路由。"
	case pageDiagnostics:
		return "查看实时分流拓扑，查询目标实际使用的线路。"
	case pageNetworkDiagnostics:
		return "一键体检、规则模拟、路径测速与 MTU 探测。"
	case pageDNS:
		return "分别设置直连与代理节点的解析线路。"
	case pageSettings:
		return "启动、控制接口、订阅、网络参数与备份。"
	}
	return ""
}

// switchPage 切换页面，并在进入路由分析时刷新拓扑。
func (a *App) switchPage(index int) {
	if index == a.page {
		return
	}
	a.page = index
	if index == pageDiagnostics {
		a.topologyScroll.Y = 0
		a.refreshTopology()
	}
}

// bindShortcuts 提供 Ctrl+1..9 切换页面与 F5 刷新，提升键盘操作效率。
func (a *App) bindShortcuts(c *ui.Context) {
	for index, key := range navKeys {
		if index >= len(pageTitles) {
			break
		}
		if c.Shortcut(ui.Ctrl, key) {
			a.switchPage(index)
		}
	}
	if c.Shortcut(0, ui.KeyF5) && !a.busy {
		a.refresh()
	}
}

// navItem 绘制一个导航项：图标 + 文字，选中时青绿渐变、左侧光条与外发光。
func (a *App) navItem(c *ui.Context, index int, title string) {
	active := a.page == index
	item := ui.Row(c).FillWidth().Height(40).Shrink(0).Padding(0, 12).Gap(10).
		Radius(10).AlignItems(ui.Center).Cursor(ui.CursorPointer)
	hovered := item.Hovered()

	bg := ui.Transparent
	switch {
	case active:
		bg = glassTint
	case hovered:
		bg = glassHover
	}
	item.Background(item.AnimateColor("nav-bg", bg, ui.Animation{Duration: 150 * time.Millisecond}))
	if active {
		item.Border(1, ui.RGBA(63, 232, 180, 0.28)).Shadow(0, 0, 20, 0, ui.RGBA(63, 232, 180, 0.10))
	}
	item.Tooltip(fmt.Sprintf("Ctrl+%d", index+1))
	item.OnClick(func() { a.switchPage(index) })
	item.Children(func() {
		if active {
			ui.Box(c).Absolute().Left(0).Top(10).Width(3).Height(20).Radius(2).
				LinearGradient(ui.LinearGradient{Angle: 90, From: teal, To: cyan})
		}
		color := muted
		switch {
		case active:
			color = teal
		case hovered:
			color = ink
		}
		icon := iconOverview
		if index < len(navIcons) {
			icon = navIcons[index]
		}
		ui.Icon(c, icon).Size(18, 18).TextColor(color)
		text := ui.Text(c, title).FontSize(13.5).TextColor(color).SingleLine()
		if active {
			text.Bold()
		}
		ui.Column(c).Grow(1)
		if active {
			ui.Box(c).Size(5, 5).Radius(3).Background(teal).
				Shadow(0, 0, 8, 0, ui.RGBA(63, 232, 180, 0.8))
		}
	})
}

// statusLed 是一枚带外发光的状态灯。
func statusLed(c *ui.Context, color ui.Color, size float32) ui.Element {
	return ui.Box(c).Size(size, size).Radius(size/2).Background(color).
		Shadow(0, 0, size*1.6, 0, color.Alpha(0.55))
}

// connectionPill 在顶栏显示某条线路的连接状态。
func connectionPill(c *ui.Context, label string, up bool) {
	color := danger
	if up {
		color = teal
	}
	ui.Row(c).Shrink(0).Gap(7).Padding(5, 11).Radius(11).AlignItems(ui.Center).
		Background(ui.RGBA(10, 19, 25, 0.62)).Border(1, ui.RGBA(120, 190, 214, 0.14)).
		Tooltip(label + "：" + connectionText(up)).Children(func() {
		statusLed(c, color, 6)
		ui.Text(c, label).FontSize(11).TextColor(muted).SingleLine()
	})
}

// modeCard 是侧边栏底部的当前模式卡片。
func (a *App) modeCard(c *ui.Context) {
	mode, color := a.modeStatus()
	ui.Column(c).FillWidth().Shrink(0).Padding(12, 14).Gap(6).Radius(12).
		Background(ui.RGBA(14, 27, 35, 0.72)).Border(1, ui.RGBA(120, 190, 214, 0.16)).
		Cursor(ui.CursorPointer).Tooltip("前往双线路设置").OnClick(func() { a.switchPage(pageDualNetwork) }).
		Draw(func(p *ui.Painter, r ui.Rect) {
			p.FillRadialGradient(ui.Rect{X: r.X - 40, Y: r.Y - 60, W: 200, H: 200}, ui.RadialGradient{
				Stops: []ui.GradientStop{{Color: color.Alpha(0.10), At: 0}, {Color: ui.Transparent, At: 1}},
			}, 0)
			p.Fill(ui.Rect{X: r.X + 14, Y: r.Y, W: 34, H: 2}, color, 1)
		}).Children(func() {
		ui.Row(c).Gap(7).AlignItems(ui.Center).Children(func() {
			statusLed(c, color, 6)
			ui.Text(c, "当前模式").FontSize(10).LetterSpacing(0.8).TextColor(muted)
		})
		ui.Text(c, mode).FontSize(15).Bold().TextColor(color).SingleLine()
		ui.Text(c, "最后同步 "+fallbackText(a.lastSync, "尚未同步")).FontSize(10).TextColor(muted).SingleLine()
	})
}

// drawAmbient 绘制工作区背景：深色渐变、青绿与蓝色光晕和细网格。
func drawAmbient(p *ui.Painter, r ui.Rect, vibrant bool, alpha float32) {
	base := ui.LinearGradient{Angle: 165, Stops: []ui.GradientStop{
		{Color: ui.Hex("#0b151d"), At: 0},
		{Color: ui.Hex("#080f15"), At: 0.55},
		{Color: ui.Hex("#060a0f"), At: 1},
	}}
	if vibrant {
		top := alpha * 0.95
		bottom := min32(alpha+0.07, 1)
		base.Stops = []ui.GradientStop{
			{Color: ui.RGBA(11, 20, 27, top), At: 0},
			{Color: ui.RGBA(7, 13, 18, bottom), At: 1},
		}
	} else {
		base.Stops = []ui.GradientStop{
			{Color: ui.RGBA(11, 21, 29, alpha), At: 0},
			{Color: ui.RGBA(8, 15, 21, min32(alpha+0.1, 1)), At: 0.55},
			{Color: ui.RGBA(6, 10, 15, 1), At: 1},
		}
	}
	p.FillGradient(r, base, 0)

	p.FillRadialGradient(ui.Rect{X: r.X + r.W*0.42, Y: r.Y - r.H*0.38, W: r.W * 0.95, H: r.H * 0.95},
		ui.RadialGradient{Stops: []ui.GradientStop{{Color: ui.RGBA(63, 232, 180, 0.085), At: 0}, {Color: ui.Transparent, At: 0.72}}}, 0)
	p.FillRadialGradient(ui.Rect{X: r.X - r.W*0.28, Y: r.Y + r.H*0.52, W: r.W * 0.8, H: r.H * 0.8},
		ui.RadialGradient{Stops: []ui.GradientStop{{Color: ui.RGBA(76, 176, 255, 0.07), At: 0}, {Color: ui.Transparent, At: 0.72}}}, 0)

	for x := r.X + 24; x < r.X+r.W; x += 48 {
		p.Line(x, r.Y, x, r.Y+r.H, 1, gridTint)
	}
	for y := r.Y + 24; y < r.Y+r.H; y += 48 {
		p.Line(r.X, y, r.X+r.W, y, 1, gridTint)
	}
}

// primaryButton 是主操作按钮：在主题强调色的基础上加外发光和内高光。
func primaryButton(c *ui.Context, label string) ui.Element {
	return ui.PrimaryButton(c, label).Radius(9).
		Shadow(0, 6, 18, -2, ui.RGBA(63, 232, 180, 0.30)).
		InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.18))
}

// emptyState 在列表为空时给出明确引导，避免大片留白。
func emptyState(c *ui.Context, title, hint string) {
	ui.Column(c).FillWidth().Shrink(0).Padding(22, 0).Gap(5).AlignItems(ui.Center).Children(func() {
		ui.Text(c, title).FontSize(12.5).TextColor(muted)
		ui.Text(c, hint).FontSize(11).TextColor(ui.RGBA(138, 162, 179, 0.72))
	})
}
