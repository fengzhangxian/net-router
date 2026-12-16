package app

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/egoist/mygo/ui"
)

// 界面尺寸与外观常量：壳层与页面共用，避免各处硬编码。
const (
	barHeight   = 46
	sideWidth   = 238
	pagePadding = 26
)

// 统一字号阶梯：全应用仅使用 5 档字号，保持跨页面视觉一致。
const (
	fontCaption float32 = 11 // 辅助标签、徽章、时间戳、表单字段名
	fontSmall   float32 = 12 // 次要正文、路径、状态栏、说明与紧凑表格
	fontBody    float32 = 13 // 默认正文、按钮、输入框、侧栏导航
	fontHeading float32 = 15 // 卡片标题、品牌名
	fontTitle   float32 = 20 // 页面标题、概览大数值
)

// skin 是一套界面皮肤：强调色、文字色与背景层次。
type skin struct {
	ID, Name string

	Ink, Muted                                     ui.Color
	Accent, AccentHover, AccentPressed, AccentText ui.Color
	Accent2                                        ui.Color
	Blue, Warning, Danger                          ui.Color
	Deep                                           ui.Color
	AmbientTop, AmbientMid, AmbientBottom          ui.Color
	Panel, Raised                                  ui.Color
	SidebarTop, SidebarBottom                      ui.Color
}

// skins 是内置皮肤，顺序即设置页中的显示顺序。
// 均采用「极光玻璃 (Frosted Glass)」材质体系：深邃暮色画布 + 柔和多色环境极光 + 中性磨砂白高光边。
var skins = []skin{
	{
		ID: "aurora", Name: "青碧",
		Ink: ui.Hex("#f8fafc"), Muted: ui.Hex("#9eb0c7"),
		Accent: ui.Hex("#34d399"), AccentHover: ui.Hex("#6ee7b7"), AccentPressed: ui.Hex("#10b981"), AccentText: ui.Hex("#042419"),
		Accent2: ui.Hex("#60a5fa"), Blue: ui.Hex("#60a5fa"), Warning: ui.Hex("#fcd34d"), Danger: ui.Hex("#fb7185"),
		Deep:       ui.Hex("#090f1d"),
		AmbientTop: ui.Hex("#0e172a"), AmbientMid: ui.Hex("#111d34"), AmbientBottom: ui.Hex("#090f1e"),
		Panel: ui.RGBA(17, 27, 46, 0.54), Raised: ui.RGBA(27, 41, 66, 0.66),
		SidebarTop: ui.Hex("#0a1020"), SidebarBottom: ui.Hex("#080d1a"),
	},
	{
		ID: "ocean", Name: "幽蓝",
		Ink: ui.Hex("#f8fafc"), Muted: ui.Hex("#9eb2cc"),
		Accent: ui.Hex("#60a5fa"), AccentHover: ui.Hex("#93c5fd"), AccentPressed: ui.Hex("#3b82f6"), AccentText: ui.Hex("#041526"),
		Accent2: ui.Hex("#34d399"), Blue: ui.Hex("#60a5fa"), Warning: ui.Hex("#fcd34d"), Danger: ui.Hex("#fb7185"),
		Deep:       ui.Hex("#0a1120"),
		AmbientTop: ui.Hex("#0d1629"), AmbientMid: ui.Hex("#111d36"), AmbientBottom: ui.Hex("#0a1122"),
		Panel: ui.RGBA(18, 28, 48, 0.52), Raised: ui.RGBA(28, 43, 70, 0.65),
		SidebarTop: ui.Hex("#0a101f"), SidebarBottom: ui.Hex("#080d1a"),
	},
	{
		ID: "nebula", Name: "紫夜",
		Ink: ui.Hex("#f5f3ff"), Muted: ui.Hex("#b4a9d6"),
		Accent: ui.Hex("#c084fc"), AccentHover: ui.Hex("#d8b4fe"), AccentPressed: ui.Hex("#a855f7"), AccentText: ui.Hex("#1a0836"),
		Accent2: ui.Hex("#f472b6"), Blue: ui.Hex("#818cf8"), Warning: ui.Hex("#fcd34d"), Danger: ui.Hex("#fb7185"),
		Deep:       ui.Hex("#0d0919"),
		AmbientTop: ui.Hex("#161029"), AmbientMid: ui.Hex("#110c21"), AmbientBottom: ui.Hex("#0b0716"),
		Panel: ui.RGBA(24, 18, 42, 0.54), Raised: ui.RGBA(37, 28, 62, 0.66),
		SidebarTop: ui.Hex("#100b1e"), SidebarBottom: ui.Hex("#0b0715"),
	},
	{
		ID: "ember", Name: "琥珀",
		Ink: ui.Hex("#fff7ed"), Muted: ui.Hex("#c7ae98"),
		Accent: ui.Hex("#fbbf24"), AccentHover: ui.Hex("#fcd34d"), AccentPressed: ui.Hex("#f59e0b"), AccentText: ui.Hex("#261402"),
		Accent2: ui.Hex("#fb7185"), Blue: ui.Hex("#fb923c"), Warning: ui.Hex("#fcd34d"), Danger: ui.Hex("#f87171"),
		Deep:       ui.Hex("#110b07"),
		AmbientTop: ui.Hex("#1d130c"), AmbientMid: ui.Hex("#150e09"), AmbientBottom: ui.Hex("#0e0906"),
		Panel: ui.RGBA(32, 22, 15, 0.56), Raised: ui.RGBA(48, 33, 22, 0.68),
		SidebarTop: ui.Hex("#150e09"), SidebarBottom: ui.Hex("#0f0a06"),
	},
}

const defaultSkinID = "aurora"

// defaultSkinName 是旧配置迁移时使用的皮肤显示名。
var defaultSkinName = skins[0].Name

// 当前皮肤解析出的颜色；页面与绘制函数直接读取这些变量。
var (
	ink     ui.Color
	muted   ui.Color
	teal    ui.Color
	cyan    ui.Color
	blue    ui.Color
	warning ui.Color
	danger  ui.Color
	deep    ui.Color

	accentHover   ui.Color
	accentPressed ui.Color
	accentText    ui.Color

	line   ui.Color
	panel  ui.Color
	raised ui.Color

	glassHover      ui.Color
	glassTint       ui.Color
	glassEdgeTop    ui.Color
	glassEdgeBottom ui.Color
	glassPillBg     ui.Color
	glassPillBorder ui.Color
	glassNavActive  ui.Color
	glassNavBorder  ui.Color
	glassWell       ui.Color
	glassDotGrid    ui.Color
	glassAurora3    ui.Color
	healthyGreen    = ui.Hex("#34d399")

	ambientTop    ui.Color
	ambientMid    ui.Color
	ambientBottom ui.Color

	sidebarTop    ui.Color
	sidebarBottom ui.Color

	activeSkinID          string
	activeSkinHighC       bool
	cachedThemeSkinID     string
	cachedThemeFontID     string
	cachedThemeHighC          bool
	cachedTheme               *ui.Theme
	cachedGlassBorderGradient ui.LinearGradient

	ambientCacheSkin    string
	ambientCacheVibrant bool
	ambientCacheAlpha   float32
	ambientCacheBase    ui.LinearGradient
	ambientCacheGlow1   ui.RadialGradient
	ambientCacheGlow2   ui.RadialGradient
	ambientCacheGlow3   ui.RadialGradient
	ambientCacheValid   bool
)

func init() { applySkin(skins[0]) }

// highContrastRendering is the opt-in readability mode. It raises the opacity
// of text-bearing surfaces while leaving the user's overlay transparency
// setting and its 0..100% range untouched.
var highContrastRendering atomic.Bool

// setHighContrastRendering switches the mode for the next frame. The setting
// is persisted with the other appearance options by App.setHighContrastBackground.
func setHighContrastRendering(enabled bool) {
	highContrastRendering.Store(enabled)
}

// colorHex formats a color for window APIs that take CSS-style colors.
func colorHex(color ui.Color) string {
	return fmt.Sprintf("#%02x%02x%02x", color.R, color.G, color.B)
}

// applyWindowSkin keeps the native window background behind Acrylic in step
// with the selected skin, including resize flashes before the view repaints.
func (a *App) applyWindowSkin() {
	if a.win == nil {
		return
	}
	_ = a.win.SetBackgroundColor(colorHex(skinByID(a.uiTheme).Deep))
}

// withAlpha replaces a color's alpha instead of multiplying it, so callers can
// set an absolute readability floor.
func withAlpha(color ui.Color, a float32) ui.Color {
	color.A = uint8(max(0, min(a, 1))*255 + 0.5)
	return color
}

// skinByID 返回标识对应的皮肤，未知标识退回默认皮肤。
func skinByID(id string) skin {
	for _, item := range skins {
		if item.ID == id {
			return item
		}
	}
	return skins[0]
}

// applySkin 把皮肤颜色写入包级变量，供本帧的视图与绘制使用（未变化时直接短路）。
func applySkin(item skin) {
	hc := highContrastRendering.Load()
	if activeSkinID == item.ID && activeSkinHighC == hc {
		return
	}
	activeSkinID = item.ID
	activeSkinHighC = hc
	ambientCacheValid = false
	ink, muted = item.Ink, item.Muted
	teal, cyan, blue = item.Accent, item.Accent2, item.Blue
	warning, danger, deep = item.Warning, item.Danger, item.Deep
	accentHover, accentPressed, accentText = item.AccentHover, item.AccentPressed, item.AccentText
	line = ui.RGBA(255, 255, 255, 0.12)
	// Default is the frosted glass look: the overlay transparency alone decides
	// how much desktop shows through. The opt-in contrast mode raises the
	// opacity of surfaces that carry text, inputs and status information.
	if highContrastRendering.Load() {
		panel, raised = withAlpha(item.Panel, 0.92), withAlpha(item.Raised, 0.98)
	} else {
		panel, raised = item.Panel, item.Raised
	}
	glassHover = ui.RGBA(255, 255, 255, 0.06)
	glassTint = ui.RGBA(255, 255, 255, 0.10)
	glassEdgeTop = ui.RGBA(255, 255, 255, 0.28)
	glassEdgeBottom = ui.RGBA(255, 255, 255, 0.055)
	cachedGlassBorderGradient = ui.LinearGradient{Angle: 180, Stops: []ui.GradientStop{
		{Color: glassEdgeTop, At: 0},
		{Color: ui.RGBA(255, 255, 255, 0.11), At: 0.28},
		{Color: glassEdgeBottom, At: 1},
	}}
	glassPillBg = ui.RGBA(255, 255, 255, 0.075)
	glassPillBorder = ui.RGBA(255, 255, 255, 0.14)
	glassNavActive = ui.RGBA(255, 255, 255, 0.095)
	glassNavBorder = ui.RGBA(255, 255, 255, 0.14)
	glassWell = ui.RGBA(10, 16, 30, 0.36)
	glassDotGrid = ui.RGBA(255, 255, 255, 0.085)
	if item.ID == "ember" {
		glassAurora3 = ui.Hex("#f43f5e")
	} else {
		glassAurora3 = ui.Hex("#a855f7")
	}
	ambientTop, ambientMid, ambientBottom = item.AmbientTop, item.AmbientMid, item.AmbientBottom
	sidebarTop, sidebarBottom = item.SidebarTop, item.SidebarBottom
}

// appTheme 返回当前皮肤与字体对应的 MyGo 主题（按皮肤、字体与高对比度模式缓存，避免每帧分配）。
func appTheme() *ui.Theme {
	hc := highContrastRendering.Load()
	if cachedTheme != nil && cachedThemeSkinID == activeSkinID && cachedThemeFontID == activeFontID && cachedThemeHighC == hc {
		return cachedTheme
	}
	theme := *ui.DarkTheme()
	theme.Accent = teal
	theme.AccentHover = accentHover
	theme.AccentPressed = accentPressed
	theme.AccentText = accentText
	theme.Focus = cyan
	theme.Surface = raised
	theme.SurfaceHover = raised.Mix(ink, 0.10)
	theme.SurfacePressed = raised.Mix(ink, 0.20)
	theme.Border = line
	theme.TextMuted = muted
	theme.Text = ink
	theme.Background = deep
	theme.Danger = danger
	theme.Warning = warning
	theme.Success = teal
	theme.Selection = teal.Alpha(0.28)
	theme.Inverse = raised
	theme.InverseText = ink
	theme.Scrollbar = ui.RGBA(255, 255, 255, 0.26)
	theme.ScrollbarWidth = 7
	theme.Radius = 10
	theme.Font = activeFontStack()
	theme.FontSize = fontBody
	cachedTheme = &theme
	cachedThemeSkinID = activeSkinID
	cachedThemeFontID = activeFontID
	cachedThemeHighC = hc
	return cachedTheme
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

	iconPower    = lineIcon(`<path d="M10 3v7"/><path d="M6 5.4a6.5 6.5 0 1 0 8 0"/>`)
	iconPlug     = lineIcon(`<path d="M7 3v4M13 3v4"/><path d="M5 7h10v2a5 5 0 0 1-5 5 5 5 0 0 1-5-5z"/><path d="M10 14v3"/>`)
	iconCloud    = lineIcon(`<path d="M6.5 16h7a3.5 3.5 0 0 0 .4-7 5 5 0 0 0-9.6 1.2A3 3 0 0 0 6.5 16z"/><path d="M10 8v5M8 11l2 2 2-2"/>`)
	iconUndo     = lineIcon(`<path d="M7 5 4 8l3 3"/><path d="M4 8h7a5 5 0 0 1 0 10H8"/>`)
	iconArchive  = lineIcon(`<rect x="3" y="3.5" width="14" height="4" rx="1.2"/><path d="M4.5 7.5V16a1 1 0 0 0 1 1h9a1 1 0 0 0 1-1V7.5"/><path d="M8 11h4"/>`)
	iconInfo     = lineIcon(`<circle cx="10" cy="10" r="7"/><path d="M10 9v5M10 6.4h.01"/>`)
	iconSliders  = lineIcon(`<path d="M4 5h12M4 10h12M4 15h12"/><circle cx="7" cy="5" r="1.6"/><circle cx="13" cy="10" r="1.6"/><circle cx="8" cy="15" r="1.6"/>`)
	iconTable    = lineIcon(`<rect x="3" y="3.5" width="14" height="13" rx="1.8"/><path d="M3 8h14M3 12.2h14M8 3.5v13"/>`)
	iconRoute    = lineIcon(`<circle cx="4.5" cy="5" r="1.8"/><circle cx="15.5" cy="15" r="1.8"/><path d="M6.3 5H9a2 2 0 0 1 2 2v6a2 2 0 0 0 2 2h.7"/>`)
	iconRestore  = lineIcon(`<path d="M4 10a6 6 0 1 0 2-4.5"/><path d="M4 4v4h4"/><path d="M10 7v3.5l2.5 1.5"/>`)
	iconSave     = lineIcon(`<path d="M4 3.5h9l3 3V16a.5.5 0 0 1-.5.5h-11A.5.5 0 0 1 4 16z"/><path d="M7 3.5v5h6v-5M7 16.5v-5h6v5"/>`)
	iconClose    = lineIcon(`<path d="M5 5l10 10M15 5 5 15"/>`)
	iconRefresh  = lineIcon(`<path d="M16 10a6 6 0 0 1-10.4 4.1"/><path d="M4 10a6 6 0 0 1 10.4-4.1"/><path d="M14.5 3v3h-3M5.5 17v-3h3"/>`)
	iconEdit     = lineIcon(`<path d="M4 16l3.5-.7L16 6.8a1.8 1.8 0 0 0-2.5-2.5L5 12.5z"/><path d="M11.5 5.5l3 3"/>`)
	iconUp       = lineIcon(`<path d="M5 12l5-5 5 5"/>`)
	iconDown     = lineIcon(`<path d="M5 8l5 5 5-5"/>`)
	iconPlus     = lineIcon(`<path d="M10 4v12M4 10h12"/>`)
	iconDownload = lineIcon(`<path d="M10 3v9M6.5 9 10 12.5 13.5 9"/><path d="M4 14v2.5h12V14"/>`)
	iconUpload   = lineIcon(`<path d="M10 13V4M6.5 7.5 10 4l3.5 3.5"/><path d="M4 14v2.5h12V14"/>`)
	iconPlay     = lineIcon(`<path d="M6.5 4.5 15 10l-8.5 5.5z"/>`)
	iconCollapse = lineIcon(`<rect x="3.5" y="4.5" width="13" height="11" rx="1.8"/><path d="M6.5 10h7"/>`)
	iconWrench   = lineIcon(`<path d="M12.5 3.5a4 4 0 0 0-4.7 5.2L3.5 13v3.5H7l4.3-4.3a4 4 0 0 0 5.2-4.7l-2.4 2.4-2.4-2.4z"/>`)
	iconSearch   = lineIcon(`<circle cx="8.5" cy="8.5" r="4.5"/><path d="M12 12l4.5 4.5"/>`)
	iconEye      = lineIcon(`<path d="M2.5 10s2.8-4.8 7.5-4.8S17.5 10 17.5 10s-2.8 4.8-7.5 4.8S2.5 10 2.5 10z"/><circle cx="10" cy="10" r="2.3"/>`)
	iconEyeOff   = lineIcon(`<path d="M3 3l14 14"/><path d="M7.6 5.5A8.3 8.3 0 0 1 10 5.2c4.7 0 7.5 4.8 7.5 4.8a12.6 12.6 0 0 1-2.6 3"/><path d="M5.4 6.7A12.9 12.9 0 0 0 2.5 10s2.8 4.8 7.5 4.8c1.2 0 2.2-.3 3.2-.7"/><path d="M8.5 8.5a2.2 2.2 0 0 0 3 3"/>`)
	iconBolt     = lineIcon(`<path d="M11 3 4.5 11H9l-1 6 6.5-8H10z"/>`)
	iconHistory  = lineIcon(`<circle cx="10" cy="10" r="7"/><path d="M10 6v4.5l3 1.8"/>`)
	iconDrag     = lineIcon(`<circle cx="7" cy="6" r="1"/><circle cx="13" cy="6" r="1"/><circle cx="7" cy="10" r="1"/><circle cx="13" cy="10" r="1"/><circle cx="7" cy="14" r="1"/><circle cx="13" cy="14" r="1"/>`)
	iconSort     = lineIcon(`<path d="M7 4v12M4.5 13.5 7 16l2.5-2.5M13 16V4M10.5 6.5 13 4l2.5 2.5"/>`)
	iconWarning  = lineIcon(`<path d="M10 3.5 17.5 16h-15z"/><path d="M10 8v4M10 14.5h.01"/>`)
	iconCheck    = lineIcon(`<path d="M4 10.5 8 14l8-8"/>`)
)

// topologyLegend uses the same program/rule/egress/target order as the
// four-line compact topology. Below 1180 DIP the count gets its own row;
// below 900 DIP the legend uses two deliberate rows instead of text wrapping.
func topologyLegend(c *ui.Context, count, page, pages int) {
	width, _ := c.Size()
	items := []struct {
		icon        *ui.SVG
		label, hint string
	}{
		{iconApp, "程序", "发起连接的程序与协议"},
		{iconShield, "规则", "命中的分流规则"},
		{iconRoute, "出口", "实际线路与代理链"},
		{iconGlobe, "目标", "请求的域名或 IP"},
	}
	renderItems := func(start, end int) {
		for _, item := range items[start:end] {
			ui.Row(c).Shrink(0).Gap(4).AlignItems(ui.Center).Label("拓扑图例：" + item.label).Tooltip(item.hint).Children(func() {
				ui.Icon(c, item.icon).Size(14, 14).TextColor(teal)
				ui.Text(c, item.label).FontSize(fontCaption).TextColor(muted).SingleLine().Shrink(0)
			})
		}
	}
	counter := func() {
		ui.Text(c, fmt.Sprintf("%d 条 · %d/%d 页", count, page, pages)).FontSize(fontCaption).TextColor(blue).
			SingleLine().Shrink(0).Label("拓扑条目统计").Tooltip("活动连接 · 动态刷新")
	}
	ui.Column(c).FillWidth().Shrink(0).Gap(6).Children(func() {
		ui.Row(c).FillWidth().Gap(14).AlignItems(ui.Center).Children(func() {
			if width < 900 {
				renderItems(0, 2)
			} else {
				renderItems(0, 4)
			}
			if width >= 1180 {
				ui.Box(c).Grow(1)
				counter()
			}
		})
		if width < 900 {
			ui.Row(c).FillWidth().Gap(14).AlignItems(ui.Center).Children(func() { renderItems(2, 4) })
		}
		if width < 1180 {
			counter()
		}
	})
}

var navIcons = []*ui.SVG{
	iconLines, iconMonitor, iconPulse, iconGear, iconInfo,
}

// defaultOverlayOpacity 是内容区覆盖层的默认不透明度：略低于 1，
// 让 Windows 11 的 Acrylic 材质在内容后仍然可见。
const defaultOverlayOpacity = 0.78

// overlayAlpha 返回当前内容覆盖层的透明度，范围 0 到 1。
// 0 表示完全透出窗口材质与桌面，是否可读由用户自行权衡。
func (a *App) overlayAlpha() float32 {
	alpha := float32(a.uiOpacity)
	if alpha < 0 {
		alpha = 0
	}
	if alpha > 1 {
		alpha = 1
	}
	return alpha
}

// readableChromeAlpha raises only side/top chrome backgrounds in contrast
// mode. It never changes the content overlay slider or its full 0..1 range.
func readableChromeAlpha(alpha float32) float32 {
	alpha = max(0, min(alpha, 1))
	if highContrastRendering.Load() {
		return max(alpha, 0.92)
	}
	return alpha
}

// scheduleAppearanceSave 在拖动结束后保存一次外观设置，避免每一步都写文件，
// 并由 settingsWriteMu + stopBackground 统一管理定时器生命周期，防止退出泄漏。
func (a *App) scheduleAppearanceSave() {
	a.settingsWriteMu.Lock()
	if a.appearanceSaveTimer != nil {
		a.appearanceSaveTimer.Stop()
		a.appearanceSaveTimer = nil
	}
	a.appearanceSaveTimer = time.AfterFunc(350*time.Millisecond, func() {
		a.settingsWriteMu.Lock()
		a.appearanceSaveTimer = nil
		a.settingsWriteMu.Unlock()
		if a.isQuitting() || a.win == nil {
			return
		}
		a.postUI(func() {
			a.persistAppearance()
		})
	})
	a.settingsWriteMu.Unlock()
}

// highContrastBackground reports the opt-in readability mode.
func (a *App) highContrastBackground() bool { return highContrastRendering.Load() }

// setHighContrastBackground applies and persists the readability option
// without changing the user's chosen overlay transparency.
func (a *App) setHighContrastBackground(enabled bool) {
	setHighContrastRendering(enabled)
	if a.appSettings.Version == 0 {
		if settings, err := a.appSettingsStore.Load(); err == nil {
			a.appSettings = settings
		}
	}
	a.appSettings.HighContrastBackground = enabled
	a.persistAppearance()
}

// appearanceCard 提供皮肤切换、字体选择、透明度与高对比背景设置。
func (a *App) appearanceCard(c *ui.Context) ui.Element {
	return secondaryCard(c, iconSliders, "外观", "", func() {
		ui.Button(c, "恢复默认").Height(26).Radius(7).Shrink(0).OnClick(func() {
			a.uiOpacity = defaultOverlayOpacity
			a.uiTheme = defaultSkinID
			a.uiFont = defaultFontID
			applyUIFont(defaultFontID)
			a.tableDensity = defaultTableDensity
			setHighContrastRendering(false)
			a.appSettings.HighContrastBackground = false
			a.applyWindowSkin()
			a.persistAppearance()
		})
	}, func() {
		a.skinChips(c)
		a.fontChips(c)
		ui.Row(c).FillWidth().Gap(10).AlignItems(ui.Center).Children(func() {
			ui.Text(c, "透明度").Width(44).FontSize(fontSmall).TextColor(muted).SingleLine().Shrink(0)
			slider := ui.Slider(c, &a.uiOpacity, 0, 1).Grow(1).MinWidth(100)
			if slider.Changed() {
				a.scheduleAppearanceSave()
			}
			ui.Text(c, strconv.Itoa(int(a.uiOpacity*100+0.5))+"%").Width(42).Bold().TextColor(teal).SingleLine().Shrink(0)
		})
		contrast := a.highContrastBackground()
		if ui.Checkbox(c, &contrast, "高对比背景").Tooltip("增强文字与边框可读性").Changed() {
			a.setHighContrastBackground(contrast)
		}
	})
}

// fontChips 提供界面字体选择（含内置等宽字体），点击立即生效并保存。
func (a *App) fontChips(c *ui.Context) {
	current := fontPresetByID(a.uiFont).ID
	ui.Row(c).FillWidth().Wrap().Shrink(0).Gap(8).AlignItems(ui.Center).Children(func() {
		ui.Text(c, "字体").Width(44).FontSize(fontSmall).TextColor(muted).SingleLine().Shrink(0)
		for _, item := range uiFonts {
			item := item
			active := current == item.ID
			chip := ui.Row(c).Shrink(0).Padding(5, 11).Radius(9).
				AlignItems(ui.Center).Cursor(ui.CursorPointer).Focusable()
			hovered := chip.Hovered()
			bg := ui.Transparent
			switch {
			case active:
				bg = teal.Alpha(0.16)
			case hovered:
				bg = teal.Alpha(0.07)
			}
			chip.Background(bg)
			if active {
				chip.Border(1, teal.Alpha(0.45))
			} else {
				chip.Border(1, line)
			}
			chip.OnClick(func() {
				if a.uiFont == item.ID {
					return
				}
				a.uiFont = item.ID
				applyUIFont(item.ID)
				a.persistAppearance()
			})
			chip.Children(func() {
				color := muted
				if active {
					color = teal
				}
				ui.Text(c, item.Name).FontSize(fontSmall).Font(item.Family).TextColor(color).SingleLine()
			})
		}
	})
}

// skinChips 是皮肤选择：色块预览 + 名称，点击立即应用。
func (a *App) skinChips(c *ui.Context) {
	ui.Row(c).FillWidth().Wrap().Shrink(0).Gap(8).AlignItems(ui.Center).Children(func() {
		ui.Text(c, "主题").Width(44).FontSize(fontSmall).TextColor(muted).SingleLine().Shrink(0)
		for _, item := range skins {
			item := item
			active := a.uiTheme == item.ID
			chip := ui.Row(c).Shrink(0).Gap(8).Padding(5, 11).Radius(9).
				AlignItems(ui.Center).Cursor(ui.CursorPointer).Focusable()
			hovered := chip.Hovered()
			bg := ui.Transparent
			switch {
			case active:
				bg = item.Accent.Alpha(0.16)
			case hovered:
				bg = item.Accent.Alpha(0.07)
			}
			chip.Background(bg)
			if active {
				chip.Border(1, item.Accent.Alpha(0.45))
			} else {
				chip.Border(1, line)
			}
			chip.OnClick(func() {
				a.uiTheme = item.ID
				a.applyWindowSkin()
				a.scheduleAppearanceSave()
			})
			chip.Children(func() {
				ui.Box(c).Size(12, 12).Radius(6).
					LinearGradient(ui.LinearGradient{Angle: 135, From: item.Accent, To: item.Accent2})
				color := muted
				if active {
					color = item.Accent
				}
				ui.Text(c, item.Name).FontSize(fontSmall).TextColor(color).SingleLine()
			})
		}
	})
}

var navKeys = []ui.Key{ui.Key1, ui.Key2, ui.Key3, ui.Key4, ui.Key5}

// pageTitles 是左侧导航与页面标题的唯一来源。
var pageTitles = []string{"网络拓扑", "网络监控", "诊断与日志", "设置", "关于"}

// navCaptions 给侧栏分组加小标题，只在组的首项前显示。
var navCaptions = map[int]string{
	0: "工作台",
	3: "应用",
}

// pageSubtitle is intentionally empty to keep headers crisp without explanatory clutter.
func pageSubtitle(page int) string {
	return ""
}

// switchPage 切换页面并重置页面滚动位置。
func (a *App) switchPage(index int) {
	if index == a.page {
		return
	}
	if a.page == pageTopology && index != pageTopology {
		a.quickRoute.pendingPick = nil
	}
	a.page = index
	a.activePage.Store(int32(index))
	a.pageScroll.Y = 0
}

// bindShortcuts 提供 Cmd/Ctrl+1..9 切换页面、F5/Cmd+R 刷新与 Cmd/Ctrl+S 保存。
func (a *App) bindShortcuts(c *ui.Context) {
	for index, key := range navKeys {
		if index >= len(pageTitles) {
			break
		}
		if c.Shortcut(ui.Cmd, key) {
			a.switchPage(index)
		}
	}
	if (c.Shortcut(0, ui.KeyF5) || c.Shortcut(ui.Cmd, ui.KeyR)) && !a.busy {
		a.refresh()
	}
	if c.Shortcut(ui.Cmd, ui.KeyS) && !a.busy && a.page == pageSettings {
		a.saveAppSettings()
	}
	if c.Shortcut(0, ui.KeyEscape) {
		switch {
		case a.quickRoute.activeDrag != nil || a.quickRoute.pendingPick != nil:
			a.cancelQuickRouteInteraction()
		case a.topo.DrawerOpen:
			a.topo.DrawerOpen = false
		case a.rulePreviewOpen:
			a.rulePreviewOpen = false
		case strings.TrimSpace(a.status) != "":
			a.status = ""
		}
	}
}

// navItem 绘制一个磨砂玻璃导航项：柔光胶囊底、1px 顶部微高光、清晰白字与主题色图标。
func (a *App) navItem(c *ui.Context, index int, title string) {
	active := a.page == index
	item := ui.Row(c).FillWidth().Height(36).Shrink(0).Padding(0, 11).Gap(10).
		Radius(10).AlignItems(ui.Center).Cursor(ui.CursorPointer).Focusable()
	hovered := item.Hovered()
	topoPortalOver := false
	topoPortalReady := false
	if index == pageTopology {
		if p, ok := ui.DragOver[topoDragPayload](item); ok && p.FromNetMon() {
			topoPortalOver = true
			if a.page != pageTopology {
				a.enterTopologyForQuickRoute(p, false)
			} else {
				a.noteNetMonDragActive(p)
			}
		}
		if p, ok := ui.Drop[topoDragPayload](item); ok && p.FromNetMon() {
			a.enterTopologyForQuickRoute(p, true)
		}
		if a.quickRoute.activeDrag != nil && a.page != pageTopology {
			topoPortalReady = true
		}
	}

	bg := ui.Transparent
	switch {
	case topoPortalOver:
		bg = teal.Alpha(0.24)
	case topoPortalReady:
		bg = teal.Alpha(0.12)
	case active:
		bg = glassNavActive
	case hovered:
		bg = glassHover
	}
	item.Background(item.AnimateColor("nav-bg", bg, ui.Animation{Duration: 150 * time.Millisecond}))
	if topoPortalOver || topoPortalReady {
		item.Border(1.5, teal.Alpha(0.65))
	} else if active {
		item.Border(1, glassNavBorder).
			BorderLinearGradient(glassBorderGradient()).
			InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.20)).
			Shadow(0, 6, 16, -6, ui.RGBA(4, 9, 20, 0.34))
	}
	shortcutDigit := (index + 1) % 10
	item.Label(title).Tooltip(title + " · Ctrl+" + strconv.Itoa(shortcutDigit))
	item.OnClick(func() { a.switchPage(index) })
	item.Children(func() {
		if active {
			ui.Box(c).Absolute().Left(3).Top(10).Width(3).Height(16).Radius(1.5).Background(teal)
		}
		iconColor := muted
		textColor := muted
		switch {
		case active:
			iconColor = teal
			textColor = ink
		case hovered:
			iconColor = ink
			textColor = ink
		}
		icon := iconOverview
		if index < len(navIcons) {
			icon = navIcons[index]
		}
		ui.Icon(c, icon).Size(17, 17).TextColor(iconColor)
		text := ui.Text(c, title).FontSize(fontBody).TextColor(textColor).SingleLine()
		if active {
			text.Bold()
		}
		ui.Column(c).Grow(1)
		if index == pageAbout && a.updateState.Available && !active {
			ui.Box(c).Size(6, 6).Radius(3).Background(warning)
		}
	})
}

// statusLed 是一枚精致的状态圆点（利落清晰，零每帧阴影模糊开销）。
func statusLed(c *ui.Context, color ui.Color, size float32) ui.Element {
	return ui.Box(c).Size(size, size).Radius(size / 2).Background(color)
}

// glassIconWell 绘制带柔和主题底色的玻璃微图标徽章（方案 C 核心视觉元素）。
func glassIconWell(c *ui.Context, icon *ui.SVG, color ui.Color, size float32) ui.Element {
	iconSize := size * 0.56
	return ui.Box(c).Size(size, size).Radius(7).Center().Shrink(0).
		Background(color.Alpha(0.16)).Border(1, color.Alpha(0.30)).
		InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.14)).Children(func() {
		ui.Icon(c, icon).Size(iconSize, iconSize).TextColor(color)
	})
}

// glassCardGradient 返回磨砂玻璃卡片表面斜向微光泽渐变（左上受光、右下柔和）。
func glassCardGradient(hovered bool) ui.LinearGradient {
	if highContrastRendering.Load() {
		topCol := panel.Mix(ui.Hex("#ffffff"), 0.085)
		botCol := panel.Mix(deep, 0.14)
		if hovered {
			topCol = raised.Mix(ui.Hex("#ffffff"), 0.11)
			botCol = panel.Mix(ui.Hex("#ffffff"), 0.02)
		}
		return ui.LinearGradient{Angle: 155, From: topCol, To: botCol}
	}
	if hovered {
		return ui.LinearGradient{Angle: 155, From: ui.RGBA(255, 255, 255, 0.14), To: ui.RGBA(255, 255, 255, 0.055)}
	}
	return ui.LinearGradient{Angle: 155, From: ui.RGBA(255, 255, 255, 0.095), To: ui.RGBA(255, 255, 255, 0.032)}
}

// glassBorderGradient 返回皮肤级缓存的玻璃折射描边渐变（零每帧分配）。
func glassBorderGradient() ui.LinearGradient {
	return cachedGlassBorderGradient
}

// connectionPill 在顶栏显示某条线路的连接状态。
func connectionPill(c *ui.Context, label string, up bool) {
	connectionPillWithHealth(c, label, up, false)
}

func connectionPillWithHealth(c *ui.Context, label string, up, gatewayDown bool) {
	color := danger
	tip := label + "：" + connectionText(up)
	switch {
	case up && !gatewayDown:
		color = teal
	case up && gatewayDown:
		color = danger
		tip = label + "：网关无应答（已自动绕开）"
	}
	ui.Row(c).Shrink(0).Gap(7).Padding(5, 11).Radius(999).AlignItems(ui.Center).
		Background(glassPillBg).Border(1, glassPillBorder).
		InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.12)).
		Tooltip(tip).Children(func() {
		statusLed(c, color, 6)
		ui.Text(c, label).FontSize(fontCaption).TextColor(ink.Alpha(0.88)).SingleLine()
	})
}

// modeCard 是侧边栏底部的磨砂玻璃当前模式卡片。
func (a *App) modeCard(c *ui.Context) {
	mode, modeColor := a.modeStatus()
	ledColor := healthyGreen
	statusLabel := "运行中"
	switch modeColor {
	case muted:
		ledColor = muted
		statusLabel = "待配置"
	case danger:
		ledColor = danger
		statusLabel = "未联网"
	case warning:
		ledColor = warning
		statusLabel = "已切回"
	case blue:
		ledColor = blue
		statusLabel = "直连中"
	}
	cardEl := ui.Column(c).FillWidth().Shrink(0).Padding(12, 13).Gap(5).Radius(14).
		Border(1, line).BorderLinearGradient(glassBorderGradient()).
		InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.15)).
		Shadow(0, 8, 22, -6, ui.RGBA(4, 9, 20, 0.32)).
		Cursor(ui.CursorPointer).Focusable().Tooltip("打开网络拓扑并查看模式").OnClick(func() {
		a.switchPage(pageTopology)
		a.topo.SelectedNodeID = topoNodeDefault
		a.topo.DrawerOpen = true
	})
	cardEl.LinearGradient(glassCardGradient(cardEl.Hovered()))
	cardEl.Children(func() {
		ui.Row(c).FillWidth().Gap(6).AlignItems(ui.Center).Children(func() {
			statusLed(c, ledColor, 6)
			ui.Text(c, "当前模式").FontSize(fontCaption).TextColor(muted).Grow(1).SingleLine()
			ui.Text(c, statusLabel).FontSize(fontCaption).TextColor(ledColor).SingleLine().Shrink(0)
		})
		ui.Text(c, mode).FontSize(fontHeading).Bold().TextColor(ink).SingleLine()
		ui.Text(c, "最后同步 "+formatShortSyncTime(a.lastSync)).FontSize(fontCaption).Font(activeMonoFontStack()).TextColor(muted).SingleLine().Tooltip(fallbackText(a.lastSync, "尚未同步"))
	})
}

// ambientGradient uses the selected skin in both material and fallback modes.
func ambientGradient(vibrant bool, alpha float32) ui.LinearGradient {
	alpha = max(0, min(alpha, 1))
	stops := make([]ui.GradientStop, 3)
	colors := [3]ui.Color{ambientTop, ambientMid, ambientBottom}
	ats := [3]float32{0, 0.55, 1}
	for i := 0; i < 3; i++ {
		color := colors[i].Alpha(alpha)
		if !vibrant {
			color = deep.Mix(colors[i], alpha).Alpha(1)
		}
		stops[i] = ui.GradientStop{Color: color, At: ats[i]}
	}
	return ui.LinearGradient{Angle: 165, Stops: stops}
}

// drawAmbient 绘制工作区背景：暮色深底 + 三色极光氛围光晕（按皮肤与透明度缓存，零每帧分配）。
func drawAmbient(p *ui.Painter, r ui.Rect, vibrant bool, alpha float32) {
	alpha = max(0, min(alpha, 1))
	if !ambientCacheValid || ambientCacheSkin != activeSkinID || ambientCacheVibrant != vibrant || ambientCacheAlpha != alpha {
		ambientCacheBase = ambientGradient(vibrant, alpha)
		glowScale := float32(0.55) + 0.45*alpha
		ambientCacheGlow1 = ui.RadialGradient{Stops: []ui.GradientStop{{Color: cyan.Alpha(0.20 * glowScale), At: 0}, {Color: ui.Transparent, At: 0.70}}}
		ambientCacheGlow2 = ui.RadialGradient{Stops: []ui.GradientStop{{Color: teal.Alpha(0.22 * glowScale), At: 0}, {Color: ui.Transparent, At: 0.70}}}
		ambientCacheGlow3 = ui.RadialGradient{Stops: []ui.GradientStop{{Color: glassAurora3.Alpha(0.15 * glowScale), At: 0}, {Color: ui.Transparent, At: 0.72}}}
		ambientCacheSkin = activeSkinID
		ambientCacheVibrant = vibrant
		ambientCacheAlpha = alpha
		ambientCacheValid = true
	}
	p.FillGradient(r, ambientCacheBase, 0)

	// 左上翡翠/青光、右上冰蓝/主光、底部暮紫光晕，营造 VisionOS 级通透深度。
	p.FillRadialGradient(ui.Rect{X: r.X - r.W*0.18, Y: r.Y - r.H*0.26, W: r.W * 0.78, H: r.H * 0.85}, ambientCacheGlow1, 0)
	p.FillRadialGradient(ui.Rect{X: r.X + r.W*0.36, Y: r.Y - r.H*0.32, W: r.W * 0.86, H: r.H * 0.88}, ambientCacheGlow2, 0)
	p.FillRadialGradient(ui.Rect{X: r.X + r.W*0.12, Y: r.Y + r.H*0.42, W: r.W * 0.82, H: r.H * 0.82}, ambientCacheGlow3, 0)
}

// primaryButton 是主操作按钮：在主题强调色的基础上加柔和投影和顶部折光高光。
func primaryButton(c *ui.Context, label string) ui.Element {
	return ui.PrimaryButton(c, label).Radius(10).
		Shadow(0, 6, 18, -4, teal.Alpha(0.32)).
		InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.24))
}

// primaryButtonState renders a crisp muted glass button when disabled
// and full primary chrome only when actionable.
func primaryButtonState(c *ui.Context, label string, disabled bool) ui.Element {
	if disabled {
		return ui.Button(c, label).Radius(10).Disabled(true).
			Background(glassPillBg).Border(1, line).
			TextColor(muted)
	}
	return primaryButton(c, label)
}

// emptyState 在列表为空时给出明确引导，避免大片留白。
func emptyState(c *ui.Context, title, hint string) {
	ui.Column(c).FillWidth().Shrink(0).Padding(18, 16).Gap(6).Radius(12).
		Background(glassWell).Border(1, line).
		AlignItems(ui.Center).Children(func() {
		ui.Text(c, title).FontSize(fontSmall).Bold().TextColor(ink.Alpha(0.90)).TextAlign(ui.Center)
		if hint != "" {
			ui.Text(c, hint).FontSize(fontCaption).TextColor(muted).TextAlign(ui.Center)
		}
	})
}

var (
	shortSyncTimeMu    sync.Mutex
	shortSyncTimeRaw   string
	shortSyncTimeValue string
)

func formatShortSyncTime(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "尚未同步"
	}
	shortSyncTimeMu.Lock()
	if raw == shortSyncTimeRaw {
		val := shortSyncTimeValue
		shortSyncTimeMu.Unlock()
		return val
	}
	shortSyncTimeMu.Unlock()

	formatted := raw
	if ts, err := time.Parse(time.RFC3339, raw); err == nil {
		formatted = ts.Local().Format("01-02 15:04")
	}
	shortSyncTimeMu.Lock()
	shortSyncTimeRaw = raw
	shortSyncTimeValue = formatted
	shortSyncTimeMu.Unlock()
	return formatted
}
