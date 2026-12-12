package app

import (
	"fmt"
	"runtime"
	"sync"

	"github.com/egoist/mygo/ui"
	"golang.org/x/image/font/gofont/gomono"
	"golang.org/x/image/font/gofont/gomonobold"
	"golang.org/x/image/font/gofont/gomonobolditalic"
	"golang.org/x/image/font/gofont/gomonoitalic"
)

// builtinMonoFontFamily 是随程序打包内置的等宽字体族名（Go Mono，BSD 开源许可）。
const builtinMonoFontFamily = "NetRouter Mono"

const defaultFontID = "system"

type fontPreset struct {
	ID, Name string
	Family   string
}

// uiFonts 是设置页「外观 → 字体」的可选字体预设。
// 所有等宽字体均带中文字体回退，保证中文与 IP/CIDR/代码混排清晰对齐。
var uiFonts = platformFontPresets()

func platformFontPresets() []fontPreset {
	if runtime.GOOS == "darwin" {
		return []fontPreset{
			{
				ID:     "system",
				Name:   "系统默认",
				Family: "-apple-system, SF Pro Text, PingFang SC, Hiragino Sans GB, sans-serif",
			},
			{
				ID:     "mono",
				Name:   "内置等宽",
				Family: builtinMonoFontFamily + ", PingFang SC, Menlo, monospace",
			},
			{
				ID:     "yahei",
				Name:   "苹方黑体",
				Family: "PingFang SC, Hiragino Sans GB, -apple-system, sans-serif",
			},
			{
				ID:     "cascadia",
				Name:   "系统等宽",
				Family: "SF Mono, Menlo, " + builtinMonoFontFamily + ", PingFang SC, monospace",
			},
		}
	}
	return []fontPreset{
		{
			ID:     "system",
			Name:   "系统默认",
			Family: "Segoe UI Variable Text, Segoe UI, Microsoft YaHei UI, sans-serif",
		},
		{
			ID:     "mono",
			Name:   "内置等宽",
			Family: builtinMonoFontFamily + ", Microsoft YaHei UI, monospace",
		},
		{
			ID:     "yahei",
			Name:   "微软雅黑",
			Family: "Microsoft YaHei UI, Segoe UI, sans-serif",
		},
		{
			ID:     "cascadia",
			Name:   "系统等宽",
			Family: "Cascadia Mono, Consolas, " + builtinMonoFontFamily + ", Microsoft YaHei UI, monospace",
		},
	}
}

var (
	builtinFontsOnce sync.Once
	builtinFontsErr  error

	activeFontID = defaultFontID
)

func init() {
	registerBuiltinFonts()
}

// registerBuiltinFonts 把内置等宽字体的四个字重/斜体注册到 MyGo 文本引擎。
func registerBuiltinFonts() error {
	builtinFontsOnce.Do(func() {
		faces := []struct {
			label string
			data  []byte
		}{
			{"regular", gomono.TTF},
			{"bold", gomonobold.TTF},
			{"italic", gomonoitalic.TTF},
			{"bold-italic", gomonobolditalic.TTF},
		}
		for _, face := range faces {
			if err := ui.RegisterFont(face.data, builtinMonoFontFamily); err != nil {
				builtinFontsErr = fmt.Errorf("注册内置等宽字体(%s)失败: %w", face.label, err)
				return
			}
		}
	})
	return builtinFontsErr
}

// fontPresetByID 返回标识对应的字体预设，未知值回退系统默认。
func fontPresetByID(id string) fontPreset {
	for _, item := range uiFonts {
		if item.ID == id {
			return item
		}
	}
	return uiFonts[0]
}

// applyUIFont 更新当前生效的界面字体标识，供 appTheme() 构建与缓存命中判断。
func applyUIFont(id string) {
	activeFontID = fontPresetByID(id).ID
}

// activeFontStack 返回当前界面字体栈。
func activeFontStack() string {
	return fontPresetByID(activeFontID).Family
}

// activeMonoFontStack 返回用于代码片段、内联代码及 Markdown 代码块的等宽字体栈。
func activeMonoFontStack() string {
	if runtime.GOOS == "darwin" {
		return builtinMonoFontFamily + ", SF Mono, Menlo, PingFang SC, monospace"
	}
	return builtinMonoFontFamily + ", Cascadia Mono, Consolas, Microsoft YaHei UI, monospace"
}
