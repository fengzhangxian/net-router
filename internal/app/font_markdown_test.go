package app

import (
	"os"
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"
)

func TestBuiltinMonospaceFontRegisteredAndSwitchable(t *testing.T) {
	defer applyUIFont(defaultFontID)
	if err := registerBuiltinFonts(); err != nil {
		t.Fatalf("registerBuiltinFonts failed: %v", err)
	}
	found := false
	for _, f := range ui.FontFamilies() {
		if f.Name == builtinMonoFontFamily && f.Registered {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("registered builtin monospace font %q not found in ui.FontFamilies()", builtinMonoFontFamily)
	}

	applyUIFont("system")
	sysFont := appTheme().Font
	if strings.Contains(sysFont, builtinMonoFontFamily) {
		t.Fatalf("system font unexpectedly used builtin mono: %q", sysFont)
	}

	applyUIFont("mono")
	monoFont := appTheme().Font
	if !strings.Contains(monoFont, builtinMonoFontFamily) {
		t.Fatalf("mono theme font = %q, want %q", monoFont, builtinMonoFontFamily)
	}
	if !strings.Contains(monoFont, "Microsoft YaHei UI") && !strings.Contains(monoFont, "PingFang SC") {
		t.Fatalf("mono theme font missing CJK fallback: %q", monoFont)
	}
	if !strings.Contains(activeMonoFontStack(), builtinMonoFontFamily) {
		t.Fatalf("activeMonoFontStack missing builtin mono: %q", activeMonoFontStack())
	}
}

func TestUIFontPersistsAndResetsWithoutDirtyingForm(t *testing.T) {
	defer applyUIFont(defaultFontID)
	root := t.TempDir()
	store := AppSettingsStore{Root: root}
	base := testSettingsBaseline()
	if err := store.Save(base); err != nil {
		t.Fatalf("seed settings: %v", err)
	}

	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: root}})
	a.snapshot = fixture()
	a.applyAppSettings(base)

	tester := ui.NewTester(a.view, 1180, 820)
	if err := tester.Click("设置"); err != nil {
		t.Fatalf("open settings: %v", err)
	}
	if err := tester.Click("内置等宽"); err != nil {
		t.Fatalf("click builtin mono chip: %v", err)
	}
	if a.uiFont != "mono" {
		t.Fatalf("a.uiFont = %q, want mono", a.uiFont)
	}
	if a.settingsDirty() {
		t.Fatal("instant-save font selection must not mark settings form dirty")
	}
	loaded, err := store.Load()
	if err != nil {
		t.Fatalf("load persisted settings: %v", err)
	}
	if loaded.UIFont != "mono" {
		t.Fatalf("persisted UIFont = %q, want mono", loaded.UIFont)
	}
	if !strings.Contains(appTheme().Font, builtinMonoFontFamily) {
		t.Fatalf("appTheme().Font did not update after clicking chip: %q", appTheme().Font)
	}

	if err := tester.Click("恢复默认"); err != nil {
		t.Fatalf("click reset appearance: %v", err)
	}
	if a.uiFont != defaultFontID {
		t.Fatalf("after reset a.uiFont = %q, want %q", a.uiFont, defaultFontID)
	}
	loaded, err = store.Load()
	if err != nil {
		t.Fatalf("reload after reset: %v", err)
	}
	if loaded.UIFont != defaultFontID {
		t.Fatalf("persisted UIFont after reset = %q, want %q", loaded.UIFont, defaultFontID)
	}
}

func TestAboutPageRendersReleaseNotesMarkdown(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.snapshot = fixture()
	a.updateState = UpdateUIState{
		Checked:       true,
		Available:     true,
		LatestVersion: "0.12.2",
		TagName:       "v0.12.2",
		ReleaseURL:    "https://github.com/fengzhangxian/net-router/releases/tag/v0.12.2",
		ReleaseNotes:  "## Net Router v0.12.2\n\n- **支持 Markdown 渲染**：更新日志支持标题、加粗与 `内联代码`。\n- 详情见 [发布说明](https://github.com/fengzhangxian/net-router)。\n",
	}

	tester := ui.NewTester(a.view, 1180, 820)
	if err := tester.Click("关于"); err != nil {
		t.Fatalf("open about page: %v", err)
	}
	texts := strings.Join(tester.Texts(), "\n")
	for _, want := range []string{"Net Router v0.12.2", "支持 Markdown 渲染", "内联代码", "发布说明"} {
		if !strings.Contains(texts, want) {
			t.Fatalf("rendered markdown missing %q in:\n%s", want, texts)
		}
	}
	for _, rawMarker := range []string{"## Net Router", "**支持 Markdown 渲染**", "`内联代码`", "[发布说明]("} {
		if strings.Contains(texts, rawMarker) {
			t.Fatalf("raw markdown syntax leaked into UI: %q in:\n%s", rawMarker, texts)
		}
	}
}

func TestAutoApplyOnStartDecoupledFromWindowsStartup(t *testing.T) {
	root := t.TempDir()
	store := AppSettingsStore{Root: root}
	// Legacy v9 file should migrate AutoApplyOnStart to true to preserve existing behavior.
	if err := os.WriteFile(store.Path(), []byte(`{"Version":9,"UITheme":"ocean"}`), 0600); err != nil {
		t.Fatal(err)
	}
	migrated, err := store.Load()
	if err != nil {
		t.Fatalf("load migrated settings: %v", err)
	}
	if !migrated.AutoApplyOnStart {
		t.Fatal("v9 -> v10 migration should default AutoApplyOnStart=true")
	}

	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: root}})
	startup := &fakeStartup{enabled: true}
	a.startup = startup
	a.snapshot = fixture()
	a.applyAppSettings(migrated)

	tester := ui.NewTester(a.view, 1180, 820)
	if err := tester.Click("设置"); err != nil {
		t.Fatalf("open settings: %v", err)
	}
	// The redundant "启动时自动应用已保存的网络方案" checkbox was removed from Settings UI;
	// verify the underlying persistence/reconcile decoupling directly.
	a.setAutoApplyOnStart(false)
	if a.autoApplyOnStart {
		t.Fatal("autoApplyOnStart should be false after unchecking")
	}
	if !startup.enabled || startup.calls != 0 {
		t.Fatalf("toggling auto-apply must not touch Windows startup task: enabled=%t calls=%d", startup.enabled, startup.calls)
	}
	if a.settingsDirty() {
		t.Fatal("instant-save autoApplyOnStart must not mark settings form dirty")
	}
	reloaded, err := store.Load()
	if err != nil {
		t.Fatalf("reload settings: %v", err)
	}
	if reloaded.AutoApplyOnStart {
		t.Fatal("AutoApplyOnStart=false was not persisted")
	}
	if shouldReconcileOnLaunch(false, reloaded, &DesktopScheme{Enabled: true}) {
		t.Fatal("launch should not auto-apply when AutoApplyOnStart is false")
	}
}
