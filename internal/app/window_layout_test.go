package app

import (
	"math"
	"os"
	"testing"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

func TestInitialWindowBoundsFitsWorkArea(t *testing.T) {
	cases := []struct {
		name           string
		work           mygo.Rectangle
		wantW, wantH   int
		checkCentering bool
	}{
		{"large", mygo.Rectangle{X: 0, Y: 0, Width: 1920, Height: 1040}, 1220, 860, true},
		{"small", mygo.Rectangle{X: 0, Y: 0, Width: 1024, Height: 728}, 976, 680, true},
		{"multi-monitor-negative", mygo.Rectangle{X: -1280, Y: -200, Width: 1280, Height: 1000}, 1220, 860, true},
	}
	for _, tc := range cases {
		bounds := initialWindowBounds(tc.work)
		if bounds.Width != tc.wantW || bounds.Height != tc.wantH {
			t.Fatalf("%s: size = %dx%d, want %dx%d", tc.name, bounds.Width, bounds.Height, tc.wantW, tc.wantH)
		}
		if bounds.X < tc.work.X || bounds.Y < tc.work.Y ||
			bounds.X+bounds.Width > tc.work.X+tc.work.Width ||
			bounds.Y+bounds.Height > tc.work.Y+tc.work.Height {
			t.Fatalf("%s: bounds %+v outside work area %+v", tc.name, bounds, tc.work)
		}
		if tc.checkCentering {
			left, right := bounds.X-tc.work.X, tc.work.X+tc.work.Width-(bounds.X+bounds.Width)
			top, bottom := bounds.Y-tc.work.Y, tc.work.Y+tc.work.Height-(bounds.Y+bounds.Height)
			if left < 0 || right < 0 || top < 0 || bottom < 0 || absInt(left-right) > 1 || absInt(top-bottom) > 1 {
				t.Fatalf("%s: not centered: %+v", tc.name, bounds)
			}
		}
	}
}

func TestMinimumWindowSizeNeverExceedsDisplay(t *testing.T) {
	if gotW, gotH := minimumWindowSize(mygo.Rectangle{Width: 1920, Height: 1040}); gotW != 800 || gotH != 560 {
		t.Fatalf("large display minimum = %dx%d", gotW, gotH)
	}
	if gotW, gotH := minimumWindowSize(mygo.Rectangle{Width: 640, Height: 480}); gotW != 640 || gotH != 480 {
		t.Fatalf("small display minimum = %dx%d", gotW, gotH)
	}
	if gotW, gotH := minimumWindowSize(mygo.Rectangle{}); gotW != 800 || gotH != 560 {
		t.Fatalf("unknown work area minimum = %dx%d", gotW, gotH)
	}
}

func TestFitWindowBoundsKeepsWindowReachable(t *testing.T) {
	work := mygo.Rectangle{X: 1920, Y: 0, Width: 1280, Height: 1000}
	bounds := fitWindowBounds(mygo.Rectangle{X: 100, Y: 20, Width: 1600, Height: 900}, work)
	if bounds.Width != 1280 || bounds.Height != 900 || bounds.X != 1920 || bounds.Y != 20 {
		t.Fatalf("fitted bounds = %+v", bounds)
	}
	same := mygo.Rectangle{X: 2000, Y: 40, Width: 1000, Height: 800}
	if got := fitWindowBounds(same, work); got != same {
		t.Fatalf("in-range bounds changed: %+v", got)
	}
}

func TestAmbientGradientUsesSkinAndFullOpacityRange(t *testing.T) {
	defer applySkin(skins[0])
	applySkin(skinByID("nebula"))
	clear := ambientGradient(true, 0)
	opaque := ambientGradient(true, 1)
	if len(clear.Stops) != 3 || len(opaque.Stops) != 3 {
		t.Fatalf("stops = %d/%d", len(clear.Stops), len(opaque.Stops))
	}
	for i := range clear.Stops {
		if clear.Stops[i].Color.A != 0 {
			t.Fatalf("stop %d alpha at 0%% = %d", i, clear.Stops[i].Color.A)
		}
		if opaque.Stops[i].Color.A != 255 {
			t.Fatalf("stop %d alpha at 100%% = %d", i, opaque.Stops[i].Color.A)
		}
	}
	if opaque.Stops[0].Color.R != skins[2].AmbientTop.R || opaque.Stops[0].Color.B != skins[2].AmbientTop.B {
		t.Fatalf("vibrant gradient did not use selected skin: %+v", opaque.Stops[0].Color)
	}
	fallback := ambientGradient(false, 1)
	for i, stop := range fallback.Stops {
		if stop.Color.A != 255 {
			t.Fatalf("fallback stop %d must be opaque, alpha = %d", i, stop.Color.A)
		}
	}
	if fallback.Stops[1].Color.R == ambientTop.R && fallback.Stops[1].Color.G == ambientTop.G && fallback.Stops[1].Color.B == ambientTop.B {
		t.Fatal("fallback gradient ignored the skin")
	}
}

func TestTextSurfacesStayReadableAcrossSkins(t *testing.T) {
	defer func() {
		setHighContrastRendering(false)
		applySkin(skins[0])
	}()
	for _, item := range skins {
		setHighContrastRendering(false)
		applySkin(item)
		if panel != item.Panel || raised != item.Raised {
			t.Fatalf("%s: default glass opacity was changed", item.ID)
		}
		theme := appTheme()
		if theme.Accent != item.Accent || theme.AccentHover != item.AccentHover || theme.AccentPressed != item.AccentPressed {
			t.Fatalf("%s: theme accents do not follow skin", item.ID)
		}
		if theme.Inverse != raised || theme.InverseText != item.Ink {
			t.Fatalf("%s: inverse colors are not skin-derived", item.ID)
		}
		if theme.Surface != raised || theme.Text != item.Ink || theme.TextMuted != item.Muted {
			t.Fatalf("%s: theme surfaces/text do not follow skin", item.ID)
		}

		setHighContrastRendering(true)
		applySkin(item)
		if panel.A < 230 || raised.A < 245 {
			t.Fatalf("%s contrast mode: panel alpha = %d, raised alpha = %d", item.ID, panel.A, raised.A)
		}
	}
}

func TestWithAlphaReplacesInsteadOfMultiplying(t *testing.T) {
	got := withAlpha(ui.RGBA(1, 2, 3, 0.2), 0.92)
	if got.A != 235 || got.R != 1 || got.G != 2 || got.B != 3 {
		t.Fatalf("withAlpha = %+v", got)
	}
	if got := withAlpha(ui.Hex("#ff0000"), 2); got.A != 255 {
		t.Fatalf("alpha not clamped: %d", got.A)
	}
}

func TestPageLayoutNarrowsForSmallWindows(t *testing.T) {
	var sidebar, padding float32
	var compact bool
	tester := ui.NewTester(func(c *ui.Context) {
		sidebar, padding = pageLayout(c)
		compact = compactChrome(c)
		ui.Text(c, "layout")
	}, 900, 620)
	if sidebar != 190 || padding != 14 || !compact {
		t.Fatalf("narrow layout = %v/%v compact=%t", sidebar, padding, compact)
	}
	tester.SetSize(1280, 860)
	if sidebar != sideWidth || padding != pagePadding || compact {
		t.Fatalf("wide layout = %v/%v compact=%t", sidebar, padding, compact)
	}
}

func TestAdaptivePageBodyKeepsContentReachable(t *testing.T) {
	tester := ui.NewTester(func(c *ui.Context) {
		ui.Column(c).Fill().Children(func() {
			adaptivePageBody(c, func() {
				for i := 0; i < 30; i++ {
					ui.Text(c, "可滚动内容")
				}
			})
		})
	}, 900, 600)
	if got := len(tester.Texts()); got < 25 {
		t.Fatalf("rendered %d texts, want scrollable content", got)
	}
}

func TestSkinTextContrastMeetsWCAGAA(t *testing.T) {
	defer func() {
		setHighContrastRendering(false)
		applySkin(skins[0])
	}()
	for _, item := range skins {
		applySkin(item)
		background := withAlpha(item.Raised, 1)
		if ratio := contrastRatio(item.Ink, background); ratio < 7 {
			t.Fatalf("%s: ink contrast = %.2f, want >= 7", item.ID, ratio)
		}
		if ratio := contrastRatio(item.Muted, background); ratio < 4.5 {
			t.Fatalf("%s: muted contrast = %.2f, want >= 4.5", item.ID, ratio)
		}
		if ratio := contrastRatio(item.AccentText, item.Accent); ratio < 4.5 {
			t.Fatalf("%s: accent text contrast = %.2f, want >= 4.5", item.ID, ratio)
		}

		// The opt-in contrast mode must stay readable even when a fully
		// transparent window exposes a pure white desktop.
		setHighContrastRendering(true)
		applySkin(item)
		for name, surface := range map[string]ui.Color{"panel": panel, "raised": raised} {
			for _, backdrop := range []ui.Color{ui.Hex("#ffffff"), ui.Hex("#000000")} {
				composited := compositeOver(surface, backdrop)
				if ratio := contrastRatio(item.Ink, composited); ratio < 7 {
					t.Fatalf("%s/%s over %v: ink contrast = %.2f", item.ID, name, backdrop, ratio)
				}
				if ratio := contrastRatio(item.Muted, composited); ratio < 4.5 {
					t.Fatalf("%s/%s over %v: muted contrast = %.2f", item.ID, name, backdrop, ratio)
				}
			}
		}
	}
}

func TestAppSettingsPersistsWindowStateWithoutLosingPreferences(t *testing.T) {
	store := AppSettingsStore{Root: t.TempDir()}
	settings, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	settings.WindowX, settings.WindowY = -1200, 40
	settings.WindowWidth, settings.WindowHeight = 1400, 900
	settings.ConfigurationHistoryLimit = 137
	settings.HighContrastBackground = true
	settings.UIOverlayOpacity = 0.6
	settings.UITheme = "ocean"
	if err = store.Save(settings); err != nil {
		t.Fatal(err)
	}
	got, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.WindowX != -1200 || got.WindowY != 40 || got.WindowWidth != 1400 || got.WindowHeight != 900 {
		t.Fatalf("window state not persisted: %+v", got)
	}
	if got.ConfigurationHistoryLimit != 137 || !got.HighContrastBackground ||
		got.UIOverlayOpacity != 0.6 || got.UITheme != "ocean" {
		t.Fatalf("other preferences lost: %+v", got)
	}
}

func TestSaveWindowStatePreservesOtherPreferences(t *testing.T) {
	root := t.TempDir()
	a := newApp(Engine{Store: Store{Root: root}})
	settings, err := (AppSettingsStore{Root: root}).Load()
	if err != nil {
		t.Fatal(err)
	}
	settings.ConfigurationHistoryLimit = 137
	settings.HighContrastBackground = true
	settings.UIOverlayOpacity = 0.6
	settings.UITheme = "ocean"
	// Window saves merge into the on-disk settings, so seed disk first, as the
	// real settings form does.
	if err = (AppSettingsStore{Root: root}).Save(settings); err != nil {
		t.Fatal(err)
	}
	a.appSettings = settings
	a.saveWindowState(mygo.Rectangle{X: -20, Y: 30, Width: 1300, Height: 850})
	saved, err := (AppSettingsStore{Root: root}).Load()
	if err != nil {
		t.Fatal(err)
	}
	if saved.WindowX != -20 || saved.WindowY != 30 || saved.WindowWidth != 1300 || saved.WindowHeight != 850 {
		t.Fatalf("window state not saved: %+v", saved)
	}
	if saved.ConfigurationHistoryLimit != 137 || !saved.HighContrastBackground ||
		saved.UIOverlayOpacity != 0.6 || saved.UITheme != "ocean" {
		t.Fatalf("other preferences lost: %+v", saved)
	}
}

func TestSaveWindowStateLoadsSettingsBeforeFirstWrite(t *testing.T) {
	root := t.TempDir()
	store := AppSettingsStore{Root: root}
	seeded, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	seeded.ConfigurationHistoryLimit = 137
	seeded.HighContrastBackground = true
	if err = store.Save(seeded); err != nil {
		t.Fatal(err)
	}
	a := newApp(Engine{Store: Store{Root: root}})
	// newApp has not applied settings to a.appSettings yet.
	a.saveWindowState(mygo.Rectangle{X: 12, Y: 18, Width: 1100, Height: 720})
	saved, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if saved.WindowX != 12 || saved.WindowY != 18 || saved.WindowWidth != 1100 || saved.WindowHeight != 720 {
		t.Fatalf("window state not saved: %+v", saved)
	}
	if saved.ConfigurationHistoryLimit != 137 || !saved.HighContrastBackground {
		t.Fatalf("preferences overwritten before first load: %+v", saved)
	}
}

func TestRestoredWindowBoundsClampsAndEnforcesMinimum(t *testing.T) {
	work := mygo.Rectangle{X: 0, Y: 0, Width: 1024, Height: 728}
	bounds, ok := restoredWindowBounds(WindowState{X: 3000, Y: -500, Width: 200, Height: 100}, work)
	if !ok {
		t.Fatal("saved bounds not restored")
	}
	if bounds.Width < 800 || bounds.Height < 560 {
		t.Fatalf("minimum not enforced: %+v", bounds)
	}
	if bounds.X < work.X || bounds.Y < work.Y ||
		bounds.X+bounds.Width > work.X+work.Width ||
		bounds.Y+bounds.Height > work.Y+work.Height {
		t.Fatalf("restored bounds outside work area: %+v", bounds)
	}
	if _, ok := restoredWindowBounds(WindowState{}, work); ok {
		t.Fatal("empty state restored")
	}
}

func TestCorruptSettingsAreRejected(t *testing.T) {
	store := AppSettingsStore{Root: t.TempDir()}
	if err := os.WriteFile(store.Path(), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("corrupt settings accepted")
	}
}

func TestAppearanceCardTogglesHighContrast(t *testing.T) {
	defer func() {
		setHighContrastRendering(false)
		applySkin(skins[0])
	}()
	root := t.TempDir()
	a := newApp(Engine{Store: Store{Root: root}})
	settings, err := (AppSettingsStore{Root: root}).Load()
	if err != nil {
		t.Fatal(err)
	}
	a.appSettings = settings
	a.uiOpacity = 0.5
	tester := ui.NewTester(func(c *ui.Context) {
		a.appearanceCard(c)
	}, 1000, 720)
	if err := tester.Click("高对比背景"); err != nil {
		t.Fatal(err)
	}
	if !a.highContrastBackground() {
		t.Fatal("checkbox did not enable contrast mode")
	}
	settings, err = (AppSettingsStore{Root: root}).Load()
	if err != nil {
		t.Fatal(err)
	}
	if !settings.HighContrastBackground || settings.UIOverlayOpacity != 0.5 {
		t.Fatalf("saved appearance = %+v", settings)
	}
}

func TestHighContrastOptionPersistsWithoutChangingTransparency(t *testing.T) {
	defer func() {
		setHighContrastRendering(false)
		applySkin(skins[0])
	}()
	if got := readableChromeAlpha(0); got != 0 {
		t.Fatalf("default chrome alpha = %v, want untouched 0", got)
	}
	setHighContrastRendering(true)
	if got := readableChromeAlpha(0); got != 0.92 {
		t.Fatalf("contrast chrome alpha = %v, want 0.92", got)
	}
	if got := readableChromeAlpha(1); got != 1 {
		t.Fatalf("contrast chrome alpha clamped = %v", got)
	}
	setHighContrastRendering(false)
	root := t.TempDir()
	a := newApp(Engine{Store: Store{Root: root}})
	store := AppSettingsStore{Root: root}
	seeded, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	seeded.ConfigurationHistoryLimit = 137
	// Appearance saves merge into the on-disk settings, so the seeded value must
	// be persisted rather than kept only in memory.
	if err = store.Save(seeded); err != nil {
		t.Fatal(err)
	}
	a.appSettings = seeded
	a.uiOpacity = 0.35
	a.uiTheme = "nebula"
	a.setHighContrastBackground(true)
	if !a.highContrastBackground() {
		t.Fatal("contrast mode not applied")
	}
	settings, err := (AppSettingsStore{Root: root}).Load()
	if err != nil {
		t.Fatal(err)
	}
	if !settings.HighContrastBackground {
		t.Fatal("contrast mode not persisted")
	}
	if settings.UIOverlayOpacity != 0.35 || settings.UITheme != "nebula" {
		t.Fatalf("appearance changed: opacity=%v theme=%s", settings.UIOverlayOpacity, settings.UITheme)
	}
	if settings.ConfigurationHistoryLimit != 137 {
		t.Fatalf("history limit lost: %d", settings.ConfigurationHistoryLimit)
	}
	a.setHighContrastBackground(false)
	settings, err = (AppSettingsStore{Root: root}).Load()
	if err != nil {
		t.Fatal(err)
	}
	if settings.HighContrastBackground || settings.UIOverlayOpacity != 0.35 {
		t.Fatalf("contrast toggle changed transparency: %+v", settings)
	}
}

func compositeOver(top, bottom ui.Color) ui.Color {
	a := float32(top.A) / 255
	mix := func(x, y uint8) uint8 {
		return uint8(float32(x)*a + float32(y)*(1-a) + 0.5)
	}
	return ui.RGBA(mix(top.R, bottom.R), mix(top.G, bottom.G), mix(top.B, bottom.B), 1)
}

func contrastRatio(a, b ui.Color) float64 {
	la, lb := relativeLuminance(a), relativeLuminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

func relativeLuminance(c ui.Color) float64 {
	channel := func(v uint8) float64 {
		s := float64(v) / 255
		if s <= 0.04045 {
			return s / 12.92
		}
		return math.Pow((s+0.055)/1.055, 2.4)
	}
	return 0.2126*channel(c.R) + 0.7152*channel(c.G) + 0.0722*channel(c.B)
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}
