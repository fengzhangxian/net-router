package app

import (
	"os"
	"testing"
)

func TestAppSettingsMigratesHistoryLimitAndPreservesAppearance(t *testing.T) {
	root := t.TempDir()
	store := AppSettingsStore{Root: root}
	old := []byte(`{"Version":7,"UIOverlayOpacity":0.6,"UITheme":"ocean"}`)
	if err := os.WriteFile(store.Path(), old, 0600); err != nil {
		t.Fatal(err)
	}
	settings, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if settings.Version != appSettingsVersion {
		t.Fatalf("version = %d, want %d", settings.Version, appSettingsVersion)
	}
	if settings.ConfigurationHistoryLimit != defaultConfigurationHistoryLimit {
		t.Fatalf("migrated limit = %d, want %d", settings.ConfigurationHistoryLimit, defaultConfigurationHistoryLimit)
	}
	if settings.HighContrastBackground {
		t.Fatal("old settings unexpectedly enabled contrast mode")
	}
	if settings.UIOverlayOpacity != 0.6 || settings.UITheme != "ocean" {
		t.Fatalf("appearance lost during migration: %+v", settings)
	}

	// A development-era v7 file may already contain a valid custom limit.
	// Migration must not overwrite it while adding the new version.
	preset := []byte(`{"Version":7,"UIOverlayOpacity":0.6,"UITheme":"ocean","ConfigurationHistoryLimit":137}`)
	if err = os.WriteFile(store.Path(), preset, 0600); err != nil {
		t.Fatal(err)
	}
	settings, err = store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if settings.ConfigurationHistoryLimit != 137 {
		t.Fatalf("existing limit overwritten by migration: %d", settings.ConfigurationHistoryLimit)
	}

	settings.ConfigurationHistoryLimit = 137
	settings.HighContrastBackground = true
	if err = store.Save(settings); err != nil {
		t.Fatal(err)
	}
	reloaded, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.ConfigurationHistoryLimit != 137 || !reloaded.HighContrastBackground {
		t.Fatalf("new preferences not persisted: %+v", reloaded)
	}
	if reloaded.UIOverlayOpacity != 0.6 || reloaded.UITheme != "ocean" {
		t.Fatalf("appearance changed by settings save: %+v", reloaded)
	}
}

func TestConfigurationHistoryLimitNormalization(t *testing.T) {
	cases := map[int]int{0: 50, -1: 50, 1: 1, 1000: 1000, 1001: 1000}
	for input, want := range cases {
		settings, err := normalizeAppSettings(AppSettings{
			SubscriptionIntervalMinutes: 30, ConfigurationHistoryLimit: input,
		})
		if err != nil {
			t.Fatalf("limit %d: %v", input, err)
		}
		if settings.ConfigurationHistoryLimit != want {
			t.Fatalf("limit %d normalized to %d, want %d", input, settings.ConfigurationHistoryLimit, want)
		}
	}
}

func TestWindowStateNormalizationClearsInvalidSize(t *testing.T) {
	settings, err := normalizeAppSettings(AppSettings{
		SubscriptionIntervalMinutes: 30,
		WindowX:                     100, WindowY: 200, WindowWidth: -1, WindowHeight: 800,
	})
	if err != nil {
		t.Fatal(err)
	}
	if settings.WindowX != 0 || settings.WindowY != 0 || settings.WindowWidth != 0 || settings.WindowHeight != 0 {
		t.Fatalf("invalid window geometry retained: %+v", settings)
	}
}

func TestApplyAppSettingsAppliesContrastAndHistoryLimit(t *testing.T) {
	defer setHighContrastRendering(false)
	a := newApp(Engine{Store: Store{Root: t.TempDir()}})
	a.applyAppSettings(AppSettings{
		Version:                     appSettingsVersion,
		SubscriptionIntervalMinutes: 30,
		ConfigurationHistoryLimit:   137,
		UIOverlayOpacity:            0.4,
		UITheme:                     "ocean",
		HighContrastBackground:      true,
	})
	if a.configurationHistoryLimit != "137" {
		t.Fatalf("history limit text = %q", a.configurationHistoryLimit)
	}
	if !a.highContrastBackground() {
		t.Fatal("contrast mode not applied from settings")
	}
	if a.uiOpacity != 0.4 || a.uiTheme != "ocean" {
		t.Fatalf("appearance not applied: opacity=%v theme=%s", a.uiOpacity, a.uiTheme)
	}
}
