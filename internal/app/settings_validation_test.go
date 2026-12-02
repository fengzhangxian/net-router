package app

import (
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"
)

func testSettingsBaseline() AppSettings {
	settings := AppSettings{
		Version:                     appSettingsVersion,
		ControllerURL:               "http://127.0.0.1:9090",
		SubscriptionIntervalMinutes: 30,
		ConfigurationHistoryLimit:   50,
		TunMTU:                      1492,
		TunStack:                    "system",
		UIOverlayOpacity:            0.72,
		UITheme:                     defaultSkinID,
		TableDensity:                tableDensityComfortable,
	}
	normalized, err := normalizeAppSettings(settings)
	if err != nil {
		panic(err)
	}
	return normalized
}

func TestSettingsDirtyTracksPersistedBaseline(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.applyAppSettings(testSettingsBaseline())
	if a.settingsDirty() {
		t.Fatal("freshly applied settings should not be dirty")
	}
	a.controllerURL = "http://127.0.0.1:9091"
	if !a.settingsDirty() {
		t.Fatal("changed controller URL should be dirty")
	}
	a.controllerURL = "http://127.0.0.1:9090/"
	if a.settingsDirty() {
		t.Fatal("normalized trailing slash should not count as a change")
	}
	a.tableDensity = tableDensityCompact
	if !a.settingsDirty() {
		t.Fatal("changed table density should be dirty")
	}
	a.tableDensity = tableDensityComfortable
	if a.settingsDirty() {
		t.Fatal("restored table density should be clean")
	}
}

func TestSettingsValidationBlocksSave(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.applyAppSettings(testSettingsBaseline())
	a.controllerURL = "ftp://invalid"
	a.subscriptionInterval = "2"
	issues := a.settingsValidation()
	if settingsIssueFor(issues, "controllerURL") == "" || settingsIssueFor(issues, "subscriptionInterval") == "" {
		t.Fatalf("expected field issues, got %#v", issues)
	}
	a.saveAppSettings()
	if a.busy {
		t.Fatal("invalid save must not start an operation")
	}
	if !strings.Contains(a.status, "需要修正") {
		t.Fatalf("save should explain the blocked validation, got %q", a.status)
	}
	a.controllerURL = "http://127.0.0.1:9090"
	a.subscriptionInterval = "30"
	a.saveAppSettings()
	if !strings.Contains(a.status, "没有未保存") {
		t.Fatalf("unchanged save should be a no-op, got %q", a.status)
	}
}

func TestSettingsPageShowsValidationSummary(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.snapshot = fixture()
	a.applyAppSettings(testSettingsBaseline())
	a.controllerURL = "ftp://invalid"
	tester := ui.NewTester(a.view, 1180, 820)
	if err := tester.Click("设置"); err != nil {
		t.Fatal(err)
	}
	texts := strings.Join(tester.Texts(), "\n")
	if !strings.Contains(texts, "项设置需要修正") {
		t.Fatal("settings page is missing the validation summary")
	}
	if !strings.Contains(texts, "需修正 1 项") {
		t.Fatal("settings header is missing the validation badge")
	}
}

func TestTableDensityNormalization(t *testing.T) {
	settings := testSettingsBaseline()
	settings.Version = 8
	settings.TableDensity = ""
	settings, err := normalizeAppSettings(settings)
	if err != nil {
		t.Fatal(err)
	}
	if settings.TableDensity != tableDensityComfortable {
		t.Fatalf("legacy settings should default to comfortable, got %q", settings.TableDensity)
	}
	settings.TableDensity = "dense"
	settings, err = normalizeAppSettings(settings)
	if err != nil {
		t.Fatal(err)
	}
	if settings.TableDensity != tableDensityComfortable {
		t.Fatalf("invalid density should fall back, got %q", settings.TableDensity)
	}
	settings.TableDensity = tableDensityCompact
	settings, err = normalizeAppSettings(settings)
	if err != nil {
		t.Fatal(err)
	}
	if settings.TableDensity != tableDensityCompact {
		t.Fatalf("compact density should persist, got %q", settings.TableDensity)
	}
}

func TestSettingsNameLimitsCountCharactersNotBytes(t *testing.T) {
	settings := testSettingsBaseline()
	settings.WiredDisplayName = strings.Repeat("网", 80)
	settings.WifiDisplayName = strings.Repeat("线", 80)
	settings.WifiAutoConnectSSID = strings.Repeat("无", 80)
	if len(settings.WiredDisplayName) <= 80 {
		t.Fatal("fixture must exceed the byte limit while fitting the character limit")
	}
	if _, err := normalizeAppSettings(settings); err != nil {
		t.Fatalf("80-character name rejected by save normalization: %v", err)
	}
	settings.WifiDisplayName = strings.Repeat("线", 81)
	if _, err := normalizeAppSettings(settings); err == nil {
		t.Fatal("81-character name accepted")
	}
	settings = testSettingsBaseline()
	settings.WifiAutoConnectSSID = strings.Repeat("无", 81)
	if _, err := normalizeAppSettings(settings); err == nil {
		t.Fatal("81-character SSID accepted")
	}
}

func TestSettingsValidationChecksProfileOverridesYAML(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.applyAppSettings(testSettingsBaseline())

	a.profileOverrides = "dns:\n  [broken"
	if msg := settingsIssueFor(a.settingsValidation(), "profileOverrides"); msg == "" {
		t.Fatal("malformed YAML override should produce a validation issue")
	}
	s := testSettingsBaseline()
	s.ProfileOverrides = a.profileOverrides
	if _, err := normalizeAppSettings(s); err == nil {
		t.Fatal("normalizeAppSettings should reject malformed YAML override")
	}

	a.profileOverrides = "- not\n- a\n- mapping"
	if msg := settingsIssueFor(a.settingsValidation(), "profileOverrides"); msg == "" {
		t.Fatal("non-mapping YAML override should produce a validation issue")
	}
	s.ProfileOverrides = a.profileOverrides
	if _, err := normalizeAppSettings(s); err == nil {
		t.Fatal("normalizeAppSettings should reject non-mapping YAML override")
	}

	a.profileOverrides = "dns:\n  ipv6: false"
	if msg := settingsIssueFor(a.settingsValidation(), "profileOverrides"); msg != "" {
		t.Fatalf("valid YAML override rejected: %q", msg)
	}
	s.ProfileOverrides = a.profileOverrides
	if _, err := normalizeAppSettings(s); err != nil {
		t.Fatalf("normalizeAppSettings rejected valid YAML override: %v", err)
	}
}

func TestSettingsValidationDoesNotLockOutFromDiagnosticsInputs(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.applyAppSettings(testSettingsBaseline())
	a.mtuHost = "https://bad host/path"
	a.speedURL = "not-a-valid-url"

	if issues := a.settingsValidation(); len(issues) != 0 {
		t.Fatalf("diagnostics-page inputs must not block settings save, got %#v", issues)
	}
	a.controllerURL = "http://127.0.0.1:9091"
	if _, err := normalizeAppSettings(a.settingsDraft()); err != nil {
		t.Fatalf("settingsDraft should remain saveable despite invalid diagnostics inputs: %v", err)
	}
}
