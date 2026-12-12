package app

import (
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"
)

func TestShouldStartHidden(t *testing.T) {
	cases := []struct {
		name     string
		tray     bool
		elevated bool
		silent   bool
		want     bool
	}{
		{name: "default normal launch shows window", want: false},
		{name: "silent start hides normal launch", silent: true, want: true},
		{name: "explicit tray always hides", tray: true, want: true},
		{name: "explicit tray overrides elevated", tray: true, elevated: true, want: true},
		{name: "explicit elevated shows window even with silent start", elevated: true, silent: true, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := shouldStartHidden(tc.tray, tc.elevated, AppSettings{SilentStart: tc.silent})
			if got != tc.want {
				t.Fatalf("shouldStartHidden(tray=%t, elevated=%t, silent=%t) = %t, want %t",
					tc.tray, tc.elevated, tc.silent, got, tc.want)
			}
		})
	}
}

func TestSilentStartPersistsImmediatelyAndDoesNotDirtyForm(t *testing.T) {
	root := t.TempDir()
	store := AppSettingsStore{Root: root}
	base := testSettingsBaseline()
	if err := store.Save(base); err != nil {
		t.Fatalf("seed settings: %v", err)
	}

	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: root}})
	a.applyAppSettings(base)

	a.setSilentStart(true)
	if !a.silentStart || !a.appSettings.SilentStart {
		t.Fatal("setSilentStart(true) did not update in-memory state")
	}
	if a.settingsDirty() {
		t.Fatal("toggling instant-save silent start must not mark settings form dirty")
	}
	loaded, err := store.Load()
	if err != nil {
		t.Fatalf("load persisted settings: %v", err)
	}
	if !loaded.SilentStart {
		t.Fatal("SilentStart=true was not persisted to disk")
	}

	// Changing another setting and applying form save should preserve SilentStart.
	a.controllerURL = "http://127.0.0.1:9091"
	if !a.settingsDirty() {
		t.Fatal("unrelated setting edit should still mark form dirty")
	}
	if !a.settingsDraft().SilentStart {
		t.Fatal("settingsDraft should reflect current SilentStart state")
	}

	a.setSilentStart(false)
	loaded, err = store.Load()
	if err != nil {
		t.Fatalf("reload persisted settings: %v", err)
	}
	if loaded.SilentStart {
		t.Fatal("SilentStart=false was not persisted to disk")
	}
}

func TestSettingsPageShowsSilentStartCheckbox(t *testing.T) {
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
		t.Fatalf("open settings page: %v", err)
	}
	texts := strings.Join(tester.Texts(), "\n")
	const label = "静默启动（启动时隐藏到系统托盘）"
	if !strings.Contains(texts, label) {
		t.Fatalf("settings general tab missing silent start checkbox %q", label)
	}
	if err := tester.Click(label); err != nil {
		t.Fatalf("toggle silent start checkbox: %v", err)
	}
	loaded, err := store.Load()
	if err != nil {
		t.Fatalf("load settings after click: %v", err)
	}
	if !loaded.SilentStart {
		t.Fatal("clicking silent start checkbox did not persist SilentStart=true")
	}
}
