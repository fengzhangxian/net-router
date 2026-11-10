package app

import "testing"

func TestFailoverSyncKeepsPreferredSplitMode(t *testing.T) {
	store := SchemeStore{Root: t.TempDir()}
	effective := DesktopScheme{
		ID: "default", Name: "全部走公司有线", Mode: "wired",
		WiredID: "wired", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN",
		FailoverToWired: true, StartOnLogin: true,
	}
	if err := saveSchemeSyncMetadata(store, effective, "split", "2026-11-07T12:00:00+08:00"); err != nil {
		t.Fatal(err)
	}
	saved, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if saved == nil || saved.Mode != "split" || saved.WifiID != "wifi" || !saved.FailoverToWired {
		t.Fatalf("preferred scheme was overwritten: %+v", saved)
	}
}

func TestSaveSchemeSyncMetadataKeepsLatestStartupSetting(t *testing.T) {
	store := SchemeStore{Root: t.TempDir()}
	current := DesktopScheme{ID: "default", Mode: "split", WiredID: "wired", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN", StartOnLogin: true}
	if err := store.Save(current); err != nil {
		t.Fatal(err)
	}
	stale := current
	stale.StartOnLogin = false
	if err := saveSchemeSyncMetadata(store, stale, "split", "2026-11-09T12:00:00+08:00"); err != nil {
		t.Fatal(err)
	}
	saved, err := store.Load()
	if err != nil || saved == nil || !saved.StartOnLogin {
		t.Fatalf("startup setting lost during sync: %+v, err=%v", saved, err)
	}
}
