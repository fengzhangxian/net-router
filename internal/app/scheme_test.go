package app

import (
	"encoding/binary"
	"encoding/json"
	"net-router/internal/network"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestSchemeRoundTripAndBackupListing(t *testing.T) {
	root := t.TempDir()
	store := SchemeStore{Root: root}
	want := DesktopScheme{
		Enabled: true, StartOnLogin: true, WiredID: "wired", WiredName: "Ethernet",
		WifiID: "wifi", WifiName: "WLAN",
	}
	if err := store.Save(want); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{proxyRoutesFileName, routeRulesFileName, routingPolicyFileName, appSettingsFileName} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(`{"Version":1}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || !got.Enabled || !got.StartOnLogin || got.WiredID != want.WiredID || got.WifiID != want.WifiID || got.UpdatedAt == "" {
		t.Fatalf("scheme mismatch: %+v", got)
	}
	backups, err := (Store{Root: root}).List()
	if err != nil || len(backups) != 0 {
		t.Fatalf("scheme polluted backup list: %v, %+v", err, backups)
	}
}

func TestWiredOnlySchemeAllowsDisconnectedWifi(t *testing.T) {
	store := SchemeStore{Root: t.TempDir()}
	want := DesktopScheme{
		Enabled: true, Mode: "wired", WiredID: "wired", WiredName: "Ethernet",
		StartOnLogin: true, FailoverToWired: true,
	}
	if err := store.Save(want); err != nil {
		t.Fatal(err)
	}
	got, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Mode != "wired" || !got.StartOnLogin {
		t.Fatalf("wired scheme mismatch: %+v", got)
	}
}

func TestWiredModePreservesConfiguredWifiIdentity(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.snapshot = fixture()
	a.wifi = "Missing Wi-Fi"
	a.scheme = &DesktopScheme{WifiID: "wifi", WifiName: "WLAN"}
	wifi, err := a.wifiAdapterForMode("wired")
	if err != nil || wifi.ID != "wifi" || wifi.Name != "WLAN" {
		t.Fatalf("wired mode lost Wi-Fi identity: adapter=%+v err=%v", wifi, err)
	}
	if _, err = a.wifiAdapterForMode("split"); err == nil {
		t.Fatal("split mode must require a currently available Wi-Fi adapter")
	}
}

func TestAppRestoresSavedProfileState(t *testing.T) {
	a := newApp(Engine{Store: Store{Root: t.TempDir()}})
	a.loadSchemeProfile(DesktopScheme{
		ProfileSource:     `D:\profiles\proxy.yaml`,
		CompanyDNS:        "192.168.30.1",
		ProfileExclusions: "192.168.30.0/24\n10.7.0.0/24",
	})
	if a.source != `D:\profiles\proxy.yaml` || !a.profileReady || a.companyDNS != "192.168.30.1" || !strings.Contains(a.exclusions, "10.7.0.0/24") {
		t.Fatalf("saved profile state not restored: source=%q dns=%q exclusions=%q", a.source, a.companyDNS, a.exclusions)
	}
}

func TestSchemeRejectsInvalidState(t *testing.T) {
	root := t.TempDir()
	path := (SchemeStore{Root: root}).Path()
	raw, _ := json.Marshal(DesktopScheme{Version: 1, WiredID: "same", WifiID: "same"})
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := (SchemeStore{Root: root}).Load(); err == nil {
		t.Fatal("invalid scheme accepted")
	}
}

func TestPriorityApplyIsIdempotent(t *testing.T) {
	fake := &fakeNetwork{State: fixture()}
	engine := Engine{Net: fake, Store: Store{Root: t.TempDir()}}
	plan, err := network.MakePriorityPlan(fake.State, "wired", "wifi")
	if err != nil {
		t.Fatal(err)
	}
	if err = engine.ApplyPriority(plan); err != nil {
		t.Fatal(err)
	}
	if fake.Sets != 1 {
		t.Fatalf("first apply sets=%d", fake.Sets)
	}
	fresh, err := network.MakePriorityPlan(fake.State, "wired", "wifi")
	if err != nil || !fresh.AlreadyApplied {
		t.Fatalf("fresh plan not detected as applied: %+v, %v", fresh, err)
	}
	if err = engine.ApplyPriority(fresh); err != nil {
		t.Fatal(err)
	}
	if fake.Sets != 1 {
		t.Fatalf("idempotent apply mutated metric again: %d", fake.Sets)
	}
}

func TestScheduledTaskXMLContainsAutoApplyAndHighestPrivilege(t *testing.T) {
	startup := WindowsStartup{Executable: `D:\test apps\Net Router.exe`, DataDir: t.TempDir()}
	path, err := startup.writeTaskXML()
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(path)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < 2 || binary.LittleEndian.Uint16(raw[:2]) != 0xFEFF {
		t.Fatal("task XML has no UTF-16 BOM")
	}
	units := make([]uint16, (len(raw)-2)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(raw[2+i*2:])
	}
	text := string(utf16.Decode(units))
	for _, expected := range []string{"<Command>" + startup.Executable + "</Command>", "<Arguments>--tray --auto-apply", "<RunLevel>HighestAvailable</RunLevel>", "<Delay>PT20S</Delay>"} {
		if !strings.Contains(text, expected) {
			t.Fatalf("task XML missing %q", expected)
		}
	}
	if strings.Contains(text, "<Arguments>\""+startup.Executable+"\"") {
		t.Fatal("task arguments repeat the executable path")
	}
}
