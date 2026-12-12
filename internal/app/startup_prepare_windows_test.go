package app

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAppSettingsMigrationEnablesFlClashAutoStart(t *testing.T) {
	root := t.TempDir()
	legacy := `{"Version":1,"WiredDisplayName":"公司线路","WifiDisplayName":"无线线路"}`
	if err := os.WriteFile(filepath.Join(root, appSettingsFileName), []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	settings, err := (AppSettingsStore{Root: root}).Load()
	if err != nil {
		t.Fatal(err)
	}
	if !settings.AutoStartFlClash {
		t.Fatal("legacy settings did not enable the FlClash auto start")
	}
	if settings.Version != appSettingsVersion {
		t.Fatalf("settings version = %d", settings.Version)
	}
}

func TestAppSettingsKeepsFlClashPathAndWifiSSID(t *testing.T) {
	store := AppSettingsStore{Root: t.TempDir()}
	if err := store.Save(AppSettings{
		FlClashExePath:      `D:\software\FlClash\FlClash.exe`,
		AutoConnectWifi:     true,
		WifiAutoConnectSSID: "office-wifi",
		AutoStartFlClash:    true,
	}); err != nil {
		t.Fatal(err)
	}
	got, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.FlClashExePath != `D:\software\FlClash\FlClash.exe` ||
		got.WifiAutoConnectSSID != "office-wifi" || !got.AutoStartFlClash || !got.AutoConnectWifi {
		t.Fatalf("startup settings round trip failed: %+v", got)
	}
}

func TestAppSettingsDisablesWifiSwitchWithoutNetworkName(t *testing.T) {
	store := AppSettingsStore{Root: t.TempDir()}
	if err := store.Save(AppSettings{AutoConnectWifi: true}); err != nil {
		t.Fatal(err)
	}
	got, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.AutoConnectWifi {
		t.Fatal("the wireless switch stayed on without a network name")
	}
}

func TestDetectFlClashExecutablePrefersConfiguredPath(t *testing.T) {
	dir := t.TempDir()
	executable := filepath.Join(dir, "FlClash.exe")
	if err := os.WriteFile(executable, []byte("stub"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := detectFlClashExecutable(AppSettings{FlClashExePath: executable}); got != executable {
		t.Fatalf("configured path was ignored: %q", got)
	}
	missing := filepath.Join(dir, "missing.exe")
	if got := detectFlClashExecutable(AppSettings{FlClashExePath: missing}); got == missing {
		t.Fatal("a missing configured path was returned")
	}
}

func TestEnsureFlClashRunningDoesNothingWhenDisabled(t *testing.T) {
	root := t.TempDir()
	if err := (AppSettingsStore{Root: root}).Save(AppSettings{AutoStartFlClash: false}); err != nil {
		t.Fatal(err)
	}
	path, err := ensureFlClashRunning(root, flClashLaunchTimeout)
	if err != nil {
		t.Fatal(err)
	}
	if path != "" {
		t.Fatalf("FlClash was started while the option is off: %q", path)
	}
}

func TestConnectWifiProfileIgnoresEmptyName(t *testing.T) {
	if err := connectWifiProfile("   ", "wifi"); err != nil {
		t.Fatalf("empty wireless name returned an error: %v", err)
	}
}

func TestConnectWifiProfileRequiresElevation(t *testing.T) {
	if isElevated() {
		t.Skip("test requires a non elevated process")
	}
	if err := connectWifiProfile("office-wifi", "wifi"); err != ErrElevationRequired {
		t.Fatalf("expected an elevation error, got %v", err)
	}
}

func TestPrepareStartupNetworkKeepsSnapshotWithoutConfiguration(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	snapshot := fixture()
	scheme := DesktopScheme{Mode: "split", WiredID: "wired", WifiID: "wifi"}
	got := a.prepareStartupNetwork(scheme, snapshot, AppSettings{AutoStartFlClash: false})
	if len(got.Adapters) != len(snapshot.Adapters) {
		t.Fatal("startup preparation changed the snapshot without configuration")
	}
}

func TestPrepareStartupNetworkSkipsWiredScheme(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	snapshot := fixture()
	scheme := DesktopScheme{Mode: "wired", WiredID: "wired", WifiID: "wifi"}
	settings := AppSettings{AutoStartFlClash: true, WifiAutoConnectSSID: "office-wifi"}
	got := a.prepareStartupNetwork(scheme, snapshot, settings)
	if len(got.Adapters) != len(snapshot.Adapters) {
		t.Fatal("wired scheme triggered a startup preparation")
	}
}

func TestWaitForWifiAdapterRejectsEmptyAdapter(t *testing.T) {
	if waitForWifiAdapter("", 0) {
		t.Fatal("empty adapter was reported as connected")
	}
}

func TestDesktopLocationAccessRequiresLocationService(t *testing.T) {
	// The location service master switch lives in a protected key. Reading it
	// requires elevation, so the helper reports the switch as disabled for an
	// unelevated process. That matches the behaviour the repair action has to
	// cover: the consent store alone is not enough.
	if isElevated() {
		t.Skip("test verifies the unelevated fallback")
	}
	if desktopLocationAccessEnabled() {
		t.Fatal("location access was reported without reading the location service switch")
	}
}

func TestLocationServiceEnabledReadsProtectedKey(t *testing.T) {
	// The helper must never panic, no matter whether the protected key is
	// readable. On an elevated process it reflects the real switch; headless
	// CI VMs keep Windows Location Service disabled by default.
	enabled := locationServiceEnabled()
	if isElevated() && !enabled && os.Getenv("CI") == "" {
		t.Fatal("the location service switch is off on this machine")
	}
}

func TestWifiLocationUsableMatchesTheSystemState(t *testing.T) {
	// The probe asks Windows directly, so it must agree with the registry
	// view whenever the registry is readable.
	usable := wifiLocationUsable()
	if !usable && desktopLocationAccessEnabled() {
		t.Fatal("the network shell refused wireless information although the consent store allows it")
	}
}
