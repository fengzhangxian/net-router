package app

import (
	"os"
	"testing"
)

func TestAppSettingsStripsLegacyFlClashFieldsAndKeepsWifiSSID(t *testing.T) {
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
	if got.FlClashExePath != "" || got.AutoStartFlClash ||
		got.WifiAutoConnectSSID != "office-wifi" || !got.AutoConnectWifi {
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
