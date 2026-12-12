//go:build windows

package app

import (
	"encoding/binary"
	"github.com/egoist/mygo/ui"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestStartupCommandPreservesSpacedPaths(t *testing.T) {
	s := WindowsStartup{Executable: `D:\test apps\Net Router.exe`, DataDir: `D:\test data\网络备份`}
	args, err := windows.DecomposeCommandLine(s.Command())
	if err != nil {
		t.Fatal(err)
	}
	if len(args) != 4 || args[0] != s.Executable || args[1] != "--tray" || args[2] != "--data-dir" || args[3] != s.DataDir {
		t.Fatalf("startup argument mismatch: %v", args)
	}
}

func TestDefaultDataDirUsesUserConfigWhenInstalled(t *testing.T) {
	configRoot, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(configRoot, "Net Router")
	if got := defaultDataDir(`D:\build\Net Router.exe`); got != want {
		t.Fatalf("default data dir=%q, want %q", got, want)
	}
}

func TestDefaultDataDirStaysInDevelopmentCheckout(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "mygo.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	executable := filepath.Join(root, "build", "windows-amd64", "Net Router.exe")
	if got, want := defaultDataDir(executable), filepath.Join(root, "data"); got != want {
		t.Fatalf("default data dir=%q, want %q", got, want)
	}
	configRoot, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	releaseExe := filepath.Join(root, "build", "release-0.10.2", "Net-Router-0.10.2-windows-amd64.exe")
	if got, want := defaultDataDir(releaseExe), filepath.Join(configRoot, "Net Router"); got != want {
		t.Fatalf("release artifact data dir=%q, want %q", got, want)
	}
}

func TestStartupControlAndFailureReadback(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	startup := &fakeStartup{}
	a.startup = startup
	a.snapshot = fixture()
	a.wired = "Ethernet"
	a.wifi = "WLAN"
	a.scheme = &DesktopScheme{Enabled: true, WiredID: "wired", WifiID: "wifi"}
	tester := ui.NewTester(a.view, 1180, 820)
	if err := tester.Click("设置"); err != nil {
		t.Fatal(err)
	}
	if err := tester.Click("开机自启（登录系统后自动启动）"); err != nil {
		t.Fatal(err)
	}
	if !startup.enabled || startup.calls != 1 || !a.startupEnabled {
		t.Fatal("startup enable switch not connected")
	}
	if err := tester.Click("开机自启（登录系统后自动启动）"); err != nil {
		t.Fatal(err)
	}
	if startup.enabled || startup.calls != 2 || a.startupEnabled {
		t.Fatal("startup disable switch not connected")
	}
	startup.fail = true
	if err := tester.Click("开机自启（登录系统后自动启动）"); err != nil {
		t.Fatal(err)
	}
	if a.startupEnabled || !strings.Contains(a.status, "失败") {
		t.Fatal("failed startup write shown as success")
	}
}

func TestTrayStartupUsesActualStateAndRefreshesMenu(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	startup := &fakeStartup{enabled: true}
	a.startup = startup
	a.scheme = &DesktopScheme{Enabled: true, WiredID: "wired", WifiID: "wifi"}
	a.newTrayMenu()
	// Cached UI state is stale; the action must toggle the Windows state.
	a.startupEnabled = false
	a.startupItem.Click(a.startupItem, nil)
	if startup.enabled || startup.calls != 1 || a.startupItem.IsChecked() || a.startupItem.Label != "开机启动" {
		t.Fatalf("tray did not disable actual startup state: %s", a.status)
	}
	a.startupItem.Click(a.startupItem, nil)
	if !startup.enabled || !a.startupItem.IsChecked() || a.startupItem.Label != "开机启动" {
		t.Fatalf("tray did not enable startup: %s", a.status)
	}
	startup.fail = true
	a.startupItem.Click(a.startupItem, nil)
	if !a.startupItem.IsChecked() || !strings.Contains(a.status, "失败") {
		t.Fatal("failed tray action did not restore actual checked state")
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
	for _, expected := range []string{"<Command>" + startup.Executable + "</Command>", "<Arguments>--tray --data-dir ", "<RunLevel>HighestAvailable</RunLevel>", "<Delay>PT20S</Delay>"} {
		if !strings.Contains(text, expected) {
			t.Fatalf("task XML missing %q", expected)
		}
	}
	if strings.Contains(text, "<Arguments>\""+startup.Executable+"\"") {
		t.Fatal("task arguments repeat the executable path")
	}
}
