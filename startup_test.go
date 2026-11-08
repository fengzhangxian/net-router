package main

import (
	"errors"
	"github.com/egoist/mygo/ui"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeStartup struct {
	enabled bool
	calls   int
	fail    bool
}

func (s *fakeStartup) Enabled() (bool, error) { return s.enabled, nil }
func (s *fakeStartup) SetEnabled(value bool) error {
	s.calls++
	if s.fail {
		return errors.New("simulated registry failure")
	}
	s.enabled = value
	return nil
}

func TestStartupCommandPreservesSpacedPaths(t *testing.T) {
	s := WindowsStartup{Executable: `D:\test apps\Net Router.exe`, DataDir: `D:\test data\网络备份`}
	args, err := windows.DecomposeCommandLine(s.Command())
	if err != nil {
		t.Fatal(err)
	}
	if len(args) != 5 || args[0] != s.Executable || args[1] != "--tray" || args[2] != "--auto-apply" || args[3] != "--data-dir" || args[4] != s.DataDir {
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
	if err := tester.Click("登录 Windows 后自动应用 Net Router 方案"); err != nil {
		t.Fatal(err)
	}
	if !startup.enabled || startup.calls != 1 || !a.startupEnabled {
		t.Fatal("startup enable switch not connected")
	}
	if err := tester.Click("登录 Windows 后自动应用 Net Router 方案"); err != nil {
		t.Fatal(err)
	}
	if startup.enabled || startup.calls != 2 || a.startupEnabled {
		t.Fatal("startup disable switch not connected")
	}
	startup.fail = true
	if err := tester.Click("登录 Windows 后自动应用 Net Router 方案"); err != nil {
		t.Fatal(err)
	}
	if a.startupEnabled || !strings.Contains(a.status, "失败") {
		t.Fatal("failed startup write shown as success")
	}
}
