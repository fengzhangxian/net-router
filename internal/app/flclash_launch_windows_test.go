package app

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLaunchDiscoveryPriorityAndConfiguredName(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "custom.exe")
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	running := func(name string) string {
		calls++
		if name != "custom.exe" {
			t.Fatalf("name=%s", name)
		}
		return path
	}
	installed := func(name string) string { t.Fatal("unexpected registry lookup"); return "" }
	got := discoverProxyExecutable(AppSettings{ProxyExecutablePath: path}, running, installed)
	if got != path || calls != 0 {
		t.Fatalf("explicit path=%s calls=%d", got, calls)
	}
	got = discoverProxyExecutable(AppSettings{ProxyExecutableName: "custom.exe"}, running, installed)
	if got != path || calls != 1 {
		t.Fatalf("process path=%s calls=%d", got, calls)
	}
	got = discoverProxyExecutable(AppSettings{ProxyExecutableName: "custom.exe"}, func(string) string { return "" }, running)
	if got != path || calls != 2 {
		t.Fatalf("installed path=%s calls=%d", got, calls)
	}
}

func TestLaunchRegistryExecutableParsing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "custom.exe")
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{path, `"` + path + `",0`, path + ",-1"} {
		if got := proxyRegistryExecutable(value, "custom.exe"); got != path {
			t.Fatalf("%q => %q", value, got)
		}
	}
	if got := proxyRegistryExecutable(path, "other.exe"); got != "" {
		t.Fatal(got)
	}
}

func TestLaunchDiscoveryRejectsInvalidName(t *testing.T) {
	for _, name := range []string{"../custom.exe", `C:\custom.exe`, "custom.cmd"} {
		fail := func(string) string { t.Fatal("invalid name reached discovery"); return "" }
		if got := discoverProxyExecutable(AppSettings{ProxyExecutableName: name}, fail, fail); got != "" {
			t.Fatal(got)
		}
	}
}
