package app

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProviderDataDirectoryPrecedesLegacyFallback(t *testing.T) {
	providerDir := t.TempDir()
	dataRoot := t.TempDir()
	relative := filepath.Join("sub", "provider.yaml")
	if err := os.MkdirAll(filepath.Join(providerDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(providerDir, relative), []byte("proxies: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	candidates := providerPathCandidates(relative, dataRoot, providerDir)
	if len(candidates) == 0 || candidates[0] != filepath.Join(providerDir, relative) {
		t.Fatalf("candidates=%v", candidates)
	}
	for _, candidate := range candidates[1:] {
		if candidate == candidates[0] {
			t.Fatalf("duplicate candidate %q", candidate)
		}
	}
	if got := providerPathCandidates("", dataRoot, providerDir); got != nil {
		t.Fatalf("empty path should yield no candidates: %v", got)
	}
	absolute := filepath.Join(providerDir, relative)
	if got := providerPathCandidates(absolute, dataRoot, providerDir); len(got) != 1 || got[0] != absolute {
		t.Fatalf("absolute path must not be expanded: %v", got)
	}
	if got := providerPathCandidates(relative, "", ""); len(got) != 1 {
		t.Fatalf("legacy fallback only: %v", got)
	}
}

func TestSettingsProxyDataDirectoryValidation(t *testing.T) {
	for _, invalid := range []string{"relative\\dir", "C:\\bad\nname", "C:\\" + string(make([]rune, 300))} {
		if _, err := normalizeProxyTunnelSettings(AppSettings{ProxyDataDirectory: invalid}); err == nil {
			t.Errorf("%q: expected error", invalid)
		}
	}
	settings, err := normalizeProxyTunnelSettings(AppSettings{ProxyDataDirectory: "  C:\\Users\\Example\\ProxyData  "})
	if err != nil || settings.ProxyDataDirectory != "C:\\Users\\Example\\ProxyData" {
		t.Fatalf("normalize: %q %v", settings.ProxyDataDirectory, err)
	}
	store := AppSettingsStore{Root: t.TempDir()}
	saved, err := store.Load()
	if err != nil || saved.ProxyDataDirectory != "" {
		t.Fatalf("default: %+v %v", saved, err)
	}
	saved.ProxyDataDirectory = "C:\\Users\\Example\\ProxyData"
	if err := store.Save(saved); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Load()
	if err != nil || loaded.ProxyDataDirectory != "C:\\Users\\Example\\ProxyData" {
		t.Fatalf("roundtrip: %q %v", loaded.ProxyDataDirectory, err)
	}
	a := &App{appSettings: loaded, proxyDataDirectory: "relative", settingsBaselineSet: true}
	if message := settingsIssueFor(a.settingsValidation(), "proxyDiscovery"); message == "" {
		t.Fatal("expected inline validation message")
	}
}

func TestDiagnosticsTargetsAreConfigurable(t *testing.T) {
	for _, invalid := range []string{"https://example.com/probe", "example.com/path", "ftp://example.com"} {
		if _, err := normalizeDiagnosticsSettings(AppSettings{DiagnosticsDNSHost: invalid}); err == nil {
			t.Errorf("dns host %q: expected error", invalid)
		}
	}
	for _, invalid := range []string{"example.com", "ftp://example.com/reset", "https://"} {
		if _, err := normalizeDiagnosticsSettings(AppSettings{DiagnosticsDelayURL: invalid}); err == nil {
			t.Errorf("delay url %q: expected error", invalid)
		}
	}
	settings, err := normalizeDiagnosticsSettings(AppSettings{
		DiagnosticsDNSHost:  " probe.example.com ",
		DiagnosticsDelayURL: " https://probe.example.com/204 ",
		DiagnosticsMTUHost:  "mtu.example.com",
		DiagnosticsSpeedURL: "https://speed.example.com/down",
	})
	if err != nil {
		t.Fatal(err)
	}
	if settings.DiagnosticsDNSHost != "probe.example.com" || settings.DiagnosticsDelayURL != "https://probe.example.com/204" {
		t.Fatalf("normalize=%+v", settings)
	}
	if got := diagnosticsDNSHost(settings); got != "probe.example.com" {
		t.Fatalf("dns host=%q", got)
	}
	if got := diagnosticsDelayURL(settings); got != "https://probe.example.com/204" {
		t.Fatalf("delay url=%q", got)
	}
	// Built-in hosts are only fallbacks.
	if got := diagnosticsDNSHost(AppSettings{}); got != defaultDiagnosticsDNSHost {
		t.Fatalf("default dns host=%q", got)
	}
	if got := diagnosticsDelayURL(AppSettings{}); got != defaultDiagnosticsDelayURL {
		t.Fatalf("default delay url=%q", got)
	}
	store := AppSettingsStore{Root: t.TempDir()}
	saved, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	saved.DiagnosticsDNSHost = "probe.example.com"
	saved.DiagnosticsDelayURL = "https://probe.example.com/204"
	if err := store.Save(saved); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Load()
	if err != nil || loaded.DiagnosticsDNSHost != "probe.example.com" || loaded.DiagnosticsDelayURL != "https://probe.example.com/204" {
		t.Fatalf("roundtrip: %+v %v", loaded, err)
	}
}
