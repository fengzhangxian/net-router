//go:build windows

package app

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"net-router/internal/logging"
)

const sensitiveTestSecret = "TEST-SECRET-4b1d"
const sensitiveTestToken = "TEST-TOKEN-9c2e"

func assertSensitiveOutput(t *testing.T, output string) {
	t.Helper()
	for _, value := range []string{sensitiveTestSecret, sensitiveTestToken, "TEST-USER", "TEST-PASSWORD"} {
		if strings.Contains(output, value) {
			t.Errorf("sensitive output contains fixed test credential %q", value)
		}
	}
}

func TestSensitiveManagedDNSFailureCallback(t *testing.T) {
	root := t.TempDir()
	// The running installation registers the controller secret when settings
	// load; mirror that registration so the bare-secret case is exercised.
	logging.RememberSecret(sensitiveTestSecret)
	runtime := &managedDNSRuntime{root: root, appSettings: AppSettings{ControllerSecret: sensitiveTestSecret}}
	// Exercise reportFailure -> FailureLog -> runtime log sink without binding a
	// DNS socket or touching Windows routes. Production currently logs exchange
	// and prepare directly; this tests the callback's minimum constructible path.
	server := &ManagedDNSServer{config: ManagedDNSConfig{FailureLog: func(stage string, err error) {
		runtime.logFailure("example.invalid", stage, err)
	}}}
	t.Cleanup(func() {
		managedDNSFailureLogs.Lock()
		defer managedDNSFailureLogs.Unlock()
		delete(managedDNSFailureLogs.last, root+"|exchange")
		delete(managedDNSFailureLogs.last, root+"|prepare")
	})
	// The bare secret in the first clause has no key for the logger to recognize:
	// only the registered-secret redaction can remove it.
	failure := errors.New("controller rejected " + sensitiveTestSecret + " for Authorization: Bearer " + sensitiveTestSecret +
		" https://TEST-USER:TEST-PASSWORD@example.invalid/?token=" + sensitiveTestToken)
	server.reportFailure("exchange", failure)
	server.reportFailure("exchange", failure)
	server.reportFailure("prepare", failure)
	raw, err := os.ReadFile(filepath.Join(root, "net-router.log"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	assertSensitiveOutput(t, text)
	if strings.Count(text, "phase=exchange") != 1 || strings.Count(text, "phase=prepare") != 1 {
		t.Error("expected one log for each stage; repeated stage must be throttled")
	}
}

func TestSensitiveApplyJournal(t *testing.T) {
	root := t.TempDir()
	tx, err := beginApplyTransaction(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The journal accepts arbitrary step errors, including controller/upstream
	// failures. This deliberately asserts the sink's required security boundary.
	failure := errors.New("Authorization: Bearer " + sensitiveTestSecret + " https://example.invalid/?token=" + sensitiveTestToken)
	if err = tx.Step("test failure", func() error { return failure }); !errors.Is(err, failure) {
		t.Fatal("expected original step failure")
	}
	raw, err := os.ReadFile(filepath.Join(root, applyJournalFileName))
	if err != nil {
		t.Fatal(err)
	}
	assertSensitiveOutput(t, string(raw))
	var state applyJournalState
	if err = json.Unmarshal(raw, &state); err != nil {
		t.Fatal(err)
	}
	if len(state.Steps) != 1 || state.Steps[0].Name != "test failure" || state.Steps[0].Status != "failed" {
		t.Fatalf("journal lost the step identity: %+v", state.Steps)
	}
	detail := state.Steps[0].Detail
	if !strings.Contains(detail, "Authorization") || !strings.Contains(detail, "example.invalid") {
		t.Errorf("journal detail lost diagnostic context: %q", detail)
	}
	if strings.ContainsAny(detail, "\r\n") || len(detail) > logging.RedactionOutputLimit {
		t.Errorf("journal detail is not normalized: %q", detail)
	}
}

func TestSensitiveConfigurationHistoryBundle(t *testing.T) {
	root := t.TempDir()
	// Exercise the exact bundle function and allowlist used by history; avoid
	// networkRunner and GUI initialization. Only synthetic settings are written.
	if err := (AppSettingsStore{Root: root}).Save(AppSettings{ControllerSecret: sensitiveTestSecret}); err != nil {
		t.Fatal(err)
	}
	raw, err := createConfigurationBundleForFiles(root, configurationHistoryFiles)
	if err != nil {
		t.Fatal(err)
	}
	archive, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	entries := make(map[string]string, len(archive.File))
	for _, file := range archive.File {
		reader, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(reader)
		_ = reader.Close()
		if err != nil {
			t.Fatal(err)
		}
		entries[file.Name] = string(content)
		t.Run(file.Name, func(t *testing.T) { assertSensitiveOutput(t, string(content)) })
	}
	settingsEntry, ok := entries[appSettingsFileName]
	if !ok {
		t.Fatal("history bundle is missing app-settings.json")
	}
	if !strings.Contains(settingsEntry, `"ControllerSecret"`) {
		t.Error("history bundle dropped the ControllerSecret key instead of blanking it")
	}
	var settings AppSettings
	if err = json.Unmarshal([]byte(settingsEntry), &settings); err != nil {
		t.Fatal(err)
	}
	if settings.ControllerSecret != "" {
		t.Errorf("history bundle keeps a controller secret: %q", settings.ControllerSecret)
	}
	var manifest configurationBundleManifest
	if err = json.Unmarshal([]byte(entries[configurationManifestName]), &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Notice == "" {
		t.Error("history bundle manifest does not explain the removed credential")
	}
}

func TestSensitiveConfigurationBundleExport(t *testing.T) {
	root := t.TempDir()
	if err := (AppSettingsStore{Root: root}).Save(AppSettings{
		ControllerURL:    "http://127.0.0.1:19090",
		ControllerSecret: sensitiveTestSecret,
	}); err != nil {
		t.Fatal(err)
	}
	credentialedURL := "https://TEST-USER:TEST-PASSWORD@sub.example.invalid/api/sub?token=" + sensitiveTestToken
	if err := (SchemeStore{Root: root}).Save(DesktopScheme{
		Version: 4, WiredID: "wired-id", WifiID: "wifi-id", WiredName: "以太网", WifiName: "WLAN", Mode: "split",
		SubscriptionURL: credentialedURL,
		Subscriptions:   []SubscriptionSource{{ID: "sub-1", Name: "主力", URL: credentialedURL, Enabled: true}},
	}); err != nil {
		t.Fatal(err)
	}
	raw, err := createConfigurationBundle(root)
	if err != nil {
		t.Fatal(err)
	}
	archive, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	entries := make(map[string]string, len(archive.File))
	for _, file := range archive.File {
		reader, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(reader)
		_ = reader.Close()
		if err != nil {
			t.Fatal(err)
		}
		entries[file.Name] = string(content)
		assertSensitiveOutput(t, string(content))
	}
	schemeEntry := entries[schemeFileName]
	if strings.Contains(schemeEntry, "token=") || strings.Contains(schemeEntry, "TEST-USER") {
		t.Errorf("export keeps subscription credentials: %s", schemeEntry)
	}
	var manifest configurationBundleManifest
	if err = json.Unmarshal([]byte(entries[configurationManifestName]), &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Notice == "" {
		t.Error("export manifest does not explain the removed credential")
	}

	// The archive must stay restorable; only the credential is gone.
	target := t.TempDir()
	if _, err = restoreConfigurationBundle(target, writeSensitiveArchive(t, raw)); err != nil {
		t.Fatal(err)
	}
	restoredSettings, err := (AppSettingsStore{Root: target}).Load()
	if err != nil {
		t.Fatal(err)
	}
	if restoredSettings.ControllerSecret != "" {
		t.Fatalf("restored settings keep a secret: %+v", restoredSettings)
	}
	restoredScheme, err := (SchemeStore{Root: target}).Load()
	if err != nil || restoredScheme == nil {
		t.Fatalf("restored scheme: %v %v", restoredScheme, err)
	}
}

func writeSensitiveArchive(t *testing.T, raw []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "export.zip")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSanitizeConfigurationFileRedactsRouteRulesAndAppSettingsURLs(t *testing.T) {
	routeRaw, err := json.Marshal(RouteRulesState{
		Version: 1,
		Rules: []RouteRule{
			{
				ID:    "r1",
				Match: "corp.example.invalid",
				Kind:  "domain",
				DNS:   "https://TEST-USER:TEST-PASSWORD@doh.example.invalid/subscribe/a1b2c3d4e5f60718?token=" + sensitiveTestToken,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sanitizedRoutes := string(sanitizeConfigurationFile(routeRulesFileName, routeRaw))
	assertSensitiveOutput(t, sanitizedRoutes)
	if strings.Contains(sanitizedRoutes, "a1b2c3d4e5f60718") || strings.Contains(sanitizedRoutes, "token=") {
		t.Fatalf("route-rules.json kept URL token: %s", sanitizedRoutes)
	}
	if !strings.Contains(sanitizedRoutes, "https://doh.example.invalid/subscribe/<secret>") {
		t.Fatalf("route-rules.json lost sanitized DoH host/path: %s", sanitizedRoutes)
	}

	settingsRaw, err := json.Marshal(AppSettings{
		Version:             appSettingsVersion,
		ControllerURL:       "https://TEST-USER:TEST-PASSWORD@ctrl.example.invalid:9090?token=" + sensitiveTestToken,
		ControllerSecret:    sensitiveTestSecret,
		DiagnosticsDelayURL: "https://delay.example.invalid/api/a1b2c3d4e5f60718?token=" + sensitiveTestToken,
		DiagnosticsSpeedURL: "https://speed.example.invalid/link/AbCdEfGh12345678?key=" + sensitiveTestToken,
		DNS: &DNSSettings{
			DirectServers: "https://doh.example.invalid/dns-query?token=" + sensitiveTestToken,
			NodeServers:   "https://TEST-USER:TEST-PASSWORD@node-doh.example.invalid/dns-query",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sanitizedSettings := string(sanitizeConfigurationFile(appSettingsFileName, settingsRaw))
	assertSensitiveOutput(t, sanitizedSettings)
	for _, leaked := range []string{"a1b2c3d4e5f60718", "AbCdEfGh12345678", "token=", "key="} {
		if strings.Contains(sanitizedSettings, leaked) {
			t.Fatalf("app-settings.json leaked %q: %s", leaked, sanitizedSettings)
		}
	}
}
