package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"net-router/internal/network"
)

func TestIPv6RouteCheckDoesNotClaimExternalLeakTest(t *testing.T) {
	report := DiagnosticReport{}
	checkIPv6(&report, t.TempDir(), network.Snapshot{}, nil, AppSettings{})
	if len(report.Items) != 1 || report.Items[0].Status == "ok" || !strings.Contains(report.Items[0].Detail, "未执行外网") {
		t.Fatalf("empty routing table misreported as leak-free: %+v", report.Items)
	}
}

func TestProbeDownloadReportsHTTPFailureAndExplicitProxy(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("error response"))
	}))
	defer origin.Close()
	if got := ProbeDownload(context.Background(), origin.URL, 1024); !strings.Contains(got.Error, "503") {
		t.Fatalf("failed HTTP response counted as speed: %+v", got)
	}

	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("proxied content"))
	}))
	defer proxy.Close()
	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	got := probeDownloadWithProxy(context.Background(), "http://not-a-real-host.invalid/speed", 1024, proxyURL)
	if got.Error != "" || got.Bytes != int64(len("proxied content")) {
		t.Fatalf("explicit proxy was not used: %+v", got)
	}
}

func TestRunNetworkDiagnosticsUnreachableControllerAndMissingAdapters(t *testing.T) {
	closed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	unreachableURL := closed.URL
	closed.Close()

	root := t.TempDir()
	settings := AppSettings{ControllerURL: unreachableURL}
	if err := (AppSettingsStore{Root: root}).Save(settings); err != nil {
		t.Fatal(err)
	}
	scheme := &DesktopScheme{
		Name: "测试方案", Mode: "split",
		WiredID: "missing-wired", WifiID: "missing-wifi",
	}
	report := RunNetworkDiagnostics(root, scheme, settings, network.Snapshot{})
	byName := map[string]DiagnosticItem{}
	for _, item := range report.Items {
		byName[item.Name] = item
	}
	if got := byName["主线路"]; got.Status != "error" || !strings.Contains(got.Detail, "网卡不存在") {
		t.Fatalf("missing wired adapter not reported: %+v", got)
	}
	if got := byName["代理内核控制器"]; got.Status != "warn" {
		t.Fatalf("unreachable controller should be warn, got %+v", got)
	}
	if got := byName["fake-ip"]; !strings.Contains(got.Detail, "控制器不可访问") {
		t.Fatalf("fake-ip should report unreachable controller, got %+v", got)
	}
	if controllerReachableInReport(report) {
		t.Fatal("controllerReachableInReport should be false when controller is unreachable")
	}
}

func TestRunNetworkDiagnosticsFetchesControllerConfigsOnce(t *testing.T) {
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/configs" {
			hits++
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"dns":{"enhanced-mode":"fake-ip"}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	root := t.TempDir()
	settings := AppSettings{ControllerURL: server.URL}
	if err := (AppSettingsStore{Root: root}).Save(settings); err != nil {
		t.Fatal(err)
	}
	report := RunNetworkDiagnostics(root, nil, settings, network.Snapshot{})
	if hits != 1 {
		t.Fatalf("/configs hit %d times, want 1", hits)
	}
	if !controllerReachableInReport(report) {
		t.Fatalf("controller should be reachable: %+v", report.Items)
	}
	foundFakeIP := false
	for _, item := range report.Items {
		if item.Name == "fake-ip" && item.Status == "ok" {
			foundFakeIP = true
		}
	}
	if !foundFakeIP {
		t.Fatalf("expected fake-ip ok item, got %+v", report.Items)
	}
}

func TestCheckFakeIPFromConfigAcceptsRedirHost(t *testing.T) {
	report := &DiagnosticReport{}
	checkFakeIPFromConfig(report, map[string]json.RawMessage{
		"dns": json.RawMessage(`{"enhanced-mode":"redir-host"}`),
	}, nil)
	if len(report.Items) != 1 || report.Items[0].Status != "ok" || !strings.Contains(report.Items[0].Detail, "redir-host") {
		t.Fatalf("expected ok redir-host diagnostic, got %+v", report.Items)
	}
}
