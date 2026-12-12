//go:build windows

package app

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
)

func freeManagedDNSPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

func managedDNSViewApp(t *testing.T, listen string) *App {
	t.Helper()
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.snapshot = fixture()
	settings := testSettingsBaseline()
	settings.ManagedDNS = ManagedDNSSettings{
		Enabled:                  true,
		ListenAddress:            listen,
		QueryTimeoutMilliseconds: 3000,
		MaxConcurrent:            64,
		MaxPublishedAddresses:    1024,
	}
	normalized, err := normalizeAppSettings(settings)
	if err != nil {
		t.Fatal(err)
	}
	a.applyAppSettings(normalized)
	t.Cleanup(resetManagedDNSViewCaches)
	resetManagedDNSViewCaches()
	return a
}

func managedDNSListenIssue(a *App) string {
	for _, issue := range a.settingsValidation() {
		if issue.Key == "managedDNSListen" {
			return issue.Message
		}
	}
	return ""
}

func TestManagedDNSViewListenValidation(t *testing.T) {
	port := freeManagedDNSPort(t)
	a := managedDNSViewApp(t, fmt.Sprintf("127.0.0.1:%d", port))
	if issue := managedDNSListenIssue(a); issue != "" {
		t.Fatalf("valid loopback listen address produced issue %q", issue)
	}

	cases := []struct {
		address string
		want    string
	}{
		{"", "请填写监听地址"},
		{"127.0.0.1", "IPv4 回环地址和固定端口"},
		{"0.0.0.0:5359", "IPv4 回环地址"},
		{"192.168.1.10:5359", "IPv4 回环地址"},
		{"[::1]:5359", "IPv4 回环地址"},
		{"127.0.0.1:0", "端口不能为 0"},
	}
	for _, testCase := range cases {
		a.managedDNSListen = testCase.address
		resetManagedDNSPortProbeCache()
		issue := managedDNSListenIssue(a)
		if !strings.Contains(issue, testCase.want) {
			t.Fatalf("address %q: issue %q does not mention %q", testCase.address, issue, testCase.want)
		}
	}
}

func TestManagedDNSViewListenPortConflict(t *testing.T) {
	port := freeManagedDNSPort(t)
	address := fmt.Sprintf("127.0.0.1:%d", port)
	a := managedDNSViewApp(t, address)
	resetManagedDNSPortProbeCache()
	if issue := managedDNSListenIssue(a); issue != "" {
		t.Fatalf("free port reported conflict: %q", issue)
	}

	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	resetManagedDNSPortProbeCache()
	issue := managedDNSListenIssue(a)
	if !strings.Contains(issue, "已被占用") || !strings.Contains(issue, fmt.Sprintf("%d", port)) {
		t.Fatalf("occupied port issue = %q", issue)
	}

	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	resetManagedDNSPortProbeCache()
	if issue := managedDNSListenIssue(a); issue != "" {
		t.Fatalf("released port still reported conflict: %q", issue)
	}
}

func TestManagedDNSViewDisabledClearsListenIssues(t *testing.T) {
	a := managedDNSViewApp(t, fmt.Sprintf("127.0.0.1:%d", freeManagedDNSPort(t)))
	a.managedDNSListen = "0.0.0.0:0"
	if issue := managedDNSListenIssue(a); issue == "" {
		t.Fatal("enabled invalid address produced no issue")
	}
	a.managedDNS = false
	if issue := managedDNSListenIssue(a); issue != "" {
		t.Fatalf("disabled managed DNS kept issue %q", issue)
	}
}

func TestManagedDNSViewShowsNotListeningWarning(t *testing.T) {
	a := managedDNSViewApp(t, fmt.Sprintf("127.0.0.1:%d", freeManagedDNSPort(t)))
	tester := ui.NewTester(a.view, 1180, 820)
	if err := tester.Click("设置"); err != nil {
		t.Fatal(err)
	}
	if err := tester.Click("网络与 DNS"); err != nil {
		t.Fatal(err)
	}
	texts := strings.Join(tester.Texts(), "\n")
	for _, want := range []string{"未在监听", "关闭此功能"} {
		if !strings.Contains(texts, want) {
			t.Fatalf("settings page is missing %q:\n%s", want, texts)
		}
	}
}

func TestManagedDNSViewShowsListeningStatus(t *testing.T) {
	address := fmt.Sprintf("127.0.0.1:%d", freeManagedDNSPort(t))
	a := managedDNSViewApp(t, address)
	settings := a.settingsDraft()
	if _, err := ensureManagedDNSRuntime(a.engine.Store.Root, settings, nil, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stopped := a.settingsDraft()
		stopped.ManagedDNS.Enabled = false
		if _, err := ensureManagedDNSRuntime(a.engine.Store.Root, stopped, nil, ""); err != nil {
			t.Errorf("stop managed DNS runtime: %v", err)
		}
		resetManagedDNSViewCaches()
	})

	status := a.managedDNSStatus()
	if !status.Listening || status.ActiveAddress != address {
		t.Fatalf("status = %+v, want listening on %s", status, address)
	}
	tester := ui.NewTester(a.view, 1180, 820)
	if err := tester.Click("设置"); err != nil {
		t.Fatal(err)
	}
	if err := tester.Click("网络与 DNS"); err != nil {
		t.Fatal(err)
	}
	texts := strings.Join(tester.Texts(), "\n")
	if !strings.Contains(texts, "监听中 "+address) {
		t.Fatalf("settings page is missing the listening address:\n%s", texts)
	}
	if !strings.Contains(texts, "已发布 0/1024") {
		t.Fatalf("settings page is missing the published count:\n%s", texts)
	}
}

func TestManagedDNSViewFailureSummary(t *testing.T) {
	a := managedDNSViewApp(t, fmt.Sprintf("127.0.0.1:%d", freeManagedDNSPort(t)))
	line := time.Now().Format(time.RFC3339) + " managed DNS failure domain=api.example.test phase=exchange error=upstream timeout\n"
	if err := os.WriteFile(filepath.Join(a.engine.Store.Root, "net-router.log"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	resetManagedDNSViewCaches()
	summary := managedDNSLastFailure(a.engine.Store.Root)
	if !strings.Contains(summary, "api.example.test") || !strings.Contains(summary, "上游应答失败") || !strings.Contains(summary, "upstream timeout") {
		t.Fatalf("failure summary = %q", summary)
	}
	if status := a.managedDNSStatus(); status.Failure != summary {
		t.Fatalf("status failure = %q, want %q", status.Failure, summary)
	}
	tester := ui.NewTester(a.view, 1180, 820)
	if err := tester.Click("设置"); err != nil {
		t.Fatal(err)
	}
	if err := tester.Click("网络与 DNS"); err != nil {
		t.Fatal(err)
	}
	texts := strings.Join(tester.Texts(), "\n")
	if !strings.Contains(texts, "最近失败：") || !strings.Contains(texts, "upstream timeout") {
		t.Fatalf("settings page is missing the failure summary:\n%s", texts)
	}
}

func TestManagedDNSViewIgnoresStaleFailure(t *testing.T) {
	root := t.TempDir()
	line := time.Now().Add(-time.Hour).Format(time.RFC3339) + " managed DNS failure domain=old.example.test phase=exchange error=stale\n"
	if err := os.WriteFile(filepath.Join(root, "net-router.log"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	resetManagedDNSViewCaches()
	if summary := managedDNSLastFailure(root); summary != "" {
		t.Fatalf("stale failure surfaced as %q", summary)
	}
}

func TestSettingsRedactedSubscriptionURL(t *testing.T) {
	credentialed := "https://user:pass@sub.example.com/api/sub?token=supersecret&name=x"
	detail := redactedSubscriptionURL(credentialed)
	for _, leaked := range []string{"supersecret", "token=", "user:pass"} {
		if strings.Contains(detail, leaked) {
			t.Fatalf("redacted URL %q leaks %q", detail, leaked)
		}
	}
	if !strings.Contains(detail, "sub.example.com") || !strings.Contains(detail, "/api/sub") {
		t.Fatalf("redacted URL %q lost its identifying parts", detail)
	}
	if detail := redactedSubscriptionURL("https://example.com/abcdef1234567890/sub"); strings.Contains(detail, "abcdef1234567890") {
		t.Fatalf("long token segment was not masked: %q", detail)
	}
	if detail := redactedSubscriptionURL("not a url"); detail != "已配置订阅地址" {
		t.Fatalf("unparsable URL detail = %q", detail)
	}
}
