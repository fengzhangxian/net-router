package app

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf8"
)

func TestDecodeConsoleTextFallsBackSafely(t *testing.T) {
	// GBK bytes for "需要拆分" must decode when the OEM page can read them.
	gbk := []byte{0xD0, 0xE8, 0xD2, 0xAA, 0xB2, 0xF0, 0xB7, 0xD6}
	if got := decodeWindowsConsoleText(gbk); got == string(gbk) || !utf8.ValidString(got) {
		t.Fatalf("GBK text not decoded to valid UTF-8: %q", got)
	}
	// Undecodable bytes must never reach the UI as invalid UTF-8.
	garbage := []byte{0x81, 0x20, 0xFF, 0xFE, 0x00, 0x13}
	got := decodeWindowsConsoleText(garbage)
	if !utf8.ValidString(got) {
		t.Fatalf("decode returned invalid UTF-8: %q", got)
	}
}

func TestCompanyDNSFollowsCurrentLineUnlessManual(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters[0].DNS = []string{"192.168.30.1"}
	snapshot.Adapters[1].DNS = []string{"192.168.43.1"}
	scheme := DesktopScheme{WiredID: "wired", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN", CompanyDNS: "192.168.30.1"}
	if got := effectiveCompanyDNS(scheme, snapshot, "split"); got != "192.168.30.1" {
		t.Fatalf("split fallback dns=%s", got)
	}
	if got := effectiveCompanyDNS(scheme, snapshot, "wifi"); got != "192.168.43.1" {
		t.Fatalf("wifi fallback did not follow the wireless line: %s", got)
	}
	// A different network: the stored office address must not be reused.
	snapshot.Adapters[0].DNS = []string{"192.168.1.1"}
	if got := effectiveCompanyDNS(scheme, snapshot, "split"); got != "192.168.1.1" {
		t.Fatalf("fallback did not update after changing networks: %s", got)
	}
	scheme.CompanyDNSManual = true
	if got := effectiveCompanyDNS(scheme, snapshot, "split"); got != "192.168.30.1" {
		t.Fatalf("manual fallback dns overridden: %s", got)
	}
}

func TestSubscriptionRollbackAcceptsLegacyIdentityRecord(t *testing.T) {
	root := t.TempDir()
	url := "https://example.com/sub"
	identity := "url:" + url
	current := []byte("proxies:\n  - {name: new, type: direct}\n")
	previous := []byte("proxies:\n  - {name: old, type: direct}\n")
	if err := os.WriteFile(filepath.Join(root, subscriptionCacheFileName), current, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, subscriptionPreviousFileName), previous, 0o600); err != nil {
		t.Fatal(err)
	}
	// 0.3.x 记录 sha256(URL)，升级后第一次更新写入 sha256("url:"+URL)。
	legacy := sha256.Sum256([]byte(url))
	if err := os.WriteFile(filepath.Join(root, subscriptionPreviousIdentityFileName), []byte(fmt.Sprintf("%x", legacy)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, subscriptionSourceFileName), []byte(subscriptionSourceHash(identity)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := rollbackMergedSubscription(root, identity); err != nil {
		t.Fatalf("旧版身份记录被误判为订阅源变更：%v", err)
	}
	restored, err := os.ReadFile(filepath.Join(root, subscriptionCacheFileName))
	if err != nil || string(restored) != string(previous) {
		t.Fatalf("回滚未恢复上一版：%v\n%s", err, restored)
	}
}

func TestSubscriptionRollbackRejectsDifferentSource(t *testing.T) {
	root := t.TempDir()
	url := "https://example.com/sub"
	if err := os.WriteFile(filepath.Join(root, subscriptionPreviousFileName), []byte("proxies:\n  - {name: old, type: direct}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := subscriptionSourceHash("url:https://other.example/sub")
	if err := os.WriteFile(filepath.Join(root, subscriptionSourceFileName), []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, subscriptionPreviousIdentityFileName), []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := rollbackMergedSubscription(root, "url:"+url); err == nil {
		t.Fatal("其他订阅源的身份记录被接受")
	}
}

func TestSubscriptionSourceCanBeEdited(t *testing.T) {
	app := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	app.snapshot = fixture()
	app.wired, app.wifi = "Ethernet", "WLAN"
	app.subscriptions = normalizeSubscriptionSources([]SubscriptionSource{
		{Name: "主订阅", URL: "https://old.example/sub", Enabled: true, Priority: 1},
	})
	app.editSubscriptionSource(0)
	if app.subscriptionFormURL != "https://old.example/sub" {
		t.Fatalf("edit did not load the URL: %q", app.subscriptionFormURL)
	}
	app.subscriptionFormURL = "https://new.example/sub"
	app.addSubscriptionSource()
	if len(app.subscriptions) != 1 || app.subscriptions[0].URL != "https://new.example/sub" {
		t.Fatalf("edit did not replace the source: %+v", app.subscriptions)
	}
	if app.subscriptionEditingID != "" || app.subscriptionFormURL != "" {
		t.Fatal("edit state was not cleared")
	}
}
