//go:build windows

package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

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
