package app

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestPrepareSubscriptionUsesDynamicResponseAndCache(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		call := calls.Add(1)
		fmt.Fprintf(w, "proxies:\n  - name: node-%d\n    type: vless\n    server: example.com\n    port: 443\n    uuid: test\nrules:\n  - MATCH,DIRECT\n", call)
	}))
	defer server.Close()
	root := t.TempDir()
	first, err := prepareSubscription(root, server.URL, "", true)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(first.Path)
	if !strings.Contains(string(raw), "node-1") {
		t.Fatal("first subscription response not cached")
	}
	cached, err := prepareSubscription(root, server.URL, "", false)
	if err != nil || !cached.FromCache {
		t.Fatalf("cache read=%+v err=%v", cached, err)
	}
	second, err := prepareSubscription(root, server.URL, "", true)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(second.Path)
	if !strings.Contains(string(raw), "node-2") {
		t.Fatal("forced refresh did not replace subscription cache")
	}
}

func TestSubscriptionRejectsInsecureRemoteURL(t *testing.T) {
	if _, err := prepareSubscription(t.TempDir(), "http://example.com/sub", "", true); err == nil {
		t.Fatal("insecure remote subscription accepted")
	}
}

func TestChangedSubscriptionNeverReusesPreviousSourceCache(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			http.Error(w, "offline", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintf(w, "proxies:\n  - {name: %s, type: direct}\n", strings.TrimPrefix(r.URL.Path, "/"))
	}))
	defer server.Close()
	root := t.TempDir()
	if _, err := prepareSubscription(root, server.URL+"/one", "", true); err != nil {
		t.Fatal(err)
	}
	if result, err := prepareSubscription(root, server.URL+"/fail", "", false); err == nil || result.Path != "" {
		t.Fatal("old subscription reused for failed new source", result, err)
	}
	result, err := prepareSubscription(root, server.URL+"/two", "", false)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(result.Path)
	if result.FromCache || !strings.Contains(string(raw), "name: two") {
		t.Fatal("changed URL reused old cache", string(raw))
	}
}

func TestPrepareSubscriptionSupportsBase64Payload(t *testing.T) {
	payload := "cHJveGllczoKICAtIG5hbWU6IG9uZQogICAgdHlwZTogdmxlc3MKICAgIHNlcnZlcjogZXhhbXBsZS5jb20KICAgIHBvcnQ6IDQ0MwogICAgdXVpZDogdGVzdAo="
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(payload))
	}))
	defer server.Close()
	result, err := prepareSubscription(t.TempDir(), server.URL, "", true)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Clean(result.Path))
	if !strings.Contains(string(raw), "proxies:") {
		t.Fatal("base64 payload not decoded")
	}
}

func TestDownloadSubscriptionRejectsInsecureRedirect(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.invalid/sub.yaml", http.StatusFound)
	}))
	defer server.Close()
	if _, err := downloadSubscription(server.URL); err == nil {
		t.Fatal("expected redirect to insecure remote HTTP URL to be rejected")
	}
}
