package app

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestTransformProfileAcceptsProxyProviders(t *testing.T) {
	raw := []byte(`
proxies: []
proxy-providers:
  provider-a:
    type: http
    url: https://provider.invalid/config.yaml
    path: ./provider-a.yaml
proxy-groups:
  - name: PROXY
    type: select
    use:
      - provider-a
rules:
  - MATCH,PROXY
`)
	options := ProfileOptions{
		Mode: "split", Wifi: "WLAN", Wired: "Ethernet", CompanyDNS: "192.168.30.1",
		Exclusions: "192.168.30.0/24",
	}
	if _, _, err := TransformProfile(raw, options); err != nil {
		t.Fatalf("provider-only profile rejected: %v", err)
	}
}

func TestTransformProfileBindsProviderOverrideToWifi(t *testing.T) {
	raw := []byte(`
proxy-providers:
  provider-a:
    type: http
    url: https://provider.invalid/config.yaml
proxy-groups:
  - name: PROXY
    type: select
    use: [provider-a]
rules:
  - MATCH,PROXY
`)
	options := ProfileOptions{Mode: "split", Wifi: "WLAN", Wired: "Ethernet", CompanyDNS: "192.168.30.1"}
	out, _, err := TransformProfile(raw, options)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err = yaml.Unmarshal(out, &parsed); err != nil {
		t.Fatal(err)
	}
	providers := parsed["proxy-providers"].(map[string]any)
	override := providers["provider-a"].(map[string]any)["override"].(map[string]any)
	if override["interface-name"] != "WLAN" {
		t.Fatalf("provider override missing wifi binding: %+v", override)
	}
}

func TestTransformProfileRebindsProviderOverrideOnWiredFallback(t *testing.T) {
	raw := []byte(`
proxy-providers:
  provider-a:
    type: http
    url: https://provider.invalid/config.yaml
    override:
      interface-name: WLAN
proxy-groups:
  - name: PROXY
    type: select
    use: [provider-a]
rules:
  - MATCH,PROXY
`)
	out, _, err := TransformProfile(raw, ProfileOptions{
		Mode: "wired", Wifi: "WLAN", Wired: "Ethernet", CompanyDNS: "192.0.2.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err = yaml.Unmarshal(out, &parsed); err != nil {
		t.Fatal(err)
	}
	providers := parsed["proxy-providers"].(map[string]any)
	override := providers["provider-a"].(map[string]any)["override"].(map[string]any)
	if override["interface-name"] != "Ethernet" {
		t.Fatalf("wired fallback retained stale provider interface: %+v", override)
	}
}

func TestProviderServerCacheRespectsTTL(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = writer.Write([]byte("proxies:\n  - name: node-a\n    type: vmess\n    server: 203.0.113.10\n"))
	}))
	defer server.Close()
	root := t.TempDir()
	raw := []byte("proxy-providers:\n  provider-a:\n    type: http\n    url: " + server.URL + "\n")
	for i := 0; i < 2; i++ {
		if servers := providerServerCandidates(raw, root, ""); len(servers) != 1 {
			t.Fatalf("servers = %v", servers)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("provider fetched %d times, expected one within cache TTL", calls.Load())
	}
	old := time.Now().Add(-subscriptionCacheTTL - time.Minute)
	if err := os.Chtimes(providerCachePath(root, server.URL), old, old); err != nil {
		t.Fatal(err)
	}
	if servers := providerServerCandidates(raw, root, ""); len(servers) != 1 || calls.Load() != 2 {
		t.Fatalf("expired cache not refreshed: calls=%d", calls.Load())
	}
}

func TestProviderServerCandidatesFetchesHTTPStyleURL(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte("proxies:\n  - name: node-a\n    type: vmess\n    server: 203.0.113.10\n"))
	}))
	defer server.Close()
	raw := []byte(`
proxy-providers:
  provider-a:
    type: http
    url: ` + server.URL + `
rules:
  - MATCH,DIRECT
`)
	servers := providerServerCandidates(raw, t.TempDir(), "")
	if len(servers) != 1 || servers[0] != "203.0.113.10" {
		t.Fatalf("provider servers = %v", servers)
	}
}

func TestProviderServerCandidatesReadsLocalFile(t *testing.T) {
	root := t.TempDir()
	providerPath := root + "/provider.yaml"
	if err := os.WriteFile(providerPath, []byte("proxies:\n  - name: node-a\n    type: vmess\n    server: node.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw := []byte(`
proxy-providers:
  provider-a:
    type: file
    path: ` + providerPath + `
rules:
  - MATCH,DIRECT
`)
	servers := providerServerCandidates(raw, root, "")
	if len(servers) != 1 || !strings.EqualFold(servers[0], "node.example.com") {
		t.Fatalf("provider servers = %v", servers)
	}
}

func TestProviderServerCandidatesFallsBackToCacheWhenFetchFails(t *testing.T) {
	healthy := true
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if !healthy {
			writer.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = writer.Write([]byte("proxies:\n  - name: node-a\n    type: vmess\n    server: 203.0.113.20\n"))
	}))
	defer server.Close()
	root := t.TempDir()
	raw := []byte("proxy-providers:\n  provider-a:\n    type: http\n    url: " + server.URL + "\nrules:\n  - MATCH,DIRECT\n")
	if servers := providerServerCandidates(raw, root, ""); len(servers) != 1 || servers[0] != "203.0.113.20" {
		t.Fatalf("initial servers = %v", servers)
	}
	healthy = false
	if servers := providerServerCandidates(raw, root, ""); len(servers) != 1 || servers[0] != "203.0.113.20" {
		t.Fatalf("cache fallback servers = %v", servers)
	}
}

func TestProviderServerCandidatesFallsBackToProviderPath(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "provider-a.yaml"), []byte("proxies:\n  - name: n\n    type: ss\n    server: 198.51.100.7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw := []byte("proxy-providers:\n  provider-a:\n    type: http\n    url: http://127.0.0.1:1/unreachable\n    path: ./provider-a.yaml\n")
	if servers := providerServerCandidates(raw, root, ""); len(servers) != 1 || servers[0] != "198.51.100.7" {
		t.Fatalf("path fallback servers = %v", servers)
	}
}

func TestMixedProxiesAndProvidersKeepsBothServerSets(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte("proxies:\n  - name: p\n    type: vmess\n    server: 203.0.113.30\n  - name: dup\n    type: vmess\n    server: 192.0.2.1\n"))
	}))
	defer server.Close()
	raw := []byte("proxies:\n  - name: inline\n    type: ss\n    server: 192.0.2.1\nproxy-providers:\n  provider-a:\n    type: http\n    url: " + server.URL + "\n")
	inline, err := proxyServersFromYAML(raw)
	if err != nil {
		t.Fatal(err)
	}
	servers := mergeServerLists(inline, providerServerCandidates(raw, t.TempDir(), ""))
	if len(servers) != 2 || servers[0] != "192.0.2.1" || servers[1] != "203.0.113.30" {
		t.Fatalf("merged servers = %v", servers)
	}
}

func TestProxyServersFromDocumentSupportsBase64(t *testing.T) {
	yamlDoc := "proxies:\n  - name: b64-node\n    type: vmess\n    server: 203.0.113.77\n"
	encoded := base64.StdEncoding.EncodeToString([]byte(yamlDoc))
	servers := proxyServersFromDocument([]byte(encoded))
	if len(servers) != 1 || servers[0] != "203.0.113.77" {
		t.Fatalf("base64 provider servers = %v", servers)
	}
}

func TestFetchProviderURLRejectsRedirectDowngrade(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.invalid/provider.yaml", http.StatusFound)
	}))
	defer server.Close()
	if _, err := fetchProviderURL(server.URL); err == nil {
		t.Fatal("expected redirect to non-loopback HTTP to be rejected")
	}
}
