package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/net/dns/dnsmessage"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCompactFlClashRuntimeProducesControllerPayload(t *testing.T) {
	raw := []byte(`mixed-port: 7890
proxies:
  - {name: proxy, type: direct}
rules:
  - MATCH,DIRECT
dns:
  nameserver-policy:
    'geosite:geolocation-!cn': [https://dns.example/dns-query]
    '+.db.example.com': [223.5.5.5#DIRECT]
`)
	body, err := compactFlClashRuntime(raw)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]string
	if err = json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(payload["payload"], "mixed-port: 7890") {
		t.Fatalf("runtime payload missing configuration: %s", payload["payload"])
	}
	if strings.Index(payload["payload"], "geosite:geolocation-!cn") > strings.Index(payload["payload"], "+.db.example.com") {
		t.Fatal("controller payload reordered DNS policy precedence")
	}
	if strings.Contains(payload["payload"], "\n\n") {
		t.Fatal("runtime payload retained redundant blank lines")
	}
}

func TestParseFlClashExpectedRuntimeIncludesNodeAndGroupNames(t *testing.T) {
	expected, err := parseFlClashExpectedRuntime([]byte(`proxies:
  - {name: node-a, type: direct}
proxy-groups:
  - {name: Proxy Group, type: select, proxies: [node-a]}
rules: [MATCH,DIRECT]
find-process-mode: always
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(expected.Proxies) != 1 || expected.Proxies[0].Name != "node-a" ||
		len(expected.ProxyGroups) != 1 || expected.ProxyGroups[0].Name != "Proxy Group" ||
		expected.FindProcessMode != "always" {
		t.Fatalf("expected runtime names = proxies %+v groups %+v", expected.Proxies, expected.ProxyGroups)
	}
}

func TestApplyFlClashRuntimeUsesLoopbackControllerContract(t *testing.T) {
	raw := []byte(`mixed-port: 7890
proxies:
  - {name: proxy, type: direct}
rules:
  - PROCESS-NAME,GameViewerServer.exe,DIRECT
  - MATCH,DIRECT
find-process-mode: always
tun:
  enable: true
  route-exclude-address: [115.236.122.175/32]
`)
	var receivedPath, receivedAuthorization, receivedPayload, receivedPatchPayload string
	putApplied := false
	tunApplied := false
	ruleReadsAfterPut := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/proxies":
			_, _ = w.Write([]byte(`{"proxies":{"proxy":{"type":"Direct"},"DIRECT":{},"GLOBAL":{}}}`))
		case request.Method == http.MethodGet && request.URL.Path == "/rules":
			if putApplied {
				ruleReadsAfterPut++
				if ruleReadsAfterPut >= 2 {
					_, _ = w.Write([]byte(`{"rules":[{"type":"ProcessName","payload":"GameViewerServer.exe","proxy":"DIRECT"},{"type":"Match","payload":"","proxy":"DIRECT"}]}`))
				} else {
					_, _ = w.Write([]byte(`{"rules":[]}`))
				}
			} else {
				_, _ = w.Write([]byte(`{"rules":[]}`))
			}
		case request.Method == http.MethodGet && request.URL.Path == "/configs":
			if tunApplied {
				_, _ = w.Write([]byte(`{"find-process-mode":"always","tun":{"enable":true,"route-exclude-address":["115.236.122.175/32"]}}`))
			} else {
				_, _ = w.Write([]byte(`{"find-process-mode":"off","tun":{"enable":false,"route-exclude-address":[]}}`))
			}
		case request.Method == http.MethodPut && request.URL.Path == "/configs":
			receivedPath = request.URL.RequestURI()
			receivedAuthorization = request.Header.Get("Authorization")
			body, _ := io.ReadAll(request.Body)
			var payload map[string]string
			_ = json.Unmarshal(body, &payload)
			receivedPayload = payload["payload"]
			putApplied = true
			w.WriteHeader(http.StatusNoContent)
		case request.Method == http.MethodPatch && request.URL.Path == "/configs":
			body, _ := io.ReadAll(request.Body)
			receivedPatchPayload = string(body)
			tunApplied = true
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, request)
		}
	}))
	defer server.Close()

	controller := flClashController{baseURL: server.URL, secret: "test-secret"}
	if err := applyFlClashRuntimeWith(server.Client(), controller, raw); err != nil {
		t.Fatal(err)
	}
	if receivedPath != "/configs?force=true" {
		t.Fatalf("controller path = %q", receivedPath)
	}
	if receivedAuthorization != "Bearer test-secret" {
		t.Fatal("controller secret was not sent as a bearer token")
	}
	if !strings.Contains(receivedPayload, "mixed-port: 7890") {
		t.Fatal("controller did not receive the runtime payload")
	}
	if !strings.Contains(receivedPatchPayload, `"enable":true`) {
		t.Fatalf("controller did not receive the TUN patch: %s", receivedPatchPayload)
	}
	if !strings.Contains(receivedPatchPayload, `"find-process-mode":"always"`) {
		t.Fatalf("controller did not receive the process-detection patch: %s", receivedPatchPayload)
	}
}

func TestApplyFlClashRuntimeReportsControllerFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		http.Error(w, "invalid runtime", http.StatusBadRequest)
	}))
	defer server.Close()

	err := applyFlClashRuntimeWith(server.Client(), flClashController{baseURL: server.URL}, []byte("mixed-port: 7890\n"))
	if err == nil || !strings.Contains(err.Error(), "HTTP 400") {
		t.Fatalf("expected controller status error, got %v", err)
	}
}

func TestApplyFlClashRuntimeRejectsUnverifiedSuccess(t *testing.T) {
	previousTimeout, previousPoll := flClashRuntimeVerifyTimeout, flClashRuntimeVerifyPoll
	flClashRuntimeVerifyTimeout = 30 * time.Millisecond
	flClashRuntimeVerifyPoll = 5 * time.Millisecond
	t.Cleanup(func() {
		flClashRuntimeVerifyTimeout = previousTimeout
		flClashRuntimeVerifyPoll = previousPoll
	})
	raw := []byte(`mixed-port: 7890
proxies:
  - {name: proxy, type: direct}
rules:
  - MATCH,DIRECT
tun:
  route-exclude-address: []
`)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if request.Method == http.MethodPut {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		switch request.URL.Path {
		case "/rules":
			_, _ = w.Write([]byte(`{"rules":[]}`))
		case "/configs":
			_, _ = w.Write([]byte(`{"tun":{"route-exclude-address":[]}}`))
		default:
			http.NotFound(w, request)
		}
	}))
	defer server.Close()

	err := applyFlClashRuntimeWith(server.Client(), flClashController{baseURL: server.URL}, raw)
	if err == nil || !strings.Contains(err.Error(), "未实际生效") {
		t.Fatalf("unverified controller success was accepted: %v", err)
	}
}

func TestApplyFlClashRuntimeSkipsAlreadyMatchingController(t *testing.T) {
	raw := []byte(`mixed-port: 7890
proxies:
  - {name: proxy, type: direct}
rules:
  - MATCH,DIRECT
tun:
  route-exclude-address: [115.236.122.175/32]
`)
	putCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/rules":
			_, _ = w.Write([]byte(`{"rules":[{"type":"Match","payload":"","proxy":"DIRECT"}]}`))
		case "/configs":
			if request.Method == http.MethodPut {
				putCount++
				w.WriteHeader(http.StatusNoContent)
				return
			}
			_, _ = w.Write([]byte(`{"tun":{"route-exclude-address":["115.236.122.175/32"]}}`))
		case "/proxies":
			_, _ = w.Write([]byte(`{"proxies":{"proxy":{"type":"Direct"},"DIRECT":{},"GLOBAL":{}}}`))
		default:
			http.NotFound(w, request)
		}
	}))
	defer server.Close()

	if err := applyFlClashRuntimeWith(server.Client(), flClashController{baseURL: server.URL}, raw); err != nil {
		t.Fatal(err)
	}
	if putCount != 0 {
		t.Fatalf("unchanged runtime was reloaded %d times", putCount)
	}
}

func TestApplyFlClashRuntimeReloadsWhenAppliedStateIsMissing(t *testing.T) {
	raw := []byte(`mixed-port: 7890
proxies:
  - {name: proxy, type: direct}
rules:
  - MATCH,DIRECT
tun:
  route-exclude-address: []
`)
	putCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/rules":
			_, _ = w.Write([]byte(`{"rules":[{"type":"Match","payload":"","proxy":"DIRECT"}]}`))
		case "/configs":
			if request.Method == http.MethodPut {
				putCount++
				w.WriteHeader(http.StatusNoContent)
				return
			}
			_, _ = w.Write([]byte(`{"tun":{"route-exclude-address":[]}}`))
		case "/proxies":
			_, _ = w.Write([]byte(`{"proxies":{"proxy":{"type":"Direct"},"DIRECT":{},"GLOBAL":{}}}`))
		default:
			http.NotFound(w, request)
		}
	}))
	defer server.Close()

	statePath := t.TempDir() + "/applied.json"
	err := applyFlClashRuntimeWithState(
		server.Client(), flClashController{baseURL: server.URL}, raw, statePath, "split.yaml", false,
	)
	if err != nil {
		t.Fatal(err)
	}
	if putCount != 1 {
		t.Fatalf("missing applied-state hash caused %d reloads, want 1", putCount)
	}
}

func TestApplyFlClashRuntimeReappliesWhenProxyNodesChange(t *testing.T) {
	rawTemplate := `mixed-port: 7890
proxies:
  - {name: %s, type: direct}
rules:
  - MATCH,DIRECT
tun:
  route-exclude-address: []
`
	rawOne := []byte(strings.ReplaceAll(rawTemplate, "%s", "node-one"))
	rawTwo := []byte(strings.ReplaceAll(rawTemplate, "%s", "node-two"))
	var mu sync.Mutex
	activeNode := ""
	putCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/rules":
			if activeNode == "" {
				_, _ = w.Write([]byte(`{"rules":[]}`))
			} else {
				_, _ = w.Write([]byte(`{"rules":[{"type":"Match","payload":"","proxy":"DIRECT"}]}`))
			}
		case request.Method == http.MethodGet && request.URL.Path == "/configs":
			_, _ = w.Write([]byte(`{"tun":{"route-exclude-address":[]}}`))
		case request.Method == http.MethodGet && request.URL.Path == "/proxies":
			mu.Lock()
			node := activeNode
			mu.Unlock()
			if node == "" {
				_, _ = w.Write([]byte(`{"proxies":{"old-node":{},"DIRECT":{},"GLOBAL":{}}}`))
			} else {
				_, _ = w.Write([]byte(`{"proxies":{"` + node + `":{},"DIRECT":{},"GLOBAL":{}}}`))
			}
		case request.Method == http.MethodPut && request.URL.Path == "/configs":
			body, _ := io.ReadAll(request.Body)
			var payload map[string]string
			_ = json.Unmarshal(body, &payload)
			mu.Lock()
			putCount++
			if strings.Contains(payload["payload"], "node-two") {
				activeNode = "node-two"
			} else {
				activeNode = "node-one"
			}
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case request.Method == http.MethodPatch && request.URL.Path == "/configs":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, request)
		}
	}))
	defer server.Close()

	statePath := t.TempDir() + "/applied.json"
	controller := flClashController{baseURL: server.URL}
	if err := applyFlClashRuntimeWithState(server.Client(), controller, rawOne, statePath, "split.yaml", false); err != nil {
		t.Fatal(err)
	}
	if err := applyFlClashRuntimeWithState(server.Client(), controller, rawTwo, statePath, "split.yaml", false); err != nil {
		t.Fatal(err)
	}
	if err := applyFlClashRuntimeWithState(server.Client(), controller, rawTwo, statePath, "split.yaml", false); err != nil {
		t.Fatal(err)
	}
	if err := applyFlClashRuntimeWithState(server.Client(), controller, rawTwo, statePath, "split.yaml", true); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if putCount != 3 {
		t.Fatalf("expected changed nodes plus forced reload to trigger two reloads, got %d PUT requests", putCount)
	}
}

func TestNormalizeLoopbackControllerRejectsRemoteHost(t *testing.T) {
	if _, err := normalizeLoopbackController("http://192.0.2.1:9090"); err == nil {
		t.Fatal("remote controller host was accepted")
	}
}

func TestConfiguredFlClashControllerUsesExplicitSettings(t *testing.T) {
	root := t.TempDir()
	if err := (AppSettingsStore{Root: root}).Save(AppSettings{
		ControllerURL: "http://127.0.0.1:19090", ControllerSecret: "test-secret",
		SubscriptionIntervalMinutes: 30,
	}); err != nil {
		t.Fatal(err)
	}
	controller, err := configuredFlClashController(root)
	if err != nil {
		t.Fatal(err)
	}
	if controller.baseURL != "http://127.0.0.1:19090" || controller.secret != "test-secret" {
		t.Fatalf("controller = %+v", controller)
	}
}

func TestConnectionProcessLabelUsesMetadataAndInnerFallback(t *testing.T) {
	var connection flClashConnection
	connection.Metadata.ProcessPath = `C:\Program Files\Browser\browser.exe`
	if got := connectionProcessLabel(connection); got != "browser.exe" {
		t.Fatalf("process label = %q", got)
	}
	connection.Metadata.ProcessPath = ""
	connection.Metadata.Type = "Inner"
	if got := connectionProcessLabel(connection); got != "FlClash 内部连接" {
		t.Fatalf("inner process label = %q", got)
	}
	connection.Metadata.Type = "Tun"
	if got := connectionProcessLabel(connection); got != "进程信息未上报" {
		t.Fatalf("missing process label = %q", got)
	}
}

func TestConnectionUsesDirectDetectsDirectChain(t *testing.T) {
	connection := flClashConnection{Chains: []string{"默认代理组", "DIRECT"}}
	if !connectionUsesDirect(connection) {
		t.Fatal("DIRECT chain was not detected")
	}
	connection.Chains = []string{"默认代理组", "美国-vless"}
	if connectionUsesDirect(connection) {
		t.Fatal("proxy chain was classified as DIRECT")
	}
}

// flClashDNSTestController serves /dns/query and the cache flush endpoints so
// the inspection order can be observed without a real core.
type flClashDNSTestController struct {
	mu      sync.Mutex
	flushes int
	queries int
	flushed bool
	answer  func(domain string, flushed bool) (body string, status int)
}

func (s *flClashDNSTestController) flushedCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.flushes
}

func (s *flClashDNSTestController) queryCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.queries
}

func (s *flClashDNSTestController) start(t *testing.T) flClashController {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case request.Method == http.MethodPost && strings.HasPrefix(request.URL.Path, "/cache/"):
			s.mu.Lock()
			s.flushes++
			s.flushed = true
			s.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case request.Method == http.MethodGet && request.URL.Path == "/dns/query":
			s.mu.Lock()
			s.queries++
			flushed := s.flushed
			s.mu.Unlock()
			body, status := `{"Answer":[{"data":"93.184.216.34"}]}`, http.StatusOK
			if s.answer != nil {
				body, status = s.answer(request.URL.Query().Get("name"), flushed)
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		default:
			http.NotFound(w, request)
		}
	}))
	t.Cleanup(server.Close)
	return flClashController{baseURL: server.URL, secret: "test-secret"}
}

func TestFlClashDNSVerificationKeepsHotCache(t *testing.T) {
	core := &flClashDNSTestController{}
	controller := core.start(t)
	expected := flClashExpectedRuntime{DomainRules: []string{"a.example.com", "b.example.com"}}

	check := verifyFlClashDNSWithCacheFallback(&http.Client{Timeout: 5 * time.Second}, controller, expected, nil, false)
	if check.err != nil {
		t.Fatalf("hot verification failed: %v", check.err)
	}
	if check.suspicious {
		t.Fatal("a healthy hot answer was marked suspicious")
	}
	if flushes := core.flushedCount(); flushes != 0 {
		t.Fatalf("healthy inspection flushed the core cache %d times", flushes)
	}
	if queries := core.queryCount(); queries != 2 {
		t.Fatalf("healthy inspection probed %d times, want 2", queries)
	}
}

func TestFlClashDNSVerificationRechecksAfterFakeAnswer(t *testing.T) {
	core := &flClashDNSTestController{answer: func(_ string, flushed bool) (string, int) {
		if !flushed {
			return `{"Answer":[{"data":"198.18.0.7"}]}`, http.StatusOK
		}
		return `{"Answer":[{"data":"93.184.216.34"}]}`, http.StatusOK
	}}
	controller := core.start(t)
	expected := flClashExpectedRuntime{DomainRules: []string{"a.example.com", "b.example.com"}}

	check := verifyFlClashDNSWithCacheFallback(&http.Client{Timeout: 5 * time.Second}, controller, expected, nil, false)
	if check.err != nil {
		t.Fatalf("verification did not recover after the cache flush: %v", check.err)
	}
	if check.suspicious {
		t.Fatal("recovered verification still reports a suspicious answer")
	}
	// flushFlClashDNSCache posts to the fake-IP and DNS cache endpoints once.
	if flushes := core.flushedCount(); flushes != 2 {
		t.Fatalf("suspicious inspection flushed the cache %d times, want 2", flushes)
	}
	if queries := core.queryCount(); queries != 4 {
		t.Fatalf("recheck probed %d times, want 4", queries)
	}
}

func TestFlClashDNSVerificationFailsWhenEveryDomainFails(t *testing.T) {
	servfail := `all DNS requests failed, first error: server failure: SERVFAIL`
	core := &flClashDNSTestController{answer: func(string, bool) (string, int) {
		return servfail, http.StatusInternalServerError
	}}
	controller := core.start(t)
	expected := flClashExpectedRuntime{DomainRules: []string{"a.example.com", "b.example.com"}}

	start := time.Now()
	check := verifyFlClashDNSWithCacheFallback(&http.Client{Timeout: 5 * time.Second}, controller, expected, nil, false)
	if !errors.Is(check.err, errFlClashDNSVerification) {
		t.Fatalf("all-domains failure returned %v, want errFlClashDNSVerification", check.err)
	}
	if !check.suspicious {
		t.Fatal("all-domains failure was not marked suspicious")
	}
	if flushes := core.flushedCount(); flushes != 2 {
		t.Fatalf("cache fallback ran %d flush requests, want exactly 2 (one recheck)", flushes)
	}
	// Two domains, one 200ms retry each, two rounds.
	if queries := core.queryCount(); queries != 8 {
		t.Fatalf("failing inspection probed %d times, want 8", queries)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("cache fallback nested retries: took %s", elapsed)
	}
	found := false
	for _, warning := range check.warnings {
		if strings.Contains(warning, "SERVFAIL") {
			found = true
		}
	}
	if !found {
		t.Fatalf("warnings do not surface the sanitized response body: %v", check.warnings)
	}
}

// A controller that does not answer one domain in time is a domain-level
// failure, not proof that the core is broken; blocking the apply for it would
// keep the whole scheme from converging while every other name resolves.
func TestFlClashDNSVerificationWarnsOnControllerTimeout(t *testing.T) {
	core := &flClashDNSTestController{answer: func(domain string, _ bool) (string, int) {
		if domain == "slow.example.com" {
			time.Sleep(300 * time.Millisecond)
		}
		return `{"Answer":[{"data":"93.184.216.34"}]}`, http.StatusOK
	}}
	controller := core.start(t)
	expected := flClashExpectedRuntime{DomainRules: []string{"a.example.com", "slow.example.com"}}
	check := verifyFlClashDNSWithCacheFallback(&http.Client{Timeout: 100 * time.Millisecond}, controller, expected, nil, false)
	if check.err != nil {
		t.Fatalf("one timing-out domain blocked the apply: %v", check.err)
	}
	if !strings.Contains(strings.Join(check.warnings, "\n"), "slow.example.com") {
		t.Fatalf("timeout did not surface as a domain warning: %v", check.warnings)
	}
}

func TestFlClashDNSVerificationFailsWhenEveryDomainTimesOut(t *testing.T) {
	core := &flClashDNSTestController{answer: func(string, bool) (string, int) {
		time.Sleep(300 * time.Millisecond)
		return `{"Answer":[{"data":"93.184.216.34"}]}`, http.StatusOK
	}}
	controller := core.start(t)
	expected := flClashExpectedRuntime{DomainRules: []string{"a.example.com", "b.example.com"}}
	check := verifyFlClashDNSWithCacheFallback(&http.Client{Timeout: 100 * time.Millisecond}, controller, expected, nil, false)
	if !errors.Is(check.err, errFlClashDNSVerification) {
		t.Fatalf("every domain timing out must still block the apply, got %v", check.err)
	}
}

func TestFlClashDNSVerificationWarnsOnSingleDomainFailure(t *testing.T) {
	core := &flClashDNSTestController{answer: func(domain string, _ bool) (string, int) {
		if domain == "broken.example.com" {
			return `all DNS requests failed, first error: server failure: SERVFAIL`, http.StatusInternalServerError
		}
		return `{"Answer":[{"data":"93.184.216.34"}]}`, http.StatusOK
	}}
	controller := core.start(t)
	expected := flClashExpectedRuntime{DomainRules: []string{"a.example.com", "broken.example.com"}}

	check := verifyFlClashDNSWithCacheFallback(&http.Client{Timeout: 5 * time.Second}, controller, expected, nil, false)
	if check.err != nil {
		t.Fatalf("a single failing domain must stay a warning, got %v", check.err)
	}
	if !check.suspicious {
		t.Fatal("single failing domain was not marked suspicious")
	}
	if flushes := core.flushedCount(); flushes != 2 {
		t.Fatalf("suspicious inspection flushed the cache %d times, want 2", flushes)
	}
	joined := strings.Join(check.warnings, "\n")
	if !strings.Contains(joined, "broken.example.com") || !strings.Contains(joined, "SERVFAIL") {
		t.Fatalf("single-domain warning lost its cause: %v", check.warnings)
	}
}

func TestFlClashControllerErrorSanitizesResponseDetail(t *testing.T) {
	const secret = "s3cr3t-controller-token"
	body := "all DNS requests failed\n first error: server failure: SERVFAIL\n" +
		"Authorization: Bearer echoed-other-token\n" +
		"see https://example.com/sub?token=" + secret + "\n" + strings.Repeat("x", 400)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()

	var target struct{}
	err := getFlClashControllerJSON(server.Client(), flClashController{baseURL: server.URL, secret: secret}, "/dns/query?name=a.example.com", &target)
	if err == nil {
		t.Fatal("non-2xx controller response was accepted")
	}
	var statusErr *flClashControllerStatusError
	if !errors.As(err, &statusErr) {
		t.Fatalf("error lost its status type: %v", err)
	}
	if !strings.Contains(statusErr.Detail, "SERVFAIL") {
		t.Fatalf("detail dropped the response reason: %q", statusErr.Detail)
	}
	if strings.Contains(statusErr.Detail, secret) || strings.Contains(statusErr.Detail, "token") {
		t.Fatalf("detail leaked the secret: %q", statusErr.Detail)
	}
	if strings.Contains(statusErr.Detail, "\n") || strings.Contains(statusErr.Detail, "https://") {
		t.Fatalf("detail kept a newline or URL: %q", statusErr.Detail)
	}
	if strings.Contains(statusErr.Detail, "Authorization") || strings.Contains(statusErr.Detail, "echoed-other-token") {
		t.Fatalf("detail leaked an authorization header: %q", statusErr.Detail)
	}
	if len(statusErr.Detail) > flClashControllerDetailLimit {
		t.Fatalf("detail was not length limited: %d", len(statusErr.Detail))
	}
}

// managedDNSVerificationFixture uses a real loopback listener: classification
// must distinguish a DNS rejection from a missing or unreachable listener.
func managedDNSVerificationFixture(t *testing.T, delays ...time.Duration) (flClashExpectedRuntime, *ManagedDNSServer) {
	t.Helper()
	server, err := StartManagedDNSServer(ManagedDNSConfig{
		Address: "127.0.0.1:0", Timeout: 3 * time.Second, MaxConcurrent: 8,
		Exchange: func(ctx context.Context, _ []byte) ([]byte, error) {
			if len(delays) > 0 {
				select {
				case <-time.After(delays[0]):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return nil, errors.New("upstream unavailable")
		},
		Prepare: func(context.Context, string, []netip.Addr, time.Duration) error {
			t.Error("failed lookup must not publish")
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	settings := AppSettings{ManagedDNS: ManagedDNSSettings{Enabled: true, ListenAddress: server.Addr(), QueryTimeoutMilliseconds: 3000}}
	runtime := &managedDNSRuntime{server: server, appSettings: settings, settings: settings.ManagedDNS, rules: []RouteRule{
		{ID: "a", Kind: "domain", Match: "a.example.com", Enabled: true, TargetID: "vpn", DNS: "10.0.0.53"},
		{ID: "b", Kind: "domain", Match: "b.example.com", Enabled: true, TargetID: "vpn", DNS: "10.0.0.53"},
	}}
	runtime.exchangeUpstream = func(_ context.Context, wire []byte, _ string) ([]byte, error) {
		var reply dnsmessage.Message
		if err := reply.Unpack(wire); err != nil {
			return nil, err
		}
		reply.Response = true
		reply.RCode = dnsmessage.RCodeServerFailure
		return reply.Pack()
	}
	managedDNSRuntimes.Lock()
	managedDNSRuntimes.items[root] = runtime
	managedDNSRuntimes.Unlock()
	t.Cleanup(func() {
		managedDNSRuntimes.Lock()
		delete(managedDNSRuntimes.items, root)
		managedDNSRuntimes.Unlock()
		server.Close()
	})
	raw := fmt.Sprintf(`x-net-router-domain-rules: [a.example.com, b.example.com]
dns:
  fake-ip-filter-mode: blacklist
  use-system-hosts: false
  fake-ip-filter: ['+.a.example.com', '+.b.example.com']
  nameserver-policy:
    '+.a.example.com': ['%s#DIRECT']
    '+.b.example.com': ['%s#DIRECT']
    'geosite:private': [10.0.0.53]
`, server.Addr(), server.Addr())
	expected, err := parseFlClashExpectedRuntime([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	expected.managedDNSRoot = root
	return expected, server
}

func TestManagedDNSVerificationDegradesOnlyProvenSERVFAIL(t *testing.T) {
	for _, scenario := range []string{"covered", "unmanaged", "mixed", "filter", "listener", "auth", "health", "generic500", "fake", "invalid", "unsafeUpstream", "deadline", "udpTimeout", "delayedListener", "budget", "policyAddress", "policyOrder", "hosts", "disabled"} {
		t.Run(scenario, func(t *testing.T) {
			var delay time.Duration
			if scenario == "delayedListener" {
				delay = 2200 * time.Millisecond
			}
			expected, listener := managedDNSVerificationFixture(t, delay)
			if scenario == "budget" {
				// The listener reports SERVFAIL at once; the independent upstream
				// probe then runs past this verification's own budget. Missing
				// evidence must stay strict even though the probe times out.
				previous := managedDNSVerifyBudget
				managedDNSVerifyBudget = 300 * time.Millisecond
				t.Cleanup(func() { managedDNSVerifyBudget = previous })
				managedDNSRuntimes.Lock()
				runtime := managedDNSRuntimes.items[expected.managedDNSRoot]
				managedDNSRuntimes.Unlock()
				runtime.exchangeUpstream = func(ctx context.Context, _ []byte, _ string) ([]byte, error) {
					<-ctx.Done()
					return nil, ctx.Err()
				}
			}
			switch scenario {
			case "budget":
				// handled above
			case "unmanaged":
				expected.managedDNSRoot = ""
			case "mixed":
				expected.DomainRules = append(expected.DomainRules, "other.example.com")
			case "filter":
				expected.DNS.FakeIPFilter = nil
			case "policyAddress":
				expected.DNS.NameserverPolicy.Content[1].Content[0].Value = "127.0.0.1:1#DIRECT"
			case "policyOrder":
				nodes := expected.DNS.NameserverPolicy.Content
				expected.DNS.NameserverPolicy.Content = append(append(nodes[4:6:6], nodes[0:4]...), nodes[6:]...)
			case "hosts":
				if err := expected.Hosts.Encode(map[string]string{"a.example.com": "10.0.0.1"}); err != nil {
					t.Fatal(err)
				}
			case "disabled":
				managedDNSRuntimes.Lock()
				runtime := managedDNSRuntimes.items[expected.managedDNSRoot]
				managedDNSRuntimes.Unlock()
				runtime.appSettings.ManagedDNS.Enabled = false
			case "listener":
				listener.Close()
			case "unsafeUpstream":
				managedDNSRuntimes.Lock()
				runtime := managedDNSRuntimes.items[expected.managedDNSRoot]
				managedDNSRuntimes.Unlock()
				runtime.exchangeUpstream = func(_ context.Context, wire []byte, _ string) ([]byte, error) {
					var reply dnsmessage.Message
					if err := reply.Unpack(wire); err != nil {
						return nil, err
					}
					reply.Response = true
					reply.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: reply.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: [4]byte{198, 18, 0, 1}}}}
					return reply.Pack()
				}
			}
			flushes := 0
			core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/version" {
					if scenario == "health" {
						w.WriteHeader(503)
						return
					}
					fmt.Fprint(w, `{"version":"test"}`)
					return
				}
				if strings.HasPrefix(r.URL.Path, "/cache/") {
					flushes++
					w.WriteHeader(204)
					return
				}
				if scenario == "fake" {
					fmt.Fprint(w, `{"Answer":[{"data":"198.18.0.1"}]}`)
					return
				}
				if scenario == "invalid" {
					fmt.Fprint(w, `{"Answer":[{"data":"127.0.0.1"}]}`)
					return
				}
				if scenario == "auth" {
					w.WriteHeader(401)
					return
				}
				w.WriteHeader(500)
				if scenario == "generic500" {
					fmt.Fprint(w, "resolver not running")
					return
				}
				if scenario == "deadline" || scenario == "delayedListener" {
					fmt.Fprint(w, "all DNS requests failed, first error: context deadline exceeded")
					return
				}
				if scenario == "udpTimeout" {
					fmt.Fprint(w, "read udp 127.0.0.1:1->127.0.0.1:2: i/o timeout")
					return
				}
				fmt.Fprint(w, "all DNS requests failed, first error: server failure: SERVFAIL")
			}))
			defer core.Close()
			check := verifyFlClashDNSWithCacheFallback(core.Client(), flClashController{baseURL: core.URL}, expected, nil, false)
			if scenario == "covered" || scenario == "deadline" || scenario == "udpTimeout" || scenario == "delayedListener" {
				if check.err != nil || check.suspicious || flushes != 0 || len(check.warnings) != 2 {
					t.Fatalf("degraded check=%+v flushes=%d", check, flushes)
				}
			} else if check.err == nil {
				t.Fatalf("%s accepted without required evidence: %+v", scenario, check)
			}
		})
	}
}

func TestConfiguredFlClashControllerDiscoveryAndSecretIsolation(t *testing.T) {
	proxyDir := t.TempDir()
	prefs := `{"flutter.config":"{\"patchClashConfig\":{\"external-controller\":\"127.0.0.1:19090\",\"secret\":\"local-discovered-secret\"}}"}`
	if err := os.WriteFile(filepath.Join(proxyDir, "shared_preferences.json"), []byte(prefs), 0600); err != nil {
		t.Fatal(err)
	}

	t.Run("empty URL with explicit secret discovers URL and keeps explicit secret", func(t *testing.T) {
		root := t.TempDir()
		if err := (AppSettingsStore{Root: root}).Save(AppSettings{
			ControllerURL:      "",
			ControllerSecret:   "explicit-secret",
			ProxyDataDirectory: proxyDir,
		}); err != nil {
			t.Fatal(err)
		}
		got, err := configuredFlClashController(root)
		if err != nil {
			t.Fatal(err)
		}
		if got.baseURL != "http://127.0.0.1:19090" {
			t.Fatalf("baseURL = %q, want discovered http://127.0.0.1:19090", got.baseURL)
		}
		if got.secret != "explicit-secret" {
			t.Fatalf("secret = %q, want explicit-secret", got.secret)
		}
	})

	t.Run("non-loopback URL with empty secret never attaches local discovered secret", func(t *testing.T) {
		root := t.TempDir()
		if err := (AppSettingsStore{Root: root}).Save(AppSettings{
			ControllerURL:      "https://192.168.10.5:9090",
			ControllerSecret:   "",
			ProxyDataDirectory: proxyDir,
		}); err != nil {
			t.Fatal(err)
		}
		got, err := configuredFlClashController(root)
		if err != nil {
			t.Fatal(err)
		}
		if got.baseURL != "https://192.168.10.5:9090" {
			t.Fatalf("baseURL = %q, want https://192.168.10.5:9090", got.baseURL)
		}
		if got.secret != "" {
			t.Fatalf("non-loopback controller leaked local secret %q", got.secret)
		}
	})

	t.Run("loopback URL with empty secret inherits local discovered secret", func(t *testing.T) {
		root := t.TempDir()
		if err := (AppSettingsStore{Root: root}).Save(AppSettings{
			ControllerURL:      "http://127.0.0.1:29090",
			ControllerSecret:   "",
			ProxyDataDirectory: proxyDir,
		}); err != nil {
			t.Fatal(err)
		}
		got, err := configuredFlClashController(root)
		if err != nil {
			t.Fatal(err)
		}
		if got.baseURL != "http://127.0.0.1:29090" {
			t.Fatalf("baseURL = %q, want http://127.0.0.1:29090", got.baseURL)
		}
		if got.secret != "local-discovered-secret" {
			t.Fatalf("secret = %q, want local-discovered-secret", got.secret)
		}
	})
}

func TestApplyFlClashRuntimeReloadsOnModeSwitchAndInterfaceDrift(t *testing.T) {
	splitRaw := []byte("interface-name: 以太网\nproxies:\n  - {name: node, type: direct}\nrules:\n  - MATCH,DIRECT\ntun:\n  enable: true\n  route-exclude-address: [192.168.0.0/24]\n")
	wifiRaw := []byte("interface-name: WLAN\nproxies:\n  - {name: node, type: direct}\nrules:\n  - MATCH,DIRECT\ntun:\n  enable: true\n  route-exclude-address: [192.168.0.0/24]\n")

	activeInterface := ""
	putCount := 0
	closeConnCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/rules":
			_, _ = w.Write([]byte(`{"rules":[{"type":"Match","payload":"","proxy":"DIRECT"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/proxies":
			_, _ = w.Write([]byte(`{"proxies":{"node":{"type":"Direct"},"DIRECT":{},"GLOBAL":{}}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/configs":
			_, _ = fmt.Fprintf(w, `{"interface-name":%q,"tun":{"enable":true,"route-exclude-address":["192.168.0.0/24"]}}`, activeInterface)
		case r.Method == http.MethodPut && r.URL.Path == "/configs":
			putCount++
			body, _ := io.ReadAll(r.Body)
			var payload map[string]string
			_ = json.Unmarshal(body, &payload)
			if strings.Contains(payload["payload"], "interface-name: WLAN") {
				activeInterface = "WLAN"
			} else {
				activeInterface = "以太网"
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && r.URL.Path == "/connections":
			closeConnCount++
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	statePath := filepath.Join(t.TempDir(), flClashAppliedRuntimeFileName)
	controller := flClashController{baseURL: server.URL}

	// 1. Apply split runtime.
	if err := applyFlClashRuntimeWithState(server.Client(), controller, splitRaw, statePath, "flclash-split-runtime.yaml", false); err != nil {
		t.Fatal(err)
	}
	if putCount != 1 || closeConnCount != 1 || activeInterface != "以太网" {
		t.Fatalf("after split: put=%d close=%d iface=%q", putCount, closeConnCount, activeInterface)
	}

	// 2. Switch to wifi runtime -> MUST reload and close stale connections.
	if err := applyFlClashRuntimeWithState(server.Client(), controller, wifiRaw, statePath, "flclash-wifi-runtime.yaml", false); err != nil {
		t.Fatal(err)
	}
	if putCount != 2 || closeConnCount != 2 || activeInterface != "WLAN" {
		t.Fatalf("after wifi failover: put=%d close=%d iface=%q", putCount, closeConnCount, activeInterface)
	}

	// 3. Switch back to split runtime (whose hash is already in state.Runtimes!) -> MUST NOT skip!
	if err := applyFlClashRuntimeWithState(server.Client(), controller, splitRaw, statePath, "flclash-split-runtime.yaml", false); err != nil {
		t.Fatal(err)
	}
	if putCount != 3 || closeConnCount != 3 || activeInterface != "以太网" {
		t.Fatalf("after split recovery: put=%d close=%d iface=%q", putCount, closeConnCount, activeInterface)
	}

	// 4. Re-applying unchanged active split runtime skips PUT.
	if err := applyFlClashRuntimeWithState(server.Client(), controller, splitRaw, statePath, "flclash-split-runtime.yaml", false); err != nil {
		t.Fatal(err)
	}
	if putCount != 3 {
		t.Fatalf("unchanged active runtime reloaded: put=%d", putCount)
	}

	// 5. If controller interface-name drifts externally, MUST reload even with matching hash & currentRuntime.
	activeInterface = "WLAN"
	if err := applyFlClashRuntimeWithState(server.Client(), controller, splitRaw, statePath, "flclash-split-runtime.yaml", false); err != nil {
		t.Fatal(err)
	}
	if putCount != 4 || activeInterface != "以太网" {
		t.Fatalf("drifted interface-name did not trigger reload: put=%d iface=%q", putCount, activeInterface)
	}
}

func TestApplyFlClashRuntimeRollbackRestoresDespiteDNSServfail(t *testing.T) {
	raw := []byte("interface-name: WLAN\nrules:\n  - MATCH,DIRECT\ntun:\n  enable: true\n  route-exclude-address: []\nx-net-router-domain-rules:\n  - db.example.com\n")
	flushed := 0
	closedConns := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/configs":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/rules":
			_, _ = w.Write([]byte(`{"rules":[{"type":"Match","payload":"","proxy":"DIRECT"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/configs":
			_, _ = w.Write([]byte(`{"interface-name":"WLAN","tun":{"enable":true,"route-exclude-address":[]}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/proxies":
			_, _ = w.Write([]byte(`{"proxies":{}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/connections":
			closedConns++
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/cache/"):
			flushed++
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/dns/query":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"message":"server failure: SERVFAIL"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	statePath := filepath.Join(t.TempDir(), flClashAppliedRuntimeFileName)
	if err := applyFlClashRuntimeRollback(server.Client(), flClashController{baseURL: server.URL}, raw, statePath, "flclash-wifi-runtime.yaml"); err != nil {
		t.Fatalf("rollback failed during transient DNS SERVFAIL: %v", err)
	}
	if closedConns != 1 || flushed < 1 {
		t.Fatalf("rollback did not reset connections/cache: closed=%d flushed=%d", closedConns, flushed)
	}
	state, err := loadFlClashAppliedRuntimes(statePath)
	if err != nil || state.CurrentRuntime != "flclash-wifi-runtime.yaml" {
		t.Fatalf("rollback did not record active runtime: %+v err=%v", state, err)
	}
}

func TestDiscoverFlClashActiveProfileAndHealStaleInterface(t *testing.T) {
	proxyDir := t.TempDir()
	profilesDir := filepath.Join(proxyDir, "profiles")
	if err := os.MkdirAll(profilesDir, 0700); err != nil {
		t.Fatal(err)
	}
	profilePath := filepath.Join(profilesDir, "377137777185132544.yaml")
	if err := os.WriteFile(profilePath, []byte("proxies: []\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// Real FlClash stores currentProfileId as a 64-bit JSON integer (Snowflake ID).
	prefs := `{"flutter.config":"{\"currentProfileId\":377137777185132544,\"patchClashConfig\":{\"external-controller\":\"127.0.0.1:9090\",\"secret\":\"top-secret\",\"interface-name-mode\":\"custom\",\"interface-name\":\"WLAN\"}}"}`
	prefPath := filepath.Join(proxyDir, "shared_preferences.json")
	if err := os.WriteFile(prefPath, []byte(prefs), 0600); err != nil {
		t.Fatal(err)
	}

	ctrl, err := discoverFlClashController(proxyDir)
	if err != nil || ctrl.secret != "top-secret" {
		t.Fatalf("discoverFlClashController failed with numeric currentProfileId: ctrl=%+v err=%v", ctrl, err)
	}
	if got := discoverFlClashActiveProfile(proxyDir); got != profilePath {
		t.Fatalf("discoverFlClashActiveProfile=%q, want %q", got, profilePath)
	}

	// Online WLAN should NOT be healed.
	onlineDual := fixture()
	if healed, _ := healStaleFlClashInterfacePreference(proxyDir, onlineDual); healed {
		t.Fatal("should not heal when pinned WLAN is online")
	}

	// Disconnected WLAN while Ethernet is up SHOULD be healed to clear.
	offlineWifi := fixture()
	offlineWifi.Adapters[1].Up = false
	healed, stale := healStaleFlClashInterfacePreference(proxyDir, offlineWifi)
	if !healed || stale != "WLAN" {
		t.Fatalf("expected stale WLAN healed, got healed=%t stale=%q", healed, stale)
	}
	raw, err := os.ReadFile(prefPath)
	if err != nil {
		t.Fatal(err)
	}
	var outer map[string]any
	if err := json.Unmarshal(raw, &outer); err != nil {
		t.Fatal(err)
	}
	var inner flClashFlutterConfig
	if err := json.Unmarshal([]byte(outer["flutter.config"].(string)), &inner); err != nil {
		t.Fatal(err)
	}
	if inner.PatchClashConfig.InterfaceNameMode != "clear" || inner.PatchClashConfig.InterfaceName != "" {
		t.Fatalf("unexpected healed prefs: %+v", inner.PatchClashConfig)
	}
	// Verify 64-bit Snowflake currentProfileId survived round-trip with zero precision loss.
	if got := parseFlClashProfileID(inner.CurrentProfileID); got != "377137777185132544" {
		t.Fatalf("64-bit currentProfileId corrupted by heal: got %q", got)
	}
}
