package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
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
