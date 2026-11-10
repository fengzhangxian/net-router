package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
	"net-router/internal/storage"
)

const (
	flClashPreferencesRelativePath = "com.follow/clash/shared_preferences.json"
	defaultFlClashController       = "http://127.0.0.1:9090"
	flClashAppliedRuntimeFileName  = "flclash-applied-runtime.json"
)

type flClashController struct {
	baseURL string
	secret  string
}

type flClashPreferences struct {
	FlutterConfig string `json:"flutter.config"`
}

type flClashFlutterConfig struct {
	PatchClashConfig struct {
		ExternalController string `json:"external-controller"`
		Secret             string `json:"secret"`
	} `json:"patchClashConfig"`
}

type flClashExpectedRuntime struct {
	FindProcessMode string `yaml:"find-process-mode"`
	Proxies         []struct {
		Name string `yaml:"name"`
	} `yaml:"proxies"`
	ProxyGroups []struct {
		Name string `yaml:"name"`
	} `yaml:"proxy-groups"`
	Rules []string `yaml:"rules"`
	Tun   struct {
		Enable              *bool    `yaml:"enable"`
		RouteExcludeAddress []string `yaml:"route-exclude-address"`
	} `yaml:"tun"`
}

type flClashControllerRule struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
	Proxy   string `json:"proxy"`
}

type flClashControllerRules struct {
	Rules []flClashControllerRule `json:"rules"`
}

type flClashControllerConfig struct {
	FindProcessMode string `json:"find-process-mode"`
	Tun             struct {
		Enable              bool     `json:"enable"`
		RouteExcludeAddress []string `json:"route-exclude-address"`
	} `json:"tun"`
}

type flClashControllerProxySet struct {
	Proxies map[string]json.RawMessage `json:"proxies"`
}

type flClashAppliedRuntime struct {
	SHA256    string `json:"sha256"`
	AppliedAt string `json:"appliedAt"`
}

type flClashAppliedRuntimes struct {
	Version        int                              `json:"version"`
	Runtimes       map[string]flClashAppliedRuntime `json:"runtimes"`
	CurrentRuntime string                           `json:"currentRuntime,omitempty"`
}

type flClashConnection struct {
	Metadata struct {
		Network         string `json:"network"`
		Type            string `json:"type"`
		Host            string `json:"host"`
		Destination     string `json:"destinationIP"`
		DestinationPort string `json:"destinationPort"`
		Source          string `json:"sourceIP"`
		SourcePort      string `json:"sourcePort"`
		Process         string `json:"process"`
		ProcessPath     string `json:"processPath"`
	} `json:"metadata"`
	Chains      []string `json:"chains"`
	Rule        string   `json:"rule"`
	RulePayload string   `json:"rulePayload"`
}

type flClashConnections struct {
	Connections []flClashConnection `json:"connections"`
}

var (
	flClashApplyMu              sync.Mutex
	flClashRuntimeVerifyTimeout = 5 * time.Second
	flClashRuntimeVerifyPoll    = 250 * time.Millisecond
)

func applyFlClashRuntime(runtimeProfile string) error {
	return applyFlClashRuntimeWithForce(runtimeProfile, false)
}

func applyFlClashRuntimeWithForce(runtimeProfile string, forceReloadRequest bool) error {
	raw, err := os.ReadFile(runtimeProfile)
	if err != nil {
		return fmt.Errorf("读取 FlClash 运行配置失败：%w", err)
	}
	dataRoot := filepath.Dir(runtimeProfile)
	settings, settingsErr := (AppSettingsStore{Root: dataRoot}).Load()
	if settingsErr != nil {
		return settingsErr
	}
	client := &http.Client{Timeout: 20 * time.Second}
	controller, err := configuredFlClashController(dataRoot)
	if err != nil {
		return err
	}
	if err = flClashCircuitBreaker.allow(); err != nil {
		return err
	}
	// A timed-out mutation may already be executing. Never replay the full
	// reload automatically; inspect the runtime before the next user apply.
	err = applyFlClashRuntimeWithState(client, controller, raw,
		filepath.Join(dataRoot, flClashAppliedRuntimeFileName),
		filepath.Base(runtimeProfile), settings.ForceReloadUnchanged && forceReloadRequest)
	if err != nil {
		flClashCircuitBreaker.failure(err)
		return err
	}
	flClashCircuitBreaker.success()
	return nil
}

func configuredFlClashController(dataRoot string) (flClashController, error) {
	settings, settingsErr := (AppSettingsStore{Root: dataRoot}).Load()
	if settingsErr != nil {
		return flClashController{}, settingsErr
	}
	var discovered flClashController
	var discoverErr error
	if settings.ControllerSecret == "" || !isLoopbackControllerURL(settings.ControllerURL) {
		discovered, discoverErr = discoverFlClashController()
	}
	baseURL := settings.ControllerURL
	if baseURL == "" {
		if discoverErr != nil {
			return flClashController{}, discoverErr
		}
		baseURL = discovered.baseURL
	} else {
		var err error
		baseURL, err = validateControllerURL(baseURL)
		if err != nil {
			return flClashController{}, err
		}
	}
	secret := settings.ControllerSecret
	if secret == "" && discoverErr == nil {
		secret = discovered.secret
	}
	return flClashController{baseURL: baseURL, secret: secret}, nil
}

func isLoopbackControllerURL(value string) bool {
	if strings.TrimSpace(value) == "" {
		return true
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return false
	}
	host := strings.Trim(parsed.Hostname(), "[]")
	return host == "127.0.0.1" || host == "::1" || strings.EqualFold(host, "localhost")
}

// checkFlClashController reports whether the controller answers right now.
// It is a short, read-only availability probe and deliberately bypasses the
// circuit breaker: the breaker guards runtime reloads, and a breaker opened by
// rejected configs must not make a reachable controller look down and force
// a wired fallback.
func checkFlClashController(dataRoot string) error {
	return probeFlClashController(dataRoot)
}

// probeFlClashController checks the controller without touching the circuit
// breaker, for readiness polling right after FlClash starts.
func probeFlClashController(dataRoot string) error {
	controller, err := configuredFlClashController(dataRoot)
	if err != nil {
		return err
	}
	var config flClashControllerConfig
	client := &http.Client{Timeout: 4 * time.Second}
	return getFlClashControllerJSON(client, controller, "/configs", &config)
}

func loadFlClashConnections(dataRoot string) ([]flClashConnection, error) {
	controller, err := configuredFlClashController(dataRoot)
	if err != nil {
		return nil, err
	}
	var response flClashConnections
	client := &http.Client{Timeout: 4 * time.Second}
	if err = getFlClashControllerJSON(client, controller, "/connections", &response); err != nil {
		return nil, err
	}
	return response.Connections, nil
}

func discoverFlClashController() (flClashController, error) {
	configRoot, err := os.UserConfigDir()
	if err != nil {
		return flClashController{}, fmt.Errorf("读取用户配置目录失败：%w", err)
	}
	path := filepath.Join(configRoot, filepath.FromSlash(flClashPreferencesRelativePath))
	raw, err := os.ReadFile(path)
	if err != nil {
		return flClashController{}, fmt.Errorf("读取 FlClash 设置失败：%w", err)
	}

	var preferences flClashPreferences
	if err = json.Unmarshal(raw, &preferences); err != nil {
		return flClashController{}, errors.New("FlClash 设置格式无法识别")
	}
	var config flClashFlutterConfig
	if err = json.Unmarshal([]byte(preferences.FlutterConfig), &config); err != nil {
		return flClashController{}, errors.New("FlClash 控制器设置无法识别")
	}

	baseURL, err := normalizeLoopbackController(config.PatchClashConfig.ExternalController)
	if err != nil {
		return flClashController{}, err
	}
	return flClashController{
		baseURL: baseURL,
		secret:  strings.TrimSpace(config.PatchClashConfig.Secret),
	}, nil
}

func normalizeLoopbackController(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return defaultFlClashController, nil
	}
	if !strings.Contains(value, "://") {
		value = "http://" + value
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" {
		return "", errors.New("FlClash 控制器地址无效")
	}
	host := strings.Trim(parsed.Hostname(), "[]")
	if host != "127.0.0.1" && host != "::1" && !strings.EqualFold(host, "localhost") {
		return "", errors.New("FlClash 控制器不在本机回环地址，拒绝发送控制凭据")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", errors.New("FlClash 控制器协议无效")
	}
	parsed.Path = ""
	parsed.RawPath = ""
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return strings.TrimRight(parsed.String(), "/"), nil
}

func compactFlClashRuntime(raw []byte) ([]byte, error) {
	var config map[string]any
	if err := yaml.Unmarshal(raw, &config); err != nil {
		return nil, fmt.Errorf("FlClash 运行配置格式错误：%w", err)
	}
	var compact bytes.Buffer
	encoder := yaml.NewEncoder(&compact)
	encoder.SetIndent(2)
	if err := encoder.Encode(config); err != nil {
		return nil, fmt.Errorf("压缩 FlClash 运行配置失败：%w", err)
	}
	if err := encoder.Close(); err != nil {
		return nil, fmt.Errorf("压缩 FlClash 运行配置失败：%w", err)
	}
	body, err := json.Marshal(map[string]string{"payload": compact.String()})
	if err != nil {
		return nil, fmt.Errorf("构造 FlClash 控制器请求失败：%w", err)
	}
	return body, nil
}

func applyFlClashRuntimeWith(client *http.Client, controller flClashController, raw []byte) error {
	return applyFlClashRuntimeWithState(client, controller, raw, "", "", false)
}

func applyFlClashRuntimeWithState(client *http.Client, controller flClashController, raw []byte, statePath, runtimeKey string, forceReload bool) error {
	flClashApplyMu.Lock()
	defer flClashApplyMu.Unlock()
	sum := sha256.Sum256(raw)
	runtimeHash := hex.EncodeToString(sum[:])
	expected, err := parseFlClashExpectedRuntime(raw)
	if err != nil {
		return err
	}
	matched, matchErr := controllerRuntimeMatches(client, controller, expected)
	appliedHash := ""
	currentRuntime := ""
	if statePath != "" && runtimeKey != "" {
		state, stateErr := loadFlClashAppliedRuntimes(statePath)
		if stateErr != nil {
			return stateErr
		}
		appliedHash = state.Runtimes[runtimeKey].SHA256
		currentRuntime = state.CurrentRuntime
	}
	canSkip := matchErr == nil && matched && !forceReload
	if statePath != "" && runtimeKey != "" {
		canSkip = canSkip && appliedHash != "" && appliedHash == runtimeHash
	}
	if canSkip {
		if statePath != "" && runtimeKey != "" && currentRuntime != runtimeKey {
			return saveFlClashAppliedRuntime(statePath, runtimeKey, runtimeHash)
		}
		return nil
	}

	body, err := compactFlClashRuntime(raw)
	if err != nil {
		return err
	}
	endpoint := controller.baseURL + "/configs?force=true"
	request, err := http.NewRequest(http.MethodPut, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("创建 FlClash 控制器请求失败：%w", err)
	}
	request.Header.Set("Content-Type", "application/json; charset=utf-8")
	if controller.secret != "" {
		request.Header.Set("Authorization", "Bearer "+controller.secret)
	}

	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("连接 FlClash 控制器失败：%w", err)
	}
	defer response.Body.Close()
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		// PUT reloads the rules asynchronously. Reloading again while the core is
		// still applying the first request can keep the runtime permanently stale.
		matched, verifyErr := waitForFlClashRuleState(client, controller, expected)
		if verifyErr != nil {
			return fmt.Errorf("FlClash 已接受配置，但无法核验运行状态：%w", verifyErr)
		}
		if !matched {
			return errors.New("FlClash 已返回成功，但运行规则未实际生效")
		}
		// PUT normally applies TUN too. Avoid rebuilding the adapter twice.
		alreadyApplied, readErr := controllerRuntimeMatches(client, controller, expected)
		if readErr != nil || !alreadyApplied {
			if patchErr := patchFlClashTunConfig(client, controller, raw); patchErr != nil {
				// Losing the response does not mean the mutation failed.
				if verified, verifyErr := waitForFlClashRuntime(client, controller, expected); verifyErr != nil || !verified {
					return fmt.Errorf("FlClash 配置应用未确认，请等待内核恢复后重试：%w", patchErr)
				}
			}
		}
		matched, verifyErr = waitForFlClashRuntime(client, controller, expected)
		if verifyErr != nil {
			return fmt.Errorf("FlClash 已接受配置，但无法核验运行状态：%w", verifyErr)
		}
		if !matched {
			return errors.New("FlClash 已返回成功，但 TUN 或排除项未实际生效")
		}
		if statePath != "" && runtimeKey != "" {
			if err = saveFlClashAppliedRuntime(statePath, runtimeKey, runtimeHash); err != nil {
				return err
			}
		}
		return nil
	}
	message, _ := io.ReadAll(io.LimitReader(response.Body, 512))
	detail := strings.TrimSpace(string(message))
	if detail == "" {
		return fmt.Errorf("FlClash 拒绝加载运行配置：HTTP %d", response.StatusCode)
	}
	return fmt.Errorf("FlClash 拒绝加载运行配置：HTTP %d，%s", response.StatusCode, detail)
}

func parseFlClashExpectedRuntime(raw []byte) (flClashExpectedRuntime, error) {
	var expected flClashExpectedRuntime
	if err := yaml.Unmarshal(raw, &expected); err != nil {
		return expected, fmt.Errorf("解析 FlClash 运行配置失败：%w", err)
	}
	return expected, nil
}

func loadFlClashAppliedRuntimes(path string) (flClashAppliedRuntimes, error) {
	state := flClashAppliedRuntimes{Version: 1, Runtimes: map[string]flClashAppliedRuntime{}}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	if err = json.Unmarshal(raw, &state); err != nil {
		return flClashAppliedRuntimes{Version: 1, Runtimes: map[string]flClashAppliedRuntime{}}, fmt.Errorf("FlClash 应用状态损坏：%w", err)
	}
	if state.Version != 1 {
		return flClashAppliedRuntimes{Version: 1, Runtimes: map[string]flClashAppliedRuntime{}}, errors.New("FlClash 应用状态版本不受支持")
	}
	if state.Runtimes == nil {
		state.Runtimes = map[string]flClashAppliedRuntime{}
	}
	return state, nil
}

func saveFlClashAppliedRuntime(path, runtimeKey, runtimeHash string) error {
	state, err := loadFlClashAppliedRuntimes(path)
	if err != nil {
		return err
	}
	state.Version = 1
	state.CurrentRuntime = runtimeKey
	state.Runtimes[runtimeKey] = flClashAppliedRuntime{
		SHA256: runtimeHash, AppliedAt: time.Now().Format(time.RFC3339),
	}
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return storage.WritePrivateFileAtomic(path, raw)
}

func waitForFlClashRuleState(client *http.Client, controller flClashController, expected flClashExpectedRuntime) (bool, error) {
	return waitForFlClashState(func() (bool, error) {
		return controllerRuleStateMatches(client, controller, expected)
	})
}

func waitForFlClashRuntime(client *http.Client, controller flClashController, expected flClashExpectedRuntime) (bool, error) {
	return waitForFlClashState(func() (bool, error) {
		return controllerRuntimeMatches(client, controller, expected)
	})
}

func waitForFlClashState(check func() (bool, error)) (bool, error) {
	deadline := time.Now().Add(flClashRuntimeVerifyTimeout)
	var lastErr error
	for {
		matched, err := check()
		if err == nil && matched {
			return true, nil
		}
		if err != nil {
			lastErr = err
		}
		if time.Now().After(deadline) {
			return false, lastErr
		}
		time.Sleep(flClashRuntimeVerifyPoll)
	}
}

func controllerRuleStateMatches(client *http.Client, controller flClashController, expected flClashExpectedRuntime) (bool, error) {
	var actualRules flClashControllerRules
	if err := getFlClashControllerJSON(client, controller, "/rules", &actualRules); err != nil {
		return false, err
	}
	return rulesMatch(expected.Rules, actualRules.Rules), nil
}

func controllerRuntimeMatches(client *http.Client, controller flClashController, expected flClashExpectedRuntime) (bool, error) {
	matched, err := controllerRuleStateMatches(client, controller, expected)
	if err != nil || !matched {
		return matched, err
	}
	var actualConfig flClashControllerConfig
	if err := getFlClashControllerJSON(client, controller, "/configs", &actualConfig); err != nil {
		return false, err
	}
	if expected.Tun.Enable != nil && *expected.Tun.Enable != actualConfig.Tun.Enable {
		return false, nil
	}
	if expected.FindProcessMode != "" && !strings.EqualFold(expected.FindProcessMode, actualConfig.FindProcessMode) {
		return false, nil
	}
	if !stringSetEqual(expected.Tun.RouteExcludeAddress, actualConfig.Tun.RouteExcludeAddress) {
		return false, nil
	}
	var actualProxies flClashControllerProxySet
	if err := getFlClashControllerJSON(client, controller, "/proxies", &actualProxies); err != nil {
		return false, err
	}
	return controllerProxyNamesMatch(expected, actualProxies.Proxies), nil
}

func controllerProxyNamesMatch(expected flClashExpectedRuntime, actual map[string]json.RawMessage) bool {
	expectedNames := map[string]bool{}
	for _, proxy := range expected.Proxies {
		if name := strings.TrimSpace(proxy.Name); name != "" {
			expectedNames[name] = true
		}
	}
	for _, group := range expected.ProxyGroups {
		if name := strings.TrimSpace(group.Name); name != "" {
			expectedNames[name] = true
		}
	}
	if len(expectedNames) == 0 {
		return true
	}
	actualNames := make(map[string]bool, len(actual))
	for name := range actual {
		if !isFlClashInternalProxy(name) {
			actualNames[name] = true
		}
	}
	for name := range expectedNames {
		if !actualNames[name] {
			return false
		}
	}
	return true
}

func isFlClashInternalProxy(name string) bool {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "DIRECT", "REJECT", "REJECT-DROP", "PASS", "PASS-RULE", "GLOBAL", "COMPATIBLE":
		return true
	default:
		return false
	}
}

func patchFlClashTunConfig(client *http.Client, controller flClashController, raw []byte) error {
	var document struct {
		Tun             map[string]any `yaml:"tun"`
		FindProcessMode string         `yaml:"find-process-mode"`
	}
	if err := yaml.Unmarshal(raw, &document); err != nil {
		return fmt.Errorf("解析 FlClash TUN 配置失败：%w", err)
	}
	if len(document.Tun) == 0 {
		return nil
	}
	patch := map[string]any{"tun": document.Tun}
	if document.FindProcessMode != "" {
		patch["find-process-mode"] = document.FindProcessMode
	}
	body, err := json.Marshal(patch)
	if err != nil {
		return fmt.Errorf("构造 FlClash TUN 配置失败：%w", err)
	}
	request, err := http.NewRequest(http.MethodPatch, controller.baseURL+"/configs", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("创建 FlClash TUN 配置请求失败：%w", err)
	}
	request.Header.Set("Content-Type", "application/json; charset=utf-8")
	if controller.secret != "" {
		request.Header.Set("Authorization", "Bearer "+controller.secret)
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("连接 FlClash 控制器失败：%w", err)
	}
	defer response.Body.Close()
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		return nil
	}
	message, _ := io.ReadAll(io.LimitReader(response.Body, 512))
	detail := strings.TrimSpace(string(message))
	if detail == "" {
		return fmt.Errorf("FlClash 拒绝应用 TUN 配置：HTTP %d", response.StatusCode)
	}
	return fmt.Errorf("FlClash 拒绝应用 TUN 配置：HTTP %d，%s", response.StatusCode, detail)
}

func getFlClashControllerJSON(client *http.Client, controller flClashController, path string, target any) error {
	request, err := http.NewRequest(http.MethodGet, controller.baseURL+path, nil)
	if err != nil {
		return fmt.Errorf("创建 FlClash 状态请求失败：%w", err)
	}
	if controller.secret != "" {
		request.Header.Set("Authorization", "Bearer "+controller.secret)
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("读取 FlClash 运行状态失败：%w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("读取 FlClash 运行状态失败：HTTP %d", response.StatusCode)
	}
	if err = json.NewDecoder(io.LimitReader(response.Body, 4*1024*1024)).Decode(target); err != nil {
		return fmt.Errorf("解析 FlClash 运行状态失败：%w", err)
	}
	return nil
}

func rulesMatch(expected []string, actual []flClashControllerRule) bool {
	if len(expected) != len(actual) {
		return false
	}
	for index, raw := range expected {
		parts := strings.Split(raw, ",")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		if len(parts) < 2 {
			return false
		}
		expectedType := parts[0]
		expectedPayload := ""
		expectedProxy := parts[1]
		if !strings.EqualFold(expectedType, "MATCH") {
			if len(parts) < 3 {
				return false
			}
			expectedPayload = parts[1]
			expectedProxy = parts[2]
		}
		if !strings.EqualFold(normalizeRuleType(expectedType), normalizeRuleType(actual[index].Type)) ||
			!strings.EqualFold(expectedPayload, actual[index].Payload) ||
			expectedProxy != actual[index].Proxy {
			return false
		}
	}
	return true
}

func normalizeRuleType(value string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(value)), "-", "")
}

func stringSetEqual(expected, actual []string) bool {
	if len(expected) != len(actual) {
		return false
	}
	actualSet := make(map[string]bool, len(actual))
	for _, value := range actual {
		actualSet[value] = true
	}
	for _, value := range expected {
		if !actualSet[value] {
			return false
		}
	}
	return true
}
