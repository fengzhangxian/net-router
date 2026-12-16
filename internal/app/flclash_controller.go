package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/net/dns/dnsmessage"
	"gopkg.in/yaml.v3"
	"net-router/internal/logging"
	"net-router/internal/network"
	"net-router/internal/storage"
)

const (
	flClashPreferencesRelativePath = "com.follow/clash/shared_preferences.json"
	defaultFlClashController       = "http://127.0.0.1:9090"
	flClashAppliedRuntimeFileName  = "flclash-applied-runtime.json"
	flClashCacheSettleDelay        = 400 * time.Millisecond
	flClashDNSRetryDelay           = 200 * time.Millisecond
)

// errFlClashDNSVerification marks a core that accepted the runtime but still
// answers rule domains with fake or unusable addresses. Callers must treat this
// as fatal instead of a warning: retrying it every inspection tick would reload
// the core and drop connections forever without ever backing off.
var errFlClashDNSVerification = errors.New("代理内核 DNS 核验未通过")

type flClashController struct {
	baseURL string
	secret  string
}

type flClashPreferences struct {
	FlutterConfig string `json:"flutter.config"`
}

type flClashFlutterConfig struct {
	CurrentProfileID json.RawMessage `json:"currentProfileId"`
	PatchClashConfig struct {
		ExternalController string `json:"external-controller"`
		Secret             string `json:"secret"`
		InterfaceNameMode  string `json:"interface-name-mode"`
		InterfaceName      string `json:"interface-name"`
	} `json:"patchClashConfig"`
}

// parseFlClashProfileID extracts currentProfileId whether FlClash stored it as
// a JSON integer (Snowflake ID, e.g. 377137777185132544) or a JSON string.
func parseFlClashProfileID(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var num json.Number
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&num) == nil {
		return strings.TrimSpace(num.String())
	}
	return ""
}

type flClashExpectedRuntime struct {
	managedDNSRoot  string
	InterfaceName   string   `yaml:"interface-name"`
	FindProcessMode string   `yaml:"find-process-mode"`
	DomainRules     []string `yaml:"x-net-router-domain-rules"`
	Proxies         []struct {
		Name string `yaml:"name"`
	} `yaml:"proxies"`
	ProxyGroups []struct {
		Name string `yaml:"name"`
	} `yaml:"proxy-groups"`
	Rules []string  `yaml:"rules"`
	Hosts yaml.Node `yaml:"hosts"`
	DNS   struct {
		EnhancedMode     string    `yaml:"enhanced-mode"`
		FakeIPRange      string    `yaml:"fake-ip-range"`
		FakeIPFilter     []string  `yaml:"fake-ip-filter"`
		FakeIPFilterMode string    `yaml:"fake-ip-filter-mode"`
		UseSystemHosts   *bool     `yaml:"use-system-hosts"`
		NameserverPolicy yaml.Node `yaml:"nameserver-policy"`
	} `yaml:"dns"`
	Tun struct {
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
	InterfaceName   string `json:"interface-name"`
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
	flClashHTTPTransport        = &http.Transport{
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     60 * time.Second,
	}
)

func newFlClashHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: flClashHTTPTransport}
}

func applyFlClashRuntime(runtimeProfile string) error {
	return applyFlClashRuntimeWithForce(runtimeProfile, false)
}

func applyFlClashRuntimeWithForce(runtimeProfile string, forceReloadRequest bool) error {
	return applyFlClashRuntimeWithDNSMode(runtimeProfile, forceReloadRequest, false)
}

func applyFlClashRuntimeWithDNSMode(runtimeProfile string, forceReloadRequest, deferSystemDNS bool) error {
	defer invalidateProxyEnvProbeCache()
	raw, err := os.ReadFile(runtimeProfile)
	if err != nil {
		return fmt.Errorf("读取 FlClash 运行配置失败：%w", err)
	}
	dataRoot := filepath.Dir(runtimeProfile)
	settings, settingsErr := (AppSettingsStore{Root: dataRoot}).Load()
	if settingsErr != nil {
		return settingsErr
	}
	client := newFlClashHTTPClient(20 * time.Second)
	controller, err := configuredFlClashController(dataRoot)
	if err != nil {
		return err
	}
	if err = flClashCircuitBreaker.allow(); err != nil {
		return err
	}
	// A timed-out mutation may already be executing. Never replay the full
	// reload automatically; inspect the runtime before the next user apply.
	forceReload := settings.ForceReloadUnchanged && forceReloadRequest
	err = applyFlClashRuntimeWithStateDNSMode(client, controller, raw,
		filepath.Join(dataRoot, flClashAppliedRuntimeFileName),
		filepath.Base(runtimeProfile), forceReload, deferSystemDNS)
	if err != nil {
		flClashCircuitBreaker.failure(err)
		return err
	}
	if forceReloadRequest && !forceReload {
		// An explicit user apply with ForceReloadUnchanged disabled may skip
		// PUT when the active runtime already matches; still drop stale sockets
		// so applications recover cleanly after a network outage.
		_ = closeFlClashConnections(client, controller)
	}
	flClashCircuitBreaker.success()
	return nil
}

func configuredFlClashController(dataRoot string) (flClashController, error) {
	settings, settingsErr := (AppSettingsStore{Root: dataRoot}).Load()
	if settingsErr != nil {
		return flClashController{}, settingsErr
	}
	trimmedURL := strings.TrimSpace(settings.ControllerURL)
	trimmedSecret := strings.TrimSpace(settings.ControllerSecret)
	var discovered flClashController
	var discoverErr error
	if trimmedURL == "" || (trimmedSecret == "" && isLoopbackControllerURL(trimmedURL)) {
		discovered, discoverErr = discoverFlClashController(settings.ProxyDataDirectory)
	}
	baseURL := trimmedURL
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
	secret := trimmedSecret
	if secret == "" && discoverErr == nil && isLoopbackControllerURL(baseURL) {
		secret = discovered.secret
	}
	logging.RememberSecret(secret)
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
	client := newFlClashHTTPClient(4 * time.Second)
	return getFlClashControllerJSON(client, controller, "/configs", &config)
}

func loadFlClashConnections(dataRoot string) ([]flClashConnection, error) {
	controller, err := configuredFlClashController(dataRoot)
	if err != nil {
		return nil, err
	}
	var response flClashConnections
	client := newFlClashHTTPClient(4 * time.Second)
	if err = getFlClashControllerJSON(client, controller, "/connections", &response); err != nil {
		return nil, err
	}
	return response.Connections, nil
}

// flClashPreferencesCandidates lists the preference files to try, in order. The
// operator-configured proxy data directory wins so a renamed or relocated
// program is still discoverable; the vendor-relative path stays as a fallback.
func flClashPreferencesCandidates(proxyDataDir string) []string {
	candidates := []string{}
	if dir := strings.TrimSpace(proxyDataDir); dir != "" {
		candidates = append(candidates, filepath.Join(dir, "shared_preferences.json"))
	}
	if configRoot, err := os.UserConfigDir(); err == nil {
		candidates = append(candidates,
			filepath.Join(configRoot, filepath.FromSlash(flClashPreferencesRelativePath)),
			filepath.Join(configRoot, "com.follow.clash", "shared_preferences.json"),
		)
	}
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates,
			filepath.Join(home, "Library", "Containers", "com.follow.clash", "Data", "Library", "Application Support", "com.follow.clash", "shared_preferences.json"),
		)
	}
	return candidates
}

func discoverFlClashController(proxyDataDir string) (flClashController, error) {
	candidates := flClashPreferencesCandidates(proxyDataDir)
	for _, path := range candidates {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var preferences flClashPreferences
		if json.Unmarshal(raw, &preferences) != nil {
			continue
		}
		var config flClashFlutterConfig
		if json.Unmarshal([]byte(preferences.FlutterConfig), &config) != nil {
			continue
		}
		if baseURL, normErr := normalizeLoopbackController(config.PatchClashConfig.ExternalController); normErr == nil {
			return flClashController{
				baseURL: baseURL,
				secret:  strings.TrimSpace(config.PatchClashConfig.Secret),
			}, nil
		}
	}
	if ctrl, ok := discoverOpenSourceYAMLController(proxyDataDir); ok {
		return ctrl, nil
	}
	return flClashController{}, errors.New("未自动检测到开源代理控制器配置，可在高级设置中手动填写控制器地址")
}

type openSourceControllerYAML struct {
	ExternalController string `yaml:"external-controller"`
	Secret             string `yaml:"secret"`
}

func openSourceYAMLControllerCandidates(proxyDataDir string) []string {
	var out []string
	if dir := strings.TrimSpace(proxyDataDir); dir != "" {
		out = append(out,
			filepath.Join(dir, "clash-verge.yaml"),
			filepath.Join(dir, "clash-config.yaml"),
			filepath.Join(dir, "config.yaml"),
		)
	}
	if configRoot, err := os.UserConfigDir(); err == nil && configRoot != "" {
		out = append(out,
			filepath.Join(configRoot, "io.github.clash-verge-rev.clash-verge-rev", "clash-verge.yaml"),
			filepath.Join(configRoot, "clash-party", "work", "config.yaml"),
			filepath.Join(configRoot, "mihomo-party", "work", "config.yaml"),
			filepath.Join(configRoot, "clash-nyanpasu", "clash-config.yaml"),
			filepath.Join(configRoot, "clash-nyanpasu", "config.yaml"),
		)
	}
	return out
}

func discoverOpenSourceYAMLController(proxyDataDir string) (flClashController, bool) {
	for _, path := range openSourceYAMLControllerCandidates(proxyDataDir) {
		raw, err := os.ReadFile(path)
		if err != nil || len(raw) == 0 {
			continue
		}
		var cfg openSourceControllerYAML
		if yaml.Unmarshal(raw, &cfg) != nil || strings.TrimSpace(cfg.ExternalController) == "" {
			continue
		}
		if baseURL, normErr := normalizeLoopbackController(cfg.ExternalController); normErr == nil {
			return flClashController{
				baseURL: baseURL,
				secret:  strings.TrimSpace(cfg.Secret),
			}, true
		}
	}
	return flClashController{}, false
}

// discoverFlClashActiveProfile locates the active local profile YAML of an
// installed Clash/FlClash client so first-time setup requires zero manual input.
func discoverFlClashActiveProfile(proxyDataDir string) string {
	for _, prefPath := range flClashPreferencesCandidates(proxyDataDir) {
		raw, err := os.ReadFile(prefPath)
		if err != nil {
			continue
		}
		var preferences flClashPreferences
		if json.Unmarshal(raw, &preferences) != nil || strings.TrimSpace(preferences.FlutterConfig) == "" {
			continue
		}
		var config flClashFlutterConfig
		if json.Unmarshal([]byte(preferences.FlutterConfig), &config) != nil {
			continue
		}
		baseDir := filepath.Dir(prefPath)
		if id := parseFlClashProfileID(config.CurrentProfileID); id != "" {
			for _, ext := range []string{".yaml", ".yml"} {
				cand := filepath.Join(baseDir, "profiles", id+ext)
				if info, statErr := os.Stat(cand); statErr == nil && !info.IsDir() && info.Size() > 0 {
					return cand
				}
			}
		}
		fallback := filepath.Join(baseDir, "config.yaml")
		if info, statErr := os.Stat(fallback); statErr == nil && !info.IsDir() && info.Size() > 0 {
			return fallback
		}
	}
	return ""
}

// healStaleFlClashInterfacePreference clears a stale or disconnected custom
// outbound adapter (such as "WLAN" carried over from a laptop or unplugged USB
// Wi-Fi) in FlClash's shared_preferences.json while another physical adapter is
// actively online, so FlClash never locks itself to an offline/missing NIC.
func healStaleFlClashInterfacePreference(proxyDataDir string, snapshot network.Snapshot) (bool, string) {
	hasOnlinePhysical := false
	for _, adapter := range snapshot.Adapters {
		if adapter.Up && isPhysicalAdapter(adapter) {
			hasOnlinePhysical = true
			break
		}
	}
	if !hasOnlinePhysical {
		return false, ""
	}
	for _, prefPath := range flClashPreferencesCandidates(proxyDataDir) {
		healed, staleName := healStaleFlClashInterfacePreferenceFile(prefPath, snapshot)
		if healed {
			return true, staleName
		}
	}
	return false, ""
}

func healStaleFlClashInterfacePreferenceFile(prefPath string, snapshot network.Snapshot) (bool, string) {
	raw, err := os.ReadFile(prefPath)
	if err != nil {
		return false, ""
	}
	var prefs map[string]any
	prefsDec := json.NewDecoder(bytes.NewReader(raw))
	prefsDec.UseNumber()
	if prefsDec.Decode(&prefs) != nil {
		return false, ""
	}
	cfgRaw, ok := prefs["flutter.config"].(string)
	if !ok || strings.TrimSpace(cfgRaw) == "" {
		return false, ""
	}
	var cfg map[string]any
	cfgDec := json.NewDecoder(strings.NewReader(cfgRaw))
	cfgDec.UseNumber()
	if cfgDec.Decode(&cfg) != nil {
		return false, ""
	}
	patch, ok := cfg["patchClashConfig"].(map[string]any)
	if !ok {
		return false, ""
	}
	mode, _ := patch["interface-name-mode"].(string)
	pinned, _ := patch["interface-name"].(string)
	pinned = strings.TrimSpace(pinned)
	if !strings.EqualFold(strings.TrimSpace(mode), "custom") || pinned == "" {
		return false, ""
	}
	// Keep custom binding only when that exact adapter is currently online.
	for _, adapter := range snapshot.Adapters {
		if adapter.Up && strings.EqualFold(strings.TrimSpace(adapter.Name), pinned) {
			return false, ""
		}
	}
	patch["interface-name-mode"] = "clear"
	patch["interface-name"] = ""
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		return false, ""
	}
	prefs["flutter.config"] = string(cfgBytes)
	outBytes, err := json.Marshal(prefs)
	if err != nil {
		return false, ""
	}
	tmpPath := prefPath + ".netrouter.tmp"
	if err := os.WriteFile(tmpPath, outBytes, 0600); err != nil {
		return false, ""
	}
	if err := os.Rename(tmpPath, prefPath); err != nil {
		_ = os.Remove(tmpPath)
		return false, ""
	}
	return true, pinned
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
	// Strip CRLF and empty lines while streaming directly into the JSON
	// {"payload":"..."} envelope in a single allocation (no intermediate buffer,
	// string copy, or reflection-based json.Marshal).
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("FlClash 运行配置格式错误：配置为空")
	}
	const hexDigits = "0123456789abcdef"
	out := make([]byte, 0, len(trimmed)+len(trimmed)/16+20)
	out = append(out, `{"payload":"`...)
	start := 0
	for start < len(trimmed) {
		end := bytes.IndexByte(trimmed[start:], '\n')
		var line []byte
		if end < 0 {
			line = trimmed[start:]
			start = len(trimmed)
		} else {
			line = trimmed[start : start+end]
			start += end + 1
		}
		line = bytes.TrimRight(line, "\r")
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		segStart := 0
		for i := 0; i < len(line); i++ {
			c := line[i]
			if c >= 0x20 && c != '"' && c != '\\' && c != '<' && c != '>' && c != '&' {
				if c < 0x80 {
					continue
				}
				r, size := utf8.DecodeRune(line[i:])
				if r == utf8.RuneError && size == 1 {
					out = append(out, line[segStart:i]...)
					out = append(out, `\ufffd`...)
					segStart = i + 1
					continue
				}
				// Escape U+2028 and U+2029 like encoding/json.
				if r == '\u2028' || r == '\u2029' {
					out = append(out, line[segStart:i]...)
					if r == '\u2028' {
						out = append(out, `\u2028`...)
					} else {
						out = append(out, `\u2029`...)
					}
					i += size - 1
					segStart = i + 1
					continue
				}
				i += size - 1
				continue
			}
			out = append(out, line[segStart:i]...)
			switch c {
			case '"':
				out = append(out, `\"`...)
			case '\\':
				out = append(out, `\\`...)
			case '\t':
				out = append(out, `\t`...)
			case '\r':
				out = append(out, `\r`...)
			case '\n':
				out = append(out, `\n`...)
			default:
				out = append(out, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0x0f])
			}
			segStart = i + 1
		}
		out = append(out, line[segStart:]...)
		out = append(out, '\\', 'n')
	}
	out = append(out, `"}`...)
	return out, nil
}

func applyFlClashRuntimeWith(client *http.Client, controller flClashController, raw []byte) error {
	return applyFlClashRuntimeWithState(client, controller, raw, "", "", false)
}

func applyFlClashRuntimeWithState(client *http.Client, controller flClashController, raw []byte, statePath, runtimeKey string, forceReload bool) error {
	return applyFlClashRuntimeWithStateDNSMode(client, controller, raw, statePath, runtimeKey, forceReload, false)
}

func applyFlClashRuntimeWithStateDNSMode(client *http.Client, controller flClashController, raw []byte, statePath, runtimeKey string, forceReload, deferSystemDNS bool) error {
	flClashApplyMu.Lock()
	defer flClashApplyMu.Unlock()
	sum := sha256.Sum256(raw)
	runtimeHash := hex.EncodeToString(sum[:])
	expected, err := parseFlClashExpectedRuntime(raw)
	if err != nil {
		return err
	}
	// Fake-IP ranges must come from the same operator setting everywhere. The
	// generated config still contributes its single fake-ip-range for older
	// profiles that do not list the range in settings.
	fakeRanges := []string{}
	if statePath != "" {
		if settings, settingsErr := (AppSettingsStore{Root: filepath.Dir(statePath)}).Load(); settingsErr == nil {
			fakeRanges = settings.FakeIPRanges
			expected.managedDNSRoot = filepath.Dir(statePath)
		}
	}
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
	// Check local hash/runtime match BEFORE issuing 3 multi-MB HTTP GETs
	// (/rules, /configs, /proxies). Switching runtimes (e.g. split <-> wired)
	// guarantees currentRuntime != runtimeKey, so skip the wasted pre-probe.
	maySkip := !forceReload
	if statePath != "" && runtimeKey != "" {
		maySkip = maySkip && currentRuntime == runtimeKey && appliedHash != "" && appliedHash == runtimeHash
	}
	canSkip := false
	if maySkip {
		matched, matchErr := controllerRuntimeMatches(client, controller, expected)
		canSkip = matchErr == nil && matched
	}
	verifyDNS := func(includeSystem bool) error {
		check := checkFlClashDomainDNS(client, controller, expected, fakeRanges, includeSystem)
		if statePath != "" {
			for _, warning := range check.warnings {
				logging.AppendRuntimeLog(filepath.Dir(statePath), "DNS 核验警告："+warning)
			}
		}
		return check.err
	}
	if canSkip {
		// Probe the live cache as-is first. Flushing it every tick turns a
		// normal hot query into simultaneous cold queries for every rule
		// domain, and that burst is exactly what the publish barrier answers
		// with SERVFAIL. Only a suspicious answer (fake-IP segment, unusable
		// address, or a failure that survives the single-domain retry)
		// justifies one cold recheck. Windows' cache is safe to touch here
		// because nothing was published: the runtime and routes are unchanged.
		check := verifyFlClashDNSWithCacheFallback(client, controller, expected, fakeRanges, !deferSystemDNS)
		if statePath != "" {
			for _, warning := range check.warnings {
				logging.AppendRuntimeLog(filepath.Dir(statePath), "DNS 核验警告："+warning)
			}
		}
		if check.err != nil {
			canSkip = false
		}
	}
	if canSkip {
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
		return fmt.Errorf("连接代理内核控制器失败：%w", err)
	}
	defer drainAndCloseBody(response.Body)
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		// PUT reloads the rules asynchronously. Reloading again while the core is
		// still applying the first request can keep the runtime permanently stale.
		matched, verifyErr := waitForFlClashRuleState(client, controller, expected)
		if verifyErr != nil {
			return fmt.Errorf("代理内核已接受配置，但无法核验运行状态：%w", verifyErr)
		}
		if !matched {
			return errors.New("代理内核已返回成功，但运行规则未实际生效")
		}
		// PUT normally applies TUN too. Avoid rebuilding the adapter twice.
		alreadyApplied, readErr := controllerRuntimeMatches(client, controller, expected)
		if readErr != nil || !alreadyApplied {
			if patchErr := patchFlClashTunConfig(client, controller, raw); patchErr != nil {
				// Losing the response does not mean the mutation failed.
				if verified, verifyErr := waitForFlClashRuntime(client, controller, expected); verifyErr != nil || !verified {
					return fmt.Errorf("代理内核配置应用未确认，请等待内核恢复后重试：%w", patchErr)
				}
			}
			matched, verifyErr = waitForFlClashRuntime(client, controller, expected)
			if verifyErr != nil {
				return fmt.Errorf("代理内核已接受配置，但无法核验运行状态：%w", verifyErr)
			}
			if !matched {
				return errors.New(describeFlClashRuntimeMismatch(client, controller, expected))
			}
		}
		// Close existing connections and flush FlClash DNS caches concurrently
		// so long-lived sockets reconnect immediately with fresh DNS state.
		var closeErr, flushErr error
		if len(expected.DomainRules) > 0 {
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				closeErr = closeFlClashConnections(client, controller)
			}()
			go func() {
				defer wg.Done()
				flushErr = flushFlClashDNSCache(client, controller)
			}()
			wg.Wait()
		} else {
			closeErr = closeFlClashConnections(client, controller)
		}
		if closeErr != nil && statePath != "" {
			logging.AppendRuntimeLog(filepath.Dir(statePath), "清理 FlClash 旧连接警告："+closeErr.Error())
		}
		if len(expected.DomainRules) > 0 {
			if flushErr != nil {
				return flushErr
			}
			// Transactions defer the OS probe until routes exist. Standalone
			// reloads (including rollback) must verify it before saving a hash.
			// PUT itself may already publish answers to uncached clients.
			if err = verifyDNS(!deferSystemDNS); err != nil {
				return fmt.Errorf("%w：%v", errFlClashDNSVerification, err)
			}
		}
		if !deferSystemDNS && statePath != "" && runtimeKey != "" {
			if err = saveFlClashAppliedRuntime(statePath, runtimeKey, runtimeHash); err != nil {
				return err
			}
		}
		return nil
	}
	message, _ := io.ReadAll(io.LimitReader(response.Body, flClashControllerDetailRead))
	detail := sanitizeFlClashControllerDetail(string(message), controller.secret)
	if detail == "" {
		return fmt.Errorf("代理内核拒绝加载运行配置：HTTP %d", response.StatusCode)
	}
	return fmt.Errorf("代理内核拒绝加载运行配置：HTTP %d，%s", response.StatusCode, detail)
}

// applyFlClashRuntimeRollback restores a previously active runtime during
// transaction rollback. Unlike a forward apply, it does not fail the rollback
// over transient rule-domain SERVFAIL (which is often why the forward apply
// failed in the first place), so rollback leaves the core and applied state
// consistent for the watcher to heal once DNS stabilizes.
func applyFlClashRuntimeRollback(client *http.Client, controller flClashController, raw []byte, statePath, runtimeKey string) error {
	flClashApplyMu.Lock()
	defer flClashApplyMu.Unlock()
	sum := sha256.Sum256(raw)
	runtimeHash := hex.EncodeToString(sum[:])
	expected, err := parseFlClashExpectedRuntime(raw)
	if err != nil {
		return err
	}
	body, err := compactFlClashRuntime(raw)
	if err != nil {
		return err
	}
	endpoint := controller.baseURL + "/configs?force=true"
	request, err := http.NewRequest(http.MethodPut, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("创建代理内核控制器请求失败：%w", err)
	}
	request.Header.Set("Content-Type", "application/json; charset=utf-8")
	if controller.secret != "" {
		request.Header.Set("Authorization", "Bearer "+controller.secret)
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("连接代理内核控制器失败：%w", err)
	}
	defer drainAndCloseBody(response.Body)
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		message, _ := io.ReadAll(io.LimitReader(response.Body, flClashControllerDetailRead))
		detail := sanitizeFlClashControllerDetail(string(message), controller.secret)
		if detail == "" {
			return fmt.Errorf("代理内核拒绝加载运行配置：HTTP %d", response.StatusCode)
		}
		return fmt.Errorf("代理内核拒绝加载运行配置：HTTP %d，%s", response.StatusCode, detail)
	}
	matched, verifyErr := waitForFlClashRuleState(client, controller, expected)
	if verifyErr != nil {
		return fmt.Errorf("代理内核已接受配置，但无法核验运行状态：%w", verifyErr)
	}
	if !matched {
		return errors.New("代理内核已返回成功，但运行规则未实际生效")
	}
	alreadyApplied, readErr := controllerRuntimeMatches(client, controller, expected)
	if readErr != nil || !alreadyApplied {
		if patchErr := patchFlClashTunConfig(client, controller, raw); patchErr != nil {
			if verified, vErr := waitForFlClashRuntime(client, controller, expected); vErr != nil || !verified {
				return fmt.Errorf("代理内核配置应用未确认，请等待内核恢复后重试：%w", patchErr)
			}
		}
	}
	matched, verifyErr = waitForFlClashRuntime(client, controller, expected)
	if verifyErr != nil {
		return fmt.Errorf("代理内核已接受配置，但无法核验运行状态：%w", verifyErr)
	}
	if !matched {
		return errors.New(describeFlClashRuntimeMismatch(client, controller, expected))
	}
	_ = closeFlClashConnections(client, controller)
	_ = flushFlClashDNSCache(client, controller)
	if statePath != "" && runtimeKey != "" {
		if err = saveFlClashAppliedRuntime(statePath, runtimeKey, runtimeHash); err != nil {
			return err
		}
	}
	return nil
}

func parseFlClashExpectedRuntime(raw []byte) (flClashExpectedRuntime, error) {
	var expected flClashExpectedRuntime
	if err := yaml.Unmarshal(raw, &expected); err != nil {
		return expected, fmt.Errorf("解析 FlClash 运行配置失败：%w", err)
	}
	return expected, nil
}

// peekFlClashAppliedRuntimes reads the applied-runtime record without changing
// it. The plan preview uses it: looking at the plan must never rename a damaged
// state file.
func peekFlClashAppliedRuntimes(path string) flClashAppliedRuntimes {
	empty := flClashAppliedRuntimes{Version: 1, Runtimes: map[string]flClashAppliedRuntime{}}
	raw, err := os.ReadFile(path)
	if err != nil {
		return empty
	}
	var state flClashAppliedRuntimes
	if json.Unmarshal(raw, &state) != nil || state.Version != 1 {
		return empty
	}
	if state.Runtimes == nil {
		state.Runtimes = map[string]flClashAppliedRuntime{}
	}
	return state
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
		// This file only records which runtime was last loaded. A damaged copy
		// must not block every later sync, so keep it as evidence and start over;
		// the next load simply re-applies the runtime.
		if _, quarantineErr := quarantineStateFile(path); quarantineErr != nil {
			logging.AppendRuntimeLog(filepath.Dir(path), "FlClash 应用状态损坏且无法隔离："+quarantineErr.Error())
		} else {
			invalidateAppliedFlClashRuntimeCache()
			logging.AppendRuntimeLog(filepath.Dir(path), "FlClash 应用状态损坏，已隔离并重建")
		}
		return flClashAppliedRuntimes{Version: 1, Runtimes: map[string]flClashAppliedRuntime{}}, nil
	}
	if state.Version != 1 {
		// The file only records which runtime was last loaded, so a newer version
		// after a downgrade can be rebuilt instead of blocking every sync.
		if _, quarantineErr := quarantineStateFile(path); quarantineErr != nil {
			logging.AppendRuntimeLog(filepath.Dir(path), "FlClash 应用状态版本不受支持且无法隔离："+quarantineErr.Error())
		} else {
			invalidateAppliedFlClashRuntimeCache()
			logging.AppendRuntimeLog(filepath.Dir(path), "FlClash 应用状态版本不受支持，已隔离并重建")
		}
		return flClashAppliedRuntimes{Version: 1, Runtimes: map[string]flClashAppliedRuntime{}}, nil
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
	if err = storage.WritePrivateFileAtomic(path, raw); err != nil {
		return err
	}
	invalidateAppliedFlClashRuntimeCache()
	return nil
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
	step := 15 * time.Millisecond
	if flClashRuntimeVerifyPoll > 0 && flClashRuntimeVerifyPoll < step {
		step = flClashRuntimeVerifyPoll
	}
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
		time.Sleep(step)
		if step < flClashRuntimeVerifyPoll {
			step *= 2
			if step > flClashRuntimeVerifyPoll {
				step = flClashRuntimeVerifyPoll
			}
		}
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
	var (
		actualRules   flClashControllerRules
		actualConfig  flClashControllerConfig
		actualProxies flClashControllerProxySet
		rulesErr      error
		configErr     error
		proxiesErr    error
		wg            sync.WaitGroup
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		rulesErr = getFlClashControllerJSON(client, controller, "/rules", &actualRules)
	}()
	go func() {
		defer wg.Done()
		configErr = getFlClashControllerJSON(client, controller, "/configs", &actualConfig)
	}()
	go func() {
		defer wg.Done()
		proxiesErr = getFlClashControllerJSON(client, controller, "/proxies", &actualProxies)
	}()
	wg.Wait()
	if rulesErr != nil {
		return false, rulesErr
	}
	if !rulesMatch(expected.Rules, actualRules.Rules) {
		return false, nil
	}
	if configErr != nil {
		return false, configErr
	}
	if expected.InterfaceName != "" && !strings.EqualFold(strings.TrimSpace(expected.InterfaceName), strings.TrimSpace(actualConfig.InterfaceName)) {
		return false, nil
	}
	if expected.Tun.Enable != nil && *expected.Tun.Enable != actualConfig.Tun.Enable {
		// Direct-only (wired priority) profiles exclude 0.0.0.0/0 so TUN captures
		// no traffic anyway; accept tun.enable=false without stalling 5s trying
		// to force WinTUN on when the proxy client has TUN disabled.
		if !(flClashDirectOnlyExpected(expected) && !actualConfig.Tun.Enable) {
			return false, nil
		}
	}
	if expected.FindProcessMode != "" && !strings.EqualFold(expected.FindProcessMode, actualConfig.FindProcessMode) {
		return false, nil
	}
	if !stringSetEqual(expected.Tun.RouteExcludeAddress, actualConfig.Tun.RouteExcludeAddress) {
		return false, nil
	}
	if proxiesErr != nil {
		return false, proxiesErr
	}
	return controllerProxyNamesMatch(expected, actualProxies.Proxies), nil
}

func flClashDirectOnlyExpected(expected flClashExpectedRuntime) bool {
	for _, entry := range expected.Tun.RouteExcludeAddress {
		if strings.TrimSpace(entry) == "0.0.0.0/0" {
			return true
		}
	}
	return false
}

func describeFlClashRuntimeMismatch(client *http.Client, controller flClashController, expected flClashExpectedRuntime) string {
	var actualConfig flClashControllerConfig
	if err := getFlClashControllerJSON(client, controller, "/configs", &actualConfig); err == nil {
		if expected.Tun.Enable != nil && *expected.Tun.Enable && !actualConfig.Tun.Enable &&
			stringSetEqual(expected.Tun.RouteExcludeAddress, actualConfig.Tun.RouteExcludeAddress) {
			return "代理内核已加载规则与排除项，但 TUN 未实际生效（请在代理客户端开启 TUN，或在「设置 → 透明网关」关闭联动）"
		}
	}
	return "代理内核已返回成功，但 TUN 或排除项未实际生效"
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
	defer drainAndCloseBody(response.Body)
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		return nil
	}
	message, _ := io.ReadAll(io.LimitReader(response.Body, flClashControllerDetailRead))
	detail := sanitizeFlClashControllerDetail(string(message), controller.secret)
	if detail == "" {
		return fmt.Errorf("FlClash 拒绝应用 TUN 配置：HTTP %d", response.StatusCode)
	}
	return fmt.Errorf("FlClash 拒绝应用 TUN 配置：HTTP %d，%s", response.StatusCode, detail)
}

type flClashControllerStatusError struct {
	StatusCode int
	// Detail is a sanitized, length-limited snapshot of the response body so a
	// 500 from /dns/query reports "SERVFAIL" instead of only the status code.
	Detail string
}

func (e *flClashControllerStatusError) Error() string {
	if e.Detail == "" {
		return fmt.Sprintf("读取 FlClash 运行状态失败：HTTP %d", e.StatusCode)
	}
	return fmt.Sprintf("读取 FlClash 运行状态失败：HTTP %d，%s", e.StatusCode, e.Detail)
}

const (
	flClashControllerDetailLimit  = 256
	flClashControllerDetailRead   = 4 * 1024
	flClashControllerDetailHidden = "[url]"
)

// flClashURLFragmentPattern matches scheme-qualified URLs. The controller body
// is written to the runtime log, and a URL may carry a subscription token in
// its query string, so the whole fragment is dropped rather than trimmed.
var flClashURLFragmentPattern = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s"'<>\\]+`)
var flClashAuthorizationPattern = regexp.MustCompile(`(?im)\b(?:proxy-)?authorization\s*[:=][^\r\n]*`)

// sanitizeFlClashControllerDetail keeps a controller error readable without
// leaking the secret or reproducing arbitrary payloads in logs: the controller
// secret is redacted, URL-shaped fragments are removed, newlines collapse to a
// single space, and the result is cut to a fixed length.
func sanitizeFlClashControllerDetail(raw, secret string) string {
	detail := strings.TrimSpace(raw)
	if detail == "" {
		return ""
	}
	if secret != "" {
		detail = strings.ReplaceAll(detail, secret, "[redacted]")
	}
	detail = flClashAuthorizationPattern.ReplaceAllString(detail, "[redacted]")
	detail = flClashURLFragmentPattern.ReplaceAllString(detail, flClashControllerDetailHidden)
	detail = strings.Join(strings.Fields(detail), " ")
	if len(detail) > flClashControllerDetailLimit {
		detail = strings.ToValidUTF8(detail[:flClashControllerDetailLimit-len("…")], "") + "…"
	}
	return strings.TrimSpace(detail)
}

// isFlClashControllerServerError distinguishes a broken core from a domain
// that cannot be resolved right now. A 5xx means the DNS endpoint itself is
// failing and must not be recorded as a successful verification; 4xx and
// transport errors keep the existing unavailable-domain warning behavior.
func isFlClashControllerServerError(err error) bool {
	var statusErr *flClashControllerStatusError
	return errors.As(err, &statusErr) && statusErr.StatusCode >= 500
}

// flClashDomainQueryUnavailable reports whether one domain's lookup failed
// without proving the core's DNS server is broken: a 5xx answer, a transport
// timeout, or a client deadline. Such a failure is counted per domain; only
// every probed domain failing blocks the apply.
func flClashDomainQueryUnavailable(err error) bool {
	if err == nil {
		return false
	}
	if isFlClashControllerServerError(err) {
		return true
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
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
	defer drainAndCloseBody(response.Body)
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		message, _ := io.ReadAll(io.LimitReader(response.Body, flClashControllerDetailRead))
		return &flClashControllerStatusError{
			StatusCode: response.StatusCode,
			Detail:     sanitizeFlClashControllerDetail(string(message), controller.secret),
		}
	}
	if err = json.NewDecoder(io.LimitReader(response.Body, 4*1024*1024)).Decode(target); err != nil {
		return fmt.Errorf("解析 FlClash 运行状态失败：%w", err)
	}
	return nil
}

// verifyFlClashDomainDNS proves that the running core really answers rule
// domains with real addresses. The controller probe is always used. The OS
// resolver probe (which reflects what applications receive) is optional because
// the apply transaction must not touch that cache before routes and guards are
// published. A fake answer from any enabled probe is fatal; a domain that simply
// cannot be resolved (VPN down, temporary NXDOMAIN) is only a warning so it does
// not force endless reloads or block the apply that other healthy domains depend
// on.
// flClashDNSCheck is the detailed outcome of one verification round.
// suspicious means the answer is not necessarily fatal but is not trustworthy
// either (forked by a fake-IP lease, an unusable address, or a domain that
// still failed after its retry), so the caller may recheck against a clean
// cache before treating the runtime as healthy.
type flClashDNSCheck struct {
	warnings   []string
	err        error
	suspicious bool
}

// verifyFlClashDomainDNS proves the running core really answers rule domains
// with real addresses. See checkFlClashDomainDNS for the suspension rules.
func verifyFlClashDomainDNS(client *http.Client, controller flClashController, expected flClashExpectedRuntime, extraFakeRanges []string, includeSystem bool) ([]string, error) {
	check := checkFlClashDomainDNS(client, controller, expected, extraFakeRanges, includeSystem)
	return check.warnings, check.err
}

// verifyFlClashDNSWithCacheFallback judges the runtime against its live cache
// first and clears the core DNS cache only when that answer is suspicious. A
// clean hot answer costs one probe per domain; a cold cache is paid for at most
// once, and only when a fake-IP lease or a failed lookup makes the answer worth
// re-examining. The single retry inside flClashQueryDomainWithRetry is not
// nested here: the fallback runs once, after that retry has already failed.
func verifyFlClashDNSWithCacheFallback(client *http.Client, controller flClashController, expected flClashExpectedRuntime, extraFakeRanges []string, includeSystem bool) flClashDNSCheck {
	check := checkFlClashDomainDNS(client, controller, expected, extraFakeRanges, includeSystem)
	if !check.suspicious {
		return check
	}
	if err := flushFlClashDNSCache(client, controller); err != nil {
		check.warnings = append(check.warnings, "清理内核 DNS 缓存失败："+err.Error())
	}
	time.Sleep(flClashCacheSettleDelay)
	recheck := checkFlClashDomainDNS(client, controller, expected, extraFakeRanges, includeSystem)
	recheck.warnings = uniqueStrings(append(check.warnings, recheck.warnings...))
	return recheck
}

// checkFlClashDomainDNS probes every rule domain through the controller (and,
// optionally, the OS resolver) and reports both the fatal error and whether the
// answer warrants a cold recheck. A fake answer from any enabled probe is
// fatal; a domain that simply cannot be resolved (VPN down, temporary NXDOMAIN)
// stays a warning unless every domain failed, which is the only case that must
// block the apply.
func checkFlClashDomainDNS(client *http.Client, controller flClashController, expected flClashExpectedRuntime, extraFakeRanges []string, includeSystem bool) flClashDNSCheck {
	ranges, _ := effectiveFakeIPRanges(flClashFakeIPRangeValues(expected, extraFakeRanges))
	type probeResult struct {
		warnings         []string
		err              error
		controllerFailed bool
		degraded         bool
	}
	domains := uniqueStrings(expected.DomainRules)
	results := make([]probeResult, len(domains))
	var probes sync.WaitGroup
	for index, domain := range domains {
		probes.Add(1)
		go func() {
			defer probes.Done()
			verification := verifyFlClashDomain(client, controller, domain, ranges, includeSystem)
			results[index].warnings = verification.warnings
			results[index].err = verification.err
			if verification.controllerServerErr != nil {
				// The OS resolver can answer from its cache while the core's own
				// DNS server is down. Track controller failures independently so a
				// successful system probe cannot mask a broken core.
				results[index].warnings = append(results[index].warnings, fmt.Sprintf("域名 %s 暂时无法解析：%v", domain, verification.controllerServerErr))
				results[index].controllerFailed = true
				results[index].degraded = managedDNSDomainFailure(client, controller, expected, domain, verification.controllerServerErr)
			}
		}()
	}
	probes.Wait()
	check := flClashDNSCheck{}
	warnings := []string{}
	serverFailures := 0
	degraded := 0
	for _, result := range results {
		warnings = append(warnings, result.warnings...)
		if result.degraded && result.err == nil {
			degraded++
			continue
		}
		if result.controllerFailed {
			serverFailures++
			check.suspicious = true
		}
		if len(result.warnings) > 0 {
			// A domain that is still unreachable after its retry is a warning for
			// the apply, but it is suspicious enough to recheck once cache-free.
			check.suspicious = true
		}
		if result.err != nil {
			check.warnings = uniqueStrings(warnings)
			check.err = result.err
			check.suspicious = true
			return check
		}
	}
	check.warnings = uniqueStrings(warnings)
	if len(domains) > 0 && serverFailures > 0 && serverFailures == len(domains)-degraded {
		// A single upstream timeout only breaks one name; a core whose DNS server
		// is down fails every probe. Only the latter must block the apply.
		check.err = fmt.Errorf("%w：所有规则域名的 DNS 查询重试后仍失败", errFlClashDNSVerification)
	}
	return check
}

// Controller DNS errors are textual in mihomo. These known availability
// errors only select candidates; live listener and upstream evidence below
// remain mandatory, so a generic HTTP 500 is never exempted by itself.
func flClashTemporaryDNSError(detail string) bool {
	return strings.Contains(detail, "server failure: SERVFAIL") ||
		strings.Contains(detail, "context deadline exceeded") ||
		(strings.Contains(detail, "read udp ") && strings.Contains(detail, "i/o timeout"))
}

// managedDNSDomainFailure requires independent evidence of a domain SERVFAIL:
// a live publication-barrier runtime, its exact generated policy and filter,
// a healthy authenticated controller, and a matching wire SERVFAIL from that
// listener. Generic HTTP failures and an enabled setting alone prove nothing.
// managedDNSVerifyBudget bounds the two confirmation probes of one domain so a
// single slow name cannot stall the whole verification pass.
var managedDNSVerifyBudget = 10 * time.Second

func managedDNSDomainFailure(client *http.Client, controller flClashController, expected flClashExpectedRuntime, domain string, queryErr error) bool {
	var status *flClashControllerStatusError
	if !errors.As(queryErr, &status) || status.StatusCode != http.StatusInternalServerError || !flClashTemporaryDNSError(status.Detail) || expected.managedDNSRoot == "" {
		return false
	}
	managedDNSRuntimes.Lock()
	runtime := managedDNSRuntimes.items[expected.managedDNSRoot]
	if runtime == nil {
		managedDNSRuntimes.Unlock()
		return false
	}
	runtime.mu.RLock()
	retired := runtime.retired
	runtime.mu.RUnlock()
	rules, _, settings := runtime.policy()
	listenerMatches := runtime.server != nil && runtime.server.Addr() == settings.ManagedDNS.ListenAddress
	managedDNSRuntimes.Unlock()
	if retired || !listenerMatches || !settings.ManagedDNS.Enabled {
		return false
	}
	if _, err := managedDNSRule(rules, domain); err != nil {
		return false
	}
	pattern := "+." + domain
	policy := expected.DNS.NameserverPolicy
	if policy.Kind != yaml.MappingNode {
		return false
	}
	covered := false
	for i := 0; i+1 < len(policy.Content); i += 2 {
		key := policy.Content[i].Value
		if strings.EqualFold(key, pattern) {
			var servers []string
			if err := policy.Content[i+1].Decode(&servers); err != nil || len(servers) != 1 || servers[0] != settings.ManagedDNS.ListenAddress+"#DIRECT" {
				return false
			}
			covered = true
			continue
		}
		lowerKey := strings.ToLower(key)
		if strings.HasPrefix(lowerKey, "geosite:") || strings.HasPrefix(lowerKey, "rule-set:") {
			if !covered {
				return false
			}
			continue
		}
		base, suffix, wildcard, err := managedDNSPattern(key)
		if err != nil || base == domain || (wildcard && managedDNSWithin(domain, base)) || (!suffix && managedDNSWithin(domain, base)) {
			return false
		}
	}
	if !covered {
		return false
	}
	// Hosts bypass nameserver-policy entirely.
	hosts := expected.Hosts
	if hosts.Kind != 0 && hosts.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(hosts.Content); i += 2 {
		base, suffix, _, err := managedDNSPattern(hosts.Content[i].Value)
		if err != nil || base == domain || (suffix && managedDNSWithin(domain, base)) {
			return false
		}
	}
	if expected.DNS.FakeIPFilterMode != "blacklist" || expected.DNS.UseSystemHosts == nil || *expected.DNS.UseSystemHosts {
		return false
	}
	filtered := false
	for _, value := range expected.DNS.FakeIPFilter {
		if value == pattern {
			filtered = true
		}
	}
	if !filtered {
		return false
	}
	var version struct {
		Version string `json:"version"`
	}
	if err := getFlClashControllerJSON(client, controller, "/version", &version); err != nil || version.Version == "" {
		return false
	}
	name, err := dnsmessage.NewName(strings.TrimSuffix(domain, ".") + ".")
	if err != nil {
		return false
	}
	query := dnsmessage.Message{Header: dnsmessage.Header{ID: 1, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	wire, err := query.Pack()
	if err != nil {
		return false
	}
	// Let the listener finish its configured upstream wait and encode SERVFAIL.
	// Both additional probes share a hard budget; a longer configured timeout
	// retains strict behavior when this verification budget is exhausted.
	budget, cancel := context.WithTimeout(context.Background(), managedDNSVerifyBudget)
	defer cancel()
	timeout := time.Duration(settings.ManagedDNS.QueryTimeoutMilliseconds) * time.Millisecond
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	listenerContext, listenerCancel := context.WithTimeout(budget, timeout+500*time.Millisecond)
	defer listenerCancel()
	response, err := exchangeManagedDNS(listenerContext, wire, settings.ManagedDNS.ListenAddress)
	if err != nil {
		return false
	}
	var answer dnsmessage.Message
	if err = answer.Unpack(response); err != nil {
		return false
	}
	if !answer.Response || answer.ID != query.ID || answer.RCode != dnsmessage.RCodeServerFailure || len(answer.Questions) != 1 || answer.Questions[0] != query.Questions[0] || len(answer.Answers) != 0 {
		return false
	}
	// A barrier SERVFAIL can also mean unsafe upstream addresses or failed
	// route publication. Independently confirm an upstream availability failure;
	// never downgrade a safety rejection just because it uses the same RCODE.
	upstreamContext, upstreamCancel := context.WithTimeout(budget, timeout)
	defer upstreamCancel()
	upstream, upstreamErr := runtime.exchange(upstreamContext, wire)
	if upstreamErr != nil {
		// A deadline from this verification's own budget means the probe never
		// completed: that is missing evidence, not an upstream availability
		// failure. Only the probe's own timeout, with the budget still alive,
		// supports a downgrade.
		if budget.Err() != nil {
			return false
		}
		var networkErr net.Error
		return errors.As(upstreamErr, &networkErr) && networkErr.Timeout()
	}
	var upstreamAnswer dnsmessage.Message
	if err := upstreamAnswer.Unpack(upstream); err != nil {
		return false
	}
	return upstreamAnswer.Response && upstreamAnswer.ID == query.ID && upstreamAnswer.RCode == dnsmessage.RCodeServerFailure && len(upstreamAnswer.Questions) == 1 && upstreamAnswer.Questions[0] == query.Questions[0] && len(upstreamAnswer.Answers) == 0
}

// flClashFakeIPRangeValues merges settings ranges with the generated config's
// single fake-ip-range. The builtin range is added by effectiveFakeIPRanges.
func flClashFakeIPRangeValues(expected flClashExpectedRuntime, extra []string) []string {
	values := append([]string(nil), extra...)
	if expected.DNS.FakeIPRange != "" {
		values = append(values, expected.DNS.FakeIPRange)
	}
	return values
}

type flClashFakeIPOnly struct {
	DNS struct {
		FakeIPRange string `yaml:"fake-ip-range"`
	} `yaml:"dns"`
}

type cachedRuntimeFakeIPFile struct {
	size    int64
	modTime int64
	value   string
}

var runtimeFakeIPFileCache = struct {
	mu      sync.Mutex
	entries map[string]cachedRuntimeFakeIPFile
}{entries: map[string]cachedRuntimeFakeIPFile{}}

// flClashRuntimeFakeIPRangeValues adds the fake-ip-range of the runtime file
// that is actually active. Results are cached by (path, size, modTime) and
// decoded via a minimal 1-field struct so hot DNS queries avoid re-parsing
// multi-MB proxy/rule lists from disk.
func flClashRuntimeFakeIPRangeValues(dataRoot, runtimeName string, extra []string) []string {
	values, _ := flClashRuntimeFakeIPRangeValuesChecked(dataRoot, runtimeName, extra)
	return values
}

// flClashRuntimeFakeIPRangeValuesChecked also reports whether reading and
// parsing the runtime file succeeded (or the file did not exist), so callers
// such as runtimeFakeIPRanges do not permanently cache transient file locks.
func flClashRuntimeFakeIPRangeValuesChecked(dataRoot, runtimeName string, extra []string) ([]string, bool) {
	values := append([]string(nil), extra...)
	if runtimeName == "" {
		return values, true
	}
	path := filepath.Join(dataRoot, runtimeName)
	info, err := os.Stat(path)
	if err != nil {
		return values, errors.Is(err, os.ErrNotExist)
	}
	modTime := info.ModTime().UnixNano()
	runtimeFakeIPFileCache.mu.Lock()
	if cached, ok := runtimeFakeIPFileCache.entries[path]; ok && cached.size == info.Size() && cached.modTime == modTime {
		runtimeFakeIPFileCache.mu.Unlock()
		if cached.value != "" {
			values = append(values, cached.value)
		}
		return values, true
	}
	runtimeFakeIPFileCache.mu.Unlock()

	raw, err := os.ReadFile(path)
	if err != nil {
		return values, false
	}
	var parsed flClashFakeIPOnly
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		return values, false
	}
	fakeRange := strings.TrimSpace(parsed.DNS.FakeIPRange)
	runtimeFakeIPFileCache.mu.Lock()
	if len(runtimeFakeIPFileCache.entries) > 32 {
		runtimeFakeIPFileCache.entries = map[string]cachedRuntimeFakeIPFile{}
	}
	runtimeFakeIPFileCache.entries[path] = cachedRuntimeFakeIPFile{size: info.Size(), modTime: modTime, value: fakeRange}
	runtimeFakeIPFileCache.mu.Unlock()
	if fakeRange != "" {
		values = append(values, fakeRange)
	}
	return values, true
}

// flClashDomainVerification separates a fatal verification error from a
// controller-only 5xx. A 5xx means the core's resolver failed for this name; it
// must be counted even when the OS resolver still answers from its cache.
type flClashDomainVerification struct {
	warnings            []string
	controllerServerErr error
	err                 error
}

func verifyFlClashDomain(client *http.Client, controller flClashController, domain string, ranges []netip.Prefix, includeSystem bool) flClashDomainVerification {
	result := flClashDomainVerification{warnings: []string{}}
	reached := false
	var controllerErr error
	addresses, err := flClashQueryDomainWithRetry(client, controller, domain)
	if err == nil && len(addresses) > 0 {
		reached = true
		for _, address := range addresses {
			if isFakeIPAddress(address, ranges) || address.IsUnspecified() || address.IsLoopback() {
				result.err = fmt.Errorf("FlClash DNS 未生效：%s 返回 %s，请检查上游 DNS 是否被 TUN 劫持", domain, address)
				return result
			}
		}
	} else {
		controllerErr = err
	}
	if includeSystem {
		systemAddresses, systemErr := lookupSystemDomain(domain)
		if systemErr == nil && len(systemAddresses) > 0 {
			reached = true
			if invalid := invalidOnlyAddresses(systemAddresses); len(invalid) > 0 {
				time.Sleep(flClashDNSRetryDelay)
				systemAddresses, systemErr = lookupSystemDomain(domain)
				if systemErr == nil && len(systemAddresses) > 0 {
					if invalid = invalidOnlyAddresses(systemAddresses); len(invalid) > 0 {
						detail := formatAddresses(invalid)
						result.warnings = append(result.warnings, fmt.Sprintf("域名 %s 暂时无法解析：系统 DNS 仅返回无效地址 %s", domain, detail))
						result.err = fmt.Errorf("系统 DNS 返回无效地址：%s → %s", domain, detail)
						return result
					}
				}
			}
			if systemErr == nil {
				for _, address := range systemAddresses {
					if isFakeIPAddress(address, ranges) {
						result.err = fmt.Errorf("系统 DNS 仍返回 fake-IP：%s → %s", domain, address)
						return result
					}
				}
			}
		}
	}
	if flClashDomainQueryUnavailable(controllerErr) {
		result.controllerServerErr = controllerErr
	} else if controllerErr != nil {
		result.err = fmt.Errorf("%w：%s：%v", errFlClashDNSVerification, domain, controllerErr)
	} else if !reached {
		detail := ""
		if controllerErr != nil {
			detail = "：" + controllerErr.Error()
		}
		result.warnings = append(result.warnings, fmt.Sprintf("%s 暂时无法解析，保留上次已知地址%s", domain, detail))
	}
	return result
}

// resolveSystemDomain queries the OS resolver, which is the same path an
// application takes. It is the only probe that can catch a core whose
// controller resolver bypasses the fake-IP filter.
var lookupSystemDomain = resolveSystemDomain

func resolveSystemDomain(domain string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	answers, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", domain)
	if err != nil {
		return nil, err
	}
	addresses := make([]netip.Addr, 0, len(answers))
	for _, answer := range answers {
		addresses = append(addresses, answer.Unmap())
	}
	return addresses, nil
}

// flClashDomainDNSStale reports whether an enabled domain rule still resolves
// to a fake address. A core can revert to a profile without our DNS section
// (FlClash reloading its own store, cache re-leases) long after a successful
// apply. Probe both controller and application DNS paths concurrently, bounded
// by their individual timeouts instead of one timeout per domain.
func flClashDomainDNSStale(dataRoot, runtimeName string, rules []RouteRule) bool {
	domains := []string{}
	for _, rule := range rules {
		if rule.Enabled && rule.Kind == "domain" && strings.TrimSpace(rule.Match) != "" {
			domains = append(domains, strings.TrimSpace(rule.Match))
		}
	}
	if len(domains) == 0 {
		return false
	}
	settings, err := (AppSettingsStore{Root: dataRoot}).Load()
	if err != nil {
		return false
	}
	controller, err := configuredFlClashController(dataRoot)
	if err != nil {
		return false
	}
	runtimeName = existingFlClashRuntimeName(dataRoot, runtimeName)
	if runtimeName != "" {
		if raw, readErr := os.ReadFile(filepath.Join(dataRoot, runtimeName)); readErr == nil {
			if expected, parseErr := parseFlClashExpectedRuntime(raw); parseErr == nil && len(expected.DomainRules) > 0 {
				allowed := make(map[string]bool, len(expected.DomainRules))
				for _, d := range expected.DomainRules {
					allowed[strings.ToLower(strings.TrimSpace(d))] = true
				}
				filtered := domains[:0]
				for _, d := range domains {
					if allowed[strings.ToLower(strings.TrimSpace(d))] {
						filtered = append(filtered, d)
					}
				}
				domains = filtered
				if len(domains) == 0 {
					return false
				}
			}
		}
	}
	ranges, _ := effectiveFakeIPRanges(flClashRuntimeFakeIPRangeValues(dataRoot, runtimeName, settings.FakeIPRanges))
	client := newFlClashHTTPClient(5 * time.Second)
	domains = uniqueStrings(domains)
	type dnsProbe struct {
		domain string
		fake   bool
	}
	probe := func(subjects []string) map[string]bool {
		results := make(chan dnsProbe, len(subjects)*2)
		sem := make(chan struct{}, 8)
		for _, domain := range subjects {
			sem <- struct{}{}
			go func(domain string) {
				defer func() { <-sem }()
				addresses, _ := flClashQueryDomain(client, controller, domain)
				results <- dnsProbe{domain, dnsAnswerStale(addresses, ranges)}
			}(domain)
			sem <- struct{}{}
			go func(domain string) {
				defer func() { <-sem }()
				addresses, _ := lookupSystemDomain(domain)
				results <- dnsProbe{domain, dnsAnswerStale(addresses, ranges)}
			}(domain)
		}
		fakeDomains := map[string]bool{}
		for range len(subjects) * 2 {
			result := <-results
			if result.fake {
				fakeDomains[result.domain] = true
			}
		}
		return fakeDomains
	}
	fakeDomains := probe(domains)
	if len(fakeDomains) == 0 {
		return false
	}
	// A fake answer can be a one-second transient: the old lease may already be
	// gone while another probe still sees a cached reply. Clear the in-memory DNS
	// cache, the fake-IP store and the Windows resolver cache, then re-probe the
	// same domains. Only a fake answer that survives that cleanup is stale enough
	// to justify a full configuration reload.
	if err := flushFlClashDNSCache(client, controller); err != nil {
		logging.AppendRuntimeLog(dataRoot, "DNS 巡检清理内核缓存失败："+err.Error())
	}
	if err := flushWindowsDNSCache(); err != nil {
		logging.AppendRuntimeLog(dataRoot, "DNS 巡检清理系统缓存失败："+err.Error())
	}
	time.Sleep(flClashCacheSettleDelay)
	suspects := make([]string, 0, len(fakeDomains))
	for _, domain := range domains {
		if fakeDomains[domain] {
			suspects = append(suspects, domain)
		}
	}
	return len(probe(suspects)) > 0
}

func containsFakeAddress(addresses []netip.Addr, ranges []netip.Prefix) bool {
	for _, address := range addresses {
		if isFakeIPAddress(address, ranges) {
			return true
		}
	}
	return false
}

func dnsAnswerStale(addresses []netip.Addr, ranges []netip.Prefix) bool {
	return containsFakeAddress(addresses, ranges) || len(invalidOnlyAddresses(addresses)) > 0
}

func flushFlClashDNSCache(client *http.Client, controller flClashController) error {
	var lastErr error
	for _, path := range []string{"/cache/fakeip/flush", "/cache/dns/flush"} {
		request, err := http.NewRequest(http.MethodPost, controller.baseURL+path, nil)
		if err != nil {
			lastErr = err
			continue
		}
		if controller.secret != "" {
			request.Header.Set("Authorization", "Bearer "+controller.secret)
		}
		response, err := client.Do(request)
		if err != nil {
			lastErr = err
			continue
		}
		drainAndCloseBody(response.Body)
		// Older cores do not expose a cache endpoint; 404 means there is nothing
		// to flush and must not fail the configuration reload.
		if response.StatusCode >= 300 && response.StatusCode != http.StatusNotFound {
			lastErr = fmt.Errorf("刷新 FlClash DNS 缓存失败：HTTP %d", response.StatusCode)
		}
	}
	return lastErr
}

func closeFlClashConnections(client *http.Client, controller flClashController) error {
	request, err := http.NewRequest(http.MethodDelete, controller.baseURL+"/connections", nil)
	if err != nil {
		return err
	}
	if controller.secret != "" {
		request.Header.Set("Authorization", "Bearer "+controller.secret)
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	drainAndCloseBody(response.Body)
	if response.StatusCode >= 300 && response.StatusCode != http.StatusNotFound {
		return fmt.Errorf("关闭 FlClash 旧连接失败：HTTP %d", response.StatusCode)
	}
	return nil
}

func drainAndCloseBody(body io.ReadCloser) {
	if body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 4*1024))
	_ = body.Close()
}

// flClashQueryDomain asks the running core's own DNS server. This is the only
// reliable proof that a profile reload actually replaced the DNS section:
// /configs does not expose fake-ip-filter, and the Windows resolver can keep
// answering from a stale cache.
func flClashQueryDomain(client *http.Client, controller flClashController, domain string) ([]netip.Addr, error) {
	var answer struct {
		Answer []struct {
			Data string `json:"data"`
		} `json:"Answer"`
	}
	path := "/dns/query?name=" + url.QueryEscape(domain) + "&type=A"
	if err := getFlClashControllerJSON(client, controller, path, &answer); err != nil {
		return nil, err
	}
	addresses := make([]netip.Addr, 0, len(answer.Answer))
	for _, record := range answer.Answer {
		address, err := netip.ParseAddr(strings.TrimSpace(record.Data))
		if err == nil && address.Unmap().Is4() {
			addresses = append(addresses, address.Unmap())
		}
	}
	return addresses, nil
}

// flClashQueryDomainWithRetry gives a single upstream timeout one more chance.
// A 5xx from /dns/query means mihomo could not resolve that one name; only a
// failure that survives the retry is a candidate for the systemic check.
func flClashQueryDomainWithRetry(client *http.Client, controller flClashController, domain string) ([]netip.Addr, error) {
	addresses, err := flClashQueryDomain(client, controller, domain)
	if err == nil || !isFlClashControllerServerError(err) {
		return addresses, err
	}
	time.Sleep(flClashDNSRetryDelay)
	return flClashQueryDomain(client, controller, domain)
}

// invalidOnlyAddresses returns the answers when every one is unusable. An empty
// answer is not invalid: NXDOMAIN is a legitimate temporary condition.
func invalidOnlyAddresses(addresses []netip.Addr) []netip.Addr {
	if len(addresses) == 0 {
		return nil
	}
	invalid := make([]netip.Addr, 0, len(addresses))
	for _, address := range addresses {
		address = address.Unmap()
		if !address.Is4() || address.IsUnspecified() || address.IsLoopback() {
			invalid = append(invalid, address)
			continue
		}
		return nil
	}
	return invalid
}

func formatAddresses(addresses []netip.Addr) string {
	values := make([]string, 0, len(addresses))
	for _, address := range addresses {
		values = append(values, address.Unmap().String())
	}
	return strings.Join(values, "、")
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
