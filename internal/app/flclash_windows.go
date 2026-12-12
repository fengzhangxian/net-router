package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"gopkg.in/yaml.v3"
	"net"
	"net-router/internal/network"
	"net-router/internal/storage"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type builtFlClashProfile struct {
	RuntimeName string
	Data        []byte
	Summary     ProfileSummary
	Endpoints   []string
}

func buildFlClashProfile(dataRoot, source string, options ProfileOptions) (builtFlClashProfile, error) {
	snapshot, snapshotErr := (network.WindowsNetwork{}).Snapshot()
	return buildFlClashProfileWithSnapshot(dataRoot, source, options, snapshot, snapshotErr)
}

func buildFlClashProfileWithSnapshot(dataRoot, source string, options ProfileOptions, snapshot network.Snapshot, snapshotErr error) (builtFlClashProfile, error) {
	if strings.TrimSpace(options.Mode) == "" {
		options.Mode = "split"
	}
	settings, err := (AppSettingsStore{Root: dataRoot}).Load()
	if err != nil {
		return builtFlClashProfile{}, err
	}
	exclusions, warnings := resolveDirectExclusions(snapshot, settings.AdditionalDirectExclusions, nil)
	if snapshotErr != nil {
		warnings = append(warnings, "读取网络快照失败，自动直连排除暂不可用："+snapshotErr.Error())
	}
	options.Exclusions = mergeExclusionLines(options.Exclusions, strings.Join(exclusions, "\n"))
	if options.Mode == "split" || options.Mode == "wifi" {
		options = addWifiNetworks(options, snapshot)
	}
	if strings.TrimSpace(source) == "" {
		return builtFlClashProfile{}, errors.New("请先选择代理 YAML 文件")
	}
	raw, err := os.ReadFile(source)
	if err != nil {
		return builtFlClashProfile{}, fmt.Errorf("读取代理配置失败：%w", err)
	}
	// Accept files saved as UTF-16 or in the system ANSI code page, not only
	// UTF-8, before parsing endpoints and transforming the profile.
	if needsProfileNormalization(raw) {
		raw = normalizeProfileYAML(raw)
	}
	endpoints := []string{}
	if options.Mode == "split" || options.Mode == "wifi" {
		options, endpoints = includeProxyEndpointsWithSnapshot(options, raw, dataRoot, snapshot, snapshotErr)
	}
	transformed, summary, err := TransformProfile(raw, options)
	summary.Warnings = append(summary.Warnings, warnings...)
	if err != nil {
		return builtFlClashProfile{Endpoints: endpoints}, err
	}
	return builtFlClashProfile{RuntimeName: flClashRuntimeName(options.Mode), Data: transformed, Summary: summary, Endpoints: endpoints}, nil
}

func flClashRuntimeName(mode string) string {
	switch mode {
	case "wired":
		return "flclash-wired-runtime.yaml"
	case "wifi":
		return "flclash-wifi-runtime.yaml"
	default:
		return "flclash-split-runtime.yaml"
	}
}

// flClashRuntimeNames lists every runtime file the program may generate. New
// modes must be added here so status text, conflict detection and the
// fake-IP range cache keep reading all of them.
func flClashRuntimeNames() []string {
	return []string{flClashRuntimeName("split"), flClashRuntimeName("wired"), flClashRuntimeName("wifi")}
}

func isFlClashRuntimeName(name string) bool {
	for _, candidate := range flClashRuntimeNames() {
		if candidate == name {
			return true
		}
	}
	return false
}

var (
	appliedRuntimeMu      sync.Mutex
	appliedRuntimePath    string
	appliedRuntimeKey     string
	appliedRuntimeValue   string
	appliedRuntimeChecked time.Time
)

func invalidateAppliedFlClashRuntimeCache() {
	appliedRuntimeMu.Lock()
	appliedRuntimePath, appliedRuntimeKey, appliedRuntimeValue = "", "", ""
	appliedRuntimeChecked = time.Time{}
	appliedRuntimeMu.Unlock()
}

// appliedFlClashRuntimeName returns the runtime the program last loaded. It is
// read without repairing, and cached briefly so status renders avoid repeated
// os.Stat calls on every immediate-mode frame.
func appliedFlClashRuntimeName(dataRoot string) string {
	path := filepath.Join(dataRoot, flClashAppliedRuntimeFileName)
	now := time.Now()
	appliedRuntimeMu.Lock()
	if path == appliedRuntimePath && now.Sub(appliedRuntimeChecked) < 300*time.Millisecond {
		val := appliedRuntimeValue
		appliedRuntimeMu.Unlock()
		return val
	}
	appliedRuntimeMu.Unlock()
	key := path
	info, statErr := os.Stat(path)
	if statErr != nil {
		appliedRuntimeMu.Lock()
		appliedRuntimePath, appliedRuntimeKey, appliedRuntimeValue, appliedRuntimeChecked = path, "", "", now
		appliedRuntimeMu.Unlock()
		return ""
	}
	key += fmt.Sprintf(":%d:%d", info.Size(), info.ModTime().UnixNano())
	appliedRuntimeMu.Lock()
	defer appliedRuntimeMu.Unlock()
	if key == appliedRuntimeKey {
		appliedRuntimePath = path
		appliedRuntimeChecked = now
		return appliedRuntimeValue
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		// Transient read errors (e.g. sharing violation) must not poison the
		// (size, mtime) cache permanently with an empty value.
		return ""
	}
	value := ""
	var state flClashAppliedRuntimes
	if json.Unmarshal(raw, &state) == nil && state.Version == 1 && isFlClashRuntimeName(state.CurrentRuntime) {
		value = state.CurrentRuntime
	}
	appliedRuntimePath, appliedRuntimeKey, appliedRuntimeValue, appliedRuntimeChecked = path, key, value, now
	return value
}

// activeFlClashRuntimeNames returns the runtime files that describe what the
// program is running: the recorded one, or every known name when no record
// exists or the recorded file is gone. A leftover runtime from another mode
// must not feed identity decisions such as the fake-IP range, but a missing
// record cannot be allowed to blank the answer either.
func activeFlClashRuntimeNames(dataRoot string) []string {
	if name := appliedFlClashRuntimeName(dataRoot); name != "" {
		if _, err := os.Stat(filepath.Join(dataRoot, name)); err == nil {
			return []string{name}
		}
	}
	return flClashRuntimeNames()
}

func generateFlClashProfile(dataRoot, source string, options ProfileOptions) (ProfileSummary, []string, error) {
	built, err := buildFlClashProfile(dataRoot, source, options)
	if err != nil {
		return built.Summary, built.Endpoints, err
	}
	return writeBuiltFlClashProfile(dataRoot, built)
}

func generateFlClashProfileWithSnapshot(dataRoot, source string, options ProfileOptions, snapshot network.Snapshot) (ProfileSummary, []string, error) {
	built, err := buildFlClashProfileWithSnapshot(dataRoot, source, options, snapshot, nil)
	if err != nil {
		return built.Summary, built.Endpoints, err
	}
	return writeBuiltFlClashProfile(dataRoot, built)
}

func writeBuiltFlClashProfile(dataRoot string, built builtFlClashProfile) (ProfileSummary, []string, error) {
	runtimeProfile := filepath.Join(dataRoot, built.RuntimeName)
	// Skip disk write+fsync when the generated runtime YAML is byte-identical.
	if existing, err := os.ReadFile(runtimeProfile); err == nil && bytes.Equal(existing, built.Data) {
		return built.Summary, built.Endpoints, nil
	}
	if err := storage.WritePrivateFileAtomic(runtimeProfile, built.Data); err != nil {
		return built.Summary, built.Endpoints, err
	}
	return built.Summary, built.Endpoints, nil
}

func mergeExclusionLines(groups ...string) string {
	seen := make(map[string]bool)
	lines := []string{}
	for _, group := range groups {
		for _, line := range strings.Fields(group) {
			if !seen[line] {
				seen[line] = true
				lines = append(lines, line)
			}
		}
	}
	return strings.Join(lines, "\n")
}

func includeWifiNetworks(options ProfileOptions) ProfileOptions {
	snapshot, err := (network.WindowsNetwork{}).Snapshot()
	if err != nil {
		return options
	}
	return addWifiNetworks(options, snapshot)
}

func includeProxyEndpoints(options ProfileOptions, raw []byte, dataRoot string) (ProfileOptions, []string) {
	snapshot, err := (network.WindowsNetwork{}).Snapshot()
	return includeProxyEndpointsWithSnapshot(options, raw, dataRoot, snapshot, err)
}

func includeProxyEndpointsWithSnapshot(options ProfileOptions, raw []byte, dataRoot string, snapshot network.Snapshot, snapshotErr error) (ProfileOptions, []string) {
	servers, err := proxyServersFromYAML(raw)
	if err != nil {
		servers = nil
	}
	// 订阅可能同时包含 proxies 和 proxy-providers，两者的节点出口都要排除。
	servers = mergeServerLists(servers, providerServerCandidates(raw, dataRoot, options.ProviderDataDirectory))
	if len(servers) == 0 {
		return options, nil
	}
	if snapshotErr != nil {
		return options, nil
	}
	dns := wifiDNS(options.Wifi, snapshot)
	if dns == "" {
		dns = strings.TrimSpace(options.CompanyDNS)
	}
	networkScope := wifiNetworkCacheScope(options.Wifi, snapshot)
	endpoints := resolveProxyEndpointsCached(servers, dns, networkScope)
	lines := strings.Fields(options.Exclusions)
	seen := make(map[string]bool, len(lines)+len(endpoints))
	for _, line := range lines {
		seen[line] = true
	}
	for _, endpoint := range endpoints {
		if !seen[endpoint] {
			lines = append(lines, endpoint)
			seen[endpoint] = true
		}
	}
	options.Exclusions = strings.Join(lines, "\n")
	return options, endpoints
}

type proxyEndpointCacheEntry struct {
	endpoints []string
	fetchedAt time.Time
	refreshing bool
}

var (
	proxyEndpointCacheMu sync.Mutex
	proxyEndpointCache   = make(map[string]*proxyEndpointCacheEntry)
)

const (
	proxyEndpointCacheTTL        = 10 * time.Minute
	proxyEndpointCacheRefreshAge = 5 * time.Minute
)

func wifiNetworkCacheScope(wifi string, snapshot network.Snapshot) string {
	for _, adapter := range snapshot.Adapters {
		if adapter.Name != wifi {
			continue
		}
		return fmt.Sprintf("%d|%s", adapter.LUID, strings.Join(adapter.Addresses, ","))
	}
	return ""
}

func invalidateProxyEndpointCache() {
	proxyEndpointCacheMu.Lock()
	proxyEndpointCache = make(map[string]*proxyEndpointCacheEntry)
	proxyEndpointCacheMu.Unlock()
}

func proxyEndpointCacheKey(servers []string, dns, networkScope string) string {
	sorted := append([]string(nil), servers...)
	sort.Strings(sorted)
	return dns + "\x00" + networkScope + "\x00" + strings.Join(sorted, "\x00")
}

// resolveProxyEndpointsCached returns recently resolved proxy server IPs
// immediately (eliminating 2–4s of cold DNS resolution on every mode switch)
// and refreshes stale entries asynchronously in the background.
func resolveProxyEndpointsCached(servers []string, dns, networkScope string) []string {
	key := proxyEndpointCacheKey(servers, dns, networkScope)
	now := time.Now()
	proxyEndpointCacheMu.Lock()
	entry, ok := proxyEndpointCache[key]
	if ok && now.Sub(entry.fetchedAt) < proxyEndpointCacheTTL {
		out := append([]string(nil), entry.endpoints...)
		shouldRefresh := !entry.refreshing && now.Sub(entry.fetchedAt) >= proxyEndpointCacheRefreshAge
		if shouldRefresh {
			entry.refreshing = true
		}
		proxyEndpointCacheMu.Unlock()
		if shouldRefresh {
			serversCopy := append([]string(nil), servers...)
			go func() {
				fresh := resolveProxyEndpoints(serversCopy, dns)
				proxyEndpointCacheMu.Lock()
				if len(fresh) > 0 {
					proxyEndpointCache[key] = &proxyEndpointCacheEntry{endpoints: fresh, fetchedAt: time.Now()}
				} else if cur, exists := proxyEndpointCache[key]; exists {
					cur.refreshing = false
				}
				proxyEndpointCacheMu.Unlock()
			}()
		}
		return out
	}
	proxyEndpointCacheMu.Unlock()

	endpoints := resolveProxyEndpoints(servers, dns)
	if len(endpoints) > 0 {
		proxyEndpointCacheMu.Lock()
		if len(proxyEndpointCache) > 32 {
			proxyEndpointCache = make(map[string]*proxyEndpointCacheEntry)
		}
		proxyEndpointCache[key] = &proxyEndpointCacheEntry{
			endpoints: append([]string(nil), endpoints...),
			fetchedAt: time.Now(),
		}
		proxyEndpointCacheMu.Unlock()
	}
	return endpoints
}

func mergeServerLists(groups ...[]string) []string {
	all := []string{}
	for _, group := range groups {
		all = append(all, group...)
	}
	return uniqueStrings(all)
}

func proxyServersFromYAML(raw []byte) ([]string, error) {
	var doc yaml.Node
	if err := yaml.NewDecoder(bytes.NewReader(raw)).Decode(&doc); err != nil || len(doc.Content) == 0 {
		return nil, errors.New("YAML 解析失败")
	}
	proxies := field(doc.Content[0], "proxies")
	if proxies == nil || proxies.Kind != yaml.SequenceNode {
		return nil, nil
	}
	seen := make(map[string]bool)
	servers := make([]string, 0, len(proxies.Content))
	for _, proxy := range proxies.Content {
		server := field(proxy, "server")
		if server == nil || strings.TrimSpace(server.Value) == "" || seen[server.Value] {
			continue
		}
		seen[server.Value] = true
		servers = append(servers, server.Value)
	}
	return servers, nil
}

func wifiDNS(wifi string, snapshot network.Snapshot) string {
	for _, adapter := range snapshot.Adapters {
		if adapter.Name != wifi {
			continue
		}
		if dns := firstUsableIPv4DNS(adapter.DNS); dns != "" {
			return dns
		}
	}
	return ""
}

func resolveProxyEndpoints(servers []string, dns string) []string {
	resolver := net.DefaultResolver
	if address, err := netip.ParseAddr(dns); err == nil && address.Is4() {
		resolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				dialer := net.Dialer{Timeout: 2 * time.Second}
				return dialer.DialContext(ctx, network, net.JoinHostPort(address.String(), "53"))
			},
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	semaphore := make(chan struct{}, 8)
	seen := make(map[string]bool)
	for _, server := range servers {
		if address, err := netip.ParseAddr(server); err == nil && address.Is4() && !address.IsUnspecified() && !address.IsLoopback() && !managedTunnelFakeIPBlock.Contains(address) {
			mu.Lock()
			seen[address.String()+"/32"] = true
			mu.Unlock()
			continue
		}
		server := server
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case semaphore <- struct{}{}:
				defer func() { <-semaphore }()
			case <-ctx.Done():
				return
			}
			addresses, err := resolver.LookupNetIP(ctx, "ip4", server)
			if err != nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			for _, address := range addresses {
				address = address.Unmap()
				if address.Is4() && !address.IsUnspecified() && !address.IsLoopback() && !managedTunnelFakeIPBlock.Contains(address) {
					seen[address.String()+"/32"] = true
				}
			}
		}()
	}
	wg.Wait()
	endpoints := make([]string, 0, len(seen))
	for endpoint := range seen {
		endpoints = append(endpoints, endpoint)
	}
	sort.Strings(endpoints)
	return endpoints
}

func addWifiNetworks(options ProfileOptions, snapshot network.Snapshot) ProfileOptions {
	lines := strings.Fields(options.Exclusions)
	seen := make(map[string]bool, len(lines))
	for _, line := range lines {
		seen[line] = true
	}
	for _, adapter := range snapshot.Adapters {
		// Automatically exclude the private IPv4 LAN subnets of the configured
		// Wi-Fi/wired lines as well as every active physical adapter so users
		// never have to hand-type office or home LAN CIDRs (e.g. 192.168.30.0/24).
		matchConfigured := (options.Wifi != "" && adapter.Name == options.Wifi) ||
			(options.Wired != "" && adapter.Name == options.Wired)
		if !matchConfigured && !(adapter.Up && isPhysicalAdapter(adapter)) {
			continue
		}
		for _, address := range adapter.Addresses {
			prefix, err := netip.ParsePrefix(address)
			if err != nil || !prefix.Addr().Is4() || !prefix.Addr().IsPrivate() {
				continue
			}
			netPrefix := prefix.Masked().String()
			if !seen[netPrefix] {
				lines = append(lines, netPrefix)
				seen[netPrefix] = true
			}
		}
	}
	options.Exclusions = strings.Join(lines, "\n")
	return options
}
