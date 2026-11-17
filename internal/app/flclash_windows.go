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
	if strings.TrimSpace(options.Mode) == "" {
		options.Mode = "split"
	}
	settings, err := (AppSettingsStore{Root: dataRoot}).Load()
	if err != nil {
		return builtFlClashProfile{}, err
	}
	snapshot, snapshotErr := (network.WindowsNetwork{}).Snapshot()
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
		options, endpoints = includeProxyEndpoints(options, raw, dataRoot)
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
	appliedRuntimeMu    sync.Mutex
	appliedRuntimeKey   string
	appliedRuntimeValue string
)

// appliedFlClashRuntimeName returns the runtime the program last loaded. It is
// read without repairing, and cached by size and mtime: status text calls it on
// every render.
func appliedFlClashRuntimeName(dataRoot string) string {
	path := filepath.Join(dataRoot, flClashAppliedRuntimeFileName)
	key := path
	info, statErr := os.Stat(path)
	if statErr != nil {
		return ""
	}
	key += fmt.Sprintf(":%d:%d", info.Size(), info.ModTime().UnixNano())
	appliedRuntimeMu.Lock()
	defer appliedRuntimeMu.Unlock()
	if key == appliedRuntimeKey {
		return appliedRuntimeValue
	}
	value := ""
	raw, err := os.ReadFile(path)
	if err == nil {
		var state flClashAppliedRuntimes
		if json.Unmarshal(raw, &state) == nil && state.Version == 1 && isFlClashRuntimeName(state.CurrentRuntime) {
			value = state.CurrentRuntime
		}
	}
	appliedRuntimeKey, appliedRuntimeValue = key, value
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
	if err = os.MkdirAll(dataRoot, 0700); err != nil {
		return built.Summary, built.Endpoints, err
	}
	runtimeProfile := filepath.Join(dataRoot, built.RuntimeName)
	f, err := os.CreateTemp(dataRoot, ".flclash-profile-*")
	if err != nil {
		return built.Summary, built.Endpoints, err
	}
	temp := f.Name()
	defer os.Remove(temp)
	if _, err = f.Write(built.Data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return built.Summary, built.Endpoints, err
	}
	if err = storage.ReplaceFile(temp, runtimeProfile); err != nil {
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
	servers, err := proxyServersFromYAML(raw)
	if err != nil {
		servers = nil
	}
	// 订阅可能同时包含 proxies 和 proxy-providers，两者的节点出口都要排除。
	servers = mergeServerLists(servers, providerServerCandidates(raw, dataRoot, options.ProviderDataDirectory))
	if len(servers) == 0 {
		return options, nil
	}
	snapshot, err := (network.WindowsNetwork{}).Snapshot()
	if err != nil {
		return options, nil
	}
	dns := wifiDNS(options.Wifi, snapshot)
	if dns == "" {
		dns = strings.TrimSpace(options.CompanyDNS)
	}
	endpoints := resolveProxyEndpoints(servers, dns)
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
		if address, err := netip.ParseAddr(server); err == nil && address.Is4() && !address.IsUnspecified() && !address.IsLoopback() {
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
				if address.Is4() && !address.IsUnspecified() && !address.IsLoopback() {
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
		if adapter.Name != options.Wifi {
			continue
		}
		for _, address := range adapter.Addresses {
			prefix, err := netip.ParsePrefix(address)
			if err != nil || !prefix.Addr().Is4() || !prefix.Addr().IsPrivate() {
				continue
			}
			network := prefix.Masked().String()
			if !seen[network] {
				lines = append(lines, network)
				seen[network] = true
			}
		}
	}
	options.Exclusions = strings.Join(lines, "\n")
	return options
}
