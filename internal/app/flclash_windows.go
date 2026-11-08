package app

import (
	"bytes"
	"context"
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

func generateFlClashProfile(dataRoot, source string, options ProfileOptions) (ProfileSummary, []string, error) {
	if strings.TrimSpace(options.Mode) == "" {
		options.Mode = "split"
	}
	options.Exclusions = mergeExclusionLines(options.Exclusions, strings.Join(discoverOpenVPNPrefixes(), "\n"))
	if options.Mode == "split" {
		options = includeWifiNetworks(options)
	}
	if strings.TrimSpace(source) == "" {
		return ProfileSummary{}, nil, errors.New("请先选择代理 YAML 文件")
	}
	raw, err := os.ReadFile(source)
	if err != nil {
		return ProfileSummary{}, nil, fmt.Errorf("读取代理配置失败：%w", err)
	}
	endpoints := []string{}
	if options.Mode == "split" {
		options, endpoints = includeProxyEndpoints(options, raw)
	}
	transformed, summary, err := TransformProfile(raw, options)
	if err != nil {
		return summary, endpoints, err
	}
	if err = os.MkdirAll(dataRoot, 0700); err != nil {
		return summary, endpoints, err
	}
	runtimeName := "flclash-split-runtime.yaml"
	if options.Mode == "wired" {
		runtimeName = "flclash-wired-runtime.yaml"
	}
	runtimeProfile := filepath.Join(dataRoot, runtimeName)
	f, err := os.CreateTemp(dataRoot, ".flclash-profile-*")
	if err != nil {
		return summary, endpoints, err
	}
	temp := f.Name()
	defer os.Remove(temp)
	if _, err = f.Write(transformed); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return summary, endpoints, err
	}
	if err = storage.ReplaceFile(temp, runtimeProfile); err != nil {
		return summary, endpoints, err
	}
	return summary, endpoints, nil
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

func includeProxyEndpoints(options ProfileOptions, raw []byte) (ProfileOptions, []string) {
	servers, err := proxyServersFromYAML(raw)
	if err != nil || len(servers) == 0 {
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

func proxyServersFromYAML(raw []byte) ([]string, error) {
	var doc yaml.Node
	if err := yaml.NewDecoder(bytes.NewReader(raw)).Decode(&doc); err != nil || len(doc.Content) == 0 {
		return nil, errors.New("YAML 解析失败")
	}
	proxies := field(doc.Content[0], "proxies")
	if proxies == nil || proxies.Kind != yaml.SequenceNode {
		return nil, errors.New("配置缺少代理节点")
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
		for _, server := range adapter.DNS {
			address, err := netip.ParseAddr(server)
			if err == nil && address.Is4() && !address.IsUnspecified() && !address.IsLoopback() {
				return address.String()
			}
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
