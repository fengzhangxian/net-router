package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
	"net-router/internal/storage"
)

const maxProviderBytes = 8 * 1024 * 1024

const providerCacheDir = "provider-cache"

// providerServerCandidates 返回所有 proxy-providers 中节点的 server 字段。
// HTTP provider 拉取成功时写入本地缓存；拉取失败时依次回退到 provider 的 path
// （FlClash 自己的缓存文件）和 NetRouter 的本地缓存，避免断网时漏掉节点出口。
func providerServerCandidates(root []byte, dataRoot, providerDir string) []string {
	var doc yaml.Node
	if err := yaml.NewDecoder(bytes.NewReader(root)).Decode(&doc); err != nil || len(doc.Content) == 0 {
		return nil
	}
	providers := field(doc.Content[0], "proxy-providers")
	if providers == nil || providers.Kind != yaml.MappingNode {
		return nil
	}
	// Providers are independent; load them in parallel so N slow providers
	// cost one timeout instead of N inside the serial network runner.
	nodes := []*yaml.Node{}
	for index := 0; index+1 < len(providers.Content); index += 2 {
		nodes = append(nodes, providers.Content[index+1])
	}
	results := make([][]string, len(nodes))
	var wg sync.WaitGroup
	for index, node := range nodes {
		wg.Add(1)
		go func(index int, node *yaml.Node) {
			defer wg.Done()
			results[index] = loadProviderServers(node, dataRoot, providerDir)
		}(index, node)
	}
	wg.Wait()
	seen := map[string]bool{}
	servers := []string{}
	for _, list := range results {
		for _, server := range list {
			if !seen[server] {
				seen[server] = true
				servers = append(servers, server)
			}
		}
	}
	return servers
}

// providerFetchBackoff stops a sync from paying the same provider timeout
// once per runtime build: after a failed fetch, the cached or local copy is
// used until the backoff expires.
const providerFetchBackoff = 2 * time.Minute

var providerFailures = struct {
	sync.Mutex
	until map[string]time.Time
}{until: map[string]time.Time{}}

func providerFetchAllowed(link string) bool {
	providerFailures.Lock()
	defer providerFailures.Unlock()
	return time.Now().After(providerFailures.until[link])
}

func recordProviderFetch(link string, err error) {
	providerFailures.Lock()
	defer providerFailures.Unlock()
	now := time.Now()
	if err != nil {
		if len(providerFailures.until) >= 128 {
			for k, exp := range providerFailures.until {
				if now.After(exp) {
					delete(providerFailures.until, k)
				}
			}
			if len(providerFailures.until) >= 128 {
				providerFailures.until = make(map[string]time.Time)
			}
		}
		providerFailures.until[link] = now.Add(providerFetchBackoff)
		return
	}
	delete(providerFailures.until, link)
}

func loadProviderServers(provider *yaml.Node, dataRoot, providerDir string) []string {
	if provider == nil || provider.Kind != yaml.MappingNode {
		return nil
	}
	link := strings.TrimSpace(fieldValue(provider, "url"))
	if link != "" && dataRoot != "" {
		cachePath := providerCachePath(dataRoot, link)
		if raw, err := readProviderFile(cachePath); err == nil {
			if info, statErr := os.Stat(cachePath); statErr == nil && time.Since(info.ModTime()) < subscriptionCacheTTL {
				if servers := proxyServersFromDocument(raw); len(servers) > 0 {
					return servers
				}
			}
		}
	}
	if link != "" && providerFetchAllowed(link) {
		raw, err := fetchProviderURL(link)
		recordProviderFetch(link, err)
		if err == nil {
			if servers := proxyServersFromDocument(raw); len(servers) > 0 {
				_ = writeProviderCache(dataRoot, link, raw)
				return servers
			}
		}
	}
	for _, candidate := range providerPathCandidates(strings.TrimSpace(fieldValue(provider, "path")), dataRoot, providerDir) {
		if raw, err := readProviderFile(candidate); err == nil {
			if servers := proxyServersFromDocument(raw); len(servers) > 0 {
				return servers
			}
		}
	}
	if link != "" && dataRoot != "" {
		if raw, err := readProviderFile(providerCachePath(dataRoot, link)); err == nil {
			return proxyServersFromDocument(raw)
		}
	}
	return nil
}

// legacyProviderDataDir is the data directory used by the proxy program we
// integrate with by default. It is only a last-resort fallback: operators who
// run another build point ProxyDataDirectory at their own directory.
var legacyProviderDataDir = []string{"com.follow", "clash"}

func providerPathCandidates(path, dataRoot, providerDir string) []string {
	if path == "" {
		return nil
	}
	if filepath.IsAbs(path) {
		return []string{path}
	}
	candidates := []string{}
	seen := map[string]bool{}
	add := func(candidate string) {
		if candidate == "" || seen[candidate] {
			return
		}
		seen[candidate] = true
		candidates = append(candidates, candidate)
	}
	if providerDir != "" {
		add(filepath.Join(providerDir, path))
	}
	if dataRoot != "" {
		add(filepath.Join(dataRoot, path))
	}
	if appData := os.Getenv("APPDATA"); appData != "" {
		parts := append([]string{}, legacyProviderDataDir...)
		parts = append(parts, path)
		add(filepath.Join(append([]string{appData}, parts...)...))
	}
	if runtime.GOOS == "darwin" {
		if configRoot, err := os.UserConfigDir(); err == nil && configRoot != "" {
			parts := append([]string{}, legacyProviderDataDir...)
			parts = append(parts, path)
			add(filepath.Join(append([]string{configRoot}, parts...)...))
			add(filepath.Join(configRoot, "com.follow.clash", path))
		}
	}
	return candidates
}

func readProviderFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxProviderBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxProviderBytes {
		return nil, errors.New("proxy-provider 文件超过 8 MB")
	}
	return raw, nil
}

func providerCachePath(dataRoot, link string) string {
	sum := sha256.Sum256([]byte(link))
	return filepath.Join(dataRoot, providerCacheDir, hex.EncodeToString(sum[:16])+".yaml")
}

func writeProviderCache(dataRoot, link string, raw []byte) error {
	if dataRoot == "" {
		return errors.New("缺少数据目录")
	}
	target := providerCachePath(dataRoot, link)
	return storage.WritePrivateFileAtomic(target, raw)
}

func fieldValue(node *yaml.Node, key string) string {
	value := field(node, key)
	if value == nil {
		return ""
	}
	return value.Value
}

func fetchProviderURL(rawURL string) ([]byte, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, errors.New("proxy-provider 地址格式错误")
	}
	if err := validateSecureRemoteURL(parsed, "proxy-provider "); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", "clash.meta/NetRouter")
	client := secureHTTPClient(10*time.Second, "proxy-provider ")
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4*1024))
		return nil, fmt.Errorf("proxy-provider 返回 HTTP %d", response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxProviderBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxProviderBytes {
		return nil, errors.New("proxy-provider 文件超过 8 MB")
	}
	return raw, nil
}

func proxyServersFromDocument(raw []byte) []string {
	normalized := normalizeProfileYAML(raw)
	if servers := extractProxyServersFromYAML(normalized); len(servers) > 0 {
		return servers
	}
	trimmed := strings.TrimSpace(string(normalized))
	if trimmed == "" {
		return nil
	}
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(trimmed)
	}
	if err != nil {
		return nil
	}
	return extractProxyServersFromYAML(normalizeProfileYAML(decoded))
}

func extractProxyServersFromYAML(raw []byte) []string {
	var doc yaml.Node
	if err := yaml.NewDecoder(bytes.NewReader(raw)).Decode(&doc); err != nil || len(doc.Content) == 0 {
		return nil
	}
	root := doc.Content[0]
	proxies := field(root, "proxies")
	if proxies == nil && root.Kind == yaml.SequenceNode {
		proxies = root
	}
	if proxies == nil || proxies.Kind != yaml.SequenceNode {
		return nil
	}
	seen := map[string]bool{}
	servers := []string{}
	for _, proxy := range proxies.Content {
		server := strings.TrimSpace(fieldValue(proxy, "server"))
		if server == "" || seen[server] {
			continue
		}
		seen[server] = true
		servers = append(servers, server)
	}
	return servers
}
