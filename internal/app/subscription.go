package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
	"net-router/internal/storage"
)

const subscriptionCacheFileName = "subscription-latest.yaml"
const subscriptionCacheTTL = 10 * time.Minute
const subscriptionSourceFileName = "subscription-source.sha256"

func subscriptionCacheMatchesSource(root, source string) bool {
	raw, err := os.ReadFile(filepath.Join(root, subscriptionSourceFileName))
	sum := sha256.Sum256([]byte(strings.TrimSpace(source)))
	return err == nil && strings.TrimSpace(string(raw)) == fmt.Sprintf("%x", sum)
}

type SubscriptionResult struct {
	Path      string
	FromCache bool
	UpdatedAt string
}

func prepareSubscription(dataRoot, subscriptionURL, localPath string, forceFetch bool) (SubscriptionResult, error) {
	cachePath := filepath.Join(dataRoot, subscriptionCacheFileName)
	subscriptionURL = strings.TrimSpace(subscriptionURL)
	if subscriptionURL != "" {
		if !forceFetch {
			if raw, err := os.ReadFile(cachePath); err == nil && validProfileYAML(raw) && subscriptionCacheMatchesSource(dataRoot, subscriptionURL) {
				info, _ := os.Stat(cachePath)
				updated := ""
				if info != nil {
					updated = info.ModTime().Format(time.RFC3339)
				}
				if info != nil && time.Since(info.ModTime()) < subscriptionCacheTTL {
					return SubscriptionResult{Path: cachePath, FromCache: true, UpdatedAt: updated}, nil
				}
			}
		}
		raw, err := downloadSubscription(subscriptionURL)
		if err != nil {
			if cached, readErr := os.ReadFile(cachePath); readErr == nil && validProfileYAML(cached) && subscriptionCacheMatchesSource(dataRoot, subscriptionURL) {
				info, _ := os.Stat(cachePath)
				updated := ""
				if info != nil {
					updated = info.ModTime().Format(time.RFC3339)
				}
				return SubscriptionResult{Path: cachePath, FromCache: true, UpdatedAt: updated}, err
			}
			return SubscriptionResult{}, err
		}
		identityPath := filepath.Join(dataRoot, subscriptionSourceFileName)
		if err = storage.WritePrivateFileAtomic(identityPath, nil); err != nil {
			return SubscriptionResult{}, err
		}
		if err = storage.WritePrivateFileAtomic(cachePath, raw); err != nil {
			return SubscriptionResult{}, err
		}
		sum := sha256.Sum256([]byte(subscriptionURL))
		if err = storage.WritePrivateFileAtomic(identityPath, []byte(fmt.Sprintf("%x", sum))); err != nil {
			return SubscriptionResult{}, err
		}
		return SubscriptionResult{Path: cachePath, UpdatedAt: time.Now().Format(time.RFC3339)}, nil
	}
	localPath = strings.TrimSpace(localPath)
	if localPath == "" {
		return SubscriptionResult{}, errors.New("请先配置订阅地址或本地 YAML")
	}
	raw, err := os.ReadFile(localPath)
	if err != nil {
		return SubscriptionResult{}, fmt.Errorf("读取本地代理配置失败：%w", err)
	}
	if !validProfileYAML(raw) {
		return SubscriptionResult{}, errors.New("本地文件不是有效的 Mihomo / FlClash YAML")
	}
	return SubscriptionResult{Path: localPath}, nil
}

func downloadSubscription(rawURL string) ([]byte, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" {
		return nil, errors.New("订阅地址格式错误")
	}
	if parsed.Scheme != "https" && !(parsed.Scheme == "http" && isLoopbackHost(parsed.Hostname())) {
		return nil, errors.New("订阅地址必须使用 HTTPS（本机调试地址除外）")
	}
	request, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/yaml,text/yaml,text/plain,*/*")
	request.Header.Set("User-Agent", "clash.meta/NetRouter")
	client := &http.Client{Timeout: 30 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("下载订阅失败：%w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("订阅服务器返回 HTTP %d", response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 16*1024*1024+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > 16*1024*1024 {
		return nil, errors.New("订阅文件超过 16 MB")
	}
	raw = bytes.TrimSpace(raw)
	if validProfileYAML(raw) {
		return raw, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(string(raw))
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(string(raw))
	}
	if err == nil && validProfileYAML(decoded) {
		return decoded, nil
	}
	return nil, errors.New("订阅内容不是 Mihomo / FlClash YAML，也不是可识别的 Base64 配置")
}

func validProfileYAML(raw []byte) bool {
	if len(bytes.TrimSpace(raw)) == 0 {
		return false
	}
	var doc yaml.Node
	if yaml.NewDecoder(bytes.NewReader(raw)).Decode(&doc) != nil || len(doc.Content) == 0 {
		return false
	}
	root := doc.Content[0]
	return field(root, "proxies") != nil || field(root, "proxy-providers") != nil
}

func isLoopbackHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}
