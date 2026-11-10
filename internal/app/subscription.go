package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const subscriptionCacheFileName = "subscription-latest.yaml"
const subscriptionCacheTTL = 10 * time.Minute
const subscriptionSourceFileName = "subscription-source.sha256"

type SubscriptionDiff struct {
	AddedProxies   []string
	RemovedProxies []string
	AddedGroups    []string
	RemovedGroups  []string
	ChangedProxies []string
	ChangedGroups  []string
	AddedRules     int
	RemovedRules   int
}

type SubscriptionResult struct {
	Path      string
	FromCache bool
	UpdatedAt string
	Sources   int
	Diff      SubscriptionDiff
	UsedCache bool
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
	client := &http.Client{Timeout: 15 * time.Second}
	var response *http.Response
	policy := retryPolicy{Attempts: 3, Base: 500 * time.Millisecond, Max: 4 * time.Second}
	err = policy.do(context.Background(), func() error {
		resp, requestErr := client.Do(request.Clone(context.Background()))
		if requestErr != nil {
			var urlErr *url.Error
			if errors.As(requestErr, &urlErr) {
				requestErr = urlErr.Err
			}
			if transientNetworkError(requestErr) {
				return retryableError{requestErr}
			}
			return requestErr
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			resp.Body.Close()
			return retryableError{fmt.Errorf("订阅服务器返回 HTTP %d", resp.StatusCode)}
		}
		response = resp
		return nil
	})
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

func transientNetworkError(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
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
