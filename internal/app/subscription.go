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
	"unicode/utf8"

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

func validateSecureRemoteURL(parsed *url.URL, subject string) error {
	if parsed == nil || parsed.Host == "" {
		return fmt.Errorf("%s格式错误", subject)
	}
	if parsed.Scheme != "https" && !(parsed.Scheme == "http" && isLoopbackHost(parsed.Hostname())) {
		return fmt.Errorf("%s必须使用 HTTPS（本机调试地址除外）", subject)
	}
	return nil
}

func secureHTTPClient(timeout time.Duration, subject string) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("重定向次数过多")
			}
			if err := validateSecureRemoteURL(req.URL, subject); err != nil {
				return err
			}
			if len(via) > 0 && strings.EqualFold(via[len(via)-1].URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("%s重定向不允许从 HTTPS 降级为 %s", subject, strings.ToUpper(req.URL.Scheme))
			}
			return nil
		},
	}
}

func downloadSubscription(rawURL string) ([]byte, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, errors.New("订阅地址格式错误")
	}
	if err := validateSecureRemoteURL(parsed, "订阅地址"); err != nil {
		return nil, err
	}
	request, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/yaml,text/yaml,text/plain,*/*")
	request.Header.Set("User-Agent", "clash.meta/NetRouter")
	client := secureHTTPClient(15*time.Second, "订阅地址")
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
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4*1024))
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
	raw = normalizeProfileYAML(raw)
	if parsableProfileYAML(raw) {
		return raw, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(string(raw))
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(string(raw))
	}
	if err == nil && parsableProfileYAML(decoded) {
		return decoded, nil
	}
	return nil, errors.New("订阅内容不是 Mihomo / FlClash YAML，也不是可识别的 Base64 配置")
}

func transientNetworkError(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// normalizeProfileYAML accepts a profile saved by any Windows editor or served
// by a subscription with a legacy charset. A UTF-16 byte stream is converted
// first, so later byte-oriented callers always see UTF-8. Encoded text is
// accepted only when it parses as a profile and carries no replacement or
// control characters: a wrong code page usually leaves one of them behind, and
// silently accepting its output would ship mojibake node names.
// needsProfileNormalization reports whether the bytes may need an encoding
// conversion. Plain UTF-8 without NUL bytes needs none, which avoids parsing
// the whole document just to prove that on every generate and preview.
func needsProfileNormalization(raw []byte) bool {
	return !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0
}

func normalizeProfileYAML(raw []byte) []byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return trimmed
	}
	if text, ok := decodeUTF16(trimmed); ok {
		candidate := bytes.TrimSpace([]byte(text))
		if parsableProfileYAML(candidate) {
			return candidate
		}
	}
	if parsableProfileYAML(trimmed) {
		return trimmed
	}
	candidates := []func([]byte) (string, bool){
		func(value []byte) (string, bool) { return decodeCodePage(value, codePageANSI) },
		func(value []byte) (string, bool) { return decodeCodePage(value, codePageOEM) },
	}
	for _, decode := range candidates {
		text, ok := decode(trimmed)
		if !ok {
			continue
		}
		candidate := bytes.TrimSpace([]byte(text))
		if plausibleProfileText(candidate) && parsableProfileYAML(candidate) {
			return candidate
		}
	}
	return trimmed
}

// plausibleProfileText rejects decodings that plainly produced replacement or
// control characters; that is the usual signature of a wrong code page.
func plausibleProfileText(text []byte) bool {
	for _, r := range string(text) {
		switch {
		case r == utf8.RuneError:
			return false
		case r < 0x20 && r != '\n' && r != '\r' && r != '\t':
			return false
		case r == 0x7f:
			return false
		case r >= 0x80 && r <= 0x9f:
			return false
		}
	}
	return true
}

// parsableProfileYAML reports whether the bytes are a UTF-8 Mihomo/FlClash
// profile. It never converts encodings; normalizeProfileYAML owns that.
func parsableProfileYAML(raw []byte) bool {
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
