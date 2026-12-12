package app

import (
	"bufio"
	"context"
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
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	GitHubRepoOwner     = "fengzhangxian"
	GitHubRepoName      = "net-router"
	GitHubRepoURL       = "https://github.com/" + GitHubRepoOwner + "/" + GitHubRepoName
	GitHubReleasesURL   = GitHubRepoURL + "/releases"
	GitHubLatestAPIURL  = "https://api.github.com/repos/" + GitHubRepoOwner + "/" + GitHubRepoName + "/releases/latest"
	OpenSourceLicense   = "MIT License"
	maxReleaseBodyChars = 4000
	maxUpdateFileBytes  = 256 * 1024 * 1024
)

type GitHubReleaseAsset struct {
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type GitHubRelease struct {
	TagName     string               `json:"tag_name"`
	Name        string               `json:"name"`
	Body        string               `json:"body"`
	HTMLURL     string               `json:"html_url"`
	PublishedAt string               `json:"published_at"`
	Draft       bool                 `json:"draft"`
	Prerelease  bool                 `json:"prerelease"`
	Assets      []GitHubReleaseAsset `json:"assets"`
}

type UpdateCheckResult struct {
	CurrentVersion string
	LatestVersion  string
	TagName        string
	ReleaseName    string
	ReleaseNotes   string
	ReleaseURL     string
	PublishedAt    string
	Available      bool
	AssetName      string
	AssetURL       string
	AssetSize      int64
	ChecksumsURL   string
	IsInstaller    bool
	CheckedAt      time.Time
}

type UpdateUIState struct {
	Checking       bool
	Downloading    bool
	Applying       bool
	Checked        bool
	Available      bool
	LatestVersion  string
	TagName        string
	ReleaseNotes   string
	ReleaseURL     string
	PublishedAt    string
	AssetName      string
	AssetURL       string
	AssetSize      int64
	ChecksumsURL   string
	IsInstaller    bool
	Downloaded     int64
	Total          int64
	StatusText     string
	ErrorText      string
	CheckedAt      time.Time
	DownloadedPath string
}

type semVer struct {
	major int
	minor int
	patch int
	pre   string
	valid bool
}

func parseSemVer(raw string) semVer {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	pre := ""
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return semVer{}
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	patch := 0
	var err3 error
	if len(parts) == 3 {
		patch, err3 = strconv.Atoi(parts[2])
	}
	if err1 != nil || err2 != nil || err3 != nil || major < 0 || minor < 0 || patch < 0 {
		return semVer{}
	}
	return semVer{major: major, minor: minor, patch: patch, pre: pre, valid: true}
}

// compareSemVer returns 1 if a > b, -1 if a < b, 0 if equal.
func compareSemVer(a, b string) int {
	va, vb := parseSemVer(a), parseSemVer(b)
	if !va.valid || !vb.valid {
		na := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(a), "v"), "V")
		nb := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(b), "v"), "V")
		return strings.Compare(na, nb)
	}
	if va.major != vb.major {
		if va.major > vb.major {
			return 1
		}
		return -1
	}
	if va.minor != vb.minor {
		if va.minor > vb.minor {
			return 1
		}
		return -1
	}
	if va.patch != vb.patch {
		if va.patch > vb.patch {
			return 1
		}
		return -1
	}
	if va.pre == vb.pre {
		return 0
	}
	// Release version without pre-release tag is newer than pre-release.
	if va.pre == "" {
		return 1
	}
	if vb.pre == "" {
		return -1
	}
	return strings.Compare(va.pre, vb.pre)
}

func isTrustedGitHubURL(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return false
	}
	switch host {
	case "github.com", "api.github.com", "objects.githubusercontent.com",
		"release-assets.githubusercontent.com", "uploads.github.com":
		return true
	}
	return strings.HasSuffix(host, ".githubusercontent.com")
}

func platformOSDisplayName() string {
	switch runtime.GOOS {
	case "darwin":
		return "macOS"
	case "windows":
		return "Windows"
	default:
		return runtime.GOOS
	}
}

func platformArchDisplayName() string {
	if runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" {
		return "Apple Silicon (arm64)"
	}
	if runtime.GOOS == "darwin" && runtime.GOARCH == "amd64" {
		return "Intel (amd64)"
	}
	return runtime.GOARCH
}

func isInstalledApp(exePath string) bool {
	if strings.TrimSpace(exePath) == "" {
		return false
	}
	if runtime.GOOS == "darwin" {
		clean := filepath.Clean(exePath)
		return filepath.Base(filepath.Dir(clean)) == "MacOS" &&
			filepath.Base(filepath.Dir(filepath.Dir(clean))) == "Contents" &&
			strings.HasSuffix(strings.ToLower(filepath.Dir(filepath.Dir(filepath.Dir(clean)))), ".app")
	}
	dir := filepath.Dir(exePath)
	for _, name := range []string{"uninstall.exe", "Uninstall.exe", "uninst.exe"} {
		if info, err := os.Stat(filepath.Join(dir, name)); err == nil && !info.IsDir() {
			return true
		}
	}
	return false
}

func selectWindowsReleaseAsset(assets []GitHubReleaseAsset, preferInstaller bool) (asset GitHubReleaseAsset, isInstaller bool, checksumURL string) {
	return selectReleaseAsset(assets, "windows", "amd64", preferInstaller)
}

func selectReleaseAsset(assets []GitHubReleaseAsset, goos, goarch string, preferInstaller bool) (asset GitHubReleaseAsset, isInstaller bool, checksumURL string) {
	for _, item := range assets {
		if strings.EqualFold(strings.TrimSpace(item.Name), "sha256sums.txt") {
			checksumURL = strings.TrimSpace(item.BrowserDownloadURL)
			break
		}
	}
	if goos == "darwin" {
		return selectDarwinReleaseAsset(assets, goarch, preferInstaller, checksumURL)
	}
	var installer, portable GitHubReleaseAsset
	for _, item := range assets {
		lower := strings.ToLower(strings.TrimSpace(item.Name))
		switch {
		case strings.HasSuffix(lower, ".exe") && strings.Contains(lower, "setup") && strings.Contains(lower, goarch):
			installer = item
		case strings.HasSuffix(lower, ".exe") && strings.Contains(lower, "windows") && strings.Contains(lower, goarch) && !strings.Contains(lower, "setup"):
			portable = item
		}
	}
	if preferInstaller {
		if installer.BrowserDownloadURL != "" {
			return installer, true, checksumURL
		}
		if portable.BrowserDownloadURL != "" {
			return portable, false, checksumURL
		}
		return GitHubReleaseAsset{}, false, checksumURL
	}
	if portable.BrowserDownloadURL != "" {
		return portable, false, checksumURL
	}
	if installer.BrowserDownloadURL != "" {
		return installer, true, checksumURL
	}
	return GitHubReleaseAsset{}, false, checksumURL
}

func selectDarwinReleaseAsset(assets []GitHubReleaseAsset, goarch string, preferAppZip bool, checksumURL string) (GitHubReleaseAsset, bool, string) {
	var archZip, uniZip, archDMG, uniDMG GitHubReleaseAsset
	otherArch := "amd64"
	if goarch == "amd64" {
		otherArch = "arm64"
	}
	for _, item := range assets {
		lower := strings.ToLower(strings.TrimSpace(item.Name))
		if strings.Contains(lower, "windows") || strings.Contains(lower, "linux") {
			continue
		}
		isArch := strings.Contains(lower, goarch)
		isOther := strings.Contains(lower, otherArch)
		isUniversal := strings.Contains(lower, "universal") || (!isArch && !isOther)
		switch {
		case strings.HasSuffix(lower, ".zip") && (strings.Contains(lower, "darwin") || strings.Contains(lower, "macos")):
			if isArch {
				archZip = item
			} else if isUniversal && uniZip.BrowserDownloadURL == "" {
				uniZip = item
			}
		case strings.HasSuffix(lower, ".dmg"):
			if isArch {
				archDMG = item
			} else if isUniversal && uniDMG.BrowserDownloadURL == "" {
				uniDMG = item
			}
		}
	}
	pickZip := archZip
	if pickZip.BrowserDownloadURL == "" {
		pickZip = uniZip
	}
	pickDMG := archDMG
	if pickDMG.BrowserDownloadURL == "" {
		pickDMG = uniDMG
	}
	if preferAppZip {
		if pickZip.BrowserDownloadURL != "" {
			return pickZip, false, checksumURL
		}
		if pickDMG.BrowserDownloadURL != "" {
			return pickDMG, true, checksumURL
		}
		return GitHubReleaseAsset{}, false, checksumURL
	}
	if pickDMG.BrowserDownloadURL != "" {
		return pickDMG, true, checksumURL
	}
	if pickZip.BrowserDownloadURL != "" {
		return pickZip, false, checksumURL
	}
	return GitHubReleaseAsset{}, false, checksumURL
}

func isAllowedUpdateAssetName(name, goos string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" || lower == "." || lower == ".." {
		return false
	}
	if goos == "darwin" {
		return strings.HasSuffix(lower, ".dmg") || strings.HasSuffix(lower, ".zip")
	}
	return strings.HasSuffix(lower, ".exe")
}

func formatReleaseDate(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.Local().Format("2006-01-02 15:04")
	}
	return raw
}

var updaterHTTPTransport = &http.Transport{
	Proxy:                 http.ProxyFromEnvironment,
	MaxIdleConns:          8,
	MaxIdleConnsPerHost:   4,
	IdleConnTimeout:       60 * time.Second,
	TLSHandshakeTimeout:   10 * time.Second,
	ExpectContinueTimeout: time.Second,
}

func newUpdaterHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: updaterHTTPTransport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("重定向次数过多")
			}
			// Keep download redirects constrained to trusted HTTPS hosts unless
			// the original request targeted a loopback test server.
			origHost := strings.ToLower(via[0].URL.Hostname())
			if origHost == "127.0.0.1" || origHost == "localhost" || origHost == "::1" {
				return nil
			}
			if !isTrustedGitHubURL(req.URL.String()) {
				return fmt.Errorf("拒绝跳转到非信任下载地址：%s", req.URL.Hostname())
			}
			return nil
		},
	}
}

func checkGitHubUpdate(ctx context.Context, client *http.Client, apiURL, currentVersion string, preferInstaller bool) (UpdateCheckResult, error) {
	customClient := client != nil
	if client == nil {
		client = newUpdaterHTTPClient(12 * time.Second)
	}
	if strings.TrimSpace(apiURL) == "" {
		apiURL = GitHubLatestAPIURL
	}

	var resp *http.Response
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			retryTimer := time.NewTimer(600 * time.Millisecond)
			select {
			case <-ctx.Done():
				retryTimer.Stop()
				return UpdateCheckResult{}, errors.New("连接 GitHub 超时，请确认网络或代理畅通后重试")
			case <-retryTimer.C:
			}
			if !customClient {
				updaterHTTPTransport.CloseIdleConnections()
			}
		}
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
		if reqErr != nil {
			return UpdateCheckResult{}, fmt.Errorf("构造更新请求失败：%w", reqErr)
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("User-Agent", "Net-Router/"+currentVersion)
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		resp, err = client.Do(req)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			break
		}
	}
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err) || strings.Contains(strings.ToLower(err.Error()), "deadline exceeded") {
			return UpdateCheckResult{}, errors.New("连接 GitHub 超时，请确认网络或代理畅通后重试")
		}
		return UpdateCheckResult{}, fmt.Errorf("连接 GitHub 检查更新失败：%w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return UpdateCheckResult{}, errors.New("GitHub 仓库尚无公开发行版本")
	}
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		return UpdateCheckResult{}, errors.New("GitHub API 请求频率受限，请稍后再试")
	}
	if resp.StatusCode != http.StatusOK {
		return UpdateCheckResult{}, fmt.Errorf("GitHub 返回异常状态：HTTP %d", resp.StatusCode)
	}

	var rel GitHubRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2*1024*1024)).Decode(&rel); err != nil {
		return UpdateCheckResult{}, fmt.Errorf("解析 GitHub 发行信息失败：%w", err)
	}
	tag := strings.TrimSpace(rel.TagName)
	if tag == "" {
		return UpdateCheckResult{}, errors.New("GitHub 发行版本缺少版本号标签")
	}
	latestVer := strings.TrimPrefix(strings.TrimPrefix(tag, "v"), "V")
	asset, isInstaller, checksumURL := selectReleaseAsset(rel.Assets, runtime.GOOS, runtime.GOARCH, preferInstaller)

	notes := strings.TrimSpace(rel.Body)
	if runes := []rune(notes); len(runes) > maxReleaseBodyChars {
		notes = string(runes[:maxReleaseBodyChars]) + "\n..."
	}
	relURL := strings.TrimSpace(rel.HTMLURL)
	if relURL == "" {
		relURL = GitHubReleasesURL + "/tag/" + tag
	}

	return UpdateCheckResult{
		CurrentVersion: currentVersion,
		LatestVersion:  latestVer,
		TagName:        tag,
		ReleaseName:    strings.TrimSpace(rel.Name),
		ReleaseNotes:   notes,
		ReleaseURL:     relURL,
		PublishedAt:    formatReleaseDate(rel.PublishedAt),
		Available:      compareSemVer(latestVer, currentVersion) > 0,
		AssetName:      asset.Name,
		AssetURL:       strings.TrimSpace(asset.BrowserDownloadURL),
		AssetSize:      asset.Size,
		ChecksumsURL:   checksumURL,
		IsInstaller:    isInstaller,
		CheckedAt:      time.Now(),
	}, nil
}

func parseSHA256Sums(content, targetName string) (string, bool) {
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		hash := strings.ToLower(strings.TrimSpace(fields[0]))
		name := strings.TrimPrefix(strings.TrimSpace(fields[1]), "*")
		if strings.EqualFold(filepath.Base(name), filepath.Base(targetName)) && len(hash) == 64 {
			if _, err := hex.DecodeString(hash); err == nil {
				return hash, true
			}
		}
	}
	return "", false
}

func fetchExpectedSHA256(ctx context.Context, client *http.Client, checksumsURL, assetName string, allowLocal bool) (string, error) {
	if strings.TrimSpace(checksumsURL) == "" {
		return "", nil
	}
	if !allowLocal && !isTrustedGitHubURL(checksumsURL) {
		return "", errors.New("校验文件地址不受信任")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumsURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Net-Router/"+Version)
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("下载校验文件失败：%w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("校验文件返回异常：HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return "", err
	}
	expected, ok := parseSHA256Sums(string(raw), assetName)
	if !ok {
		return "", fmt.Errorf("校验清单中未找到 %s 的 SHA-256 记录", assetName)
	}
	return expected, nil
}

func downloadUpdateAsset(ctx context.Context, client *http.Client, updatesDir string, assetName, assetURL, checksumsURL string, allowLocal bool, onProgress func(downloaded, total int64)) (string, error) {
	if strings.TrimSpace(assetURL) == "" || strings.TrimSpace(assetName) == "" {
		return "", fmt.Errorf("当前发行版未提供 %s %s 安装或执行文件", platformOSDisplayName(), runtime.GOARCH)
	}
	if !allowLocal && !isTrustedGitHubURL(assetURL) {
		return "", errors.New("更新文件下载地址不受信任")
	}
	safeName := filepath.Base(strings.TrimSpace(assetName))
	if !isAllowedUpdateAssetName(safeName, runtime.GOOS) {
		return "", fmt.Errorf("不支持的更新文件名：%s", assetName)
	}
	if client == nil {
		client = newUpdaterHTTPClient(10 * time.Minute)
	}

	expectedHash, err := fetchExpectedSHA256(ctx, client, checksumsURL, safeName, allowLocal)
	if err != nil {
		return "", err
	}

	if err := os.MkdirAll(updatesDir, 0700); err != nil {
		return "", fmt.Errorf("创建更新缓存目录失败：%w", err)
	}
	targetPath := filepath.Join(updatesDir, safeName)
	partPath := targetPath + ".part"
	_ = os.Remove(partPath)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, assetURL, nil)
	if err != nil {
		return "", fmt.Errorf("构造下载请求失败：%w", err)
	}
	req.Header.Set("User-Agent", "Net-Router/"+Version)
	req.Header.Set("Accept", "application/octet-stream")

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("下载更新失败：%w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("下载更新失败：HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > maxUpdateFileBytes {
		return "", errors.New("更新文件体积超出安全上限")
	}

	file, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return "", fmt.Errorf("创建本地更新文件失败：%w", err)
	}
	hasher := sha256.New()
	total := resp.ContentLength
	var downloaded int64
	buf := make([]byte, 32*1024)
	lastReport := time.Time{}

	cleanupPart := func() {
		_ = file.Close()
		_ = os.Remove(partPath)
	}

	limited := io.LimitReader(resp.Body, maxUpdateFileBytes+1)
	for {
		n, readErr := limited.Read(buf)
		if n > 0 {
			if downloaded+int64(n) > maxUpdateFileBytes {
				cleanupPart()
				return "", errors.New("更新文件体积超出安全上限")
			}
			if _, writeErr := file.Write(buf[:n]); writeErr != nil {
				cleanupPart()
				return "", fmt.Errorf("写入更新文件失败：%w", writeErr)
			}
			_, _ = hasher.Write(buf[:n])
			downloaded += int64(n)
			if onProgress != nil && (time.Since(lastReport) >= 100*time.Millisecond || (total > 0 && downloaded >= total)) {
				lastReport = time.Now()
				onProgress(downloaded, total)
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			cleanupPart()
			if errors.Is(readErr, context.Canceled) {
				return "", errors.New("已取消下载")
			}
			return "", fmt.Errorf("下载更新中断：%w", readErr)
		}
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(partPath)
		return "", fmt.Errorf("保存更新文件失败：%w", err)
	}
	if downloaded == 0 {
		_ = os.Remove(partPath)
		return "", errors.New("下载的更新文件为空")
	}
	if onProgress != nil {
		onProgress(downloaded, total)
	}

	actualHash := hex.EncodeToString(hasher.Sum(nil))
	if expectedHash != "" && !strings.EqualFold(actualHash, expectedHash) {
		_ = os.Remove(partPath)
		return "", fmt.Errorf("SHA-256 校验失败（文件可能损坏或被篡改）")
	}

	if err := os.Rename(partPath, targetPath); err != nil {
		_ = os.Remove(partPath)
		return "", fmt.Errorf("保存更新文件失败：%w", err)
	}
	return targetPath, nil
}

func buildNSISSilentCmdLine(installerPath, installDir string) string {
	// NSIS requires /D=<dir> to be the final argument and unquoted even when
	// installDir contains spaces (e.g. D:\software\Net Router).
	if strings.TrimSpace(installDir) == "" {
		return fmt.Sprintf(`"%s" /S`, installerPath)
	}
	return fmt.Sprintf(`"%s" /S /D=%s`, installerPath, installDir)
}

func formatByteSize(bytes int64) string {
	if bytes <= 0 {
		return "0 B"
	}
	const mb = 1024 * 1024
	const kb = 1024
	if bytes >= mb {
		return fmt.Sprintf("%.1f MB", float64(bytes)/float64(mb))
	}
	if bytes >= kb {
		return fmt.Sprintf("%.1f KB", float64(bytes)/float64(kb))
	}
	return fmt.Sprintf("%d B", bytes)
}
