package app

import (
	"archive/zip"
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
	"strings"
	"sync"
	"time"

	"net-router/internal/storage"
)

const (
	proxyCatalogInstallStateFile = "install-state.json"
	maxProxyDownloadBytes        = 512 * 1024 * 1024
)

// ProxyClientSpec describes a supported open-source proxy client.
// Only genuinely open-source repositories are included.
type ProxyClientSpec struct {
	ID                 string
	Name               string
	License            string
	Summary            string
	RepoOwner          string
	RepoName           string
	SupportsController bool
	DefaultPort        int
	WindowsExeNames    []string
	DarwinAppNames     []string
	// RegistryHints match Windows Uninstall DisplayName substrings as secondary detection.
	RegistryHints []string
}

func (s ProxyClientSpec) RepoURL() string {
	return "https://github.com/" + s.RepoOwner + "/" + s.RepoName
}

func (s ProxyClientSpec) LatestAPIURL() string {
	return "https://api.github.com/repos/" + s.RepoOwner + "/" + s.RepoName + "/releases/latest"
}

// OpenSourceProxyCatalog is the built-in list of supported open-source proxy clients.
var OpenSourceProxyCatalog = []ProxyClientSpec{
	{
		ID:                 "flclash",
		Name:               "FlClash",
		License:            "GPL-3.0",
		Summary:            "基于 Mihomo 内核的跨平台开源客户端",
		RepoOwner:          "concord-net",
		RepoName:           "FlClash",
		SupportsController: true,
		DefaultPort:        9090,
		WindowsExeNames:    []string{"FlClash.exe"},
		DarwinAppNames:     []string{"FlClash.app"},
		RegistryHints:      []string{"FlClash"},
	},
	{
		ID:                 "clash-verge",
		Name:               "Clash Verge Rev",
		License:            "GPL-3.0",
		Summary:            "基于 Tauri + Mihomo 的主流开源桌面客户端",
		RepoOwner:          "clash-verge-rev",
		RepoName:           "clash-verge-rev",
		SupportsController: true,
		DefaultPort:        9097,
		WindowsExeNames:    []string{"clash-verge.exe", "Clash Verge.exe"},
		DarwinAppNames:     []string{"Clash Verge.app"},
		RegistryHints:      []string{"Clash Verge"},
	},
	{
		ID:                 "clash-party",
		Name:               "Clash Party",
		License:            "GPL-3.0",
		Summary:            "原 Mihomo Party，开箱即用的开源 Mihomo 客户端",
		RepoOwner:          "mihomo-party-org",
		RepoName:           "clash-party",
		SupportsController: true,
		DefaultPort:        9090,
		WindowsExeNames:    []string{"Clash Party.exe", "Mihomo Party.exe"},
		DarwinAppNames:     []string{"Clash Party.app", "Mihomo Party.app"},
		RegistryHints:      []string{"Clash Party", "Mihomo Party"},
	},
	{
		ID:                 "clash-nyanpasu",
		Name:               "Clash Nyanpasu",
		License:            "GPL-3.0",
		Summary:            "支持多内核切换的开源桌面代理客户端",
		RepoOwner:          "libnyanpasu",
		RepoName:           "clash-nyanpasu",
		SupportsController: true,
		DefaultPort:        9090,
		WindowsExeNames:    []string{"clash-nyanpasu.exe", "Clash Nyanpasu.exe"},
		DarwinAppNames:     []string{"Clash Nyanpasu.app"},
		RegistryHints:      []string{"Clash Nyanpasu"},
	},
	{
		ID:                 "v2rayn",
		Name:               "v2rayN",
		License:            "GPL-3.0",
		Summary:            "支持 Xray / sing-box / Mihomo 的经典开源客户端",
		RepoOwner:          "2dust",
		RepoName:           "v2rayN",
		SupportsController: false,
		WindowsExeNames:    []string{"v2rayN.exe"},
		DarwinAppNames:     []string{"v2rayN.app"},
		RegistryHints:      []string{"v2rayN"},
	},
	{
		ID:                 "hiddify",
		Name:               "Hiddify",
		License:            "GPL-3.0",
		Summary:            "基于 sing-box 的开源全平台代理客户端",
		RepoOwner:          "hiddify",
		RepoName:           "hiddify-app",
		SupportsController: false,
		WindowsExeNames:    []string{"Hiddify.exe"},
		DarwinAppNames:     []string{"Hiddify.app"},
		RegistryHints:      []string{"Hiddify"},
	},
}

func proxyClientByID(id string) (ProxyClientSpec, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, spec := range OpenSourceProxyCatalog {
		if spec.ID == id {
			return spec, true
		}
	}
	return ProxyClientSpec{}, false
}

func proxyClientByExecutable(path string) (ProxyClientSpec, bool) {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(path)))
	if base == "" || base == "." {
		return ProxyClientSpec{}, false
	}
	for _, spec := range OpenSourceProxyCatalog {
		for _, n := range spec.WindowsExeNames {
			if strings.EqualFold(n, base) {
				return spec, true
			}
		}
		for _, n := range spec.DarwinAppNames {
			if strings.EqualFold(n, base) || strings.EqualFold(strings.TrimSuffix(n, ".app"), strings.TrimSuffix(base, ".app")) {
				return spec, true
			}
		}
	}
	return ProxyClientSpec{}, false
}

// ProxyClientStatus holds live detection, version, update, and download state for one client.
type ProxyClientStatus struct {
	Spec             ProxyClientSpec
	Installed        bool
	Running          bool
	ExecutablePath   string
	InstalledVersion string

	Checking        bool
	Checked         bool
	LatestVersion   string
	TagName         string
	ReleaseURL      string
	AssetName       string
	AssetURL        string
	AssetSize       int64
	ChecksumsURL    string
	IsPortableZip   bool
	UpdateAvailable bool

	Downloading    bool
	Installing     bool
	Downloaded     int64
	Total          int64
	StatusText     string
	ErrorText      string
	CheckedAt      time.Time
	DownloadedPath string
}

type managedProxyInstallRecord struct {
	Version        string `json:"version"`
	ExecutablePath string `json:"executablePath"`
	UpdatedAt      string `json:"updatedAt"`
}

type managedProxyInstallState struct {
	Clients map[string]managedProxyInstallRecord `json:"clients"`
}

var managedProxyStateMu sync.Mutex

func managedProxyAppsRoot(dataRoot string) string {
	if strings.TrimSpace(dataRoot) == "" {
		return ""
	}
	return filepath.Join(dataRoot, "proxy-apps")
}

func loadManagedProxyInstallState(dataRoot string) managedProxyInstallState {
	root := managedProxyAppsRoot(dataRoot)
	if root == "" {
		return managedProxyInstallState{Clients: map[string]managedProxyInstallRecord{}}
	}
	raw, err := os.ReadFile(filepath.Join(root, proxyCatalogInstallStateFile))
	if err != nil {
		return managedProxyInstallState{Clients: map[string]managedProxyInstallRecord{}}
	}
	var st managedProxyInstallState
	if err := json.Unmarshal(raw, &st); err != nil || st.Clients == nil {
		return managedProxyInstallState{Clients: map[string]managedProxyInstallRecord{}}
	}
	return st
}

func saveManagedProxyInstallRecord(dataRoot, clientID, version, exePath string) error {
	root := managedProxyAppsRoot(dataRoot)
	if root == "" || clientID == "" {
		return nil
	}
	managedProxyStateMu.Lock()
	defer managedProxyStateMu.Unlock()
	st := loadManagedProxyInstallState(dataRoot)
	if st.Clients == nil {
		st.Clients = map[string]managedProxyInstallRecord{}
	}
	st.Clients[clientID] = managedProxyInstallRecord{
		Version:        strings.TrimSpace(version),
		ExecutablePath: strings.TrimSpace(exePath),
		UpdatedAt:      time.Now().Format(time.RFC3339),
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return storage.WritePrivateFileAtomic(filepath.Join(root, proxyCatalogInstallStateFile), raw)
}

// normalizeGitHubMirrorPrefix validates an optional user-configured mirror prefix.
// Empty string means direct official GitHub access (no hardcoded third-party mirror).
func normalizeGitHubMirrorPrefix(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	parsed, err := url.Parse(s)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return "", errors.New("GitHub 加速前缀格式无效，需以 https:// 或 http:// 开头")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("GitHub 加速前缀不能包含账号、查询参数或片段")
	}
	return strings.TrimRight(parsed.String(), "/") + "/", nil
}

// applyGitHubMirror rewrites a GitHub release download URL using the optional
// user-configured mirror prefix. API calls always go to official api.github.com
// unless the mirror explicitly wraps GitHub URLs.
func applyGitHubMirror(rawURL, mirrorPrefix string) string {
	mirror := strings.TrimSpace(mirrorPrefix)
	if mirror == "" || !strings.HasPrefix(strings.ToLower(rawURL), "https://github.com/") {
		return rawURL
	}
	return strings.TrimRight(mirror, "/") + "/" + rawURL
}

// batchDetectProxyClientsHook is optionally set by platform-specific init()
// to scan all open-source proxy clients in a single OS/registry pass.
var batchDetectProxyClientsHook func(specs []ProxyClientSpec, dataRoot string, settings AppSettings, managed managedProxyInstallState) []ProxyClientStatus

// detectInstalledProxyClients scans all open-source proxy clients on the machine.
func detectInstalledProxyClients(dataRoot string, settings AppSettings) []ProxyClientStatus {
	managed := loadManagedProxyInstallState(dataRoot)
	if batchDetectProxyClientsHook != nil {
		return batchDetectProxyClientsHook(OpenSourceProxyCatalog, dataRoot, settings, managed)
	}
	out := make([]ProxyClientStatus, 0, len(OpenSourceProxyCatalog))
	for _, spec := range OpenSourceProxyCatalog {
		st := detectSingleProxyClient(spec, dataRoot, settings, managed.Clients[spec.ID])
		out = append(out, st)
	}
	return out
}

// resolveActiveProxyDisplayName returns the human-friendly name of the active
// proxy client (e.g. "Clash Verge Rev", "FlClash"), or "" when generic.
func resolveActiveProxyDisplayName(settings AppSettings, exePath string) string {
	if spec, ok := proxyClientByID(settings.ProxyClientID); ok {
		return spec.Name
	}
	for _, candidate := range []string{exePath, settings.ProxyExecutablePath, settings.FlClashExePath, settings.ProxyExecutableName} {
		if spec, ok := proxyClientByExecutable(candidate); ok {
			return spec.Name
		}
	}
	return ""
}

// selectProxyReleaseAsset chooses the best official release asset for spec on goos/goarch.
func selectProxyReleaseAsset(spec ProxyClientSpec, assets []GitHubReleaseAsset, goos, goarch string) (asset GitHubReleaseAsset, checksumsURL string, isPortableZip bool) {
	for _, a := range assets {
		lower := strings.ToLower(a.Name)
		if strings.Contains(lower, "sha256") || strings.Contains(lower, "checksum") {
			if checksumsURL == "" {
				checksumsURL = a.BrowserDownloadURL
			}
		}
	}

	bestScore := -1
	var best GitHubReleaseAsset
	bestZip := false

	for _, a := range assets {
		score, zipFlag := scoreProxyReleaseAsset(spec.ID, a.Name, goos, goarch)
		if score > bestScore {
			bestScore = score
			best = a
			bestZip = zipFlag
		}
	}
	if bestScore < 0 {
		return GitHubReleaseAsset{}, checksumsURL, false
	}
	return best, checksumsURL, bestZip
}

func scoreProxyReleaseAsset(clientID, name, goos, goarch string) (int, bool) {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return -1, false
	}
	// Reject signatures, metadata, debug symbols, mobile/Linux packages.
	for _, bad := range []string{
		".sig", ".asc", ".json", ".yml", ".yaml", ".blockmap", ".sha256", ".txt",
		".deb", ".rpm", ".appimage", ".apk", ".ipa", ".tar.gz", ".tar.zst", ".zst",
		"symbols", "updater.exe", ".nsis.zip", ".msix", "win7", "catalina",
		"linux", "android", "ios",
	} {
		if strings.Contains(lower, bad) {
			return -1, false
		}
	}

	isArm64 := goarch == "arm64"
	matchesArch := func() (matched bool, exact bool) {
		hasArm := strings.Contains(lower, "arm64") || strings.Contains(lower, "aarch64")
		hasX64 := strings.Contains(lower, "amd64") || strings.Contains(lower, "x64") || strings.Contains(lower, "x86_64") || strings.Contains(lower, "-64.") || strings.Contains(lower, "-64-")
		has32 := strings.Contains(lower, "ia32") || strings.Contains(lower, "x86.") || strings.Contains(lower, "-86.") || strings.Contains(lower, "-86-") || strings.Contains(lower, "win32")
		if has32 && !hasX64 {
			return false, false
		}
		if isArm64 {
			if hasArm {
				return true, true
			}
			if !hasX64 {
				return true, false // universal binary (e.g. Hiddify-MacOS.dmg)
			}
			return false, false
		}
		// amd64
		if hasX64 {
			return true, true
		}
		if !hasArm {
			return true, false // universal binary
		}
		return false, false
	}

	archOK, archExact := matchesArch()
	if !archOK {
		return -1, false
	}

	switch goos {
	case "windows":
		if strings.Contains(lower, "macos") || strings.Contains(lower, "darwin") || strings.HasSuffix(lower, ".dmg") || strings.HasSuffix(lower, ".pkg") {
			return -1, false
		}
		isExe := strings.HasSuffix(lower, ".exe")
		isMSI := strings.HasSuffix(lower, ".msi")
		isZip := strings.HasSuffix(lower, ".zip")
		if !isExe && !isMSI && !isZip {
			return -1, false
		}
		score := 10
		if archExact {
			score += 20
		}
		if strings.Contains(lower, "windows") || strings.Contains(lower, "win") {
			score += 10
		}
		// Prefer standard setup installer over portable zip, and prefer standard WebView2 over huge fixed_webview bundles.
		if isExe && strings.Contains(lower, "setup") {
			score += 40
		} else if isMSI {
			score += 35
		} else if isExe {
			score += 25
		} else if isZip {
			score += 15
		}
		if strings.Contains(lower, "fixed_webview") || strings.Contains(lower, "fixed-webview") {
			score -= 10
		}
		// For clash-party, prefer the canonical clash-party-* artifact over legacy mihomo-party-* alias.
		if clientID == "clash-party" && strings.HasPrefix(lower, "clash-party-") {
			score += 8
		}
		// For v2rayN, prefer the full v2rayN-windows-64.zip over -desktop.zip (which lacks core binaries).
		if clientID == "v2rayn" && strings.Contains(lower, "-desktop") {
			score -= 8
		}
		return score, isZip

	case "darwin":
		if strings.Contains(lower, "windows") || strings.HasSuffix(lower, ".exe") || strings.HasSuffix(lower, ".msi") {
			return -1, false
		}
		isDMG := strings.HasSuffix(lower, ".dmg")
		isPKG := strings.HasSuffix(lower, ".pkg")
		isZip := strings.HasSuffix(lower, ".zip")
		if !isDMG && !isPKG && !isZip {
			return -1, false
		}
		score := 10
		if archExact {
			score += 20
		}
		if strings.Contains(lower, "macos") || strings.Contains(lower, "darwin") {
			score += 10
		}
		if isDMG {
			score += 40
		} else if isPKG {
			score += 30
		} else if isZip {
			score += 15
		}
		if clientID == "clash-party" && strings.HasPrefix(lower, "clash-party-") {
			score += 8
		}
		return score, isZip
	default:
		return -1, false
	}
}

// checkProxyClientLatest queries GitHub Releases API for one open-source proxy client.
func checkProxyClientLatest(ctx context.Context, spec ProxyClientSpec, installedVersion, apiOverride string) (ProxyClientStatus, error) {
	apiURL := spec.LatestAPIURL()
	if strings.TrimSpace(apiOverride) != "" {
		apiURL = strings.TrimSpace(apiOverride)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return ProxyClientStatus{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "Net-Router/"+Version)

	client := &http.Client{Timeout: 15 * time.Second, Transport: updaterHTTPTransport}
	resp, err := client.Do(req)
	if err != nil {
		return ProxyClientStatus{}, fmt.Errorf("连接 GitHub 失败：%w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		return ProxyClientStatus{}, errors.New("GitHub API 请求受限，请稍后重试")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ProxyClientStatus{}, fmt.Errorf("获取版本失败（HTTP %d）", resp.StatusCode)
	}

	var rel GitHubRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2*1024*1024)).Decode(&rel); err != nil {
		return ProxyClientStatus{}, fmt.Errorf("解析版本信息失败：%w", err)
	}
	latest := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(rel.TagName), "v"), "V")
	if latest == "" {
		return ProxyClientStatus{}, errors.New("发行版缺少版本号")
	}

	asset, checksumsURL, isZip := selectProxyReleaseAsset(spec, rel.Assets, runtime.GOOS, runtime.GOARCH)
	releaseURL := strings.TrimSpace(rel.HTMLURL)
	if releaseURL == "" {
		releaseURL = spec.RepoURL() + "/releases"
	}

	updateAvail := false
	if installedVersion != "" && compareSemVer(latest, installedVersion) > 0 {
		updateAvail = true
	}

	return ProxyClientStatus{
		Spec:             spec,
		InstalledVersion: installedVersion,
		Checked:          true,
		LatestVersion:    latest,
		TagName:          rel.TagName,
		ReleaseURL:       releaseURL,
		AssetName:        asset.Name,
		AssetURL:         asset.BrowserDownloadURL,
		AssetSize:        asset.Size,
		ChecksumsURL:     checksumsURL,
		IsPortableZip:    isZip,
		UpdateAvailable:  updateAvail,
		CheckedAt:        time.Now(),
	}, nil
}

// downloadProxyReleaseFile downloads the proxy installer or portable archive
// atomically with optional SHA256 verification and progress callbacks.
func downloadProxyReleaseFile(ctx context.Context, assetURL, checksumsURL, assetName, mirrorPrefix, destDir string, expectedSize int64, onProgress func(downloaded, total int64)) (string, error) {
	if strings.TrimSpace(assetURL) == "" || strings.TrimSpace(assetName) == "" {
		return "", errors.New("未找到适配当前系统的安装包")
	}
	if err := os.MkdirAll(destDir, 0700); err != nil {
		return "", fmt.Errorf("创建下载目录失败：%w", err)
	}
	cleanName := filepath.Base(assetName)
	destPath := filepath.Join(destDir, cleanName)
	tmpPath := destPath + ".part"
	_ = os.Remove(tmpPath)

	downloadURL := applyGitHubMirror(assetURL, mirrorPrefix)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Net-Router/"+Version)

	client := &http.Client{Timeout: 0, Transport: updaterHTTPTransport}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("下载失败：%w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("下载失败（HTTP %d）", resp.StatusCode)
	}

	total := resp.ContentLength
	if total <= 0 {
		total = expectedSize
	}
	if total > maxProxyDownloadBytes {
		return "", errors.New("安装包体积超出安全限制")
	}

	file, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return "", fmt.Errorf("创建临时文件失败：%w", err)
	}

	hasher := sha256.New()
	var downloaded int64
	buf := make([]byte, 64*1024)
	lastReport := time.Time{}

	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			downloaded += int64(n)
			if downloaded > maxProxyDownloadBytes {
				_ = file.Close()
				_ = os.Remove(tmpPath)
				return "", errors.New("安装包体积超出安全限制")
			}
			if _, wErr := file.Write(buf[:n]); wErr != nil {
				_ = file.Close()
				_ = os.Remove(tmpPath)
				return "", fmt.Errorf("写入文件失败：%w", wErr)
			}
			_, _ = hasher.Write(buf[:n])
			if onProgress != nil && (time.Since(lastReport) >= 120*time.Millisecond || readErr == io.EOF) {
				lastReport = time.Now()
				onProgress(downloaded, total)
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			_ = file.Close()
			_ = os.Remove(tmpPath)
			return "", fmt.Errorf("下载中断：%w", readErr)
		}
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	if onProgress != nil {
		onProgress(downloaded, total)
	}

	if checksumsURL != "" {
		actualHash := hex.EncodeToString(hasher.Sum(nil))
		if expectedHash, fetchErr := fetchProxyExpectedSHA256(ctx, applyGitHubMirror(checksumsURL, mirrorPrefix), cleanName); fetchErr == nil && expectedHash != "" {
			if !strings.EqualFold(actualHash, expectedHash) {
				_ = os.Remove(tmpPath)
				return "", fmt.Errorf("SHA256 校验失败：期望 %s，实际 %s", expectedHash[:12], actualHash[:12])
			}
		}
	}

	_ = os.Remove(destPath)
	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("保存下载文件失败：%w", err)
	}
	return destPath, nil
}

func fetchProxyExpectedSHA256(ctx context.Context, checksumsURL, assetName string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumsURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Net-Router/"+Version)
	client := &http.Client{Timeout: 10 * time.Second, Transport: updaterHTTPTransport}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return "", err
	}
	if sum, ok := parseSHA256Sums(string(raw), assetName); ok {
		return sum, nil
	}
	return "", nil
}

// extractPortableProxyZip safely extracts a portable proxy .zip into targetDir
// with Zip Slip protection and returns the discovered executable path.
func extractPortableProxyZip(zipPath, targetDir string, exeNames []string) (string, error) {
	reader, err := zip.OpenReader(zipPath)
	if err != nil {
		return "", fmt.Errorf("打开压缩包失败：%w", err)
	}
	defer reader.Close()

	cleanTarget, err := filepath.Abs(targetDir)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(cleanTarget, 0755); err != nil {
		return "", fmt.Errorf("创建解压目录失败：%w", err)
	}

	var foundExe string
	for _, f := range reader.File {
		rel := filepath.Clean(strings.ReplaceAll(f.Name, "\\", "/"))
		if rel == "." || rel == "" || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
			return "", fmt.Errorf("压缩包包含不安全路径：%s", f.Name)
		}
		dest := filepath.Join(cleanTarget, rel)
		if !strings.HasPrefix(strings.ToLower(dest), strings.ToLower(cleanTarget)+string(os.PathSeparator)) &&
			!strings.EqualFold(dest, cleanTarget) {
			return "", fmt.Errorf("压缩包路径越界：%s", f.Name)
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(dest, 0755); err != nil {
				return "", err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
			return "", err
		}
		if err := extractSingleZipEntry(f, dest); err != nil {
			return "", err
		}
		if foundExe == "" {
			base := filepath.Base(dest)
			for _, want := range exeNames {
				if strings.EqualFold(base, want) {
					foundExe = dest
					break
				}
			}
		}
	}
	if foundExe == "" {
		foundExe = findExecutableInDir(cleanTarget, exeNames)
	}
	return foundExe, nil
}

func extractSingleZipEntry(f *zip.File, dest string) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	mode := f.Mode()
	if mode == 0 {
		mode = 0644
	}
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, io.LimitReader(rc, maxProxyDownloadBytes)); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func findExecutableInDir(root string, names []string) string {
	if strings.TrimSpace(root) == "" || len(names) == 0 {
		return ""
	}
	var found string
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || found != "" {
			return nil
		}
		if d.IsDir() {
			// Limit traversal depth to 3 levels to stay fast.
			rel, _ := filepath.Rel(root, path)
			if rel != "." && strings.Count(rel, string(os.PathSeparator)) >= 2 {
				return filepath.SkipDir
			}
			return nil
		}
		for _, want := range names {
			if strings.EqualFold(d.Name(), want) {
				found = path
				return filepath.SkipAll
			}
		}
		return nil
	})
	return found
}
