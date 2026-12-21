package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/egoist/mygo/ui"
)

func TestCompareSemVer(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.11.0", "0.10.4", 1},
		{"v0.11.0", "0.11.0", 0},
		{"0.10.4", "v0.11.0", -1},
		{"1.0.0", "0.99.9", 1},
		{"0.11.0", "0.11.0-rc.1", 1},
		{"0.11.0-beta.2", "0.11.0-beta.1", 1},
	}
	for _, tc := range cases {
		if got := compareSemVer(tc.a, tc.b); got != tc.want {
			t.Fatalf("compareSemVer(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestIsTrustedGitHubURL(t *testing.T) {
	for _, okURL := range []string{
		"https://github.com/fengzhangxian/net-router/releases/download/v0.11.0/net-router-setup-0.11.0-amd64.exe",
		"https://api.github.com/repos/fengzhangxian/net-router/releases/latest",
		"https://objects.githubusercontent.com/github-production-release-asset/123",
		"https://release-assets.githubusercontent.com/abc",
	} {
		if !isTrustedGitHubURL(okURL) {
			t.Fatalf("expected trusted URL: %s", okURL)
		}
	}
	for _, badURL := range []string{
		"http://github.com/fengzhangxian/net-router",
		"https://evil-github.com/file.exe",
		"https://github.com.evil.example/file.exe",
		"file:///C:/Windows/cmd.exe",
	} {
		if isTrustedGitHubURL(badURL) {
			t.Fatalf("expected rejected URL: %s", badURL)
		}
	}
}

func TestCheckGitHubUpdateAndDownloadWithSHA256Verification(t *testing.T) {
	payload := []byte("MZ-fake-net-router-installer-bytes-for-unit-test")
	sumBytes := sha256.Sum256(payload)
	goodHash := hex.EncodeToString(sumBytes[:])

	var srvURL string
	tamper := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest":
			rel := GitHubRelease{
				TagName:     "v0.12.0",
				Name:        "Net Router v0.12.0",
				Body:        "## 更新内容\n- 修复问题\n- 优化体验",
				HTMLURL:     "https://github.com/fengzhangxian/net-router/releases/tag/v0.12.0",
				PublishedAt: "2026-12-12T08:00:00Z",
				Assets: []GitHubReleaseAsset{
					{Name: "net-router-setup-0.12.0-amd64.exe", Size: int64(len(payload)), BrowserDownloadURL: srvURL + "/download/setup.exe"},
					{Name: "Net-Router-0.12.0-windows-amd64.exe", Size: int64(len(payload)), BrowserDownloadURL: srvURL + "/download/portable.exe"},
					{Name: "net-router-0.12.0-darwin-arm64.zip", Size: int64(len(payload)), BrowserDownloadURL: srvURL + "/download/darwin-arm64.zip"},
					{Name: "net-router-0.12.0-darwin-arm64.dmg", Size: int64(len(payload)), BrowserDownloadURL: srvURL + "/download/darwin-arm64.dmg"},
					{Name: "net-router-0.12.0-darwin-amd64.zip", Size: int64(len(payload)), BrowserDownloadURL: srvURL + "/download/darwin-amd64.zip"},
					{Name: "net-router-0.12.0-darwin-amd64.dmg", Size: int64(len(payload)), BrowserDownloadURL: srvURL + "/download/darwin-amd64.dmg"},
					{Name: "SHA256SUMS.txt", Size: 240, BrowserDownloadURL: srvURL + "/download/SHA256SUMS.txt"},
				},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(rel)
		case "/download/setup.exe", "/download/portable.exe",
			"/download/darwin-arm64.zip", "/download/darwin-arm64.dmg",
			"/download/darwin-amd64.zip", "/download/darwin-amd64.dmg":
			w.Header().Set("Content-Type", "application/octet-stream")
			if tamper {
				_, _ = w.Write([]byte("tampered-content"))
				return
			}
			_, _ = w.Write(payload)
		case "/download/SHA256SUMS.txt":
			_, _ = w.Write([]byte(
				goodHash + "  net-router-setup-0.12.0-amd64.exe\n" +
					goodHash + "  Net-Router-0.12.0-windows-amd64.exe\n" +
					goodHash + "  net-router-0.12.0-darwin-arm64.zip\n" +
					goodHash + "  net-router-0.12.0-darwin-arm64.dmg\n" +
					goodHash + "  net-router-0.12.0-darwin-amd64.zip\n" +
					goodHash + "  net-router-0.12.0-darwin-amd64.dmg\n",
			))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	srvURL = server.URL

	wantInstalledName := "net-router-setup-0.12.0-amd64.exe"
	wantInstalledFlag := true
	wantAltName := "Net-Router-0.12.0-windows-amd64.exe"
	wantAltFlag := false
	if runtime.GOOS == "darwin" {
		wantInstalledName = "net-router-0.12.0-darwin-" + runtime.GOARCH + ".zip"
		wantInstalledFlag = false
		wantAltName = "net-router-0.12.0-darwin-" + runtime.GOARCH + ".dmg"
		wantAltFlag = true
	}

	// 1. Installed / bundle mode selects primary update asset for current OS.
	res, err := checkGitHubUpdate(context.Background(), server.Client(), srvURL+"/releases/latest", "0.11.0", true)
	if err != nil {
		t.Fatalf("checkGitHubUpdate: %v", err)
	}
	if !res.Available || res.LatestVersion != "0.12.0" || res.IsInstaller != wantInstalledFlag || res.AssetName != wantInstalledName {
		t.Fatalf("unexpected installer update result: %+v (want name=%q inst=%t)", res, wantInstalledName, wantInstalledFlag)
	}

	// 2. Alternate mode selects portable exe on Windows or dmg on macOS.
	resPort, err := checkGitHubUpdate(context.Background(), server.Client(), srvURL+"/releases/latest", "0.11.0", false)
	if err != nil {
		t.Fatalf("checkGitHubUpdate portable: %v", err)
	}
	if !resPort.Available || resPort.IsInstaller != wantAltFlag || resPort.AssetName != wantAltName {
		t.Fatalf("unexpected portable update result: %+v (want name=%q inst=%t)", resPort, wantAltName, wantAltFlag)
	}

	// 3. Up-to-date version reports Available=false.
	resSame, err := checkGitHubUpdate(context.Background(), server.Client(), srvURL+"/releases/latest", "0.12.0", true)
	if err != nil || resSame.Available {
		t.Fatalf("expected up-to-date: res=%+v err=%v", resSame, err)
	}

	// 4. Valid download verifies SHA-256 and saves cleanly.
	updatesDir := filepath.Join(t.TempDir(), "updates")
	var lastDownloaded int64
	gotPath, err := downloadUpdateAsset(context.Background(), server.Client(), updatesDir, res.AssetName, res.AssetURL, res.ChecksumsURL, true, func(d, total int64) {
		lastDownloaded = d
	})
	if err != nil {
		t.Fatalf("downloadUpdateAsset valid: %v", err)
	}
	if lastDownloaded != int64(len(payload)) {
		t.Fatalf("progress downloaded=%d, want %d", lastDownloaded, len(payload))
	}
	gotBytes, err := os.ReadFile(gotPath)
	if err != nil || string(gotBytes) != string(payload) {
		t.Fatalf("downloaded file mismatch: err=%v len=%d", err, len(gotBytes))
	}

	// 5. Tampered download MUST be rejected and cleaned up.
	tamper = true
	_, err = downloadUpdateAsset(context.Background(), server.Client(), filepath.Join(t.TempDir(), "updates-bad"), res.AssetName, res.AssetURL, res.ChecksumsURL, true, nil)
	if err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected SHA-256 verification failure, got err=%v", err)
	}
}

func TestAboutPageRendersSingleCheckUpdateButton(t *testing.T) {
	for _, available := range []bool{false, true} {
		a := acceptanceLayoutApp(t)
		a.page = pageAbout
		a.updateState = UpdateUIState{
			Checked:       true,
			Available:     available,
			LatestVersion: "0.12.0",
			TagName:       "v0.12.0",
			AssetName:     "net-router-setup-0.12.0-amd64.exe",
			AssetSize:     5 * 1024 * 1024,
		}
		tester := ui.NewTester(a.view, 1180, 800)
		nodes := readLayoutNodes(t, tester)
		checkBtns := 0
		updateBtns := 0
		for _, n := range nodes {
			if !n.visible() {
				continue
			}
			if n.Text == "检查更新" {
				checkBtns++
			}
			if strings.HasPrefix(n.Text, "一键更新") {
				updateBtns++
			}
		}
		if checkBtns != 1 {
			t.Fatalf("available=%t: expected exactly 1 检查更新 button, got %d", available, checkBtns)
		}
		wantUpdate := 0
		if available {
			wantUpdate = 1
		}
		if updateBtns != wantUpdate {
			t.Fatalf("available=%t: expected %d 一键更新 button, got %d", available, wantUpdate, updateBtns)
		}
	}
}

func TestBuildNSISSilentCmdLine(t *testing.T) {
	got := buildNSISSilentCmdLine(`C:\Users\Admin\AppData\Roaming\Net Router\updates\net-router-setup-0.11.2-amd64.exe`, `D:\software\Net Router`)
	want := `"C:\Users\Admin\AppData\Roaming\Net Router\updates\net-router-setup-0.11.2-amd64.exe" /S /D=D:\software\Net Router`
	if got != want {
		t.Fatalf("cmdLine = %q, want %q", got, want)
	}
}

func TestCancelUpdateDownloadConcurrentNoPanic(t *testing.T) {
	a := &App{}
	var called atomic.Int64
	start := make(chan struct{})
	var wg sync.WaitGroup
	const iterations = 2000

	wg.Add(3)
	go func() {
		defer wg.Done()
		<-start
		for i := 0; i < iterations; i++ {
			a.updateCancelMu.Lock()
			a.updateCancel = func() { called.Add(1) }
			a.updateCancelMu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		for i := 0; i < iterations; i++ {
			a.updateCancelMu.Lock()
			a.updateCancel = nil
			a.updateCancelMu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		for i := 0; i < iterations; i++ {
			a.cancelUpdateDownload()
		}
	}()
	close(start)
	wg.Wait()
	a.cancelUpdateDownload()

	// Deterministically verify cancelUpdateDownload invokes cancel exactly once
	// and clears the stored callback so subsequent calls are safe no-ops.
	before := called.Load()
	a.updateCancelMu.Lock()
	a.updateCancel = func() { called.Add(1) }
	a.updateCancelMu.Unlock()
	a.cancelUpdateDownload()
	a.cancelUpdateDownload()
	if got := called.Load() - before; got != 1 {
		t.Fatalf("cancelUpdateDownload invoked cancel %d times, want 1", got)
	}
}
