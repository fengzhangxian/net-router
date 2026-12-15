package app

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"
)

func TestOpenSourceProxyCatalogSelectionAcrossAllSixClients(t *testing.T) {
	assets := map[string][]GitHubReleaseAsset{
		"flclash": {
			{Name: "FlClash-0.9.6-macos-amd64.dmg", BrowserDownloadURL: "https://github.com/concord-net/FlClash/releases/download/v0.9.6/FlClash-0.9.6-macos-amd64.dmg"},
			{Name: "FlClash-0.9.6-macos-arm64.dmg", BrowserDownloadURL: "https://github.com/concord-net/FlClash/releases/download/v0.9.6/FlClash-0.9.6-macos-arm64.dmg"},
			{Name: "FlClash-0.9.6-SHA256SUMS", BrowserDownloadURL: "https://github.com/concord-net/FlClash/releases/download/v0.9.6/FlClash-0.9.6-SHA256SUMS"},
			{Name: "FlClash-0.9.6-windows-amd64-portable.zip", BrowserDownloadURL: "https://github.com/concord-net/FlClash/releases/download/v0.9.6/FlClash-0.9.6-windows-amd64-portable.zip"},
			{Name: "FlClash-0.9.6-windows-amd64-setup.exe", BrowserDownloadURL: "https://github.com/concord-net/FlClash/releases/download/v0.9.6/FlClash-0.9.6-windows-amd64-setup.exe"},
		},
		"clash-verge": {
			{Name: "Clash.Verge_2.6.0_aarch64.dmg"},
			{Name: "Clash.Verge_2.6.0_x64.dmg"},
			{Name: "Clash.Verge_2.6.0_x64-setup.exe"},
			{Name: "Clash.Verge_2.6.0_x64_fixed_webview2-setup.exe"},
		},
		"clash-party": {
			{Name: "clash-party-catalina-2.0.5-arm64.pkg"},
			{Name: "clash-party-macos-2.0.5-arm64.pkg"},
			{Name: "clash-party-win7-2.0.5-x64-setup.exe"},
			{Name: "clash-party-windows-2.0.5-x64-setup.exe"},
			{Name: "mihomo-party-windows-2.0.5-x64-setup.exe"},
		},
		"clash-nyanpasu": {
			{Name: "Clash.Nyanpasu_2.0.1_aarch64.dmg"},
			{Name: "Clash.Nyanpasu_2.0.1_x64-updater.exe"},
			{Name: "Clash.Nyanpasu_2.0.1_x64-setup.nsis.zip"},
			{Name: "Clash.Nyanpasu_2.0.1_fixed-webview-x64-setup.exe"},
			{Name: "Clash.Nyanpasu_2.0.1_x64-setup.exe"},
		},
		"v2rayn": {
			{Name: "v2rayN-macos-arm64.dmg"},
			{Name: "v2rayN-windows-64-desktop.zip"},
			{Name: "v2rayN-windows-64.zip"},
			{Name: "v2rayN-windows-86.zip"},
		},
		"hiddify": {
			{Name: "Hiddify-MacOS.dmg"},
			{Name: "Hiddify-Windows-Portable-x64.zip"},
			{Name: "Hiddify-Windows-Setup-x64.Msix"},
			{Name: "Hiddify-Windows-Setup-x64.exe"},
		},
	}

	wantWin := map[string]struct {
		name  string
		isZip bool
	}{
		"flclash":        {"FlClash-0.9.6-windows-amd64-setup.exe", false},
		"clash-verge":    {"Clash.Verge_2.6.0_x64-setup.exe", false},
		"clash-party":    {"clash-party-windows-2.0.5-x64-setup.exe", false},
		"clash-nyanpasu": {"Clash.Nyanpasu_2.0.1_x64-setup.exe", false},
		"v2rayn":         {"v2rayN-windows-64.zip", true},
		"hiddify":        {"Hiddify-Windows-Setup-x64.exe", false},
	}

	wantMac := map[string]string{
		"flclash":        "FlClash-0.9.6-macos-arm64.dmg",
		"clash-verge":    "Clash.Verge_2.6.0_aarch64.dmg",
		"clash-party":    "clash-party-macos-2.0.5-arm64.pkg",
		"clash-nyanpasu": "Clash.Nyanpasu_2.0.1_aarch64.dmg",
		"v2rayn":         "v2rayN-macos-arm64.dmg",
		"hiddify":        "Hiddify-MacOS.dmg",
	}

	for _, spec := range OpenSourceProxyCatalog {
		if spec.License == "" || spec.RepoOwner == "" || spec.RepoName == "" {
			t.Fatalf("invalid open-source spec: %+v", spec)
		}
		gotW, sums, isZip := selectProxyReleaseAsset(spec, assets[spec.ID], "windows", "amd64")
		expW := wantWin[spec.ID]
		if gotW.Name != expW.name || isZip != expW.isZip {
			t.Fatalf("%s win/amd64 = (%q, zip=%v), want (%q, zip=%v)", spec.ID, gotW.Name, isZip, expW.name, expW.isZip)
		}
		if spec.ID == "flclash" && sums == "" {
			t.Fatalf("flclash should detect SHA256SUMS asset")
		}
		gotM, _, _ := selectProxyReleaseAsset(spec, assets[spec.ID], "darwin", "arm64")
		if gotM.Name != wantMac[spec.ID] {
			t.Fatalf("%s darwin/arm64 = %q, want %q", spec.ID, gotM.Name, wantMac[spec.ID])
		}
	}
}

func TestGitHubMirrorNormalizationAndRewrite(t *testing.T) {
	if got, err := normalizeGitHubMirrorPrefix(""); err != nil || got != "" {
		t.Fatalf("empty mirror = (%q, %v)", got, err)
	}
	got, err := normalizeGitHubMirrorPrefix("https://mirror.example.invalid/prefix")
	if err != nil || got != "https://mirror.example.invalid/prefix/" {
		t.Fatalf("valid mirror = (%q, %v)", got, err)
	}
	if _, err := normalizeGitHubMirrorPrefix("ftp://bad.example.invalid"); err == nil {
		t.Fatal("expected error for non-http scheme")
	}
	rewritten := applyGitHubMirror("https://github.com/2dust/v2rayN/releases/download/7.25.6/v2rayN-windows-64.zip", got)
	if rewritten != "https://mirror.example.invalid/prefix/https://github.com/2dust/v2rayN/releases/download/7.25.6/v2rayN-windows-64.zip" {
		t.Fatalf("unexpected rewritten URL: %s", rewritten)
	}
	if direct := applyGitHubMirror("https://github.com/2dust/v2rayN/releases/download/7.25.6/v2rayN-windows-64.zip", ""); !strings.HasPrefix(direct, "https://github.com/") {
		t.Fatalf("empty mirror must stay direct: %s", direct)
	}
}

func TestExtractPortableProxyZipAndRejectsZipSlip(t *testing.T) {
	tmp := t.TempDir()
	goodZip := filepath.Join(tmp, "v2rayN.zip")
	createZipFixture(t, goodZip, map[string]string{
		"v2rayN-windows-64/v2rayN.exe": "stub-binary",
		"v2rayN-windows-64/README.txt": "hello",
	})
	target := filepath.Join(tmp, "out")
	exe, err := extractPortableProxyZip(goodZip, target, []string{"v2rayN.exe"})
	if err != nil {
		t.Fatalf("extractPortableProxyZip: %v", err)
	}
	if !strings.HasSuffix(strings.ToLower(exe), "v2rayn.exe") {
		t.Fatalf("expected v2rayN.exe path, got %q", exe)
	}

	badZip := filepath.Join(tmp, "evil.zip")
	createZipFixture(t, badZip, map[string]string{
		"../escape.exe": "evil",
	})
	if _, err := extractPortableProxyZip(badZip, filepath.Join(tmp, "out2"), []string{"v2rayN.exe"}); err == nil {
		t.Fatal("expected zip-slip error")
	}
}

func createZipFixture(t *testing.T, zipPath string, files map[string]string) {
	t.Helper()
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestCheckAndDownloadProxyReleaseWithSHA256(t *testing.T) {
	payload := []byte("fake-open-source-proxy-installer-binary")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			rel := GitHubRelease{
				TagName: "v2.6.0",
				HTMLURL: srv.URL + "/releases/v2.6.0",
				Assets: []GitHubReleaseAsset{
					{Name: "Clash.Verge_2.6.0_x64-setup.exe", Size: int64(len(payload)), BrowserDownloadURL: srv.URL + "/dl/Clash.Verge_2.6.0_x64-setup.exe"},
					{Name: "Clash.Verge_2.6.0_aarch64.dmg", Size: int64(len(payload)), BrowserDownloadURL: srv.URL + "/dl/Clash.Verge_2.6.0_aarch64.dmg"},
					{Name: "Clash.Verge_2.6.0_x64.dmg", Size: int64(len(payload)), BrowserDownloadURL: srv.URL + "/dl/Clash.Verge_2.6.0_x64.dmg"},
					{Name: "SHA256SUMS.txt", BrowserDownloadURL: srv.URL + "/dl/SHA256SUMS.txt"},
				},
			}
			_ = json.NewEncoder(w).Encode(rel)
		case "/dl/SHA256SUMS.txt":
			_, _ = w.Write([]byte(hexSum + "  Clash.Verge_2.6.0_x64-setup.exe\n" + hexSum + "  Clash.Verge_2.6.0_aarch64.dmg\n" + hexSum + "  Clash.Verge_2.6.0_x64.dmg\n"))
		default:
			_, _ = w.Write(payload)
		}
	}))
	defer srv.Close()

	spec, _ := proxyClientByID("clash-verge")
	res, err := checkProxyClientLatest(context.Background(), spec, "2.5.0", srv.URL+"/latest")
	if err != nil {
		t.Fatalf("checkProxyClientLatest: %v", err)
	}
	if !res.UpdateAvailable || res.LatestVersion != "2.6.0" || res.AssetName == "" {
		t.Fatalf("unexpected release check result: %+v", res)
	}

	destDir := t.TempDir()
	path, err := downloadProxyReleaseFile(context.Background(), res.AssetURL, res.ChecksumsURL, res.AssetName, "", destDir, res.AssetSize, nil)
	if err != nil {
		t.Fatalf("downloadProxyReleaseFile: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != string(payload) {
		t.Fatalf("downloaded file mismatch: err=%v len=%d", err, len(got))
	}
}

func TestDiscoverOpenSourceYAMLController(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "clash-verge.yaml")
	if err := os.WriteFile(cfgPath, []byte("external-controller: 127.0.0.1:9097\nsecret: demo-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ctrl, ok := discoverOpenSourceYAMLController(dir)
	if !ok || ctrl.baseURL != "http://127.0.0.1:9097" || ctrl.secret != "demo-secret" {
		t.Fatalf("discoverOpenSourceYAMLController = (%+v, %v)", ctrl, ok)
	}
}

func TestSettingsProxyTabLayoutWithOpenSourceCatalog(t *testing.T) {
	a := acceptanceLayoutApp(t)
	a.page = pageSettings
	a.settingsTab = settingsTabProxy
	a.proxyCatalog.Initialized = true
	a.proxyCatalog.Items[1].Installed = true
	a.proxyCatalog.Items[1].InstalledVersion = "2.5.0"
	a.proxyCatalog.Items[1].Checked = true
	a.proxyCatalog.Items[1].LatestVersion = "2.6.0"
	a.proxyCatalog.Items[1].UpdateAvailable = true

	for _, size := range acceptanceLayoutSizes {
		tester := ui.NewTester(a.view, size.Width, size.Height)
		texts := strings.Join(tester.Texts(), "\n")
		for _, want := range []string{"开源代理软件管理", "FlClash", "Clash Verge Rev", "Clash Party", "Clash Nyanpasu", "v2rayN", "Hiddify", "新版本 v2.6.0"} {
			if !strings.Contains(texts, want) {
				t.Fatalf("%s missing %q in settingsTabProxy", size.Name, want)
			}
		}
		nodes := readLayoutNodes(t, tester)
		assertNoHorizontalOverflow(t, nodes, size.Width)
		assertIconButtonsNamed(t, nodes)
	}
}
