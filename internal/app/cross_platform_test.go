package app

import (
	"encoding/xml"
	"strings"
	"testing"
)

func TestSelectReleaseAssetCrossPlatform(t *testing.T) {
	assets := []GitHubReleaseAsset{
		{Name: "SHA256SUMS.txt", BrowserDownloadURL: "https://github.com/fengzhangxian/net-router/releases/download/v0.14.0/SHA256SUMS.txt"},
		{Name: "net-router-setup-0.14.0-amd64.exe", BrowserDownloadURL: "https://github.com/fengzhangxian/net-router/releases/download/v0.14.0/net-router-setup-0.14.0-amd64.exe"},
		{Name: "net-router-0.14.0-windows-amd64.exe", BrowserDownloadURL: "https://github.com/fengzhangxian/net-router/releases/download/v0.14.0/net-router-0.14.0-windows-amd64.exe"},
		{Name: "net-router-0.14.0-darwin-arm64.zip", BrowserDownloadURL: "https://github.com/fengzhangxian/net-router/releases/download/v0.14.0/net-router-0.14.0-darwin-arm64.zip"},
		{Name: "net-router-0.14.0-darwin-arm64.dmg", BrowserDownloadURL: "https://github.com/fengzhangxian/net-router/releases/download/v0.14.0/net-router-0.14.0-darwin-arm64.dmg"},
		{Name: "net-router-0.14.0-darwin-amd64.zip", BrowserDownloadURL: "https://github.com/fengzhangxian/net-router/releases/download/v0.14.0/net-router-0.14.0-darwin-amd64.zip"},
		{Name: "net-router-0.14.0-darwin-amd64.dmg", BrowserDownloadURL: "https://github.com/fengzhangxian/net-router/releases/download/v0.14.0/net-router-0.14.0-darwin-amd64.dmg"},
	}

	// macOS Apple Silicon running from .app bundle prefers .zip for silent in-place replacement.
	armZip, isInst, checksums := selectReleaseAsset(assets, "darwin", "arm64", true)
	if armZip.Name != "net-router-0.14.0-darwin-arm64.zip" || isInst || checksums == "" {
		t.Fatalf("darwin/arm64 bundle selection got (%q, inst=%t, sums=%q)", armZip.Name, isInst, checksums)
	}

	// macOS Intel non-bundle prefers .dmg.
	intelDMG, isInst, _ := selectReleaseAsset(assets, "darwin", "amd64", false)
	if intelDMG.Name != "net-router-0.14.0-darwin-amd64.dmg" || !isInst {
		t.Fatalf("darwin/amd64 dmg selection got (%q, inst=%t)", intelDMG.Name, isInst)
	}

	// Universal fallback when arch-specific asset is absent.
	uniOnly := []GitHubReleaseAsset{
		{Name: "net-router-0.14.0.dmg", BrowserDownloadURL: "https://github.com/fengzhangxian/net-router/releases/download/v0.14.0/net-router-0.14.0.dmg"},
	}
	uni, isInst, _ := selectReleaseAsset(uniOnly, "darwin", "arm64", true)
	if uni.Name != "net-router-0.14.0.dmg" || !isInst {
		t.Fatalf("darwin universal dmg fallback got (%q, inst=%t)", uni.Name, isInst)
	}

	// Windows backwards compatibility preserved.
	winInst, isInst, _ := selectReleaseAsset(assets, "windows", "amd64", true)
	if winInst.Name != "net-router-setup-0.14.0-amd64.exe" || !isInst {
		t.Fatalf("windows/amd64 installer selection got (%q, inst=%t)", winInst.Name, isInst)
	}
	winPort, isInst, _ := selectReleaseAsset(assets, "windows", "amd64", false)
	if winPort.Name != "net-router-0.14.0-windows-amd64.exe" || isInst {
		t.Fatalf("windows/amd64 portable selection got (%q, inst=%t)", winPort.Name, isInst)
	}
}

func TestIsAllowedUpdateAssetName(t *testing.T) {
	if !isAllowedUpdateAssetName("net-router-0.14.0-darwin-arm64.dmg", "darwin") {
		t.Fatal("expected .dmg allowed on darwin")
	}
	if !isAllowedUpdateAssetName("net-router-0.14.0-darwin-arm64.zip", "darwin") {
		t.Fatal("expected .zip allowed on darwin")
	}
	if isAllowedUpdateAssetName("net-router-0.14.0-windows-amd64.exe", "darwin") {
		t.Fatal("expected .exe rejected on darwin")
	}
	if !isAllowedUpdateAssetName("net-router-setup-0.14.0-amd64.exe", "windows") {
		t.Fatal("expected .exe allowed on windows")
	}
	if isAllowedUpdateAssetName("net-router-0.14.0-darwin-arm64.dmg", "windows") {
		t.Fatal("expected .dmg rejected on windows")
	}
}

func TestRenderDarwinLaunchAgentPlist(t *testing.T) {
	raw, err := renderDarwinLaunchAgentPlist("/Applications/Net Router.app/Contents/MacOS/Net Router", "/Users/alice/Library/Application Support/Net Router & Co")
	if err != nil {
		t.Fatalf("renderDarwinLaunchAgentPlist failed: %v", err)
	}
	// Verify valid XML syntax.
	var doc any
	if err := xml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("generated LaunchAgent plist is not valid XML: %v\n%s", err, string(raw))
	}
	text := string(raw)
	for _, want := range []string{
		"<string>local.netrouter.desktop</string>",
		"<string>/Applications/Net Router.app/Contents/MacOS/Net Router</string>",
		"<string>--tray</string>",
		"<string>--data-dir</string>",
		"Net Router &amp; Co",
		"<key>RunAtLoad</key>",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("LaunchAgent plist missing %q:\n%s", want, text)
		}
	}
	if !darwinLaunchAgentMatches(raw, "/Applications/Net Router.app/Contents/MacOS/Net Router", "") {
		t.Fatal("expected darwinLaunchAgentMatches to match rendered plist")
	}
}

func TestProxyBindInterfaceNameForOS(t *testing.T) {
	if got := proxyBindInterfaceNameForOS("darwin", "en0", "Wi-Fi"); got != "en0" {
		t.Fatalf("macOS must bind BSD device name en0, got %q", got)
	}
	if got := proxyBindInterfaceNameForOS("darwin", "en5", "USB 10/100/1000 LAN"); got != "en5" {
		t.Fatalf("macOS must bind BSD device name en5, got %q", got)
	}
	if got := proxyBindInterfaceNameForOS("windows", "{GUID-1}", "以太网"); got != "以太网" {
		t.Fatalf("Windows must bind friendly adapter name, got %q", got)
	}
}
