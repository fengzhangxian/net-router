package app

import (
	"path/filepath"
	"testing"
)

func simulatorFixture(t *testing.T) (string, DesktopScheme, string) {
	t.Helper()
	root := t.TempDir()
	demoPath := filepath.Join(root, "Apps", "demo.exe")
	policy := NetworkPolicy{
		Programs: []ProgramRule{
			{ID: "p1", Process: "demo.exe", Path: demoPath, Mode: "proxy", ProxyGroup: "PROXY", Enabled: true},
		},
		DomainRules: []DomainRule{
			{ID: "d1", Target: "corp.example", Kind: "domain", Mode: "direct", Enabled: true},
			{ID: "d2", Target: "10.20.0.0/16", Kind: "ip", Mode: "proxy", ProxyGroup: "PROXY", Enabled: true},
		},
	}
	if err := (AppSettingsStore{Root: root}).Save(AppSettings{ProxyCoreDisabled: false}); err != nil {
		t.Fatal(err)
	}
	if err := (RoutingPolicyStore{Root: root}).Save(policy); err != nil {
		t.Fatal(err)
	}
	return root, DesktopScheme{WiredID: "wired", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN", Mode: "split"}, demoPath
}

func TestSimulateProcessPathRule(t *testing.T) {
	root, scheme, demoPath := simulatorFixture(t)
	result := SimulateRouting(root, scheme, fixture(), demoPath, "程序")
	if result.Matched == "" || result.Line != "FlClash 代理" || result.ProxyGroup != "PROXY" {
		t.Fatalf("result = %+v", result)
	}
	// Split mode binds proxy nodes to the wireless adapter.
	if result.Adapter != "WLAN" {
		t.Fatalf("proxy traffic must leave through the wireless line: %+v", result)
	}
}

func TestSimulateProcessNameDoesNotMatchPathRule(t *testing.T) {
	root, scheme, _ := simulatorFixture(t)
	result := SimulateRouting(root, scheme, fixture(), "demo.exe", "程序")
	// No configured default group: report the generic subscription fallback
	// instead of inventing a group name the subscription may not contain.
	if result.Matched != "MATCH" || result.ProxyGroup != "" || result.Line != "代理（订阅默认）" {
		t.Fatalf("path rule matched by name: %+v", result)
	}
	if result.Adapter != "WLAN" {
		t.Fatalf("unmatched traffic still follows the subscription through the wireless line: %+v", result)
	}
}

func TestSimulateDomainAndIPRules(t *testing.T) {
	root, scheme, _ := simulatorFixture(t)
	domain := SimulateRouting(root, scheme, fixture(), "api.corp.example", "域名")
	if domain.Line != "直连" || domain.Matched == "" || domain.Adapter != "Ethernet" {
		t.Fatalf("domain result = %+v", domain)
	}
	ip := SimulateRouting(root, scheme, fixture(), "10.20.1.9", "IP")
	if ip.Line != "FlClash 代理" || ip.ProxyGroup != "PROXY" || ip.Adapter != "WLAN" {
		t.Fatalf("ip result = %+v", ip)
	}
	defaultResult := SimulateRouting(root, scheme, fixture(), "example.org", "域名")
	if defaultResult.Matched != "MATCH" {
		t.Fatalf("default result = %+v", defaultResult)
	}
}

func TestProxyUplinkNameFollowsMode(t *testing.T) {
	scheme := DesktopScheme{WiredName: "有线", WifiName: "无线"}
	cases := map[string]string{"split": "无线", "wifi": "无线", "wired": "有线"}
	for mode, want := range cases {
		if got := proxyUplinkName(scheme, mode); got != want {
			t.Fatalf("mode %s: got %q want %q", mode, got, want)
		}
	}
}
