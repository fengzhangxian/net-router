package app

import (
	"testing"
)

func simulatorFixture(t *testing.T) (string, DesktopScheme) {
	t.Helper()
	root := t.TempDir()
	policy := NetworkPolicy{
		Programs: []ProgramRule{
			{ID: "p1", Process: "demo.exe", Path: `C:\Apps\demo.exe`, Mode: "proxy", ProxyGroup: "PROXY", Enabled: true},
		},
		DomainRules: []DomainRule{
			{ID: "d1", Target: "corp.example", Kind: "domain", Mode: "direct", Enabled: true},
			{ID: "d2", Target: "10.20.0.0/16", Kind: "ip", Mode: "proxy", ProxyGroup: "PROXY", Enabled: true},
		},
	}
	if err := (RoutingPolicyStore{Root: root}).Save(policy); err != nil {
		t.Fatal(err)
	}
	return root, DesktopScheme{WiredID: "wired", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN", Mode: "split"}
}

func TestSimulateProcessPathRule(t *testing.T) {
	root, scheme := simulatorFixture(t)
	result := SimulateRouting(root, scheme, fixture(), `C:\Apps\demo.exe`, "程序")
	if result.Matched == "" || result.Line != "FlClash 代理" || result.ProxyGroup != "PROXY" {
		t.Fatalf("result = %+v", result)
	}
}

func TestSimulateProcessNameDoesNotMatchPathRule(t *testing.T) {
	root, scheme := simulatorFixture(t)
	result := SimulateRouting(root, scheme, fixture(), "demo.exe", "程序")
	if result.Matched != "MATCH" || result.ProxyGroup != "默认代理组" {
		t.Fatalf("path rule matched by name: %+v", result)
	}
}

func TestSimulateDomainAndIPRules(t *testing.T) {
	root, scheme := simulatorFixture(t)
	domain := SimulateRouting(root, scheme, fixture(), "api.corp.example", "域名")
	if domain.Line != "直连" || domain.Matched == "" {
		t.Fatalf("domain result = %+v", domain)
	}
	ip := SimulateRouting(root, scheme, fixture(), "10.20.1.9", "IP")
	if ip.Line != "FlClash 代理" || ip.ProxyGroup != "PROXY" {
		t.Fatalf("ip result = %+v", ip)
	}
	defaultResult := SimulateRouting(root, scheme, fixture(), "example.org", "域名")
	if defaultResult.Matched != "MATCH" {
		t.Fatalf("default result = %+v", defaultResult)
	}
}
